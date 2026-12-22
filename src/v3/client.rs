use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use futures::StreamExt;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use tokio_yamux::{Config as YamuxConfig, Session as YamuxSession};
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use crate::v3::auth;
use crate::v3::config::ClientConfig;
use crate::v3::crypto::{hash_password, random_secret};
use crate::v3::framing::{read_frame, write_frame, MAX_CONTROL_FRAME, MAX_SESSION_HEADER};
use crate::v3::opaque;
use crate::v3::state::{now_unix, AccountState, ClientState, PamUsers};
use crate::v3::tls;
use crate::v3::wire::{
    AccountProvision, ClientHandshake, ControlClient, ControlEvent, ControlServer, EnrollFinish,
    EnrollOk, LoginOk, ServerHandshake, SessionHeader, StreamHeader,
};
use crate::v3::PROTOCOL_VERSION;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndReason {
    Closed,
    Revoked,
}

#[derive(Debug)]
struct AuthorizationRejected {
    code: String,
    message: String,
}

impl fmt::Display for AuthorizationRejected {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "authorization rejected by server ({}): {}",
            self.code, self.message
        )
    }
}

impl std::error::Error for AuthorizationRejected {}

pub async fn run(
    config: ClientConfig,
    shared_password: Option<Zeroizing<String>>,
    shutdown: CancellationToken,
    once: bool,
) -> Result<()> {
    let mut backoff_ms = config.reconnect.initial_backoff_ms.max(100);
    loop {
        if shutdown.is_cancelled() {
            break;
        }
        let state = load_optional_state(&config)?;
        let needs_password = state
            .as_ref()
            .map(|state| !state.is_valid(now_unix()))
            .unwrap_or(true);
        if needs_password && shared_password.is_none() {
            anyhow::bail!(
                "no valid authorization state; provide the shared password with --password-file or --password-stdin"
            );
        }

        let result = tokio::select! {
            _ = shutdown.cancelled() => break,
            result = connect_once(
                &config,
                shared_password.as_deref().map(|password| password.as_str()),
                state,
            ) => result,
        };
        match result {
            Ok(EndReason::Revoked) => {
                warn!("authorization was revoked; reconnect stopped");
                break;
            }
            Ok(EndReason::Closed) => {
                backoff_ms = config.reconnect.initial_backoff_ms.max(100);
                if once || !config.reconnect.enabled {
                    break;
                }
                info!("tunnel closed; reconnecting");
            }
            Err(error) => {
                if let Some(rejected) = error.downcast_ref::<AuthorizationRejected>() {
                    warn!(%rejected, "authorization can no longer be resumed; reconnect stopped");
                    break;
                }
                if once || !config.reconnect.enabled {
                    return Err(error);
                }
                warn!(%error, "connection failed; retrying");
            }
        }

        let jitter = rand::random::<u64>() % 250;
        let sleep = Duration::from_millis(backoff_ms.saturating_add(jitter));
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = tokio::time::sleep(sleep) => {}
        }
        backoff_ms = backoff_ms
            .saturating_mul(2)
            .min(config.reconnect.max_backoff_ms.max(backoff_ms));
    }
    Ok(())
}

fn load_optional_state(config: &ClientConfig) -> Result<Option<ClientState>> {
    let path = config.state_path();
    if path.exists() {
        Ok(Some(ClientState::load(&path)?))
    } else {
        Ok(None)
    }
}

async fn connect_once(
    config: &ClientConfig,
    shared_password: Option<&str>,
    state: Option<ClientState>,
) -> Result<EndReason> {
    let expected = state
        .as_ref()
        .map(|state| tls::fingerprint_from_hex(&state.server_cert_fingerprint))
        .transpose()?;
    let (client_config, captured) = tls::client_config(expected)?;
    let connector = TlsConnector::from(Arc::new(client_config));
    let tcp = TcpStream::connect((config.server.host.as_str(), config.server.port))
        .await
        .with_context(|| {
            format!(
                "failed to connect to {}:{}",
                config.server.host, config.server.port
            )
        })?;
    tcp.set_nodelay(true).ok();
    let server_name = rustls::pki_types::ServerName::try_from(config.server.host.clone())
        .context("invalid server name")?;
    let mut tls = timeout(Duration::from_secs(15), connector.connect(server_name, tcp))
        .await
        .context("TLS handshake timeout")?
        .context("TLS handshake failed")?;
    let fingerprint = captured
        .lock()
        .expect("fingerprint mutex poisoned")
        .as_ref()
        .map(hex::encode)
        .context("server certificate fingerprint was not captured")?;

    let login = if let Some(state) = state.filter(|state| state.is_valid(now_unix())) {
        resume(&mut tls, config, &state, &fingerprint).await?
    } else {
        let password = shared_password.context("shared password is required for first pairing")?;
        enroll(&mut tls, config, password, &fingerprint).await?
    };
    if login.protocol != PROTOCOL_VERSION {
        anyhow::bail!("server negotiated unsupported protocol {}", login.protocol);
    }
    if login.server_cert_fingerprint != fingerprint {
        anyhow::bail!("server certificate fingerprint changed during the handshake");
    }

    let mut state = ClientState::load(&config.state_path()).unwrap_or_default();
    state.protocol = PROTOCOL_VERSION;
    state.id = login.id.clone();
    state.auth_expires_at = login.auth_expires_at;
    state.server_cert_fingerprint = fingerprint;
    state.server_host = config.server.host.clone();
    state.server_port = config.server.port;
    state.accounts = login
        .accounts
        .iter()
        .map(|account| AccountState {
            user: account.user.clone(),
            allow_root: account.allow_root,
        })
        .collect();
    state.sshd_host_key_fingerprint = config.sshd_host_key_fingerprint.clone();
    state.save(&config.state_path())?;
    provision_pam(config, &login.accounts)?;

    if !login.resumed {
        print_enrollment(&login);
    } else {
        info!(id = %login.id, "tunnel authorization restored");
    }

    run_tunnel(tls, config, state, login).await
}

async fn enroll(
    tls: &mut tokio_rustls::client::TlsStream<TcpStream>,
    config: &ClientConfig,
    password: &str,
    fingerprint: &str,
) -> Result<LoginOk> {
    let client_nonce = random_secret(16);
    let start = opaque::client_login_start(password)?;
    let request = ClientHandshake::Enroll {
        protocol: PROTOCOL_VERSION,
        opaque_request: URL_SAFE_NO_PAD.encode(&start.message),
        client_nonce: client_nonce.clone(),
        accounts: config
            .shares
            .iter()
            .map(|share| crate::v3::wire::AccountRequest {
                user: share.user.clone(),
                allow_root: share.allow_root,
            })
            .collect(),
        sshd_host_key_fingerprint: config.sshd_host_key_fingerprint.clone(),
    };
    write_frame(tls, &request).await?;
    let response: ServerHandshake =
        timeout(Duration::from_secs(20), read_frame(tls, MAX_CONTROL_FRAME))
            .await
            .context("OPAQUE challenge timeout")??;
    let (opaque_response, server_nonce) = match response {
        ServerHandshake::EnrollChallenge {
            opaque_response,
            server_nonce,
        } => (opaque_response, server_nonce),
        ServerHandshake::Error { code, message } => return Err(server_error(code, message)),
        _ => anyhow::bail!("expected OPAQUE enrollment challenge"),
    };
    let server_message = URL_SAFE_NO_PAD
        .decode(opaque_response)
        .context("decode OPAQUE response")?;
    let finish = opaque::client_login_finish(
        start.state,
        password,
        &server_message,
        opaque::SHARED_PASSWORD_IDENTIFIER,
    )?;
    let finish_context =
        auth::enrollment_context(b"enroll-client-finish", &client_nonce, &server_nonce);
    let secure_finish = auth::seal_secure(
        &finish.session_key,
        &finish_context,
        &EnrollFinish {
            client_nonce: client_nonce.clone(),
        },
    )?;
    write_frame(
        tls,
        &ClientHandshake::EnrollFinalize {
            opaque_finalize: URL_SAFE_NO_PAD.encode(&finish.message),
            secure_finish,
        },
    )
    .await?;
    let response: ServerHandshake =
        timeout(Duration::from_secs(20), read_frame(tls, MAX_CONTROL_FRAME))
            .await
            .context("OPAQUE enrollment completion timeout")??;
    let secure_ok = match response {
        ServerHandshake::EnrollOk { secure_ok } => secure_ok,
        ServerHandshake::Error { code, message } => {
            return Err(server_error(code, message));
        }
        _ => anyhow::bail!("expected OPAQUE enrollment completion"),
    };
    let success_context =
        auth::enrollment_context(b"enroll-server-ok", &client_nonce, &server_nonce);
    let enrolled: EnrollOk = auth::open_secure(&finish.session_key, &success_context, &secure_ok)?;
    if enrolled.login.server_cert_fingerprint != fingerprint {
        anyhow::bail!("server certificate fingerprint mismatch in enrollment response");
    }
    let state = ClientState {
        protocol: PROTOCOL_VERSION,
        id: enrolled.login.id.clone(),
        auth_secret: enrolled.auth_secret,
        auth_expires_at: enrolled.login.auth_expires_at,
        server_cert_fingerprint: fingerprint.to_string(),
        server_host: config.server.host.clone(),
        server_port: config.server.port,
        accounts: enrolled
            .login
            .accounts
            .iter()
            .map(|account| AccountState {
                user: account.user.clone(),
                allow_root: account.allow_root,
            })
            .collect(),
        sshd_host_key_fingerprint: config.sshd_host_key_fingerprint.clone(),
    };
    state.save(&config.state_path())?;
    provision_pam(config, &enrolled.login.accounts)?;
    write_frame(
        tls,
        &ClientHandshake::EnrollConfirm {
            id: enrolled.login.id.clone(),
        },
    )
    .await?;
    Ok(enrolled.login)
}

async fn resume(
    tls: &mut tokio_rustls::client::TlsStream<TcpStream>,
    _config: &ClientConfig,
    state: &ClientState,
    fingerprint: &str,
) -> Result<LoginOk> {
    let client_nonce = random_secret(16);
    write_frame(
        tls,
        &ClientHandshake::Resume {
            protocol: PROTOCOL_VERSION,
            id: state.id.clone(),
            client_nonce: client_nonce.clone(),
        },
    )
    .await?;
    let response: ServerHandshake =
        timeout(Duration::from_secs(15), read_frame(tls, MAX_CONTROL_FRAME))
            .await
            .context("resume challenge timeout")??;
    let (challenge, server_nonce) = match response {
        ServerHandshake::ResumeChallenge {
            challenge,
            server_nonce,
        } => (challenge, server_nonce),
        ServerHandshake::Error { code, message } => return Err(server_error(code, message)),
        _ => anyhow::bail!("expected resume challenge"),
    };
    let signature = auth::sign_resume(
        &state.auth_secret,
        &state.id,
        challenge.as_bytes(),
        client_nonce.as_bytes(),
        server_nonce.as_bytes(),
    )?;
    write_frame(tls, &ClientHandshake::ResumeProof { signature }).await?;
    let response: ServerHandshake =
        timeout(Duration::from_secs(15), read_frame(tls, MAX_CONTROL_FRAME))
            .await
            .context("resume completion timeout")??;
    match response {
        ServerHandshake::ResumeOk(login) => {
            if login.id != state.id {
                anyhow::bail!("server restored a different client ID");
            }
            if login.server_cert_fingerprint != fingerprint {
                anyhow::bail!("server certificate fingerprint mismatch");
            }
            Ok(login)
        }
        ServerHandshake::Error { code, message } => Err(server_error(code, message)),
        _ => anyhow::bail!("expected resume completion"),
    }
}

fn server_error(code: String, message: String) -> anyhow::Error {
    if matches!(
        code.as_str(),
        "revoked" | "expired" | "unknown_client" | "invalid_proof" | "invalid_id"
    ) {
        anyhow::Error::new(AuthorizationRejected { code, message })
    } else {
        anyhow::anyhow!("{code}: {message}")
    }
}

fn provision_pam(config: &ClientConfig, provisions: &[AccountProvision]) -> Result<()> {
    let mut pam = PamUsers::load(&config.pam.state_file)?;
    let mut keep = Vec::with_capacity(provisions.len());
    for provision in provisions {
        let hash = hash_password(&provision.password)?;
        pam.upsert(&provision.user, hash, provision.allow_root);
        keep.push(provision.user.clone());
    }
    pam.retain_users(&keep);
    pam.save(&config.pam.state_file)
}

fn print_enrollment(login: &LoginOk) {
    println!("[OK] Client enrolled as {}", login.id);
    println!("Authorization expires at epoch {}", login.auth_expires_at);
    for account in &login.accounts {
        println!();
        println!("Linux account: {}", account.user);
        println!("Valley gateway credential: {}", account.password);
        println!("SSH: ssh -p 8888 {}_{}@<server>", login.id, account.user);
    }
    println!();
    println!("This Valley credential is not the Linux password.");
}

async fn run_tunnel(
    tls: tokio_rustls::client::TlsStream<TcpStream>,
    config: &ClientConfig,
    mut state: ClientState,
    login: LoginOk,
) -> Result<EndReason> {
    let mut session = YamuxSession::new_client(tls, YamuxConfig::default());
    let mut control = session.control();
    let (incoming_tx, mut incoming_rx) = mpsc::channel(64);
    let session_task = tokio::spawn(async move {
        loop {
            match session.next().await {
                Some(Ok(stream)) => {
                    debug!(stream_id = stream.id(), "client received yamux stream");
                    if incoming_tx.send(stream).await.is_err() {
                        break;
                    }
                }
                Some(Err(error)) => {
                    debug!(%error, "yamux session error");
                    break;
                }
                None => break,
            }
        }
    });
    let mut control_stream = control.open_stream().await.context("open control stream")?;
    write_frame(
        &mut control_stream,
        &StreamHeader::Control {
            id: state.id.clone(),
        },
    )
    .await?;
    write_frame(
        &mut control_stream,
        &ControlClient::Hello {
            protocol: PROTOCOL_VERSION,
            id: state.id.clone(),
            accounts: state.accounts.iter().map(|a| a.user.clone()).collect(),
        },
    )
    .await?;

    let (mut control_reader, mut control_writer) = tokio::io::split(control_stream);
    let heartbeat_interval = Duration::from_secs(login.heartbeat_interval_secs.max(1));
    let writer_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(heartbeat_interval);
        let mut seq = 0u64;
        loop {
            interval.tick().await;
            seq = seq.wrapping_add(1);
            let message = ControlClient::Heartbeat {
                seq,
                unix_ms: now_unix() * 1000,
            };
            if write_frame(&mut control_writer, &message).await.is_err() {
                debug!("heartbeat write failed; control channel closed");
                break;
            }
            debug!(seq, "heartbeat sent");
        }
    });

    let control_timeout = Duration::from_secs(login.heartbeat_timeout_secs.max(2));
    let mut end = EndReason::Closed;
    let mut accounts = state.accounts.clone();
    loop {
        tokio::select! {
            stream = incoming_rx.recv() => {
                let Some(stream) = stream else { break; };
                debug!("incoming yamux session stream");
                let config = config.clone();
                let state = state.clone();
                tokio::spawn(async move {
                    if let Err(error) = handle_session_stream(stream, config, state).await {
                        debug!(%error, "session stream ended");
                    }
                });
            }
            message = timeout(control_timeout, read_frame::<_, ControlServer>(&mut control_reader, MAX_CONTROL_FRAME)) => {
                let message = match message {
                    Ok(Ok(message)) => message,
                    Ok(Err(error)) => return Err(error),
                    Err(_) => {
                        warn!("server heartbeat acknowledgement timed out");
                        break;
                    }
                };
                match message {
                    ControlServer::Hello { auth_expires_at, .. } => {
                        if auth_expires_at > state.auth_expires_at {
                            state.auth_expires_at = auth_expires_at;
                            state.save(&config.state_path())?;
                        }
                    }
                    ControlServer::HeartbeatAck { .. } => {}
                    ControlServer::AuthRenewed { auth_expires_at } => {
                        state.auth_expires_at = auth_expires_at;
                        state.save(&config.state_path())?;
                    }
                    ControlServer::Event { event } => {
                        match event {
                            ControlEvent::AccountProvisioned { user, allow_root, password, .. } => {
                                let mut pam = PamUsers::load(&config.pam.state_file)?;
                                pam.upsert(&user, hash_password(&password)?, allow_root);
                                pam.save(&config.pam.state_file)?;
                                if let Some(account) = accounts.iter_mut().find(|a| a.user == user) {
                                    account.allow_root = allow_root;
                                } else {
                                    accounts.push(AccountState { user, allow_root });
                                }
                                state.accounts = accounts.clone();
                                state.save(&config.state_path())?;
                            }
                            ControlEvent::AccountRevoked { user } => {
                                let mut pam = PamUsers::load(&config.pam.state_file)?;
                                pam.remove(&user);
                                pam.save(&config.pam.state_file)?;
                                accounts.retain(|account| account.user != user);
                                state.accounts = accounts.clone();
                                state.save(&config.state_path())?;
                            }
                            ControlEvent::AuthorizationRevoked { .. } => {
                                end = EndReason::Revoked;
                                break;
                            }
                            ControlEvent::Disconnect { .. } => break,
                            ControlEvent::TerminateSession { .. } => {}
                        }
                    }
                    ControlServer::Error { code, message } => {
                        warn!(%code, %message, "server control error");
                    }
                }
            }
        }
    }
    writer_task.abort();
    session_task.abort();
    Ok(end)
}

async fn handle_session_stream(
    mut stream: tokio_yamux::StreamHandle,
    config: ClientConfig,
    state: ClientState,
) -> Result<()> {
    let header: StreamHeader = timeout(
        Duration::from_secs(10),
        read_frame(&mut stream, MAX_SESSION_HEADER),
    )
    .await
    .context("session header timeout")??;
    let session: SessionHeader = match header {
        StreamHeader::Session(session) => session,
        StreamHeader::Reject { reason } => anyhow::bail!("server rejected stream: {reason}"),
        _ => anyhow::bail!("unexpected stream header"),
    };
    debug!(session_id = %session.session_id, account = %session.account, "session stream header received");
    if session.client_id != state.id {
        anyhow::bail!("session was addressed to a different client ID");
    }
    if !state
        .accounts
        .iter()
        .any(|account| account.user == session.account)
    {
        anyhow::bail!("account {} is not shared", session.account);
    }
    let local_sshd = config
        .shares
        .iter()
        .find(|share| share.user == session.account)
        .map(|share| share.local_sshd.clone())
        .unwrap_or_else(crate::v3::config::default_local_sshd);
    let (host, port) = crate::util::parse_host_port(&local_sshd)?;
    let mut tcp = TcpStream::connect((host.as_str(), port))
        .await
        .with_context(|| format!("failed to connect to local sshd at {local_sshd}"))?;
    let (up, down) = tokio::io::copy_bidirectional(&mut tcp, &mut stream)
        .await
        .context("copy SSH session stream")?;
    debug!(session_id = %session.session_id, up, down, "session stream closed");
    Ok(())
}

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use futures::StreamExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Semaphore};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tokio_yamux::{Config as YamuxConfig, Session as YamuxSession};
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use crate::rate_limit::RateLimiter;
use crate::v3::auth;
use crate::v3::config::ServerConfig;
use crate::v3::crypto::{random_secret, random_valley_password};
use crate::v3::framing::{read_frame, write_frame, MAX_CONTROL_FRAME};
use crate::v3::ids::generate_unique_id;
use crate::v3::opaque;
use crate::v3::runtime::{AppState, SessionRegistry, TunnelHandle, TunnelRegistry};
use crate::v3::state::now_unix;
use crate::v3::store::{AccountRecord, Store};
use crate::v3::tls;
use crate::v3::vault::{RuntimeVaultFile, Vault, VaultFile};
use crate::v3::wire::{
    AccountProvision, AccountRequest, ClientHandshake, ControlClient, ControlServer, EnrollFinish,
    EnrollOk, LoginOk, ServerHandshake, StreamHeader,
};
use crate::v3::{ALPN, PROTOCOL_VERSION};
use crate::VERSION;

const META_OPAQUE_SETUP: &str = "opaque_server_setup";
const META_SHARED_REGISTRATION: &str = "opaque_shared_registration";
const MAX_ACCOUNTS_PER_CLIENT: usize = 64;

#[derive(Debug, Clone, Default)]
pub struct InitOutcome {
    pub shared_password: Option<String>,
    pub admin_password: Option<String>,
    pub created_state: bool,
}

pub fn init(
    config: &ServerConfig,
    shared_password: Option<String>,
    admin_password: Option<String>,
    rotate_shared_password: bool,
) -> Result<InitOutcome> {
    config.prepare_state_dir()?;
    let store = Store::open(&config.database_path())?;
    let mut outcome = InitOutcome::default();

    let existing_setup = store.meta_get(META_OPAQUE_SETUP)?;
    let existing_registration = store.meta_get(META_SHARED_REGISTRATION)?;
    if existing_setup.is_none() || existing_registration.is_none() || rotate_shared_password {
        let password = shared_password.unwrap_or_else(|| {
            outcome.shared_password = Some(random_secret(32));
            outcome.shared_password.clone().unwrap()
        });
        if password.len() < 16 {
            anyhow::bail!("shared password must contain at least 16 characters");
        }
        let setup = match existing_setup {
            Some(bytes) => opaque::deserialize_server_setup(&bytes)?,
            None => opaque::deserialize_server_setup(&opaque::new_server_setup())?,
        };
        let registration =
            opaque::register_password(&setup, opaque::SHARED_PASSWORD_IDENTIFIER, &password)?;
        store.meta_set(META_OPAQUE_SETUP, &setup.serialize())?;
        store.meta_set(META_SHARED_REGISTRATION, &registration)?;
        store.audit("shared_password_initialized", None, None, None)?;
        outcome.created_state = true;
    }

    if !config.vault_file_path().exists()
        || !config.runtime_vault_file_path().exists()
        || !config.vault_machine_key_path().exists()
    {
        let password = admin_password.unwrap_or_else(|| {
            outcome.admin_password = Some(random_secret(24));
            outcome.admin_password.clone().unwrap()
        });
        if password.len() < 12 {
            anyhow::bail!("admin vault password must contain at least 12 characters");
        }
        let (_, vault_file, runtime_file, machine_key) = Vault::create(&password)?;
        write_json(&config.vault_file_path(), &vault_file)?;
        write_json(&config.runtime_vault_file_path(), &runtime_file)?;
        crate::util::write_secure(&config.vault_machine_key_path(), &*machine_key, 0o600)?;
        store.audit("vault_initialized", None, None, None)?;
        outcome.created_state = true;
    }

    if !config.tls_cert_path().exists() || !config.tls_key_path().exists() {
        let generated = tls::generate_self_signed()?;
        crate::util::write_secure(
            &config.tls_cert_path(),
            generated.cert_pem.as_bytes(),
            0o600,
        )?;
        crate::util::write_secure(&config.tls_key_path(), generated.key_pem.as_bytes(), 0o600)?;
        outcome.created_state = true;
    }

    if !config.gateway_host_key_path().exists() {
        let key =
            russh::keys::PrivateKey::random(&mut rand10::rng(), russh::keys::Algorithm::Ed25519)
                .context("generate gateway SSH host key")?;
        let encoded = key
            .to_openssh(ssh_key_line_ending())
            .context("serialize gateway SSH host key")?;
        crate::util::write_secure(&config.gateway_host_key_path(), encoded.as_bytes(), 0o600)?;
        outcome.created_state = true;
    }

    config.write(&config_path_for_state(config))?;
    Ok(outcome)
}

fn config_path_for_state(config: &ServerConfig) -> std::path::PathBuf {
    config.state.dir.join("server.toml")
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<()> {
    let data = serde_json::to_vec_pretty(value)?;
    crate::util::write_secure(path, &data, 0o600)
}

fn ssh_key_line_ending() -> russh::keys::ssh_key::LineEnding {
    russh::keys::ssh_key::LineEnding::LF
}

pub fn load_state(config: &ServerConfig) -> Result<AppState> {
    config.prepare_state_dir()?;
    let store = Store::open(&config.database_path())?;
    let setup_bytes = store
        .meta_get(META_OPAQUE_SETUP)?
        .context("OPAQUE setup is missing; run `valley-server init` first")?;
    let _registration = store
        .meta_get(META_SHARED_REGISTRATION)?
        .context("OPAQUE shared-password registration is missing; run `valley-server init`")?;
    let _setup = opaque::deserialize_server_setup(&setup_bytes)?;

    let vault_file: VaultFile = serde_json::from_slice(
        &std::fs::read(config.vault_file_path()).context("read vault metadata")?,
    )
    .context("parse vault metadata")?;
    let runtime_file: RuntimeVaultFile = serde_json::from_slice(
        &std::fs::read(config.runtime_vault_file_path()).context("read runtime vault metadata")?,
    )
    .context("parse runtime vault metadata")?;
    let machine_key =
        std::fs::read(config.vault_machine_key_path()).context("read vault machine key")?;
    let machine_key: [u8; 32] = machine_key
        .try_into()
        .map_err(|_| anyhow::anyhow!("vault machine key must be 32 bytes"))?;
    let vault = Arc::new(Vault::unlock_runtime(&machine_key, &runtime_file)?);

    let cert_pem = std::fs::read_to_string(config.tls_cert_path()).context("read TLS cert")?;
    let server_fingerprint = tls::fingerprint_from_pem(&cert_pem)?.hex;

    Ok(AppState {
        config: Arc::new(config.clone()),
        server_fingerprint,
        store,
        vault,
        vault_file,
        tunnels: Arc::new(TunnelRegistry::default()),
        sessions: Arc::new(SessionRegistry::default()),
        limiter: Arc::new(RateLimiter::new(
            config.security.max_auth_attempts_per_ip_per_minute,
            Duration::from_secs(60),
        )),
        gateway_limiter: Arc::new(RateLimiter::new(
            config
                .security
                .max_auth_attempts_per_ip_per_minute
                .saturating_mul(2)
                .max(30),
            Duration::from_secs(60),
        )),
        gateway_account_limiter: Arc::new(RateLimiter::new(
            config
                .security
                .max_gateway_auth_attempts_per_account_per_minute,
            Duration::from_secs(60),
        )),
        started: std::time::Instant::now(),
        shutdown: CancellationToken::new(),
    })
}

pub async fn run(config: ServerConfig, shutdown: CancellationToken) -> Result<()> {
    config.validate()?;
    let mut state = load_state(&config)?;
    state.shutdown = shutdown.clone();
    let state = Arc::new(state);

    let cert_pem = std::fs::read_to_string(config.tls_cert_path())?;
    let key_pem = std::fs::read_to_string(config.tls_key_path())?;
    let tls_config = tls::server_config(&cert_pem, &key_pem)?;
    let acceptor = TlsAcceptor::from(Arc::new(tls_config));

    let listener = TcpListener::bind((config.tunnel.bind.as_str(), config.tunnel.port))
        .await
        .with_context(|| {
            format!(
                "failed to bind tunnel listener {}:{}",
                config.tunnel.bind, config.tunnel.port
            )
        })?;
    let gateway_listener = TcpListener::bind((config.gateway.bind.as_str(), config.gateway.port))
        .await
        .with_context(|| {
            format!(
                "failed to bind SSH gateway {}:{}",
                config.gateway.bind, config.gateway.port
            )
        })?;
    let control_listener = crate::v3::admin::bind_control_socket(&config.control_socket_path())?;

    let gateway_state = state.clone();
    let gateway_shutdown = shutdown.clone();
    let host_key = russh::keys::load_secret_key(config.gateway_host_key_path(), None)
        .context("load gateway SSH host key")?;
    let gateway_task = tokio::spawn(async move {
        crate::v3::gateway::run(gateway_state, host_key, gateway_listener, gateway_shutdown).await
    });

    let admin_state = state.clone();
    let admin_shutdown = shutdown.clone();
    let admin_task = tokio::spawn(async move {
        crate::v3::admin::serve(admin_state, control_listener, admin_shutdown).await
    });

    let monitor_state = state.clone();
    let monitor_shutdown = shutdown.clone();
    tokio::spawn(async move {
        offline_monitor(monitor_state, monitor_shutdown).await;
    });

    let semaphore = Arc::new(Semaphore::new(config.security.max_clients));
    info!(
        tunnel = %format!("{}:{}", config.tunnel.bind, config.tunnel.port),
        gateway = %format!("{}:{}", config.gateway.bind, config.gateway.port),
        fingerprint = %state.server_fingerprint,
        "valley v3 server listening"
    );

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            accepted = listener.accept() => {
                let (tcp, peer) = match accepted {
                    Ok(value) => value,
                    Err(error) => {
                        warn!(%error, "tunnel accept failed");
                        continue;
                    }
                };
                let permit = match semaphore.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        warn!(%peer, "maximum number of clients reached");
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let state = state.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(error) = handle_connection(tcp, peer, acceptor, state).await {
                        debug!(%peer, %error, "tunnel connection ended");
                    }
                });
            }
        }
    }

    for tunnel in state.tunnels.snapshot().await {
        tunnel.cancel.cancel();
    }
    let _ = tokio::time::timeout(Duration::from_secs(5), gateway_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), admin_task).await;
    Ok(())
}

async fn offline_monitor(state: Arc<AppState>, shutdown: CancellationToken) {
    let timeout_secs = state.config.security.heartbeat_timeout_secs as i64;
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = interval.tick() => {
                let now = now_unix();
                for tunnel in state.tunnels.snapshot().await {
                    let last_ping = tunnel.last_ping.load(Ordering::Relaxed);
                    if last_ping > 0 && now.saturating_sub(last_ping) > timeout_secs {
                        warn!(id = %tunnel.id, "heartbeat timeout; marking client offline");
                        if state.mark_offline(&tunnel.id, &tunnel.connection_id).await {
                            let _ = state.store.audit(
                                "heartbeat_timeout",
                                Some(&tunnel.id),
                                None,
                                None,
                            );
                        }
                    }
                }
            }
        }
    }
}

async fn handle_connection(
    tcp: TcpStream,
    peer: SocketAddr,
    acceptor: TlsAcceptor,
    state: Arc<AppState>,
) -> Result<()> {
    tcp.set_nodelay(true).ok();
    if !state.limiter.check(peer.ip()) {
        anyhow::bail!("authentication rate limit exceeded");
    }
    let mut tls = timeout(Duration::from_secs(15), acceptor.accept(tcp))
        .await
        .context("TLS handshake timeout")?
        .context("TLS handshake failed")?;
    let (_, connection) = tls.get_ref();
    if connection.alpn_protocol() != Some(ALPN) {
        anyhow::bail!("client did not negotiate {ALPN:?}");
    }

    let hello: ClientHandshake = timeout(
        Duration::from_secs(15),
        read_frame(&mut tls, MAX_CONTROL_FRAME),
    )
    .await
    .context("handshake timeout")?
    .context("invalid handshake")?;

    let authenticated = match hello {
        ClientHandshake::Enroll {
            protocol,
            opaque_request,
            client_nonce,
            accounts,
            sshd_host_key_fingerprint,
        } => {
            if protocol != PROTOCOL_VERSION {
                send_error(&mut tls, "protocol_mismatch", "server requires protocol 3").await?;
                anyhow::bail!("protocol mismatch");
            }
            enroll(
                &mut tls,
                &state,
                peer,
                opaque_request,
                client_nonce,
                accounts,
                sshd_host_key_fingerprint,
            )
            .await?
        }
        ClientHandshake::Resume {
            protocol,
            id,
            client_nonce,
        } => {
            if protocol != PROTOCOL_VERSION {
                send_error(&mut tls, "protocol_mismatch", "server requires protocol 3").await?;
                anyhow::bail!("protocol mismatch");
            }
            resume(&mut tls, &state, peer, id, client_nonce).await?
        }
        _ => {
            send_error(&mut tls, "unexpected_message", "expected enroll or resume").await?;
            anyhow::bail!("unexpected handshake message");
        }
    };

    run_tunnel(tls, peer, state, authenticated.id).await
}

struct Authenticated {
    id: String,
}

async fn enroll(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    state: &Arc<AppState>,
    peer: SocketAddr,
    opaque_request: String,
    client_nonce: String,
    accounts: Vec<AccountRequest>,
    sshd_host_key_fingerprint: Option<String>,
) -> Result<Authenticated> {
    let accounts = validate_accounts(&state.config, accounts)?;
    let setup_bytes = state
        .store
        .meta_get(META_OPAQUE_SETUP)?
        .context("OPAQUE setup is missing")?;
    let registration = state
        .store
        .meta_get(META_SHARED_REGISTRATION)?
        .context("OPAQUE registration is missing")?;
    let setup = opaque::deserialize_server_setup(&setup_bytes)?;
    let request = URL_SAFE_NO_PAD
        .decode(opaque_request)
        .context("decode OPAQUE request")?;
    let server_start = opaque::server_login_start(
        &setup,
        Some(&registration),
        &request,
        opaque::SHARED_PASSWORD_IDENTIFIER,
    )?;
    let server_nonce = random_secret(24);
    let challenge = ServerHandshake::EnrollChallenge {
        opaque_response: URL_SAFE_NO_PAD.encode(&server_start.message),
        server_nonce: server_nonce.clone(),
    };
    write_frame(tls, &challenge).await?;

    let finalize: ClientHandshake =
        timeout(Duration::from_secs(20), read_frame(tls, MAX_CONTROL_FRAME))
            .await
            .context("OPAQUE finalization timeout")??;
    let (opaque_finalize, secure_finish) = match finalize {
        ClientHandshake::EnrollFinalize {
            opaque_finalize,
            secure_finish,
        } => (opaque_finalize, secure_finish),
        _ => anyhow::bail!("expected enroll finalize"),
    };
    let finalization = URL_SAFE_NO_PAD
        .decode(opaque_finalize)
        .context("decode OPAQUE finalization")?;
    let session_key = opaque::server_login_finish(
        server_start.state,
        &finalization,
        opaque::SHARED_PASSWORD_IDENTIFIER,
    )?;
    let finish_context =
        auth::enrollment_context(b"enroll-client-finish", &client_nonce, &server_nonce);
    let finish: EnrollFinish = auth::open_secure(&session_key, &finish_context, &secure_finish)?;
    if finish.client_nonce != client_nonce {
        anyhow::bail!("OPAQUE client nonce mismatch");
    }

    let id = generate_unique_id(|candidate| state.store.id_exists(candidate))?;
    let auth_secret = random_secret(32);
    let public_key = auth::public_key(&auth_secret)?;
    let auth_expires_at = state.auth_expiry();
    state.store.create_client(
        &id,
        &public_key,
        auth_expires_at,
        Some(&peer.to_string()),
        sshd_host_key_fingerprint.as_deref(),
    )?;

    let provisions = provision_new_accounts(state, &id, &accounts)?;
    let login = LoginOk {
        protocol: PROTOCOL_VERSION,
        id: id.clone(),
        auth_expires_at,
        accounts: provisions,
        server_version: VERSION.to_string(),
        heartbeat_interval_secs: state.config.security.heartbeat_interval_secs,
        heartbeat_timeout_secs: state.config.security.heartbeat_timeout_secs,
        server_cert_fingerprint: state.server_fingerprint.clone(),
        resumed: false,
    };
    let success_context =
        auth::enrollment_context(b"enroll-server-ok", &client_nonce, &server_nonce);
    let secure_ok = auth::seal_secure(
        &session_key,
        &success_context,
        &EnrollOk {
            login,
            auth_secret: auth_secret.clone(),
        },
    )?;
    write_frame(tls, &ServerHandshake::EnrollOk { secure_ok }).await?;

    match timeout(
        Duration::from_secs(10),
        read_frame::<_, ClientHandshake>(tls, MAX_CONTROL_FRAME),
    )
    .await
    {
        Ok(Ok(ClientHandshake::EnrollConfirm { id: confirmed })) if confirmed == id => {
            state
                .store
                .audit("client_enrolled", Some(&id), None, None)?;
        }
        Ok(Ok(_)) => warn!(id = %id, "client sent an unexpected enrollment confirmation"),
        Ok(Err(error)) => warn!(id = %id, %error, "enrollment confirmation failed"),
        Err(_) => warn!(id = %id, "enrollment confirmation timed out"),
    }
    info!(id = %id, %peer, "new client enrolled");
    Ok(Authenticated { id })
}

async fn resume(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    state: &Arc<AppState>,
    peer: SocketAddr,
    id: String,
    client_nonce: String,
) -> Result<Authenticated> {
    if !crate::v3::ids::is_valid_id(&id) {
        send_error(tls, "invalid_id", "invalid client ID").await?;
        anyhow::bail!("invalid client ID");
    }
    let Some(client) = state.store.get_client(&id)? else {
        send_error(tls, "unknown_client", "client authorization was not found").await?;
        anyhow::bail!("unknown client {id}");
    };
    if client.revoked {
        send_error(tls, "revoked", "client authorization was revoked").await?;
        anyhow::bail!("client {id} is revoked");
    }
    if client.auth_expires_at <= now_unix() {
        send_error(tls, "expired", "client authorization expired").await?;
        anyhow::bail!("client {id} authorization expired");
    }

    let challenge = random_secret(32);
    let server_nonce = random_secret(24);
    write_frame(
        tls,
        &ServerHandshake::ResumeChallenge {
            challenge: challenge.clone(),
            server_nonce: server_nonce.clone(),
        },
    )
    .await?;
    let proof: ClientHandshake =
        timeout(Duration::from_secs(15), read_frame(tls, MAX_CONTROL_FRAME))
            .await
            .context("resume proof timeout")??;
    let signature = match proof {
        ClientHandshake::ResumeProof { signature } => signature,
        _ => anyhow::bail!("expected resume proof"),
    };
    if !auth::verify_resume(
        &client.auth_public_key,
        &id,
        challenge.as_bytes(),
        client_nonce.as_bytes(),
        server_nonce.as_bytes(),
        &signature,
    )? {
        send_error(tls, "invalid_proof", "authorization proof is invalid").await?;
        anyhow::bail!("invalid authorization proof for {id}");
    }

    let auth_expires_at = state.auth_expiry();
    state.store.renew_auth(&id, auth_expires_at)?;
    state.store.set_online(&id, true, Some(&peer.to_string()))?;
    let accounts = provision_existing_accounts(state, &id)?;
    let login = LoginOk {
        protocol: PROTOCOL_VERSION,
        id: id.clone(),
        auth_expires_at,
        accounts,
        server_version: VERSION.to_string(),
        heartbeat_interval_secs: state.config.security.heartbeat_interval_secs,
        heartbeat_timeout_secs: state.config.security.heartbeat_timeout_secs,
        server_cert_fingerprint: state.server_fingerprint.clone(),
        resumed: true,
    };
    write_frame(tls, &ServerHandshake::ResumeOk(login)).await?;
    state.store.audit("client_resumed", Some(&id), None, None)?;
    info!(id = %id, %peer, "client authorization accepted");
    Ok(Authenticated { id })
}

fn validate_accounts(
    config: &ServerConfig,
    accounts: Vec<AccountRequest>,
) -> Result<Vec<AccountRequest>> {
    if accounts.is_empty() {
        anyhow::bail!("at least one Linux account must be shared");
    }
    if accounts.len() > MAX_ACCOUNTS_PER_CLIENT {
        anyhow::bail!("too many shared accounts");
    }
    let mut seen = std::collections::HashSet::new();
    let mut validated = Vec::with_capacity(accounts.len());
    for mut account in accounts {
        account.user = account.user.trim().to_string();
        if account.user.is_empty()
            || account.user.len() > 64
            || account.user.contains('\0')
            || account.user.contains('/')
            || account.user.contains(':')
        {
            anyhow::bail!("invalid Linux account name");
        }
        if !seen.insert(account.user.clone()) {
            anyhow::bail!("duplicate Linux account {}", account.user);
        }
        if account.user == "root" {
            if !account.allow_root {
                anyhow::bail!("root must be explicitly authorized by the client");
            }
            if !config.security.allow_root {
                anyhow::bail!("root sharing is disabled on this server");
            }
        } else {
            account.allow_root = false;
        }
        validated.push(account);
    }
    Ok(validated)
}

fn provision_new_accounts(
    state: &AppState,
    id: &str,
    accounts: &[AccountRequest],
) -> Result<Vec<AccountProvision>> {
    let now = now_unix();
    let mut provisions = Vec::with_capacity(accounts.len());
    for account in accounts {
        let password = random_valley_password();
        let password_hash = crate::v3::crypto::hash_password(&password)?;
        let encrypted = state.vault.encrypt(password.as_bytes())?;
        state.store.upsert_account(&AccountRecord {
            client_id: id.to_string(),
            linux_user: account.user.clone(),
            password_hash,
            password_nonce: Some(encrypted.nonce),
            password_ciphertext: Some(encrypted.ciphertext),
            allow_root: account.allow_root,
            created_at: now,
            rotated_at: now,
        })?;
        provisions.push(AccountProvision {
            user: account.user.clone(),
            allow_root: account.allow_root,
            password,
            rotated_at: now,
        });
    }
    Ok(provisions)
}

fn provision_existing_accounts(state: &AppState, id: &str) -> Result<Vec<AccountProvision>> {
    let mut provisions = Vec::new();
    for account in state.store.list_accounts(id)? {
        let (Some(nonce), Some(ciphertext)) = (
            account.password_nonce.as_deref(),
            account.password_ciphertext.as_deref(),
        ) else {
            continue;
        };
        let password = Zeroizing::new(
            String::from_utf8(state.vault.decrypt(nonce, ciphertext)?)
                .context("stored Valley password is not UTF-8")?,
        );
        provisions.push(AccountProvision {
            user: account.linux_user,
            allow_root: account.allow_root,
            password: password.to_string(),
            rotated_at: account.rotated_at,
        });
    }
    Ok(provisions)
}

async fn send_error(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    code: &str,
    message: &str,
) -> Result<()> {
    write_frame(
        tls,
        &ServerHandshake::Error {
            code: code.to_string(),
            message: message.to_string(),
        },
    )
    .await
}

async fn run_tunnel(
    tls: tokio_rustls::server::TlsStream<TcpStream>,
    peer: SocketAddr,
    state: Arc<AppState>,
    id: String,
) -> Result<()> {
    let mut session = YamuxSession::new_server(tls, YamuxConfig::default());
    let control = session.control();
    let (incoming_tx, mut incoming_rx) = mpsc::channel(64);
    let session_task = tokio::spawn(async move {
        loop {
            match session.next().await {
                Some(Ok(stream)) => {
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
    let connection_id = random_secret(18);
    let cancel = state.shutdown.child_token();
    let last_ping = Arc::new(AtomicI64::new(now_unix()));
    let (events_tx, events_rx) = mpsc::channel(64);
    let handle = TunnelHandle {
        id: id.clone(),
        connection_id: connection_id.clone(),
        source_addr: peer.to_string(),
        connected_at: now_unix(),
        control: Arc::new(tokio::sync::Mutex::new(control)),
        events: events_tx.clone(),
        cancel: cancel.clone(),
        last_ping: last_ping.clone(),
    };
    if let Some(old) = state.tunnels.register(handle).await {
        warn!(id = %id, "replacing duplicate tunnel for client");
        old.cancel.cancel();
        state.sessions.terminate_client(&id).await;
        state
            .store
            .audit("duplicate_tunnel_replaced", Some(&id), None, None)?;
    }
    state.store.set_online(&id, true, Some(&peer.to_string()))?;

    let mut events_rx = Some(events_rx);
    let mut control_task: Option<tokio::task::JoinHandle<Result<()>>> = None;
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            task = async {
                if let Some(task) = control_task.as_mut() {
                    task.await
                } else {
                    std::future::pending().await
                }
            } => {
                match task {
                    Ok(Ok(())) => debug!(id = %id, "control stream closed"),
                    Ok(Err(error)) => debug!(id = %id, %error, "control stream ended"),
                    Err(error) => debug!(id = %id, %error, "control task failed"),
                }
                break;
            }
            stream = incoming_rx.recv() => {
                let Some(stream) = stream else { break; };
                let mut stream = stream;
                debug!(id = %id, stream_id = stream.id(), "server received client-opened yamux stream");
                let header: StreamHeader = timeout(
                    Duration::from_secs(10),
                    read_frame(&mut stream, crate::v3::framing::MAX_SESSION_HEADER),
                )
                .await
                .context("stream header timeout")??;
                match header {
                    StreamHeader::Control { id: stream_id } if stream_id == id && control_task.is_none() => {
                        let state = state.clone();
                        let events = events_tx.clone();
                        let events_rx = events_rx.take().expect("control stream opened twice");
                        let last_ping = last_ping.clone();
                        let cancel = cancel.clone();
                        let client_id = id.clone();
                        control_task = Some(tokio::spawn(async move {
                            handle_control_stream(stream, client_id, state, events, events_rx, last_ping, cancel).await
                        }));
                    }
                    StreamHeader::Control { .. } => {
                        warn!(id = %id, "rejecting duplicate control stream");
                        let mut stream = stream;
                        let _ = write_frame(&mut stream, &StreamHeader::Reject { reason: "control stream already open".to_string() }).await;
                    }
                    _ => {
                        warn!(id = %id, "rejecting client-opened data stream");
                    }
                }
            }
        }
    }

    cancel.cancel();
    if let Some(task) = control_task {
        task.abort();
    }
    session_task.abort();
    state.mark_offline(&id, &connection_id).await;
    state.store.audit("tunnel_closed", Some(&id), None, None)?;
    Ok(())
}

async fn handle_control_stream(
    stream: tokio_yamux::StreamHandle,
    id: String,
    state: Arc<AppState>,
    events: mpsc::Sender<ControlServer>,
    mut events_rx: mpsc::Receiver<ControlServer>,
    last_ping: Arc<AtomicI64>,
    cancel: CancellationToken,
) -> Result<()> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let hello: ControlClient = timeout(
        Duration::from_secs(10),
        read_frame(&mut reader, MAX_CONTROL_FRAME),
    )
    .await
    .context("control hello timeout")??;
    match hello {
        ControlClient::Hello {
            protocol,
            id: hello_id,
            accounts,
        } => {
            if protocol != PROTOCOL_VERSION || hello_id != id {
                anyhow::bail!("invalid control hello");
            }
            let expected = state
                .store
                .list_accounts(&id)?
                .into_iter()
                .map(|account| account.linux_user)
                .collect::<Vec<_>>();
            if accounts != expected {
                warn!(id = %id, "client account list differs from server state");
            }
        }
        _ => anyhow::bail!("expected control hello"),
    }
    let mut client = state
        .store
        .get_client(&id)?
        .context("client disappeared while opening control stream")?;
    state.store.touch_ping(&id)?;
    last_ping.store(now_unix(), Ordering::Relaxed);
    write_frame(
        &mut writer,
        &ControlServer::Hello {
            server_version: VERSION.to_string(),
            heartbeat_interval_secs: state.config.security.heartbeat_interval_secs,
            heartbeat_timeout_secs: state.config.security.heartbeat_timeout_secs,
            auth_expires_at: client.auth_expires_at,
        },
    )
    .await?;

    let writer = tokio::spawn(async move {
        while let Some(message) = events_rx.recv().await {
            if write_frame(&mut writer, &message).await.is_err() {
                break;
            }
        }
    });
    let read_timeout = state.heartbeat_timeout();
    loop {
        let message = tokio::select! {
            _ = cancel.cancelled() => break,
            message = timeout(read_timeout, read_frame::<_, ControlClient>(&mut reader, MAX_CONTROL_FRAME)) => {
                match message {
                    Ok(Ok(message)) => message,
                    Ok(Err(error)) => {
                        writer.abort();
                        return Err(error);
                    }
                    Err(_) => {
                        writer.abort();
                        anyhow::bail!("heartbeat timeout");
                    }
                }
            }
        };
        match message {
            ControlClient::Heartbeat { seq, .. } => {
                debug!(id = %id, seq, "heartbeat received");
                state.store.touch_ping(&id)?;
                last_ping.store(now_unix(), Ordering::Relaxed);
                let _ = events.send(ControlServer::HeartbeatAck { seq }).await;
                if client.auth_expires_at - now_unix() < 7 * 86_400 {
                    let auth_expires_at = state.auth_expiry();
                    state.store.renew_auth(&id, auth_expires_at)?;
                    client.auth_expires_at = auth_expires_at;
                    let _ = events
                        .send(ControlServer::AuthRenewed { auth_expires_at })
                        .await;
                    state
                        .store
                        .audit("authorization_renewed", Some(&id), None, None)?;
                    debug!(id = %id, auth_expires_at, "authorization renewed");
                }
            }
            ControlClient::Bye { reason } => {
                debug!(id = %id, %reason, "client closed tunnel");
                break;
            }
            ControlClient::Hello { .. } => {
                anyhow::bail!("duplicate control hello");
            }
        }
    }
    writer.abort();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_root_without_server_opt_in() {
        let config = ServerConfig::default();
        let result = validate_accounts(
            &config,
            vec![AccountRequest {
                user: "root".to_string(),
                allow_root: true,
            }],
        );
        assert!(result.is_err());
    }

    #[test]
    fn accepts_root_after_both_opt_ins() {
        let mut config = ServerConfig::default();
        config.security.allow_root = true;
        let result = validate_accounts(
            &config,
            vec![AccountRequest {
                user: "root".to_string(),
                allow_root: true,
            }],
        );
        assert!(result.is_ok());
    }
}

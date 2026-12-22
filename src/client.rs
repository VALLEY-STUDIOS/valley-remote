use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use futures::StreamExt;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, RwLock};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tokio_yamux::{Config as YamuxConfig, Session, StreamHandle};
use tracing::{debug, info, warn};

use crate::certs::generate_device_csr;
use crate::config::ClientConfig;
use crate::protocol::{
    read_json_line, write_json_line, ClientMessage, EnrollRequest, EnrollResponse, ServerMessage,
    ShareInfo, ShareRequest, StreamHeader, PROTOCOL_VERSION,
};
use crate::tls::{build_client_tls, build_enrollment_tls};
use crate::util::{parse_host_port, read_trimmed, write_secure};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnectEnd {
    Closed,
    Revoked,
}

pub async fn run(
    config: ClientConfig,
    token_override: Option<String>,
    status_file: Option<&Path>,
    once: bool,
    shutdown: CancellationToken,
) -> Result<()> {
    let mut backoff_ms = config.reconnect.initial_backoff_ms;
    loop {
        if shutdown.is_cancelled() {
            break;
        }
        let result = tokio::select! {
            _ = shutdown.cancelled() => break,
            result = connect_once(&config, token_override.as_deref(), status_file) => result,
        };
        match result {
            Ok(ConnectEnd::Revoked) => {
                info!("share was revoked; not reconnecting");
                break;
            }
            Ok(ConnectEnd::Closed) => {
                backoff_ms = config.reconnect.initial_backoff_ms;
                if once || !config.reconnect.enabled {
                    break;
                }
                info!("tunnel closed; reconnecting");
            }
            Err(error) => {
                if once || !config.reconnect.enabled {
                    return Err(error);
                }
                warn!(%error, "connection failed; retrying");
            }
        }
        let jitter = rand::random::<u64>() % 250;
        let sleep_ms = backoff_ms.saturating_add(jitter);
        tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
        backoff_ms = backoff_ms
            .saturating_mul(2)
            .min(config.reconnect.max_backoff_ms);
    }
    Ok(())
}

async fn connect_once(
    config: &ClientConfig,
    token_override: Option<&str>,
    status_file: Option<&Path>,
) -> Result<ConnectEnd> {
    let token = match token_override {
        Some(token) => token.to_string(),
        None if config.auth.token_file.exists() => read_trimmed(&config.auth.token_file)
            .with_context(|| {
                format!(
                    "failed to read token file {}; run valley-server enroll or pass --token",
                    config.auth.token_file.display()
                )
            })?,
        None => String::new(),
    };
    if token.is_empty() && config.auth.device_cert.is_none() {
        anyhow::bail!(
            "no device credentials: configure auth.device_cert/auth.device_key or provide a token"
        );
    }

    let (connector, server_name) = build_client_tls(config)?;
    let tcp = TcpStream::connect((config.server.host.as_str(), config.server.port))
        .await
        .with_context(|| {
            format!(
                "failed to connect to {}:{}",
                config.server.host, config.server.port
            )
        })?;
    let tls = connector
        .connect(server_name, tcp)
        .await
        .context("TLS handshake failed")?;
    debug!("TLS handshake completed");

    let mut connection = Session::new_client(tls, YamuxConfig::default());
    let mut control = connection.control();
    let routes = Arc::new(RwLock::new(HashMap::<String, String>::new()));
    let connection_routes = routes.clone();
    let connection_task = tokio::spawn(async move {
        while let Some(stream) = connection.next().await {
            match stream {
                Ok(stream) => {
                    let routes = connection_routes.clone();
                    tokio::spawn(async move {
                        if let Err(error) = handle_data_stream(stream, routes).await {
                            debug!(%error, "data stream ended");
                        }
                    });
                }
                Err(error) => {
                    debug!(%error, "yamux connection ended");
                    break;
                }
            }
        }
    });

    let mut control_stream = control
        .open_stream()
        .await
        .context("failed to open control stream")?;
    write_json_line(&mut control_stream, &StreamHeader::Control).await?;
    let (mut reader, mut writer) = tokio::io::split(control_stream);
    let (tx, mut rx) = mpsc::channel::<ClientMessage>(64);
    let writer_task = tokio::spawn(async move {
        while let Some(message) = rx.recv().await {
            if let Err(error) = write_json_line(&mut writer, &message).await {
                debug!(%error, "control write failed");
                break;
            }
        }
    });

    let share_defs = config.effective_shares();
    let local_sshd_by_ref = share_defs
        .iter()
        .enumerate()
        .map(|(index, share)| (format!("share-{index}"), share.local_sshd.clone()))
        .collect::<HashMap<_, _>>();
    let requested_shares = share_defs
        .iter()
        .enumerate()
        .map(|(index, share)| ShareRequest {
            user: share.user.clone(),
            name: share.name.clone(),
            client_ref: format!("share-{index}"),
        })
        .collect::<Vec<_>>();

    let hello = ClientMessage::Hello {
        protocol: PROTOCOL_VERSION,
        device_id: config.auth.device_id.clone(),
        token,
        shares: requested_shares,
    };
    tx.send(hello)
        .await
        .context("failed to queue hello message")?;

    let first = timeout(
        Duration::from_secs(10),
        read_json_line::<_, ServerMessage>(&mut reader),
    )
    .await
    .context("server hello timeout")?;
    let (server_version, shares, heartbeat_interval, heartbeat_timeout) = match first {
        Ok(ServerMessage::Hello {
            protocol,
            server_version,
            shares,
            heartbeat_interval_secs,
            heartbeat_timeout_secs,
        }) => {
            if protocol != PROTOCOL_VERSION {
                anyhow::bail!(
                    "protocol mismatch: client={} server={}",
                    PROTOCOL_VERSION,
                    protocol
                );
            }
            (
                server_version,
                shares,
                heartbeat_interval_secs,
                heartbeat_timeout_secs,
            )
        }
        Ok(ServerMessage::Error { code, message }) => {
            anyhow::bail!("server rejected connection ({code}): {message}");
        }
        Ok(other) => anyhow::bail!("unexpected first server message: {other:?}"),
        Err(error) => anyhow::bail!("invalid server hello: {error}"),
    };

    println!(
        "[OK] Connected to {}:{}",
        config.server.host, config.server.port
    );
    println!("[OK] Authenticated as {}", config.auth.device_id);
    println!("[OK] Server version {server_version}");
    if shares.is_empty() {
        warn!("server did not create any share");
    }
    {
        let mut guard = routes.write().await;
        for share in &shares {
            if let Some(local_sshd) = local_sshd_by_ref.get(&share.client_ref) {
                guard.insert(share.share_id.clone(), local_sshd.clone());
            } else if local_sshd_by_ref.len() == 1 {
                if let Some(local_sshd) = local_sshd_by_ref.values().next() {
                    guard.insert(share.share_id.clone(), local_sshd.clone());
                }
            } else {
                warn!(share_id = %share.share_id, client_ref = %share.client_ref, "no local sshd route for share");
            }
        }
    }
    for share in &shares {
        println!(
            "[OK] Share {} for user {} on {}:{}",
            share.share_id, share.user, share.gateway_bind, share.gateway_port
        );
        println!("     {}", share.ssh_command);
    }
    if let Some(path) = status_file {
        write_status_file(path, config, &shares)?;
    }

    let heartbeat_tx = tx.clone();
    let heartbeat_interval = heartbeat_interval
        .unwrap_or(config.heartbeat_interval_secs)
        .max(1);
    let heartbeat_timeout = heartbeat_timeout
        .unwrap_or(config.heartbeat_interval_secs.saturating_mul(4).max(30))
        .max(heartbeat_interval.saturating_add(1));
    let heartbeat_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(heartbeat_interval));
        interval.tick().await;
        let mut seq = 0u64;
        loop {
            interval.tick().await;
            seq = seq.wrapping_add(1);
            if heartbeat_tx
                .send(ClientMessage::Heartbeat { seq })
                .await
                .is_err()
            {
                break;
            }
        }
    });

    let read_timeout = Duration::from_secs(heartbeat_timeout);
    let end = loop {
        match timeout(
            read_timeout,
            read_json_line::<_, ServerMessage>(&mut reader),
        )
        .await
        {
            Ok(Ok(ServerMessage::HeartbeatAck { .. })) => {}
            Ok(Ok(ServerMessage::Revoked { share_id, reason })) => {
                warn!(%share_id, %reason, "share revoked");
                break ConnectEnd::Revoked;
            }
            Ok(Ok(ServerMessage::Error { code, message })) => {
                warn!(%code, %message, "server reported an error");
            }
            Ok(Ok(ServerMessage::Hello { .. })) => {
                warn!("server sent an unexpected second hello");
            }
            Ok(Err(error)) => {
                debug!(%error, "control stream closed");
                break ConnectEnd::Closed;
            }
            Err(_) => {
                warn!("server heartbeat timeout");
                break ConnectEnd::Closed;
            }
        }
    };

    heartbeat_task.abort();
    writer_task.abort();
    connection_task.abort();
    Ok(end)
}

pub async fn enroll(
    config: &ClientConfig,
    token_override: Option<&str>,
    cert_path: &Path,
    key_path: &Path,
) -> Result<()> {
    let token = match token_override {
        Some(token) => token.to_string(),
        None => read_trimmed(&config.auth.token_file).with_context(|| {
            format!(
                "failed to read enrollment token {}; pass --token",
                config.auth.token_file.display()
            )
        })?,
    };
    if token.is_empty() {
        anyhow::bail!("enrollment token is empty");
    }
    if config.auth.device_id.trim().is_empty() {
        anyhow::bail!("device id must not be empty");
    }

    let (csr_pem, key_pem) = generate_device_csr(config.auth.device_id.trim())?;
    let (connector, server_name) = build_enrollment_tls(config)?;
    let tcp = TcpStream::connect((config.server.host.as_str(), config.server.port))
        .await
        .with_context(|| {
            format!(
                "failed to connect to {}:{}",
                config.server.host, config.server.port
            )
        })?;
    let mut tls = connector
        .connect(server_name, tcp)
        .await
        .context("TLS handshake failed")?;
    let request = EnrollRequest {
        protocol: PROTOCOL_VERSION,
        device_id: config.auth.device_id.trim().to_string(),
        token,
        csr_pem,
    };
    write_json_line(&mut tls, &request).await?;
    let response = timeout(
        Duration::from_secs(15),
        read_json_line::<_, EnrollResponse>(&mut tls),
    )
    .await
    .context("enrollment response timeout")?
    .context("invalid enrollment response")?;
    if !response.ok {
        anyhow::bail!("enrollment failed: {}", response.message);
    }
    let cert_pem = response
        .cert_pem
        .as_deref()
        .context("server did not return a device certificate")?;
    write_secure(key_path, key_pem.as_bytes(), 0o600)?;
    write_secure(cert_path, cert_pem.as_bytes(), 0o644)?;
    println!(
        "[OK] Device certificate issued for {}",
        config.auth.device_id
    );
    println!("Certificate: {}", cert_path.display());
    println!("Private key: {}", key_path.display());
    if let Some(expires_at) = response.cert_expires_at_secs {
        println!("Expires at epoch: {expires_at}");
    }
    Ok(())
}

async fn handle_data_stream(
    mut stream: StreamHandle,
    routes: Arc<RwLock<HashMap<String, String>>>,
) -> Result<()> {
    let header: StreamHeader = read_json_line(&mut stream).await?;
    let share_id = match header {
        StreamHeader::Data { share_id } => share_id,
        StreamHeader::Control => anyhow::bail!("unexpected control header on data stream"),
    };
    let local_sshd = routes
        .read()
        .await
        .get(&share_id)
        .cloned()
        .with_context(|| format!("no local sshd route for share {share_id}"))?;
    let (host, port) = parse_host_port(&local_sshd)?;
    let mut tcp = TcpStream::connect((host.as_str(), port))
        .await
        .with_context(|| format!("failed to connect to local sshd at {local_sshd}"))?;
    let (up, down) = tokio::io::copy_bidirectional(&mut tcp, &mut stream)
        .await
        .context("copy data stream")?;
    debug!(%share_id, up, down, "ssh stream closed");
    Ok(())
}

fn write_status_file(path: &Path, config: &ClientConfig, shares: &[ShareInfo]) -> Result<()> {
    let data = serde_json::to_vec_pretty(&serde_json::json!({
        "device_id": config.auth.device_id,
        "server": format!("{}:{}", config.server.host, config.server.port),
        "shares": shares,
    }))?;
    write_secure(path, &data, 0o600)
}

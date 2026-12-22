use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::{mpsc, Mutex, RwLock, Semaphore};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tokio_yamux::{Config as YamuxConfig, Control, Session, StreamHandle};
use tracing::{debug, info, warn};

use crate::certs::{fingerprint_cert_file, generate_pki, PkiInfo};
use crate::config::ServerConfig;
use crate::control::bind_control_socket;
use crate::id::{new_device_id, new_share_id, random_token, verify_token};
use crate::protocol::{
    read_json_line, write_json_line, ClientMessage, ControlRequest, ControlResponse, ServerMessage,
    ShareInfo, ShareRequest, StreamHeader, PROTOCOL_VERSION,
};
use crate::tls::build_server_tls;
use crate::util::write_secure;
use crate::VERSION;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub id: String,
    pub token_hash: String,
    pub created_at_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DeviceFile {
    pub devices: Vec<DeviceRecord>,
}

pub struct DeviceStore {
    path: PathBuf,
    lock: Mutex<()>,
}

impl DeviceStore {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            lock: Mutex::new(()),
        }
    }

    fn read(&self) -> Result<DeviceFile> {
        if !self.path.exists() {
            return Ok(DeviceFile::default());
        }
        let raw = std::fs::read_to_string(&self.path)
            .with_context(|| format!("failed to read {}", self.path.display()))?;
        serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse {}", self.path.display()))
    }

    fn write(&self, file: &DeviceFile) -> Result<()> {
        let raw = serde_json::to_vec_pretty(file)?;
        write_secure(&self.path, &raw, 0o600)
    }

    pub async fn add(&self, id: &str, token: &str) -> Result<()> {
        let _guard = self.lock.lock().await;
        let mut file = self.read()?;
        if file.devices.iter().any(|device| device.id == id) {
            anyhow::bail!("device {id} already exists");
        }
        file.devices.push(DeviceRecord {
            id: id.to_string(),
            token_hash: crate::id::hash_token(token),
            created_at_secs: now_secs(),
        });
        self.write(&file)
    }

    pub async fn verify(&self, id: &str, token: &str) -> Result<bool> {
        let _guard = self.lock.lock().await;
        let file = self.read()?;
        Ok(file
            .devices
            .iter()
            .any(|device| device.id == id && verify_token(token, &device.token_hash)))
    }

    pub async fn is_empty(&self) -> Result<bool> {
        let _guard = self.lock.lock().await;
        Ok(self.read()?.devices.is_empty())
    }

    pub async fn list(&self) -> Result<Vec<DeviceRecord>> {
        let _guard = self.lock.lock().await;
        Ok(self.read()?.devices)
    }

    pub async fn remove(&self, id: &str) -> Result<bool> {
        let _guard = self.lock.lock().await;
        let mut file = self.read()?;
        if file.devices.len() <= 1 && file.devices.iter().any(|device| device.id == id) {
            anyhow::bail!("refusing to remove the last enrolled device");
        }
        let before = file.devices.len();
        file.devices.retain(|device| device.id != id);
        if file.devices.len() == before {
            return Ok(false);
        }
        self.write(&file)?;
        Ok(true)
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Debug)]
struct Share {
    info: ShareInfo,
    device_id: String,
    control_tx: mpsc::Sender<ServerMessage>,
    cancel: CancellationToken,
}

struct AppState {
    config: Arc<ServerConfig>,
    devices: Arc<DeviceStore>,
    shares: Arc<RwLock<HashMap<String, Share>>>,
    started: Instant,
    shutdown: CancellationToken,
}

#[derive(Debug)]
pub struct InitOutcome {
    pub device_id: String,
    pub token: Option<String>,
    pub ca_cert: PathBuf,
    pub ca_fingerprint: String,
    pub config_path: PathBuf,
}

pub async fn init(
    config_path: &Path,
    mut config: ServerConfig,
    device_id: Option<String>,
    force: bool,
) -> Result<InitOutcome> {
    let base = config_path.parent().unwrap_or_else(|| Path::new("."));
    if !config.state.dir.is_absolute() {
        config.state.dir = base.join(&config.state.dir);
    }
    config.prepare_state_dir()?;
    config.tls.ca_cert = config.state.dir.join("ca.pem");
    config.tls.server_cert = config.state.dir.join("server.pem");
    config.tls.server_key = config.state.dir.join("server-key.pem");
    config.validate()?;

    let pki = if force
        || !config.tls.ca_cert.exists()
        || !config.tls.server_cert.exists()
        || !config.tls.server_key.exists()
    {
        generate_pki(&config.state.dir, &config.tls.server_name)?
    } else {
        PkiInfo {
            ca_cert: config.tls.ca_cert.clone(),
            server_cert: config.tls.server_cert.clone(),
            server_key: config.tls.server_key.clone(),
            ca_fingerprint: fingerprint_cert_file(&config.tls.ca_cert)?,
        }
    };

    let devices = DeviceStore::new(config.devices_path());
    let (device_id, token) = if devices.is_empty().await? {
        let id = device_id.unwrap_or_else(|| "device-default".to_string());
        let token = random_token(32);
        devices.add(&id, &token).await?;
        (id, Some(token))
    } else {
        (
            device_id.unwrap_or_else(|| "device-default".to_string()),
            None,
        )
    };

    let raw = toml::to_string_pretty(&config)?;
    write_secure(config_path, raw.as_bytes(), 0o600)?;

    Ok(InitOutcome {
        device_id,
        token,
        ca_cert: pki.ca_cert,
        ca_fingerprint: pki.ca_fingerprint,
        config_path: config_path.to_path_buf(),
    })
}

pub async fn enroll(config: &ServerConfig, device_id: Option<String>) -> Result<(String, String)> {
    config.prepare_state_dir()?;
    let devices = DeviceStore::new(config.devices_path());
    let id = device_id.unwrap_or_else(new_device_id);
    let token = random_token(32);
    devices.add(&id, &token).await?;
    Ok((id, token))
}

pub async fn list_devices(config: &ServerConfig) -> Result<Vec<DeviceRecord>> {
    config.prepare_state_dir()?;
    DeviceStore::new(config.devices_path()).list().await
}

pub async fn revoke_device(config: &ServerConfig, id: &str) -> Result<bool> {
    config.prepare_state_dir()?;
    DeviceStore::new(config.devices_path()).remove(id).await
}

pub async fn run(config: ServerConfig, shutdown: CancellationToken) -> Result<()> {
    config.prepare_state_dir()?;
    config.validate()?;

    let acceptor = build_server_tls(&config)?;
    let state = Arc::new(AppState {
        config: Arc::new(config.clone()),
        devices: Arc::new(DeviceStore::new(config.devices_path())),
        shares: Arc::new(RwLock::new(HashMap::new())),
        started: Instant::now(),
        shutdown: shutdown.clone(),
    });

    let listener = TcpListener::bind((config.server.bind.as_str(), config.server.port))
        .await
        .with_context(|| {
            format!(
                "failed to bind {}:{}",
                config.server.bind, config.server.port
            )
        })?;
    let control_listener = bind_control_socket(&config.control_socket()).await?;

    let control_state = state.clone();
    tokio::spawn(async move {
        if let Err(error) = serve_control(control_listener, control_state).await {
            warn!(%error, "control socket stopped");
        }
    });

    let semaphore = Arc::new(Semaphore::new(config.security.max_clients));
    info!(
        bind = %config.server.bind,
        port = config.server.port,
        gateway_bind = %config.gateway.bind,
        "valley server listening"
    );

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            accepted = listener.accept() => {
                let (tcp, peer) = match accepted {
                    Ok(value) => value,
                    Err(error) => {
                        warn!(%error, "accept failed");
                        continue;
                    }
                };
                let permit = match semaphore.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        warn!(%peer, "max clients reached");
                        drop(tcp);
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let state = state.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(error) = handle_connection(tcp, peer, acceptor, state).await {
                        debug!(%peer, %error, "client connection ended");
                    }
                });
            }
        }
    }

    let shares = {
        let mut guard = state.shares.write().await;
        guard.drain().map(|(_, share)| share).collect::<Vec<_>>()
    };
    for share in shares {
        share.cancel.cancel();
    }
    info!("valley server stopped");
    Ok(())
}

async fn handle_connection(
    tcp: TcpStream,
    peer: SocketAddr,
    acceptor: TlsAcceptor,
    state: Arc<AppState>,
) -> Result<()> {
    let tls = timeout(Duration::from_secs(10), acceptor.accept(tcp))
        .await
        .context("TLS handshake timeout")?
        .context("TLS handshake failed")?;
    debug!(%peer, "TLS handshake completed");

    let mut connection = Session::new_server(tls, YamuxConfig::default());
    let control = connection.control();
    while let Some(stream) = connection.next().await {
        let stream = stream.context("yamux stream error")?;
        let control = control.clone();
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(error) = handle_inbound_stream(stream, control, state).await {
                debug!(%error, "inbound stream ended");
            }
        });
    }
    debug!(%peer, "yamux connection closed");
    Ok(())
}

async fn handle_inbound_stream(
    mut stream: StreamHandle,
    control: Control,
    state: Arc<AppState>,
) -> Result<()> {
    let header: StreamHeader = read_json_line(&mut stream).await?;
    match header {
        StreamHeader::Control => handle_control_stream(stream, control, state).await,
        StreamHeader::Data { share_id } => {
            write_json_line(
                &mut stream,
                &ServerMessage::Error {
                    code: "unexpected_stream".to_string(),
                    message: format!("client opened unexpected data stream for {share_id}"),
                },
            )
            .await?;
            Ok(())
        }
    }
}

async fn handle_control_stream(
    stream: StreamHandle,
    control: Control,
    state: Arc<AppState>,
) -> Result<()> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<ServerMessage>(64);
    let writer_task = tokio::spawn(async move {
        while let Some(message) = rx.recv().await {
            if let Err(error) = write_json_line(&mut writer, &message).await {
                debug!(%error, "control write failed");
                break;
            }
        }
    });

    let first = timeout(
        Duration::from_secs(10),
        read_json_line::<_, ClientMessage>(&mut reader),
    )
    .await
    .context("client hello timeout")?;
    let first = match first {
        Ok(message) => message,
        Err(error) => {
            let _ = tx
                .send(ServerMessage::Error {
                    code: "bad_hello".to_string(),
                    message: error.to_string(),
                })
                .await;
            finish_writer(tx, writer_task).await;
            return Ok(());
        }
    };

    let (device_id, requests) = match first {
        ClientMessage::Hello {
            protocol,
            device_id,
            token,
            shares,
        } => {
            if protocol != PROTOCOL_VERSION {
                let _ = tx
                    .send(ServerMessage::Error {
                        code: "protocol_mismatch".to_string(),
                        message: format!("server supports protocol {PROTOCOL_VERSION}"),
                    })
                    .await;
                finish_writer(tx, writer_task).await;
                return Ok(());
            }
            if !state.devices.verify(&device_id, &token).await? {
                warn!(%device_id, "device authentication failed");
                let _ = tx
                    .send(ServerMessage::Error {
                        code: "auth_failed".to_string(),
                        message: "device id or token is invalid".to_string(),
                    })
                    .await;
                finish_writer(tx, writer_task).await;
                return Ok(());
            }
            (device_id, shares)
        }
        _ => {
            let _ = tx
                .send(ServerMessage::Error {
                    code: "expected_hello".to_string(),
                    message: "first control message must be hello".to_string(),
                })
                .await;
            finish_writer(tx, writer_task).await;
            return Ok(());
        }
    };

    if requests.len() > state.config.security.max_shares_per_client {
        let _ = tx
            .send(ServerMessage::Error {
                code: "too_many_shares".to_string(),
                message: format!(
                    "maximum shares per client is {}",
                    state.config.security.max_shares_per_client
                ),
            })
            .await;
        finish_writer(tx, writer_task).await;
        return Ok(());
    }

    let mut registered = Vec::new();
    let mut infos = Vec::new();
    let mut errors = Vec::new();
    for request in requests {
        match register_share(&state, &device_id, request, &control, tx.clone()).await {
            Ok(info) => {
                registered.push(info.share_id.clone());
                infos.push(info);
            }
            Err(error) => errors.push(error.to_string()),
        }
    }

    let _ = tx
        .send(ServerMessage::Hello {
            protocol: PROTOCOL_VERSION,
            server_version: VERSION.to_string(),
            shares: infos,
        })
        .await;
    for message in errors {
        let _ = tx
            .send(ServerMessage::Error {
                code: "share_failed".to_string(),
                message,
            })
            .await;
    }

    info!(%device_id, shares = ?registered, "client authenticated");

    let read_timeout = Duration::from_secs(state.config.security.heartbeat_timeout_secs);
    loop {
        match timeout(
            read_timeout,
            read_json_line::<_, ClientMessage>(&mut reader),
        )
        .await
        {
            Ok(Ok(ClientMessage::Heartbeat { seq })) => {
                let _ = tx.send(ServerMessage::HeartbeatAck { seq }).await;
            }
            Ok(Ok(ClientMessage::Bye { reason })) => {
                info!(%device_id, %reason, "client disconnected");
                break;
            }
            Ok(Ok(ClientMessage::Hello { .. })) => {
                let _ = tx
                    .send(ServerMessage::Error {
                        code: "unexpected_hello".to_string(),
                        message: "hello was already processed".to_string(),
                    })
                    .await;
                break;
            }
            Ok(Err(error)) => {
                debug!(%device_id, %error, "control stream closed");
                break;
            }
            Err(_) => {
                warn!(%device_id, "heartbeat timeout");
                break;
            }
        }
    }

    let removed = {
        let mut shares = state.shares.write().await;
        registered
            .iter()
            .filter_map(|id| shares.remove(id))
            .collect::<Vec<_>>()
    };
    for share in removed {
        share.cancel.cancel();
    }
    writer_task.abort();
    Ok(())
}

async fn finish_writer(tx: mpsc::Sender<ServerMessage>, writer_task: tokio::task::JoinHandle<()>) {
    drop(tx);
    let _ = timeout(Duration::from_secs(1), writer_task).await;
}

async fn register_share(
    state: &Arc<AppState>,
    device_id: &str,
    request: ShareRequest,
    control: &Control,
    control_tx: mpsc::Sender<ServerMessage>,
) -> Result<ShareInfo> {
    let user = request.user.trim();
    if user.is_empty() {
        anyhow::bail!("share user must not be empty");
    }
    if user.len() > 64 {
        anyhow::bail!("share user is too long");
    }
    if user == "root" && !state.config.security.allow_root {
        anyhow::bail!("sharing root is disabled on this server");
    }

    let (listener, port) = bind_gateway_port(state).await?;
    let share_id = new_share_id();
    let gateway_bind = state.config.gateway.bind.clone();
    let name = if request.name.trim().is_empty() {
        share_id.clone()
    } else {
        request.name.trim().to_string()
    };
    if name.len() > 64 {
        anyhow::bail!("share name is too long");
    }
    let info = ShareInfo {
        share_id: share_id.clone(),
        user: user.to_string(),
        name,
        gateway_bind: gateway_bind.clone(),
        gateway_port: port,
        status: "online".to_string(),
        ssh_command: format!("ssh -p {port} {user}@{}", format_ssh_host(&gateway_bind)),
    };
    let cancel = CancellationToken::new();

    {
        let mut shares = state.shares.write().await;
        if shares.contains_key(&share_id) {
            anyhow::bail!("share id collision");
        }
        shares.insert(
            share_id.clone(),
            Share {
                info: info.clone(),
                device_id: device_id.to_string(),
                control_tx: control_tx.clone(),
                cancel: cancel.clone(),
            },
        );
    }

    let control = control.clone();
    let share_for_task = share_id.clone();
    let max_connections = state.config.security.max_connections_per_share;
    tokio::spawn(async move {
        gateway_task(listener, control, share_for_task, cancel, max_connections).await;
    });

    info!(%share_id, %device_id, %user, port, "share registered");
    Ok(info)
}

fn format_ssh_host(bind: &str) -> String {
    if bind.contains(':') && !bind.starts_with('[') {
        format!("[{bind}]")
    } else {
        bind.to_string()
    }
}

async fn bind_gateway_port(state: &Arc<AppState>) -> Result<(TcpListener, u16)> {
    let existing = {
        let shares = state.shares.read().await;
        shares
            .values()
            .map(|share| share.info.gateway_port)
            .collect::<HashSet<_>>()
    };
    for port in state.config.gateway.port_start..=state.config.gateway.port_end {
        if existing.contains(&port) {
            continue;
        }
        match TcpListener::bind((state.config.gateway.bind.as_str(), port)).await {
            Ok(listener) => return Ok((listener, port)),
            Err(error) => {
                debug!(port, %error, "gateway port unavailable");
            }
        }
    }
    anyhow::bail!(
        "no free gateway port in {}..={}",
        state.config.gateway.port_start,
        state.config.gateway.port_end
    )
}

async fn gateway_task(
    listener: TcpListener,
    control: Control,
    share_id: String,
    cancel: CancellationToken,
    max_connections: usize,
) {
    let semaphore = Arc::new(Semaphore::new(max_connections));
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            accepted = listener.accept() => {
                let (tcp, peer) = match accepted {
                    Ok(value) => value,
                    Err(error) => {
                        warn!(%share_id, %error, "gateway accept failed");
                        continue;
                    }
                };
                let permit = match semaphore.clone().acquire_owned().await {
                    Ok(permit) => permit,
                    Err(_) => break,
                };
                let control = control.clone();
                let share_id = share_id.clone();
                let cancel = cancel.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(error) = gateway_connection(tcp, peer, control, share_id, cancel).await {
                        debug!(%peer, %error, "gateway connection ended");
                    }
                });
            }
        }
    }
    info!(%share_id, "gateway listener closed");
}

async fn gateway_connection(
    mut tcp: TcpStream,
    peer: SocketAddr,
    mut control: Control,
    share_id: String,
    cancel: CancellationToken,
) -> Result<()> {
    let mut stream = control
        .open_stream()
        .await
        .context("failed to open data stream")?;
    write_json_line(
        &mut stream,
        &StreamHeader::Data {
            share_id: share_id.clone(),
        },
    )
    .await?;
    tokio::select! {
        _ = cancel.cancelled() => {
            debug!(%peer, %share_id, "gateway connection cancelled");
        }
        result = tokio::io::copy_bidirectional(&mut tcp, &mut stream) => {
            let (up, down) = result.context("copy gateway stream")?;
            debug!(%peer, %share_id, up, down, "gateway connection closed");
        }
    }
    Ok(())
}

async fn serve_control(listener: UnixListener, state: Arc<AppState>) -> Result<()> {
    loop {
        let (stream, _) = listener.accept().await.context("control accept failed")?;
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(error) = handle_control_request(stream, state).await {
                debug!(%error, "control request failed");
            }
        });
    }
}

async fn handle_control_request(mut stream: UnixStream, state: Arc<AppState>) -> Result<()> {
    let request: ControlRequest = read_json_line(&mut stream).await?;
    let response = match request {
        ControlRequest::Status => {
            let shares = state.shares.read().await;
            let clients = shares
                .values()
                .map(|share| share.device_id.as_str())
                .collect::<HashSet<_>>()
                .len();
            ControlResponse::Status {
                version: VERSION.to_string(),
                uptime_secs: state.started.elapsed().as_secs(),
                active_clients: clients,
                active_shares: shares.len(),
            }
        }
        ControlRequest::Connections => {
            let shares = state.shares.read().await;
            let mut infos = shares
                .values()
                .map(|share| share.info.clone())
                .collect::<Vec<_>>();
            infos.sort_by(|a, b| a.share_id.cmp(&b.share_id));
            ControlResponse::Connections { shares: infos }
        }
        ControlRequest::Revoke { id } => {
            let share = {
                let mut shares = state.shares.write().await;
                shares.remove(&id)
            };
            if let Some(share) = share {
                share.cancel.cancel();
                let _ = share
                    .control_tx
                    .send(ServerMessage::Revoked {
                        share_id: id.clone(),
                        reason: "revoked by operator".to_string(),
                    })
                    .await;
                ControlResponse::Ok {
                    message: format!("revoked {id}"),
                }
            } else {
                ControlResponse::Error {
                    message: format!("share {id} not found"),
                }
            }
        }
        ControlRequest::Stop => {
            state.shutdown.cancel();
            ControlResponse::Ok {
                message: "stopping".to_string(),
            }
        }
    };
    write_json_line(&mut stream, &response).await?;
    Ok(())
}

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::{mpsc, Mutex, RwLock, Semaphore};
use tokio::time::timeout;
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tokio_yamux::{Config as YamuxConfig, Control, Session, StreamHandle};
use tracing::{debug, info, warn};

use crate::certs::{
    fingerprint_cert_der, fingerprint_cert_file, generate_pki, issue_device_cert, PkiInfo,
};
use crate::config::ServerConfig;
use crate::control::bind_control_socket;
use crate::id::{new_device_id, new_share_id, random_token, verify_token};
use crate::metrics::{self, Metrics};
use crate::protocol::{
    read_json_line, write_json_line, ClientMessage, ControlRequest, ControlResponse, EnrollRequest,
    EnrollResponse, ServerMessage, ShareInfo, ShareRequest, StreamHeader, PROTOCOL_VERSION,
};
use crate::rate_limit::RateLimiter;
use crate::tls::{build_server_tls, ALPN_ENROLL};
use crate::util::write_secure;
use crate::VERSION;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub id: String,
    #[serde(default)]
    pub token_hash: String,
    #[serde(default)]
    pub cert_fingerprint: Option<String>,
    #[serde(default)]
    pub enrollment_only: bool,
    #[serde(default)]
    pub token_expires_at_secs: Option<u64>,
    #[serde(default)]
    pub cert_expires_at_secs: Option<u64>,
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

    async fn add_record(&self, record: DeviceRecord) -> Result<()> {
        let _guard = self.lock.lock().await;
        let mut file = self.read()?;
        if file.devices.iter().any(|device| device.id == record.id) {
            anyhow::bail!("device {} already exists", record.id);
        }
        file.devices.push(record);
        self.write(&file)
    }

    pub async fn add_legacy(&self, id: &str, token: &str) -> Result<()> {
        self.add_record(DeviceRecord {
            id: id.to_string(),
            token_hash: crate::id::hash_token(token),
            cert_fingerprint: None,
            enrollment_only: false,
            token_expires_at_secs: None,
            cert_expires_at_secs: None,
            created_at_secs: now_secs(),
        })
        .await
    }

    pub async fn add_enrollment(&self, id: &str, token: &str, ttl_secs: u64) -> Result<()> {
        self.add_record(DeviceRecord {
            id: id.to_string(),
            token_hash: crate::id::hash_token(token),
            cert_fingerprint: None,
            enrollment_only: true,
            token_expires_at_secs: Some(now_secs().saturating_add(ttl_secs)),
            cert_expires_at_secs: None,
            created_at_secs: now_secs(),
        })
        .await
    }

    pub async fn verify_token(&self, id: &str, token: &str) -> Result<bool> {
        let _guard = self.lock.lock().await;
        let file = self.read()?;
        let now = now_secs();
        Ok(file.devices.iter().any(|device| {
            device.id == id
                && !device.enrollment_only
                && !device.token_hash.is_empty()
                && device
                    .token_expires_at_secs
                    .map(|expires| expires > now)
                    .unwrap_or(true)
                && verify_token(token, &device.token_hash)
        }))
    }

    pub async fn verify_cert(&self, id: &str, fingerprint: &str) -> Result<bool> {
        let _guard = self.lock.lock().await;
        let file = self.read()?;
        let now = now_secs();
        Ok(file.devices.iter().any(|device| {
            device.id == id
                && device.cert_fingerprint.as_deref() == Some(fingerprint)
                && device
                    .cert_expires_at_secs
                    .map(|expires| expires > now)
                    .unwrap_or(true)
        }))
    }

    pub async fn enroll(
        &self,
        id: &str,
        token: &str,
        fingerprint: String,
        cert_expires_at_secs: u64,
    ) -> Result<()> {
        let _guard = self.lock.lock().await;
        let mut file = self.read()?;
        let now = now_secs();
        let device = file
            .devices
            .iter_mut()
            .find(|device| device.id == id)
            .with_context(|| format!("device {id} was not found"))?;
        if device
            .token_expires_at_secs
            .map(|expires| expires <= now)
            .unwrap_or(false)
        {
            anyhow::bail!("enrollment token expired");
        }
        if device.token_hash.is_empty() || !verify_token(token, &device.token_hash) {
            anyhow::bail!("invalid enrollment token");
        }
        device.token_hash.clear();
        device.enrollment_only = false;
        device.token_expires_at_secs = None;
        device.cert_fingerprint = Some(fingerprint);
        device.cert_expires_at_secs = Some(cert_expires_at_secs);
        self.write(&file)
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
    metrics: Arc<Metrics>,
    rate_limiter: Arc<RateLimiter>,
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
        devices.add_legacy(&id, &token).await?;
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
    devices
        .add_enrollment(&id, &token, config.security.enrollment_token_ttl_secs)
        .await?;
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
    let rate_limiter = Arc::new(RateLimiter::new(
        config.security.max_connection_attempts_per_ip_per_minute,
        Duration::from_secs(60),
    ));
    let state = Arc::new(AppState {
        config: Arc::new(config.clone()),
        devices: Arc::new(DeviceStore::new(config.devices_path())),
        shares: Arc::new(RwLock::new(HashMap::new())),
        metrics: Arc::new(Metrics::default()),
        rate_limiter,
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

    if config.metrics.enabled {
        let metrics_listener =
            TcpListener::bind((config.metrics.bind.as_str(), config.metrics.port))
                .await
                .with_context(|| {
                    format!(
                        "failed to bind metrics listener {}:{}",
                        config.metrics.bind, config.metrics.port
                    )
                })?;
        let metrics_state = state.clone();
        let metrics_shutdown = shutdown.clone();
        tokio::spawn(async move {
            if let Err(error) =
                serve_metrics(metrics_listener, metrics_state, metrics_shutdown).await
            {
                warn!(%error, "metrics listener stopped");
            }
        });
    }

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
                state
                    .metrics
                    .connection_attempts_total
                    .fetch_add(1, Ordering::Relaxed);
                if !state.rate_limiter.check(peer.ip()) {
                    state
                        .metrics
                        .rate_limited_total
                        .fetch_add(1, Ordering::Relaxed);
                    warn!(%peer, "connection rate limit exceeded");
                    drop(tcp);
                    continue;
                }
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
    let tls = match timeout(Duration::from_secs(10), acceptor.accept(tcp)).await {
        Ok(Ok(tls)) => tls,
        Ok(Err(error)) => {
            state
                .metrics
                .tls_handshake_failures_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(error).context("TLS handshake failed");
        }
        Err(error) => {
            state
                .metrics
                .tls_handshake_failures_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(error).context("TLS handshake timeout");
        }
    };
    debug!(%peer, "TLS handshake completed");

    let (_, connection) = tls.get_ref();
    if connection.alpn_protocol() == Some(ALPN_ENROLL) {
        return handle_enrollment(tls, peer, state).await;
    }
    let peer_cert_fingerprint = connection
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|cert| fingerprint_cert_der(cert.as_ref()));

    let mut connection = Session::new_server(tls, YamuxConfig::default());
    let control = connection.control();
    while let Some(stream) = connection.next().await {
        let stream = stream.context("yamux stream error")?;
        let control = control.clone();
        let state = state.clone();
        let peer_cert_fingerprint = peer_cert_fingerprint.clone();
        tokio::spawn(async move {
            if let Err(error) =
                handle_inbound_stream(stream, control, state, peer_cert_fingerprint).await
            {
                debug!(%error, "inbound stream ended");
            }
        });
    }
    debug!(%peer, "yamux connection closed");
    Ok(())
}

async fn handle_enrollment(
    mut tls: TlsStream<TcpStream>,
    peer: SocketAddr,
    state: Arc<AppState>,
) -> Result<()> {
    state
        .metrics
        .enrollment_requests_total
        .fetch_add(1, Ordering::Relaxed);
    let request = timeout(
        Duration::from_secs(10),
        read_json_line::<_, EnrollRequest>(&mut tls),
    )
    .await
    .context("enrollment request timeout")?;
    let response = match request {
        Err(error) => EnrollResponse {
            ok: false,
            message: format!("invalid enrollment request: {error}"),
            cert_pem: None,
            cert_expires_at_secs: None,
        },
        Ok(request) => enroll_device(&state, &request).await,
    };
    if response.ok {
        state
            .metrics
            .enrollment_success_total
            .fetch_add(1, Ordering::Relaxed);
        info!(%peer, "device enrollment completed");
    } else {
        state
            .metrics
            .enrollment_failures_total
            .fetch_add(1, Ordering::Relaxed);
        warn!(%peer, message = %response.message, "device enrollment failed");
    }
    write_json_line(&mut tls, &response)
        .await
        .context("write enrollment response")
}

async fn enroll_device(state: &AppState, request: &EnrollRequest) -> EnrollResponse {
    let fail = |message: String| EnrollResponse {
        ok: false,
        message,
        cert_pem: None,
        cert_expires_at_secs: None,
    };
    if request.protocol != PROTOCOL_VERSION {
        return fail(format!("server supports protocol {PROTOCOL_VERSION}"));
    }
    if request.device_id.trim().is_empty() {
        return fail("device id must not be empty".to_string());
    }
    if request.device_id.len() > 128 {
        return fail("device id is too long".to_string());
    }
    if request.token.is_empty() {
        return fail("enrollment token must not be empty".to_string());
    }
    if request.csr_pem.trim().is_empty() {
        return fail("CSR must not be empty".to_string());
    }
    let issued = match issue_device_cert(
        &state.config.tls.ca_cert,
        &state.config.ca_key_path(),
        &request.csr_pem,
        request.device_id.trim(),
        state.config.security.device_cert_validity_days,
    ) {
        Ok(issued) => issued,
        Err(error) => return fail(format!("failed to issue certificate: {error}")),
    };
    if let Err(error) = state
        .devices
        .enroll(
            request.device_id.trim(),
            &request.token,
            issued.fingerprint,
            issued.expires_at_secs,
        )
        .await
    {
        return fail(error.to_string());
    }
    EnrollResponse {
        ok: true,
        message: "device certificate issued".to_string(),
        cert_pem: Some(issued.cert_pem),
        cert_expires_at_secs: Some(issued.expires_at_secs),
    }
}

async fn handle_inbound_stream(
    mut stream: StreamHandle,
    control: Control,
    state: Arc<AppState>,
    peer_cert_fingerprint: Option<String>,
) -> Result<()> {
    let header: StreamHeader = read_json_line(&mut stream).await?;
    match header {
        StreamHeader::Control => {
            handle_control_stream(stream, control, state, peer_cert_fingerprint).await
        }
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
    peer_cert_fingerprint: Option<String>,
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
            let cert_ok = match peer_cert_fingerprint.as_deref() {
                Some(fingerprint) => state.devices.verify_cert(&device_id, fingerprint).await?,
                None => false,
            };
            let token_ok = state.config.security.allow_token_auth
                && !token.is_empty()
                && state.devices.verify_token(&device_id, &token).await?;
            if !cert_ok && !token_ok {
                state
                    .metrics
                    .auth_failures_total
                    .fetch_add(1, Ordering::Relaxed);
                warn!(%device_id, "device authentication failed");
                let _ = tx
                    .send(ServerMessage::Error {
                        code: "auth_failed".to_string(),
                        message: "device certificate or token is invalid".to_string(),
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
            heartbeat_interval_secs: Some(state.config.security.heartbeat_interval_secs),
            heartbeat_timeout_secs: Some(state.config.security.heartbeat_timeout_secs),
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
                state
                    .metrics
                    .heartbeat_timeouts_total
                    .fetch_add(1, Ordering::Relaxed);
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
    let client_ref = if request.client_ref.trim().is_empty() {
        "default".to_string()
    } else {
        request.client_ref.trim().to_string()
    };
    if client_ref.len() > 64 {
        anyhow::bail!("share client_ref is too long");
    }
    let info = ShareInfo {
        share_id: share_id.clone(),
        user: user.to_string(),
        name,
        gateway_bind: gateway_bind.clone(),
        gateway_port: port,
        status: "online".to_string(),
        ssh_command: format!("ssh -p {port} {user}@{}", format_ssh_host(&gateway_bind)),
        client_ref,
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
    let metrics = state.metrics.clone();
    tokio::spawn(async move {
        gateway_task(
            listener,
            control,
            share_for_task,
            cancel,
            max_connections,
            metrics,
        )
        .await;
    });

    state
        .metrics
        .shares_registered_total
        .fetch_add(1, Ordering::Relaxed);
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
    metrics: Arc<Metrics>,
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
                let metrics = metrics.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(error) =
                        gateway_connection(tcp, peer, control, share_id, cancel, metrics).await
                    {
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
    metrics: Arc<Metrics>,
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
    metrics
        .gateway_sessions_total
        .fetch_add(1, Ordering::Relaxed);
    metrics
        .gateway_sessions_active
        .fetch_add(1, Ordering::Relaxed);
    let mut copy_error = None;
    tokio::select! {
        _ = cancel.cancelled() => {
            debug!(%peer, %share_id, "gateway connection cancelled");
        }
        result = tokio::io::copy_bidirectional(&mut tcp, &mut stream) => {
            match result {
                Ok((up, down)) => {
                    metrics
                        .gateway_bytes_up_total
                        .fetch_add(up, Ordering::Relaxed);
                    metrics
                        .gateway_bytes_down_total
                        .fetch_add(down, Ordering::Relaxed);
                    debug!(%peer, %share_id, up, down, "gateway connection closed");
                }
                Err(error) => copy_error = Some(error),
            }
        }
    }
    metrics
        .gateway_sessions_active
        .fetch_sub(1, Ordering::Relaxed);
    if let Some(error) = copy_error {
        return Err(error).context("copy gateway stream");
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

async fn metrics_text(state: &AppState) -> String {
    let shares = state.shares.read().await;
    let active_clients = shares
        .values()
        .map(|share| share.device_id.as_str())
        .collect::<HashSet<_>>()
        .len();
    state.metrics.render(
        state.started.elapsed().as_secs(),
        active_clients,
        shares.len(),
    )
}

async fn serve_metrics(
    listener: TcpListener,
    state: Arc<AppState>,
    shutdown: CancellationToken,
) -> Result<()> {
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            accepted = listener.accept() => {
                let (mut stream, _) = accepted.context("metrics accept failed")?;
                let state = state.clone();
                tokio::spawn(async move {
                    let text = metrics_text(&state).await;
                    if let Err(error) = metrics::handle_http(&mut stream, &text).await {
                        debug!(%error, "metrics request failed");
                    }
                });
            }
        }
    }
    Ok(())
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
        ControlRequest::Metrics => ControlResponse::Metrics {
            text: metrics_text(&state).await,
        },
        ControlRequest::Revoke { id } => {
            let share = {
                let mut shares = state.shares.write().await;
                shares.remove(&id)
            };
            if let Some(share) = share {
                share.cancel.cancel();
                state
                    .metrics
                    .share_revocations_total
                    .fetch_add(1, Ordering::Relaxed);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn enrollment_token_is_consumed_by_mtls_enrollment() {
        let dir = tempfile::tempdir().unwrap();
        let store = DeviceStore::new(dir.path().join("devices.json"));
        store
            .add_enrollment("device-test", "secret", 60)
            .await
            .unwrap();
        assert!(!store.verify_token("device-test", "secret").await.unwrap());
        store
            .enroll(
                "device-test",
                "secret",
                "fingerprint".to_string(),
                now_secs() + 60,
            )
            .await
            .unwrap();
        assert!(store
            .verify_cert("device-test", "fingerprint")
            .await
            .unwrap());
        assert!(!store.verify_token("device-test", "secret").await.unwrap());
        assert!(store
            .enroll(
                "device-test",
                "secret",
                "fingerprint".to_string(),
                now_secs() + 60
            )
            .await
            .is_err());
    }

    #[tokio::test]
    async fn expired_enrollment_token_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let store = DeviceStore::new(dir.path().join("devices.json"));
        store
            .add_enrollment("device-test", "secret", 0)
            .await
            .unwrap();
        assert!(store
            .enroll(
                "device-test",
                "secret",
                "fingerprint".to_string(),
                now_secs() + 60
            )
            .await
            .is_err());
    }
}

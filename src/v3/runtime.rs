use std::collections::HashMap;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context as AnyhowContext, Result};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, Mutex, RwLock};
use tokio_util::sync::CancellationToken;
use tokio_yamux::{Control, StreamHandle};
use zeroize::Zeroizing;

use crate::rate_limit::RateLimiter;
use crate::v3::config::ServerConfig;
use crate::v3::state::now_unix;
use crate::v3::store::{SessionRecord, Store};
use crate::v3::vault::{Vault, VaultFile};
use crate::v3::wire::{ControlServer, SessionView, StreamHeader};

#[derive(Clone)]
pub struct TunnelHandle {
    pub id: String,
    pub connection_id: String,
    pub source_addr: String,
    pub connected_at: i64,
    pub control: Arc<Mutex<Control>>,
    pub events: mpsc::Sender<ControlServer>,
    pub cancel: CancellationToken,
    pub last_ping: Arc<AtomicI64>,
}

#[derive(Default)]
pub struct TunnelRegistry {
    inner: RwLock<HashMap<String, TunnelHandle>>,
}

impl TunnelRegistry {
    pub async fn register(&self, handle: TunnelHandle) -> Option<TunnelHandle> {
        self.inner.write().await.insert(handle.id.clone(), handle)
    }

    pub async fn get(&self, id: &str) -> Option<TunnelHandle> {
        self.inner.read().await.get(id).cloned()
    }

    pub async fn remove_if_current(&self, id: &str, connection_id: &str) -> Option<TunnelHandle> {
        let mut inner = self.inner.write().await;
        if inner
            .get(id)
            .map(|handle| handle.connection_id == connection_id)
            .unwrap_or(false)
        {
            inner.remove(id)
        } else {
            None
        }
    }

    pub async fn remove(&self, id: &str) -> Option<TunnelHandle> {
        self.inner.write().await.remove(id)
    }

    pub async fn snapshot(&self) -> Vec<TunnelHandle> {
        self.inner.read().await.values().cloned().collect()
    }

    pub async fn open_session_stream(
        &self,
        id: &str,
        header: &StreamHeader,
    ) -> Result<StreamHandle> {
        let tunnel = self
            .get(id)
            .await
            .with_context(|| format!("client {id} is offline"))?;
        let mut control = tunnel.control.lock().await;
        tracing::debug!(id = %id, "opening yamux session stream");
        let mut stream = control
            .open_stream()
            .await
            .context("open yamux session stream")?;
        tracing::debug!(id = %id, stream_id = stream.id(), "yamux session stream opened");
        drop(control);
        crate::v3::framing::write_frame(&mut stream, header).await?;
        tracing::debug!(id = %id, ?header, "opened client session stream");
        Ok(stream)
    }
}

#[derive(Clone)]
pub struct SessionEntry {
    pub session_id: String,
    pub client_id: String,
    pub account: String,
    pub started_at: i64,
    pub bytes_up: Arc<AtomicU64>,
    pub bytes_down: Arc<AtomicU64>,
    pub cancel: CancellationToken,
}

impl SessionEntry {
    pub fn view(&self) -> SessionView {
        SessionView {
            session_id: self.session_id.clone(),
            account: self.account.clone(),
            started_at: self.started_at,
            bytes_up: self.bytes_up.load(Ordering::Relaxed),
            bytes_down: self.bytes_down.load(Ordering::Relaxed),
        }
    }
}

#[derive(Default)]
pub struct SessionRegistry {
    inner: RwLock<HashMap<String, SessionEntry>>,
}

impl SessionRegistry {
    pub async fn create(
        &self,
        session_id: String,
        client_id: String,
        account: String,
    ) -> SessionEntry {
        let entry = SessionEntry {
            session_id: session_id.clone(),
            client_id,
            account,
            started_at: now_unix(),
            bytes_up: Arc::new(AtomicU64::new(0)),
            bytes_down: Arc::new(AtomicU64::new(0)),
            cancel: CancellationToken::new(),
        };
        self.inner.write().await.insert(session_id, entry.clone());
        entry
    }

    pub async fn finish(&self, session_id: &str) -> Option<SessionEntry> {
        self.inner.write().await.remove(session_id)
    }

    pub async fn terminate(&self, session_id: &str) -> bool {
        if let Some(entry) = self.inner.read().await.get(session_id).cloned() {
            entry.cancel.cancel();
            true
        } else {
            false
        }
    }

    pub async fn terminate_client(&self, client_id: &str) -> usize {
        let entries = self
            .inner
            .read()
            .await
            .values()
            .filter(|entry| entry.client_id == client_id)
            .cloned()
            .collect::<Vec<_>>();
        for entry in &entries {
            entry.cancel.cancel();
        }
        entries.len()
    }

    pub async fn terminate_account(&self, client_id: &str, account: &str) -> usize {
        let entries = self
            .inner
            .read()
            .await
            .values()
            .filter(|entry| entry.client_id == client_id && entry.account == account)
            .cloned()
            .collect::<Vec<_>>();
        for entry in &entries {
            entry.cancel.cancel();
        }
        entries.len()
    }

    pub async fn for_client(&self, client_id: &str) -> Vec<SessionView> {
        self.inner
            .read()
            .await
            .values()
            .filter(|entry| entry.client_id == client_id)
            .map(SessionEntry::view)
            .collect()
    }
}

pub struct AppState {
    pub config: Arc<ServerConfig>,
    pub server_fingerprint: String,
    pub store: Store,
    pub vault: Arc<Vault>,
    pub vault_file: VaultFile,
    pub tunnels: Arc<TunnelRegistry>,
    pub sessions: Arc<SessionRegistry>,
    pub limiter: Arc<RateLimiter>,
    pub gateway_limiter: Arc<RateLimiter>,
    pub gateway_account_limiter: Arc<RateLimiter>,
    pub started: Instant,
    pub shutdown: CancellationToken,
}

impl AppState {
    pub fn auth_expiry(&self) -> i64 {
        now_unix() + (self.config.security.authorization_days * 86_400) as i64
    }

    pub fn heartbeat_interval(&self) -> Duration {
        Duration::from_secs(self.config.security.heartbeat_interval_secs)
    }

    pub fn heartbeat_timeout(&self) -> Duration {
        Duration::from_secs(self.config.security.heartbeat_timeout_secs)
    }

    pub async fn disconnect_client(&self, id: &str, reason: &str) -> bool {
        if let Some(tunnel) = self.tunnels.remove(id).await {
            let _ = tunnel
                .events
                .send(ControlServer::Event {
                    event: crate::v3::wire::ControlEvent::Disconnect {
                        reason: reason.to_string(),
                    },
                })
                .await;
            tunnel.cancel.cancel();
            self.sessions.terminate_client(id).await;
            let _ = self.store.set_online(id, false, None);
            true
        } else {
            false
        }
    }

    pub async fn mark_offline(&self, id: &str, connection_id: &str) -> bool {
        let Some(tunnel) = self.tunnels.remove_if_current(id, connection_id).await else {
            return false;
        };
        tunnel.cancel.cancel();
        self.sessions.terminate_client(id).await;
        let _ = self.store.set_online(id, false, None);
        true
    }

    pub async fn finish_session(&self, entry: &SessionEntry, error: Option<&str>) {
        if self.sessions.finish(&entry.session_id).await.is_none() {
            return;
        }
        let _ = self.store.finish_session(
            &entry.session_id,
            entry.bytes_up.load(Ordering::Relaxed),
            entry.bytes_down.load(Ordering::Relaxed),
            error,
        );
    }

    pub async fn session_history(&self, id: &str) -> Vec<SessionRecord> {
        self.store.list_sessions(id).unwrap_or_default()
    }
}

pub struct CountingStream<S> {
    inner: S,
    bytes_up: Arc<AtomicU64>,
    bytes_down: Arc<AtomicU64>,
}

impl<S> CountingStream<S> {
    pub fn new(inner: S, bytes_up: Arc<AtomicU64>, bytes_down: Arc<AtomicU64>) -> Self {
        Self {
            inner,
            bytes_up,
            bytes_down,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let read = buf.filled().len().saturating_sub(before);
                this.bytes_down.fetch_add(read as u64, Ordering::Relaxed);
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(written)) => {
                this.bytes_up.fetch_add(written as u64, Ordering::Relaxed);
                Poll::Ready(Ok(written))
            }
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub fn normalize_source(addr: Option<std::net::SocketAddr>) -> String {
    addr.map(|addr| addr.to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

pub fn client_ip(addr: Option<std::net::SocketAddr>) -> Option<IpAddr> {
    addr.map(|addr| addr.ip())
}

pub fn zeroize_string(value: String) -> Zeroizing<String> {
    Zeroizing::new(value)
}

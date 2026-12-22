use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use russh::client::Msg as ClientMsg;
use russh::keys::ssh_key::HashAlg;
use russh::server::{Auth, ChannelOpenHandle, Msg as ServerMsg, Session};
use russh::{
    Channel, ChannelId, ChannelOpenFailure, ChannelReadHalf, ChannelWriteHalf, Disconnect,
};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::v3::crypto::verify_password;
use crate::v3::runtime::{AppState, CountingStream, SessionEntry};
use crate::v3::wire::{SessionHeader, StreamHeader};
use russh::server::Server as _;

struct GatewayAuth {
    id: String,
    user: String,
    password: Zeroizing<String>,
}

struct BackendChannel {
    writer: ChannelWriteHalf<ClientMsg>,
}

pub struct GatewayHandler {
    state: Arc<AppState>,
    peer: Option<SocketAddr>,
    auth: Option<GatewayAuth>,
    backend: Option<russh::client::Handle<BackendHandler>>,
    session: Option<SessionEntry>,
    channels: HashMap<ChannelId, BackendChannel>,
}

impl GatewayHandler {
    fn reject() -> Auth {
        Auth::Reject {
            proceed_with_methods: None,
            partial_success: false,
        }
    }
}

impl Drop for GatewayHandler {
    fn drop(&mut self) {
        if let Some(entry) = self.session.take() {
            let state = self.state.clone();
            tokio::spawn(async move {
                state.finish_session(&entry, None).await;
            });
        }
    }
}

impl russh::server::Handler for GatewayHandler {
    type Error = anyhow::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        let Some(peer) = self.peer else {
            return Ok(Self::reject());
        };
        if !self.state.gateway_limiter.check(peer.ip()) {
            warn!(%peer, "gateway authentication rate limit exceeded");
            return Ok(Self::reject());
        }
        let Some((id, linux_user)) = parse_gateway_user(user) else {
            return Ok(Self::reject());
        };
        let account_key = format!("{id}_{linux_user}");
        if !self.state.gateway_account_limiter.check_key(&account_key) {
            warn!(%peer, %account_key, "gateway account authentication rate limit exceeded");
            return Ok(Self::reject());
        }
        let Some(client) = self.state.store.get_client(id)? else {
            return Ok(Self::reject());
        };
        if client.revoked || client.auth_expires_at <= crate::v3::state::now_unix() {
            return Ok(Self::reject());
        }
        let Some(account) = self.state.store.get_account(id, linux_user)? else {
            return Ok(Self::reject());
        };
        if linux_user == "root" && (!account.allow_root || !self.state.config.security.allow_root) {
            return Ok(Self::reject());
        }
        if !verify_password(&account.password_hash, password) {
            let _ = self.state.store.audit(
                "gateway_auth_failed",
                Some(id),
                Some(linux_user),
                Some("invalid Valley credential"),
            );
            return Ok(Self::reject());
        }
        if self.state.tunnels.get(id).await.is_none() {
            return Ok(Self::reject());
        }
        self.auth = Some(GatewayAuth {
            id: id.to_string(),
            user: linux_user.to_string(),
            password: Zeroizing::new(password.to_string()),
        });
        Ok(Auth::Accept)
    }

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        Ok(Self::reject())
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        _public_key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(Self::reject())
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        _response: Option<russh::server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        Ok(Self::reject())
    }

    async fn auth_succeeded(&mut self, session: &mut Session) -> Result<(), Self::Error> {
        let auth = self
            .auth
            .take()
            .context("missing authenticated gateway user")?;
        let client = self
            .state
            .store
            .get_client(&auth.id)?
            .context("client disappeared after gateway authentication")?;
        let session_id = crate::v3::crypto::random_secret(18);
        let entry = self
            .state
            .sessions
            .create(session_id.clone(), auth.id.clone(), auth.user.clone())
            .await;
        self.state
            .store
            .create_session(&session_id, &auth.id, &auth.user)?;
        let header = StreamHeader::Session(SessionHeader {
            session_id: session_id.clone(),
            client_id: auth.id.clone(),
            account: auth.user.clone(),
        });
        let stream = self
            .state
            .tunnels
            .open_session_stream(&auth.id, &header)
            .await
            .context("open SSH session stream through client tunnel")?;
        let stream = CountingStream::new(stream, entry.bytes_up.clone(), entry.bytes_down.clone());
        let backend_config = Arc::new(russh::client::Config {
            inactivity_timeout: None,
            keepalive_interval: Some(Duration::from_secs(15)),
            keepalive_max: 3,
            nodelay: true,
            ..Default::default()
        });
        let mut backend = russh::client::connect_stream(
            backend_config,
            stream,
            BackendHandler {
                expected_fingerprint: client.sshd_host_key_fingerprint.clone(),
                store: self.state.store.clone(),
                client_id: auth.id.clone(),
            },
        )
        .await
        .context("connect to client Valley sshd")?;
        let result = backend
            .authenticate_password(auth.user.clone(), auth.password.as_str())
            .await
            .context("authenticate to client Valley sshd")?;
        if !result.success() {
            self.state
                .finish_session(&entry, Some("backend authentication failed"))
                .await;
            session.disconnect(
                Disconnect::ByApplication,
                "client Valley sshd rejected the credential",
                "en",
            )?;
            anyhow::bail!("backend sshd rejected Valley credential");
        }
        let _ = session;
        self.backend = Some(backend);
        self.session = Some(entry);
        let _ = self.state.store.audit(
            "gateway_session_opened",
            Some(&auth.id),
            Some(&auth.user),
            None,
        );
        info!(id = %auth.id, user = %auth.user, %session_id, "SSH session established");
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<ServerMsg>,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(backend) = self.backend.as_ref() else {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        let backend_channel = match backend.channel_open_session().await {
            Ok(channel) => channel,
            Err(error) => {
                warn!(%error, "failed to open backend SSH channel");
                reply
                    .reject(ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
                return Ok(());
            }
        };
        let frontend_id = channel.id();
        let frontend = session.handle();
        let (reader, writer) = backend_channel.split();
        self.channels.insert(frontend_id, BackendChannel { writer });
        reply.accept().await;
        let entry = self.session.clone();
        tokio::spawn(async move {
            forward_backend_to_frontend(reader, frontend, frontend_id, entry).await;
        });
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(backend) = self.channels.get(&channel) {
            backend.writer.data_bytes(data.to_vec()).await?;
        }
        Ok(())
    }

    async fn extended_data(
        &mut self,
        channel: ChannelId,
        code: u32,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(backend) = self.channels.get(&channel) {
            backend
                .writer
                .extended_data_bytes(code, data.to_vec())
                .await?;
        }
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        modes: &[(russh::Pty, u32)],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(backend) = self.channels.get(&channel) {
            backend
                .writer
                .request_pty(
                    true, term, col_width, row_height, pix_width, pix_height, modes,
                )
                .await?;
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(backend) = self.channels.get(&channel) {
            backend.writer.request_shell(true).await?;
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(backend) = self.channels.get(&channel) {
            backend.writer.exec(true, data.to_vec()).await?;
        }
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(backend) = self.channels.get(&channel) {
            backend.writer.request_subsystem(true, name).await?;
        }
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(backend) = self.channels.get(&channel) {
            backend
                .writer
                .set_env(false, variable_name, variable_value)
                .await?;
        }
        session.channel_success(channel)?;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(backend) = self.channels.get(&channel) {
            backend
                .writer
                .window_change(col_width, row_height, pix_width, pix_height)
                .await?;
        }
        Ok(())
    }

    async fn signal(
        &mut self,
        channel: ChannelId,
        signal: russh::Sig,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(backend) = self.channels.get(&channel) {
            backend.writer.signal(signal).await?;
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(backend) = self.channels.get(&channel) {
            let _ = backend.writer.eof().await;
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(backend) = self.channels.remove(&channel) {
            let _ = backend.writer.close().await;
        }
        Ok(())
    }
}

async fn forward_backend_to_frontend(
    mut reader: ChannelReadHalf,
    frontend: russh::server::Handle,
    frontend_id: ChannelId,
    entry: Option<SessionEntry>,
) {
    let cancel = entry.as_ref().map(|entry| entry.cancel.clone());
    loop {
        let next = if let Some(cancel) = &cancel {
            tokio::select! {
                _ = cancel.cancelled() => {
                    let _ = frontend.close(frontend_id).await;
                    break;
                }
                next = reader.wait() => next,
            }
        } else {
            reader.wait().await
        };
        let Some(message) = next else {
            break;
        };
        match message {
            russh::ChannelMsg::Data { data } => {
                let _ = frontend.data(frontend_id, data).await;
            }
            russh::ChannelMsg::ExtendedData { data, ext } => {
                let _ = frontend.extended_data(frontend_id, ext, data).await;
            }
            russh::ChannelMsg::Eof => {
                let _ = frontend.eof(frontend_id).await;
            }
            russh::ChannelMsg::Close => {
                let _ = frontend.close(frontend_id).await;
                break;
            }
            russh::ChannelMsg::ExitStatus { exit_status } => {
                let _ = frontend.exit_status_request(frontend_id, exit_status).await;
            }
            russh::ChannelMsg::Success => {
                let _ = frontend.channel_success(frontend_id).await;
            }
            russh::ChannelMsg::Failure => {
                let _ = frontend.channel_failure(frontend_id).await;
            }
            _ => {}
        }
    }
}

struct BackendHandler {
    expected_fingerprint: Option<String>,
    store: crate::v3::store::Store,
    client_id: String,
}

impl russh::client::Handler for BackendHandler {
    type Error = anyhow::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let actual = server_public_key
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string();
        if let Some(expected) = &self.expected_fingerprint {
            return Ok(actual == *expected);
        }
        match self.store.pin_sshd_host_key(&self.client_id, &actual) {
            Ok(true) => {
                let _ = self.store.audit(
                    "sshd_host_key_pinned",
                    Some(&self.client_id),
                    None,
                    Some(&actual),
                );
                warn!(
                    id = %self.client_id,
                    fingerprint = %actual,
                    "pinned Valley sshd host key on first backend session"
                );
            }
            Ok(false) => {
                let stored = self
                    .store
                    .get_client(&self.client_id)
                    .ok()
                    .flatten()
                    .and_then(|client| client.sshd_host_key_fingerprint);
                return Ok(stored.as_deref() == Some(actual.as_str()));
            }
            Err(error) => {
                warn!(id = %self.client_id, %error, "failed to persist Valley sshd host key pin");
                return Ok(false);
            }
        }
        Ok(true)
    }
}

struct GatewayServer {
    state: Arc<AppState>,
}

impl russh::server::Server for GatewayServer {
    type Handler = GatewayHandler;

    fn new_client(&mut self, peer: Option<SocketAddr>) -> Self::Handler {
        GatewayHandler {
            state: self.state.clone(),
            peer,
            auth: None,
            backend: None,
            session: None,
            channels: HashMap::new(),
        }
    }
}

pub async fn run(
    state: Arc<AppState>,
    host_key: russh::keys::PrivateKey,
    listener: TcpListener,
    shutdown: CancellationToken,
) -> Result<()> {
    let config = Arc::new(russh::server::Config {
        keys: vec![host_key],
        methods: russh::MethodSet::from(&[russh::MethodKind::Password][..]),
        auth_rejection_time: Duration::from_secs(1),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        inactivity_timeout: None,
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_max: 3,
        nodelay: true,
        ..Default::default()
    });
    let mut server = GatewayServer { state };
    let mut running = server.run_on_socket(config, &listener);
    let handle = running.handle();
    tokio::select! {
        _ = shutdown.cancelled() => {
            handle.shutdown("server shutdown".to_string());
            let _ = running.await;
        }
        result = &mut running => {
            result.context("SSH gateway listener failed")?;
        }
    }
    Ok(())
}

fn parse_gateway_user(value: &str) -> Option<(&str, &str)> {
    let (id, user) = value.split_once('_')?;
    if !crate::v3::ids::is_valid_id(id) || user.is_empty() {
        return None;
    }
    Some((id, user))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_id_and_account_without_ambiguity() {
        assert_eq!(parse_gateway_user("AB12_alice"), Some(("AB12", "alice")));
        assert_eq!(parse_gateway_user("AB12_root"), Some(("AB12", "root")));
        assert_eq!(
            parse_gateway_user("AB12_build_user"),
            Some(("AB12", "build_user"))
        );
        assert_eq!(parse_gateway_user("bad_alice"), None);
        assert_eq!(parse_gateway_user("AB12_"), None);
    }
}

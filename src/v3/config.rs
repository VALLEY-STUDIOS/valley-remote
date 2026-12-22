use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub fn default_tunnel_port() -> u16 {
    8558
}

pub fn default_gateway_port() -> u16 {
    8888
}

pub fn default_heartbeat_interval_secs() -> u64 {
    10
}

pub fn default_heartbeat_timeout_secs() -> u64 {
    20
}

pub fn default_authorization_days() -> u64 {
    60
}

pub fn default_reconnect_initial_ms() -> u64 {
    500
}

pub fn default_reconnect_max_ms() -> u64 {
    30_000
}

pub fn default_server_config_path() -> PathBuf {
    PathBuf::from("/etc/valley/server.toml")
}

pub fn default_client_config_path() -> PathBuf {
    PathBuf::from("/etc/valley/client.toml")
}

pub fn default_server_state_dir() -> PathBuf {
    PathBuf::from("/var/lib/valley/server")
}

pub fn default_client_state_dir() -> PathBuf {
    PathBuf::from("/var/lib/valley/client")
}

pub fn default_pam_state_path() -> PathBuf {
    PathBuf::from("/var/lib/valley/pam/users.json")
}

pub fn default_local_sshd() -> String {
    "127.0.0.1:2222".to_string()
}

fn default_log_level() -> String {
    "info".to_string()
}

fn default_bind() -> String {
    "0.0.0.0".to_string()
}

fn default_gateway_bind() -> String {
    "0.0.0.0".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub tunnel: TunnelSection,
    pub gateway: GatewaySection,
    pub state: ServerStateSection,
    pub security: ServerSecuritySection,
    pub vault: VaultSection,
    pub logging: LoggingSection,
}

impl ServerConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed to read config {}", path.display()))?;
        let value: toml::Value =
            toml::from_str(&text).with_context(|| format!("invalid config {}", path.display()))?;
        warn_v2_server_fields(&value);
        let mut config: Self = value
            .clone()
            .try_into()
            .with_context(|| format!("invalid config {}", path.display()))?;
        if value.get("tunnel").is_none() {
            if let Some(server) = value.get("server").and_then(toml::Value::as_table) {
                if let Some(bind) = server.get("bind").and_then(toml::Value::as_str) {
                    config.tunnel.bind = bind.to_string();
                }
                if let Some(port) = server.get("port").and_then(toml::Value::as_integer) {
                    config.tunnel.port = u16::try_from(port)
                        .with_context(|| format!("invalid v2 server.port {port}"))?;
                }
                if server.contains_key("bind") || server.contains_key("port") {
                    eprintln!(
                        "warning: migrated v2 [server] bind/port to v3 [tunnel]; review the generated server config"
                    );
                }
            }
        }
        Ok(config)
    }

    pub fn load_or_default(path: &Path) -> Result<Self> {
        if path.exists() {
            Self::load(path)
        } else {
            Ok(Self::default())
        }
    }

    pub fn write(&self, path: &Path) -> Result<()> {
        let text = toml::to_string_pretty(self).context("serialize server config")?;
        crate::util::write_secure(path, text.as_bytes(), 0o600)
    }

    pub fn database_path(&self) -> PathBuf {
        self.state.dir.join("valley.db")
    }

    pub fn prepare_state_dir(&self) -> Result<()> {
        crate::util::ensure_dir(&self.state.dir, 0o700)
    }

    pub fn tls_cert_path(&self) -> PathBuf {
        self.state.dir.join("tls-cert.pem")
    }

    pub fn tls_key_path(&self) -> PathBuf {
        self.state.dir.join("tls-key.pem")
    }

    pub fn gateway_host_key_path(&self) -> PathBuf {
        self.state.dir.join("gateway-host-key")
    }

    pub fn vault_file_path(&self) -> PathBuf {
        self.state.dir.join("vault.json")
    }

    pub fn runtime_vault_file_path(&self) -> PathBuf {
        self.state.dir.join("vault-runtime.json")
    }

    pub fn vault_machine_key_path(&self) -> PathBuf {
        self.state.dir.join("vault-machine.key")
    }

    pub fn control_socket_path(&self) -> PathBuf {
        self.state.dir.join("control.sock")
    }

    pub fn validate(&self) -> Result<()> {
        if self.tunnel.bind.trim().is_empty() {
            anyhow::bail!("tunnel bind address must not be empty");
        }
        if self.gateway.bind.trim().is_empty() {
            anyhow::bail!("gateway bind address must not be empty");
        }
        if self.security.heartbeat_interval_secs == 0 {
            anyhow::bail!("heartbeat interval must be greater than zero");
        }
        if self.security.heartbeat_timeout_secs <= self.security.heartbeat_interval_secs {
            anyhow::bail!("heartbeat timeout must be greater than the heartbeat interval");
        }
        if self.security.authorization_days == 0 {
            anyhow::bail!("authorization days must be greater than zero");
        }
        if self.security.max_clients == 0 {
            anyhow::bail!("max_clients must be greater than zero");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TunnelSection {
    pub bind: String,
    pub port: u16,
}

impl Default for TunnelSection {
    fn default() -> Self {
        Self {
            bind: default_bind(),
            port: default_tunnel_port(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GatewaySection {
    pub bind: String,
    pub port: u16,
}

impl Default for GatewaySection {
    fn default() -> Self {
        Self {
            bind: default_gateway_bind(),
            port: default_gateway_port(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerStateSection {
    pub dir: PathBuf,
}

impl Default for ServerStateSection {
    fn default() -> Self {
        Self {
            dir: default_server_state_dir(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerSecuritySection {
    pub heartbeat_interval_secs: u64,
    pub heartbeat_timeout_secs: u64,
    pub authorization_days: u64,
    pub allow_root: bool,
    pub max_clients: usize,
    pub max_auth_attempts_per_ip_per_minute: u64,
    pub max_gateway_auth_attempts_per_account_per_minute: u64,
    pub shared_password_file: Option<PathBuf>,
    pub admin_password_file: Option<PathBuf>,
}

impl Default for ServerSecuritySection {
    fn default() -> Self {
        Self {
            heartbeat_interval_secs: default_heartbeat_interval_secs(),
            heartbeat_timeout_secs: default_heartbeat_timeout_secs(),
            authorization_days: default_authorization_days(),
            allow_root: false,
            max_clients: 100,
            max_auth_attempts_per_ip_per_minute: 30,
            max_gateway_auth_attempts_per_account_per_minute: 10,
            shared_password_file: None,
            admin_password_file: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct VaultSection {
    pub password_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LoggingSection {
    pub level: String,
}

impl Default for LoggingSection {
    fn default() -> Self {
        Self {
            level: default_log_level(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientConfig {
    pub server: ClientServerSection,
    pub state: ClientStateSection,
    pub shares: Vec<ShareAccount>,
    pub pam: PamSection,
    pub reconnect: ReconnectSection,
    pub logging: LoggingSection,
    #[serde(default)]
    pub sshd_host_key_fingerprint: Option<String>,
}

impl ClientConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed to read config {}", path.display()))?;
        let value: toml::Value =
            toml::from_str(&text).with_context(|| format!("invalid config {}", path.display()))?;
        let mut config: Self = value
            .clone()
            .try_into()
            .with_context(|| format!("invalid config {}", path.display()))?;
        if config.shares.is_empty() {
            if let Some(share) = value.get("share").and_then(toml::Value::as_table) {
                if let Some(user) = share.get("user").and_then(toml::Value::as_str) {
                    config.shares.push(ShareAccount {
                        user: user.to_string(),
                        allow_root: share
                            .get("allow_root")
                            .and_then(toml::Value::as_bool)
                            .unwrap_or(false),
                        local_sshd: share
                            .get("local_sshd")
                            .and_then(toml::Value::as_str)
                            .unwrap_or(&default_local_sshd())
                            .to_string(),
                    });
                    eprintln!(
                        "warning: migrated v2 [share] to v3 [[shares]]; review the generated client config"
                    );
                }
            }
        }
        warn_v2_client_fields(&value);
        Ok(config)
    }

    pub fn load_or_default(path: &Path) -> Result<Self> {
        if path.exists() {
            Self::load(path)
        } else {
            Ok(Self::default())
        }
    }

    pub fn write(&self, path: &Path) -> Result<()> {
        let text = toml::to_string_pretty(self).context("serialize client config")?;
        crate::util::write_secure(path, text.as_bytes(), 0o600)
    }

    pub fn state_path(&self) -> PathBuf {
        self.state.dir.join("client.json")
    }

    pub fn prepare_state_dir(&self) -> Result<()> {
        crate::util::ensure_dir(&self.state.dir, 0o700)
    }

    pub fn validate(&self) -> Result<()> {
        if self.server.host.trim().is_empty() {
            anyhow::bail!("client server host must not be empty");
        }
        if self.shares.is_empty() {
            anyhow::bail!("at least one Linux account must be shared");
        }
        for share in &self.shares {
            if share.user.trim().is_empty() {
                anyhow::bail!("shared account name must not be empty");
            }
            if share.user == "root" && !share.allow_root {
                anyhow::bail!("refusing to share root without explicit allow_root");
            }
        }
        Ok(())
    }
}

fn warn_v2_server_fields(value: &toml::Value) {
    if let Some(gateway) = value.get("gateway").and_then(toml::Value::as_table) {
        if gateway.contains_key("port_start") || gateway.contains_key("port_end") {
            eprintln!(
                "warning: v2 gateway.port_start/port_end are not equivalent to v3 gateway.port; using gateway.port"
            );
        }
    }
    for (section, fields) in [
        (
            "tls",
            &["ca_cert", "server_cert", "server_key", "server_name"][..],
        ),
        ("metrics", &["enabled", "bind", "port"][..]),
    ] {
        if let Some(table) = value.get(section).and_then(toml::Value::as_table) {
            if fields.iter().any(|field| table.contains_key(*field)) {
                eprintln!(
                    "warning: v2 [{section}] settings have no v3 equivalent and were ignored"
                );
            }
        }
    }
    if let Some(security) = value.get("security").and_then(toml::Value::as_table) {
        for field in [
            "allow_public_gateway",
            "allow_token_auth",
            "enrollment_token_ttl_secs",
            "device_cert_validity_days",
            "max_shares_per_client",
            "max_connections_per_share",
        ] {
            if security.contains_key(field) {
                eprintln!("warning: v2 security.{field} has no v3 equivalent and was ignored");
            }
        }
    }
}

fn warn_v2_client_fields(value: &toml::Value) {
    if let Some(server) = value.get("server").and_then(toml::Value::as_table) {
        for field in ["ca_cert", "server_name"] {
            if server.contains_key(field) {
                eprintln!("warning: v2 server.{field} has no v3 equivalent; v3 uses TLS TOFU");
            }
        }
    }
    if value.get("auth").is_some() {
        eprintln!("warning: v2 [auth] has no v3 equivalent and was ignored");
    }
    if value.get("heartbeat_interval_secs").is_some() {
        eprintln!(
            "warning: v2 root heartbeat_interval_secs has no v3 equivalent; use server heartbeat settings"
        );
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientServerSection {
    pub host: String,
    pub port: u16,
}

impl Default for ClientServerSection {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: default_tunnel_port(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientStateSection {
    pub dir: PathBuf,
    pub password_file: Option<PathBuf>,
}

impl Default for ClientStateSection {
    fn default() -> Self {
        Self {
            dir: default_client_state_dir(),
            password_file: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareAccount {
    pub user: String,
    #[serde(default)]
    pub allow_root: bool,
    #[serde(default = "default_local_sshd")]
    pub local_sshd: String,
}

impl ShareAccount {
    pub fn new(user: impl Into<String>) -> Self {
        Self {
            user: user.into(),
            allow_root: false,
            local_sshd: default_local_sshd(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PamSection {
    pub state_file: PathBuf,
}

impl Default for PamSection {
    fn default() -> Self {
        Self {
            state_file: default_pam_state_path(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ReconnectSection {
    pub enabled: bool,
    pub initial_backoff_ms: u64,
    pub max_backoff_ms: u64,
}

impl Default for ReconnectSection {
    fn default() -> Self {
        Self {
            enabled: true,
            initial_backoff_ms: default_reconnect_initial_ms(),
            max_backoff_ms: default_reconnect_max_ms(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_v3_values() {
        let server = ServerConfig::default();
        assert_eq!(server.tunnel.port, 8558);
        assert_eq!(server.gateway.port, 8888);
        assert_eq!(server.security.heartbeat_interval_secs, 10);
        assert_eq!(server.security.heartbeat_timeout_secs, 20);
        assert_eq!(server.security.authorization_days, 60);
        assert!(!server.security.allow_root);
    }

    #[test]
    fn migrates_v2_single_share_to_v3() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.toml");
        std::fs::write(
            &path,
            r#"
[server]
host = "203.0.113.10"
port = 8558

[share]
user = "alice"
local_sshd = "127.0.0.1:2222"
allow_root = false
"#,
        )
        .unwrap();
        let config = ClientConfig::load(&path).unwrap();
        assert_eq!(config.shares.len(), 1);
        assert_eq!(config.shares[0].user, "alice");
        assert_eq!(config.shares[0].local_sshd, "127.0.0.1:2222");
    }

    #[test]
    fn server_gateway_defaults_to_single_v3_port() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.toml");
        std::fs::write(
            &path,
            r#"
[server]
bind = "0.0.0.0"
port = 8558

[gateway]
bind = "127.0.0.1"
port_start = 20000
port_end = 20100
"#,
        )
        .unwrap();
        let config = ServerConfig::load(&path).unwrap();
        assert_eq!(config.tunnel.port, 8558);
        assert_eq!(config.gateway.port, 8888);
    }

    #[test]
    fn migrates_v2_server_bind_and_port_to_tunnel() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.toml");
        std::fs::write(
            &path,
            r#"
[server]
bind = "127.0.0.1"
port = 9558

[gateway]
bind = "127.0.0.1"
port_start = 20000
port_end = 20100
"#,
        )
        .unwrap();
        let config = ServerConfig::load(&path).unwrap();
        assert_eq!(config.tunnel.bind, "127.0.0.1");
        assert_eq!(config.tunnel.port, 9558);
    }
}

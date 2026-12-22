use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::util::{ensure_dir, resolve_path, write_secure};

fn default_bind() -> String {
    "0.0.0.0".to_string()
}

fn default_port() -> u16 {
    8558
}

fn default_gateway_bind() -> String {
    "127.0.0.1".to_string()
}

fn default_gateway_start() -> u16 {
    20000
}

fn default_gateway_end() -> u16 {
    20100
}

fn default_state_dir() -> PathBuf {
    PathBuf::from("./valley-state")
}

fn default_ca_cert() -> PathBuf {
    PathBuf::from("ca.pem")
}

fn default_server_cert() -> PathBuf {
    PathBuf::from("server.pem")
}

fn default_server_key() -> PathBuf {
    PathBuf::from("server-key.pem")
}

fn default_server_name() -> String {
    "valley-server".to_string()
}

fn default_heartbeat_interval() -> u64 {
    15
}

fn default_heartbeat_timeout() -> u64 {
    60
}

fn default_max_clients() -> usize {
    100
}

fn default_max_shares_per_client() -> usize {
    4
}

fn default_max_connections_per_share() -> usize {
    10
}

fn default_log_level() -> String {
    "info".to_string()
}

fn default_client_host() -> String {
    "127.0.0.1".to_string()
}

fn default_client_port() -> u16 {
    8558
}

fn default_device_id() -> String {
    "device-default".to_string()
}

fn default_token_file() -> PathBuf {
    PathBuf::from("token")
}

fn default_user() -> String {
    std::env::var("USER").unwrap_or_else(|_| "nobody".to_string())
}

fn default_local_sshd() -> String {
    "127.0.0.1:22".to_string()
}

fn default_initial_backoff_ms() -> u64 {
    500
}

fn default_max_backoff_ms() -> u64 {
    30_000
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ServerConfig {
    pub server: ServerSection,
    pub gateway: GatewaySection,
    pub state: StateSection,
    pub security: ServerSecuritySection,
    pub tls: ServerTlsSection,
    pub logging: LoggingSection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerSection {
    pub bind: String,
    pub port: u16,
}

impl Default for ServerSection {
    fn default() -> Self {
        Self {
            bind: default_bind(),
            port: default_port(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GatewaySection {
    pub bind: String,
    pub port_start: u16,
    pub port_end: u16,
}

impl Default for GatewaySection {
    fn default() -> Self {
        Self {
            bind: default_gateway_bind(),
            port_start: default_gateway_start(),
            port_end: default_gateway_end(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StateSection {
    pub dir: PathBuf,
}

impl Default for StateSection {
    fn default() -> Self {
        Self {
            dir: default_state_dir(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerSecuritySection {
    pub heartbeat_interval_secs: u64,
    pub heartbeat_timeout_secs: u64,
    pub max_clients: usize,
    pub max_shares_per_client: usize,
    pub max_connections_per_share: usize,
    pub allow_public_gateway: bool,
    pub allow_root: bool,
}

impl Default for ServerSecuritySection {
    fn default() -> Self {
        Self {
            heartbeat_interval_secs: default_heartbeat_interval(),
            heartbeat_timeout_secs: default_heartbeat_timeout(),
            max_clients: default_max_clients(),
            max_shares_per_client: default_max_shares_per_client(),
            max_connections_per_share: default_max_connections_per_share(),
            allow_public_gateway: false,
            allow_root: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerTlsSection {
    pub ca_cert: PathBuf,
    pub server_cert: PathBuf,
    pub server_key: PathBuf,
    pub server_name: String,
}

impl Default for ServerTlsSection {
    fn default() -> Self {
        Self {
            ca_cert: default_ca_cert(),
            server_cert: default_server_cert(),
            server_key: default_server_key(),
            server_name: default_server_name(),
        }
    }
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

impl ServerConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read config {}", path.display()))?;
        let mut config: Self = toml::from_str(&raw)
            .with_context(|| format!("failed to parse config {}", path.display()))?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        config.state.dir = resolve_path(base, &config.state.dir);
        config.tls.ca_cert = resolve_path(base, &config.tls.ca_cert);
        config.tls.server_cert = resolve_path(base, &config.tls.server_cert);
        config.tls.server_key = resolve_path(base, &config.tls.server_key);
        config.validate()?;
        Ok(config)
    }

    pub fn load_or_default(path: &Path) -> Result<Self> {
        if path.exists() {
            Self::load(path)
        } else {
            Ok(Self::default())
        }
    }

    pub fn write_default(path: &Path) -> Result<()> {
        let config = Self::default();
        let raw = toml::to_string_pretty(&config)?;
        write_secure(path, raw.as_bytes(), 0o600)
    }

    pub fn validate(&self) -> Result<()> {
        if self.server.port == 0 {
            anyhow::bail!("server.port must be greater than zero");
        }
        if self.server.bind.trim().is_empty() {
            anyhow::bail!("server.bind must not be empty");
        }
        if self.gateway.port_start == 0 || self.gateway.port_end == 0 {
            anyhow::bail!("gateway ports must be greater than zero");
        }
        if self.gateway.port_start > self.gateway.port_end {
            anyhow::bail!("gateway.port_start must be <= gateway.port_end");
        }
        if self.security.heartbeat_interval_secs == 0 {
            anyhow::bail!("heartbeat interval must be greater than zero");
        }
        if self.security.heartbeat_timeout_secs <= self.security.heartbeat_interval_secs {
            anyhow::bail!("heartbeat timeout must be greater than the interval");
        }
        if self.security.max_clients == 0
            || self.security.max_shares_per_client == 0
            || self.security.max_connections_per_share == 0
        {
            anyhow::bail!("security limits must be greater than zero");
        }
        if self.tls.server_name.trim().is_empty() {
            anyhow::bail!("tls.server_name must not be empty");
        }
        if !self.security.allow_public_gateway && !is_loopback_bind(&self.gateway.bind) {
            anyhow::bail!(
                "gateway.bind must be loopback unless security.allow_public_gateway = true"
            );
        }
        Ok(())
    }

    pub fn control_socket(&self) -> PathBuf {
        self.state.dir.join("control.sock")
    }

    pub fn devices_path(&self) -> PathBuf {
        self.state.dir.join("devices.json")
    }

    pub fn prepare_state_dir(&self) -> Result<()> {
        ensure_dir(&self.state.dir, 0o700)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientConfig {
    pub server: ClientServerSection,
    pub auth: AuthSection,
    pub share: ShareSection,
    pub reconnect: ReconnectSection,
    pub heartbeat_interval_secs: u64,
    pub logging: LoggingSection,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            server: ClientServerSection::default(),
            auth: AuthSection::default(),
            share: ShareSection::default(),
            reconnect: ReconnectSection::default(),
            heartbeat_interval_secs: default_heartbeat_interval(),
            logging: LoggingSection::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientServerSection {
    pub host: String,
    pub port: u16,
    pub server_name: String,
    pub ca_cert: PathBuf,
}

impl Default for ClientServerSection {
    fn default() -> Self {
        Self {
            host: default_client_host(),
            port: default_client_port(),
            server_name: default_server_name(),
            ca_cert: default_ca_cert(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthSection {
    pub device_id: String,
    pub token_file: PathBuf,
}

impl Default for AuthSection {
    fn default() -> Self {
        Self {
            device_id: default_device_id(),
            token_file: default_token_file(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ShareSection {
    pub user: String,
    pub local_sshd: String,
    pub name: String,
    pub allow_root: bool,
}

impl Default for ShareSection {
    fn default() -> Self {
        Self {
            user: default_user(),
            local_sshd: default_local_sshd(),
            name: String::new(),
            allow_root: false,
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
            initial_backoff_ms: default_initial_backoff_ms(),
            max_backoff_ms: default_max_backoff_ms(),
        }
    }
}

impl ClientConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read config {}", path.display()))?;
        let mut config: Self = toml::from_str(&raw)
            .with_context(|| format!("failed to parse config {}", path.display()))?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        config.server.ca_cert = resolve_path(base, &config.server.ca_cert);
        config.auth.token_file = resolve_path(base, &config.auth.token_file);
        config.validate()?;
        Ok(config)
    }

    pub fn write_default(path: &Path) -> Result<()> {
        let config = Self::default();
        let raw = toml::to_string_pretty(&config)?;
        write_secure(path, raw.as_bytes(), 0o600)
    }

    pub fn validate(&self) -> Result<()> {
        if self.server.host.trim().is_empty() {
            anyhow::bail!("server.host must not be empty");
        }
        if self.server.port == 0 {
            anyhow::bail!("server.port must be greater than zero");
        }
        if self.server.server_name.trim().is_empty() {
            anyhow::bail!("server.server_name must not be empty");
        }
        if self.auth.device_id.trim().is_empty() {
            anyhow::bail!("auth.device_id must not be empty");
        }
        if self.share.user.trim().is_empty() {
            anyhow::bail!("share.user must not be empty");
        }
        if self.share.user == "root" && !self.share.allow_root {
            anyhow::bail!("refusing to share root; set share.allow_root = true to override");
        }
        let (_, local_port) = crate::util::parse_host_port(&self.share.local_sshd)?;
        if local_port == 0 {
            anyhow::bail!("share.local_sshd port must be greater than zero");
        }
        if self.reconnect.initial_backoff_ms == 0
            || self.reconnect.max_backoff_ms < self.reconnect.initial_backoff_ms
        {
            anyhow::bail!("invalid reconnect backoff settings");
        }
        if self.heartbeat_interval_secs == 0 {
            anyhow::bail!("heartbeat_interval_secs must be greater than zero");
        }
        Ok(())
    }
}

pub fn is_loopback_bind(bind: &str) -> bool {
    let bind = bind.trim();
    if bind == "localhost" {
        return true;
    }
    bind.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_server_config_is_valid() {
        ServerConfig::default().validate().unwrap();
    }

    #[test]
    fn default_client_config_is_valid() {
        let mut config = ClientConfig::default();
        config.share.user = "reizon".to_string();
        config.validate().unwrap();
    }

    #[test]
    fn rejects_public_gateway_by_default() {
        let mut config = ServerConfig::default();
        config.gateway.bind = "0.0.0.0".to_string();
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_root_share_by_default() {
        let mut config = ClientConfig::default();
        config.share.user = "root".to_string();
        assert!(config.validate().is_err());
    }
}

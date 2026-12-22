use std::io::{self, Write};
use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

use valley_remote::client;
use valley_remote::config::ClientConfig;
use valley_remote::tls::install_crypto_provider;
use valley_remote::user;
use valley_remote::util::{parse_host_port, write_secure};
use valley_remote::VERSION;

#[derive(Debug, Parser)]
#[command(name = "valley-client", version = VERSION, about = "Valley Remote client")]
struct Cli {
    /// Server host, optionally with :port.
    #[arg(long)]
    host: Option<String>,
    /// Server port (default 8558).
    #[arg(long)]
    port: Option<u16>,
    /// Linux user (name or UID) to share.
    #[arg(long)]
    user: Option<String>,
    /// Local sshd address, for example 127.0.0.1:22.
    #[arg(long)]
    local_sshd: Option<String>,
    /// CA certificate copied from the server.
    #[arg(long)]
    ca_cert: Option<PathBuf>,
    /// TLS server name embedded in the server certificate.
    #[arg(long)]
    server_name: Option<String>,
    /// Device id created by valley-server init/enroll.
    #[arg(long)]
    device_id: Option<String>,
    /// Device token (prefer --token-file).
    #[arg(long)]
    token: Option<String>,
    /// File containing the device token.
    #[arg(long)]
    token_file: Option<PathBuf>,
    /// TOML configuration file.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Write connection details as JSON for automation.
    #[arg(long)]
    status_file: Option<PathBuf>,
    /// Disable automatic reconnect.
    #[arg(long)]
    no_reconnect: bool,
    /// Exit after the first tunnel closes.
    #[arg(long)]
    once: bool,
    /// Allow sharing the root user.
    #[arg(long)]
    allow_root: bool,
    /// Verbose logs.
    #[arg(long)]
    verbose: bool,
    /// Only warnings and errors.
    #[arg(long)]
    quiet: bool,
}

#[tokio::main]
async fn main() {
    if let Err(error) = real_main().await {
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}

async fn real_main() -> Result<()> {
    let cli = Cli::parse();
    let mut config = if let Some(path) = &cli.config {
        ClientConfig::load(path)?
    } else if cli.host.is_none() {
        interactive_config()?
    } else {
        ClientConfig::default()
    };

    if let Some(host) = &cli.host {
        if host.parse::<std::net::IpAddr>().is_ok() {
            config.server.host = host.clone();
        } else if let Ok((host, port)) = parse_host_port(host) {
            config.server.host = host;
            config.server.port = port;
        } else {
            config.server.host = host.clone();
        }
    }
    if let Some(port) = cli.port {
        config.server.port = port;
    }
    if let Some(user) = &cli.user {
        config.share.user = user.clone();
    }
    if let Some(local_sshd) = &cli.local_sshd {
        config.share.local_sshd = local_sshd.clone();
    }
    if let Some(ca_cert) = &cli.ca_cert {
        config.server.ca_cert = ca_cert.clone();
    }
    if let Some(server_name) = &cli.server_name {
        config.server.server_name = server_name.clone();
    }
    if let Some(device_id) = &cli.device_id {
        config.auth.device_id = device_id.clone();
    }
    if let Some(token_file) = &cli.token_file {
        config.auth.token_file = token_file.clone();
    }
    if cli.no_reconnect {
        config.reconnect.enabled = false;
    }
    if cli.allow_root {
        config.share.allow_root = true;
    }
    if cli.verbose {
        config.logging.level = "debug".to_string();
    }
    if cli.quiet {
        config.logging.level = "warn".to_string();
    }
    let local_user = user::resolve_user(&config.share.user)?;
    if local_user.uid == 0 && !config.share.allow_root {
        anyhow::bail!("refusing to share root (UID 0); pass --allow-root to override");
    }
    if !user::is_login_shell(&local_user.shell) {
        eprintln!(
            "warning: {} uses non-login shell {}; interactive SSH may fail",
            local_user.name, local_user.shell
        );
    }
    config.share.user = local_user.name;
    config.validate()?;
    init_tracing(&config.logging.level);
    install_crypto_provider();

    let shutdown = CancellationToken::new();
    let signal = shutdown.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            signal.cancel();
        }
    });

    client::run(
        config,
        cli.token,
        cli.status_file.as_deref(),
        cli.once,
        shutdown,
    )
    .await
}

fn interactive_config() -> Result<ClientConfig> {
    println!("╔════════════════════════════════════════╗");
    println!("║             VALLEY REMOTE              ║");
    println!("║          Reverse SSH Gateway           ║");
    println!("╚════════════════════════════════════════╝");

    let host = prompt_required("Server host: ")?;
    let port = prompt_default("Server port", "8558")?.parse::<u16>()?;
    let user = prompt_default("Linux user to share", &current_user())?;
    let device_id = prompt_default("Device ID", "device-default")?;
    let token_file = PathBuf::from(prompt_default("Token file", "token")?);
    let ca_cert = PathBuf::from(prompt_default("CA certificate", "ca.pem")?);
    let local_sshd = prompt_default("Local sshd address", "127.0.0.1:22")?;

    let mut config = ClientConfig::default();
    config.server.host = host;
    config.server.port = port;
    config.share.user = user;
    config.auth.device_id = device_id;
    config.auth.token_file = token_file.clone();
    config.server.ca_cert = ca_cert;
    config.share.local_sshd = local_sshd;

    if !token_file.exists() {
        println!("Token file {} does not exist.", token_file.display());
        let token = prompt_required("Device token (input is visible): ")?;
        write_secure(&token_file, format!("{token}\n").as_bytes(), 0o600)?;
        println!("[OK] Token saved to {}", token_file.display());
    }
    config.validate()?;
    Ok(config)
}

fn prompt_required(label: &str) -> Result<String> {
    loop {
        print!("{label}");
        io::stdout().flush()?;
        let mut value = String::new();
        io::stdin().read_line(&mut value)?;
        let value = value.trim().to_string();
        if !value.is_empty() {
            return Ok(value);
        }
    }
}

fn prompt_default(label: &str, default: &str) -> Result<String> {
    print!("{label} [{default}]: ");
    io::stdout().flush()?;
    let mut value = String::new();
    io::stdin().read_line(&mut value)?;
    let value = value.trim();
    if value.is_empty() {
        Ok(default.to_string())
    } else {
        Ok(value.to_string())
    }
}

fn current_user() -> String {
    std::env::var("USER").unwrap_or_else(|_| "nobody".to_string())
}

fn init_tracing(level: &str) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .try_init();
}

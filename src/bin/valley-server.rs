use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

use valley_remote::util::{ensure_dir, read_trimmed};
use valley_remote::v3::config::{ServerConfig, ServerSecuritySection, ServerStateSection};
use valley_remote::v3::{admin, server, tls};
use valley_remote::VERSION;

#[derive(Debug, Parser)]
#[command(name = "valley-server", version = VERSION, about = "Valley Remote v3 server")]
struct Cli {
    #[arg(long, global = true, default_value = "/etc/valley/server.toml")]
    config: PathBuf,
    #[arg(long, global = true)]
    bind: Option<String>,
    #[arg(long, global = true)]
    port: Option<u16>,
    #[arg(long, global = true)]
    gateway_bind: Option<String>,
    #[arg(long, global = true)]
    gateway_port: Option<u16>,
    #[arg(long, global = true)]
    state_dir: Option<PathBuf>,
    #[arg(long, global = true)]
    log_level: Option<String>,
    #[arg(long, global = true)]
    allow_root: bool,
    #[arg(long, global = true)]
    view_users: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Initialize state, OPAQUE registration, vault, TLS certificate and SSH host key.
    Init {
        #[arg(long)]
        shared_password_file: Option<PathBuf>,
        #[arg(long)]
        admin_password_file: Option<PathBuf>,
        #[arg(long)]
        rotate_shared_password: bool,
    },
    /// Run the tunnel listener, SSH gateway and local control socket.
    Run,
    /// Open the local terminal administration UI.
    ViewUsers,
    /// Print the version.
    Version,
}

#[tokio::main]
async fn main() {
    if let Err(error) = real_main().await {
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}

async fn real_main() -> Result<()> {
    let mut cli = Cli::parse();
    tls::install_crypto_provider();

    if cli.view_users || matches!(cli.command, Some(Command::ViewUsers)) {
        let config = load_config(&cli)?;
        init_tracing(cli.log_level.as_deref().unwrap_or(&config.logging.level));
        return admin::run_ui(&config.control_socket_path()).await;
    }

    let command = cli.command.take().unwrap_or_else(|| {
        if cli.config.exists() {
            Command::Run
        } else if io::stdin().is_terminal() {
            Command::Init {
                shared_password_file: None,
                admin_password_file: None,
                rotate_shared_password: false,
            }
        } else {
            Command::Run
        }
    });
    match command {
        Command::Version => {
            println!("{VERSION}");
            Ok(())
        }
        Command::Init {
            shared_password_file,
            admin_password_file,
            rotate_shared_password,
        } => {
            let mut config = load_config(&cli)?;
            config.validate()?;
            if !cli.config.exists() && io::stdin().is_terminal() {
                wizard(&mut config)?;
            }
            config.write(&cli.config)?;
            let shared_password = read_optional_secret(
                shared_password_file
                    .as_deref()
                    .or(config.security.shared_password_file.as_deref()),
            )?;
            let admin_password = read_optional_secret(
                admin_password_file
                    .as_deref()
                    .or(config.security.admin_password_file.as_deref())
                    .or(config.vault.password_file.as_deref()),
            )?;
            let outcome = server::init(
                &config,
                shared_password,
                admin_password,
                rotate_shared_password,
            )?;
            println!("[OK] Valley Server v3 initialized");
            println!("Config: {}", cli.config.display());
            println!("State: {}", config.state.dir.display());
            if let Some(password) = outcome.shared_password {
                println!("Shared password (shown once): {password}");
            }
            if let Some(password) = outcome.admin_password {
                println!("Admin vault password (shown once): {password}");
            }
            println!(
                "Gateway SSH host key: {}",
                config.gateway_host_key_path().display()
            );
            println!(
                "TLS fingerprint: {}",
                tls::fingerprint_from_pem(&std::fs::read_to_string(config.tls_cert_path())?)?.hex
            );
            if !outcome.created_state {
                println!("Existing state was preserved.");
            }
            Ok(())
        }
        Command::Run => {
            let config = load_config(&cli)?;
            config.validate()?;
            init_tracing(cli.log_level.as_deref().unwrap_or(&config.logging.level));
            if !config.database_path().exists() {
                anyhow::bail!(
                    "state is not initialized; run `valley-server --config {} init` first",
                    cli.config.display()
                );
            }
            let shutdown = CancellationToken::new();
            let signal = shutdown.clone();
            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    signal.cancel();
                }
            });
            server::run(config, shutdown).await
        }
        Command::ViewUsers => unreachable!(),
    }
}

fn load_config(cli: &Cli) -> Result<ServerConfig> {
    let mut config = ServerConfig::load_or_default(&cli.config)?;
    if let Some(bind) = &cli.bind {
        config.tunnel.bind = bind.clone();
    }
    if let Some(port) = cli.port {
        config.tunnel.port = port;
    }
    if let Some(bind) = &cli.gateway_bind {
        config.gateway.bind = bind.clone();
    }
    if let Some(port) = cli.gateway_port {
        config.gateway.port = port;
    }
    if let Some(dir) = &cli.state_dir {
        config.state = ServerStateSection { dir: dir.clone() };
    }
    if cli.allow_root {
        config.security.allow_root = true;
    }
    if let Some(level) = &cli.log_level {
        config.logging.level = level.clone();
    }
    Ok(config)
}

fn wizard(config: &mut ServerConfig) -> Result<()> {
    println!("Valley Remote v3 - Server setup");
    println!("Press Enter to accept the default in brackets.");
    config.tunnel.bind = prompt_default("Tunnel bind", &config.tunnel.bind)?;
    config.tunnel.port = prompt_default("Tunnel port", &config.tunnel.port.to_string())?.parse()?;
    config.gateway.bind = prompt_default("Gateway bind", &config.gateway.bind)?;
    config.gateway.port =
        prompt_default("Gateway SSH port", &config.gateway.port.to_string())?.parse()?;
    let state = prompt_default("State directory", &config.state.dir.display().to_string())?;
    config.state = ServerStateSection {
        dir: PathBuf::from(state),
    };
    if prompt_yes_no("Allow explicit root sharing on this server?", false)? {
        config.security = ServerSecuritySection {
            allow_root: true,
            ..config.security.clone()
        };
    }
    ensure_dir(&config.state.dir, 0o700)?;
    println!("Shared and admin passwords will be generated and shown once unless password files are supplied.");
    Ok(())
}

fn read_optional_secret(path: Option<&Path>) -> Result<Option<String>> {
    let Some(path) = path else {
        return Ok(None);
    };
    let metadata = std::fs::metadata(path)
        .with_context(|| format!("read password file metadata {}", path.display()))?;
    use std::os::unix::fs::PermissionsExt;
    if metadata.permissions().mode() & 0o077 != 0 {
        anyhow::bail!(
            "password file {} must not be readable by group or others",
            path.display()
        );
    }
    Ok(Some(read_trimmed(path)?))
}

fn prompt_default(label: &str, default: &str) -> Result<String> {
    print!("{label} [{default}]: ");
    io::stdout().flush()?;
    let mut value = String::new();
    io::stdin().read_line(&mut value)?;
    let value = value.trim();
    Ok(if value.is_empty() {
        default.to_string()
    } else {
        value.to_string()
    })
}

fn prompt_yes_no(label: &str, default: bool) -> Result<bool> {
    let hint = if default { "Y/n" } else { "y/N" };
    print!("{label} [{hint}]: ");
    io::stdout().flush()?;
    let mut value = String::new();
    io::stdin().read_line(&mut value)?;
    let value = value.trim().to_ascii_lowercase();
    Ok(match value.as_str() {
        "y" | "yes" => true,
        "n" | "no" => false,
        _ => default,
    })
}

fn init_tracing(level: &str) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .try_init();
}

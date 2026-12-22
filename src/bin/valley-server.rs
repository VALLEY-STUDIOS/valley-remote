use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

use valley_remote::config::ServerConfig;
use valley_remote::control;
use valley_remote::protocol::{ControlRequest, ControlResponse};
use valley_remote::server;
use valley_remote::tls::install_crypto_provider;
use valley_remote::VERSION;

#[derive(Debug, Parser)]
#[command(name = "valley-server", version = VERSION, about = "Valley Remote server")]
struct Cli {
    #[arg(long, default_value = "valley-server.toml", global = true)]
    config: PathBuf,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create the CA, server certificate, config and first device token.
    Init {
        #[arg(long)]
        device_id: Option<String>,
        #[arg(long)]
        force: bool,
    },
    /// Run the server in the foreground.
    Run,
    /// Show server status through the control socket.
    Status,
    /// List active shares.
    Connections,
    /// Print Prometheus metrics from the running server.
    Metrics,
    /// Revoke one share by id.
    Revoke { id: String },
    /// Stop a running server through the control socket.
    Stop,
    /// Create an additional device token.
    Enroll {
        #[arg(long)]
        device_id: Option<String>,
    },
    /// List enrolled devices.
    Devices,
    /// Revoke an enrolled device by id.
    RevokeDevice { id: String },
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
    let cli = Cli::parse();
    let command = cli.command.unwrap_or(Command::Run);
    match command {
        Command::Init { device_id, force } => {
            let config = ServerConfig::load_or_default(&cli.config)?;
            let outcome = server::init(&cli.config, config, device_id, force).await?;
            println!("[OK] Server initialized");
            println!("Config: {}", outcome.config_path.display());
            println!("CA certificate: {}", outcome.ca_cert.display());
            println!("CA fingerprint: {}", outcome.ca_fingerprint);
            if let Some(token) = outcome.token {
                println!("Device ID: {}", outcome.device_id);
                println!("Device token (shown once): {token}");
                println!("Copy the CA certificate to the client over a trusted channel.");
            } else {
                println!("Devices file already existed; use `enroll` to create a new token.");
            }
            Ok(())
        }
        Command::Run => {
            let config = ServerConfig::load(&cli.config).with_context(|| {
                format!(
                    "failed to load {}; run `valley-server init` first",
                    cli.config.display()
                )
            })?;
            init_tracing(&config.logging.level);
            install_crypto_provider();
            let shutdown = CancellationToken::new();
            let signal = shutdown.clone();
            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    signal.cancel();
                }
            });
            server::run(config, shutdown).await
        }
        Command::Status => {
            let config = ServerConfig::load(&cli.config)?;
            let response =
                control::request(&config.control_socket(), &ControlRequest::Status).await?;
            match response {
                ControlResponse::Status {
                    version,
                    uptime_secs,
                    active_clients,
                    active_shares,
                } => {
                    println!("Valley Server {version}");
                    println!("Uptime: {uptime_secs}s");
                    println!("Active clients: {active_clients}");
                    println!("Active shares: {active_shares}");
                    Ok(())
                }
                other => anyhow::bail!("unexpected control response: {other:?}"),
            }
        }
        Command::Connections => {
            let config = ServerConfig::load(&cli.config)?;
            let response =
                control::request(&config.control_socket(), &ControlRequest::Connections).await?;
            match response {
                ControlResponse::Connections { shares } => {
                    if shares.is_empty() {
                        println!("No active shares.");
                    } else {
                        println!(
                            "{:<40} {:<16} {:<12} {:<20}",
                            "ID", "USER", "PORT", "STATUS"
                        );
                        for share in shares {
                            println!(
                                "{:<40} {:<16} {:<12} {:<20}",
                                share.share_id, share.user, share.gateway_port, share.status
                            );
                        }
                    }
                    Ok(())
                }
                other => anyhow::bail!("unexpected control response: {other:?}"),
            }
        }
        Command::Metrics => {
            let config = ServerConfig::load(&cli.config)?;
            let response =
                control::request(&config.control_socket(), &ControlRequest::Metrics).await?;
            match response {
                ControlResponse::Metrics { text } => {
                    print!("{text}");
                    Ok(())
                }
                other => anyhow::bail!("unexpected control response: {other:?}"),
            }
        }
        Command::Revoke { id } => {
            let config = ServerConfig::load(&cli.config)?;
            let response =
                control::request(&config.control_socket(), &ControlRequest::Revoke { id }).await?;
            print_control_response(response)
        }
        Command::Stop => {
            let config = ServerConfig::load(&cli.config)?;
            let response =
                control::request(&config.control_socket(), &ControlRequest::Stop).await?;
            print_control_response(response)
        }
        Command::Enroll { device_id } => {
            let config = ServerConfig::load(&cli.config)?;
            let (device_id, token) = server::enroll(&config, device_id).await?;
            println!("Device ID: {device_id}");
            println!("Enrollment token (shown once): {token}");
            println!(
                "Token TTL: {} seconds",
                config.security.enrollment_token_ttl_secs
            );
            println!(
                "On the client: valley-client enroll --host {} --port {} --device-id {} --token <token> --ca-cert ca.pem",
                config.server.bind, config.server.port, device_id
            );
            Ok(())
        }
        Command::Devices => {
            let config = ServerConfig::load(&cli.config)?;
            let devices = server::list_devices(&config).await?;
            if devices.is_empty() {
                println!("No enrolled devices.");
            } else {
                println!(
                    "{:<32} {:<20} {:<18} {:<18}",
                    "ID", "CREATED_AT_EPOCH", "AUTH", "CERT_EXPIRES_AT"
                );
                for device in devices {
                    let auth = if device.cert_fingerprint.is_some() {
                        "mtls"
                    } else if device.enrollment_only {
                        "enrollment"
                    } else {
                        "token"
                    };
                    let expires = device
                        .cert_expires_at_secs
                        .map(|value| value.to_string())
                        .unwrap_or_else(|| "-".to_string());
                    println!(
                        "{:<32} {:<20} {:<18} {:<18}",
                        device.id, device.created_at_secs, auth, expires
                    );
                }
            }
            Ok(())
        }
        Command::RevokeDevice { id } => {
            let config = ServerConfig::load(&cli.config)?;
            if server::revoke_device(&config, &id).await? {
                println!("revoked device {id}");
                Ok(())
            } else {
                anyhow::bail!("device {id} not found")
            }
        }
        Command::Version => {
            println!("valley-server {VERSION}");
            Ok(())
        }
    }
}

fn print_control_response(response: ControlResponse) -> Result<()> {
    match response {
        ControlResponse::Ok { message } => {
            println!("{message}");
            Ok(())
        }
        ControlResponse::Error { message } => anyhow::bail!("{message}"),
        other => anyhow::bail!("unexpected control response: {other:?}"),
    }
}

fn init_tracing(level: &str) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .try_init();
}

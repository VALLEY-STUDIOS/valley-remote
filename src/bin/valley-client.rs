use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

use valley_remote::util::{ensure_dir, read_trimmed};
use valley_remote::v3::config::{ClientConfig, ClientStateSection, ShareAccount};
use valley_remote::v3::state::PamUsers;
use valley_remote::v3::{client, tls};
use valley_remote::{user, VERSION};

#[derive(Debug, Parser)]
#[command(name = "valley-client", version = VERSION, about = "Valley Remote v3 client")]
struct Cli {
    #[arg(long, global = true, default_value = "/etc/valley/client.toml")]
    config: PathBuf,
    #[arg(long, global = true)]
    host: Option<String>,
    #[arg(long, global = true)]
    port: Option<u16>,
    #[arg(long, global = true)]
    state_dir: Option<PathBuf>,
    #[arg(long = "account", global = true)]
    accounts: Vec<String>,
    #[arg(long, global = true)]
    allow_root: bool,
    #[arg(long, global = true)]
    local_sshd: Option<String>,
    #[arg(long, global = true)]
    pam_state_file: Option<PathBuf>,
    #[arg(long, global = true)]
    password_file: Option<PathBuf>,
    #[arg(long, global = true)]
    password_stdin: bool,
    #[arg(long, global = true)]
    sshd_host_key_fingerprint: Option<String>,
    #[arg(long, global = true)]
    log_level: Option<String>,
    #[arg(long, global = true)]
    once: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Internal helper used by the Valley PAM module. Reads the password from stdin.
    #[command(hide = true)]
    PamCheck {
        #[arg(long)]
        user: String,
        #[arg(long)]
        state_file: PathBuf,
    },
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
    if let Some(Command::PamCheck { user, state_file }) = cli.command {
        return pam_check(&user, &state_file);
    }
    tls::install_crypto_provider();

    let mut config = load_config(&cli)?;
    let has_config = cli.config.exists();
    let mut password = read_password_source(&cli, config.state.password_file.as_deref())?;
    if !has_config && cli.accounts.is_empty() && io::stdin().is_terminal() {
        password = Some(wizard(&mut config)?);
        config.write(&cli.config)?;
    }
    if config.shares.is_empty() {
        anyhow::bail!(
            "no Linux accounts selected; pass --account <user> or create {} with `valley-client` interactively",
            cli.config.display()
        );
    }
    config.validate()?;
    init_tracing(cli.log_level.as_deref().unwrap_or(&config.logging.level));

    if password.is_none() {
        let state_path = config.state_path();
        let needs_password = if state_path.exists() {
            let state = valley_remote::v3::state::ClientState::load(&state_path)?;
            !state.is_valid(valley_remote::v3::state::now_unix())
        } else {
            true
        };
        if needs_password {
            if io::stdin().is_terminal() {
                password = Some(Zeroizing::new(
                    rpassword::prompt_password("Valley shared password: ")
                        .context("read shared password")?,
                ));
            } else {
                anyhow::bail!(
                    "no valid authorization state; provide --password-file or --password-stdin (never a literal argument)"
                );
            }
        }
    }

    let shutdown = CancellationToken::new();
    let signal = shutdown.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            signal.cancel();
        }
    });
    client::run(config, password, shutdown, cli.once).await
}

fn load_config(cli: &Cli) -> Result<ClientConfig> {
    let mut config = ClientConfig::load_or_default(&cli.config)?;
    if let Some(host) = &cli.host {
        config.server.host = host.clone();
    }
    if let Some(port) = cli.port {
        config.server.port = port;
    }
    if let Some(dir) = &cli.state_dir {
        config.state = ClientStateSection {
            dir: dir.clone(),
            ..config.state.clone()
        };
    }
    if let Some(fingerprint) = &cli.sshd_host_key_fingerprint {
        config.sshd_host_key_fingerprint = Some(fingerprint.clone());
    }
    if let Some(local_sshd) = &cli.local_sshd {
        if config.shares.is_empty() {
            config.shares.push(ShareAccount::new(
                std::env::var("USER").unwrap_or_else(|_| "nobody".to_string()),
            ));
        }
        for share in &mut config.shares {
            share.local_sshd = local_sshd.clone();
        }
    }
    if let Some(path) = &cli.pam_state_file {
        config.pam.state_file = path.clone();
    }
    if !cli.accounts.is_empty() {
        config.shares = cli
            .accounts
            .iter()
            .map(|account| ShareAccount {
                user: account.clone(),
                allow_root: cli.allow_root && account == "root",
                local_sshd: cli
                    .local_sshd
                    .clone()
                    .unwrap_or_else(valley_remote::v3::config::default_local_sshd),
            })
            .collect();
    }
    if cli.allow_root {
        for share in &mut config.shares {
            if share.user == "root" {
                share.allow_root = true;
            }
        }
    }
    if let Some(level) = &cli.log_level {
        config.logging.level = level.clone();
    }
    Ok(config)
}

fn read_password_source(
    cli: &Cli,
    configured_path: Option<&Path>,
) -> Result<Option<Zeroizing<String>>> {
    if cli.password_stdin {
        let mut value = String::new();
        io::stdin().read_line(&mut value)?;
        let value = value.trim_end_matches(['\r', '\n']).to_string();
        if value.is_empty() {
            anyhow::bail!("shared password from stdin is empty");
        }
        return Ok(Some(Zeroizing::new(value)));
    }
    if let Some(path) = cli.password_file.as_deref().or(configured_path) {
        check_secret_permissions(path)?;
        let value = read_trimmed(path)?;
        if value.is_empty() {
            anyhow::bail!("shared password file {} is empty", path.display());
        }
        return Ok(Some(Zeroizing::new(value)));
    }
    Ok(None)
}

fn check_secret_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let metadata = std::fs::metadata(path)
        .with_context(|| format!("read password file metadata {}", path.display()))?;
    if metadata.permissions().mode() & 0o077 != 0 {
        anyhow::bail!(
            "password file {} must not be readable by group or others",
            path.display()
        );
    }
    Ok(())
}

fn wizard(config: &mut ClientConfig) -> Result<Zeroizing<String>> {
    println!("Valley Remote v3 - Client setup");
    config.server.host = prompt_required("Server host or IP: ")?;
    config.server.port = prompt_default("Tunnel port", &config.server.port.to_string())?.parse()?;
    let password = rpassword::prompt_password("Valley shared password: ")?;
    let confirmation = rpassword::prompt_password("Confirm shared password: ")?;
    if password != confirmation {
        anyhow::bail!("shared passwords do not match");
    }
    let state = prompt_default("State directory", &config.state.dir.display().to_string())?;
    config.state = ClientStateSection {
        dir: PathBuf::from(state),
        ..config.state.clone()
    };
    ensure_dir(&config.state.dir, 0o700)?;
    config.shares = choose_accounts()?;
    Ok(Zeroizing::new(password))
}

fn choose_accounts() -> Result<Vec<ShareAccount>> {
    let users = user::list_users()?;
    let candidates = users
        .iter()
        .filter(|account| user::is_login_shell(&account.shell) && account.uid != 0)
        .collect::<Vec<_>>();
    println!("Linux accounts available to share:");
    for (index, account) in candidates.iter().enumerate() {
        println!("  {}) {} (uid {})", index + 1, account.name, account.uid);
    }
    println!("  0) root (requires explicit authorization)");
    let selection = prompt_required("Select accounts by number, separated by commas: ")?;
    let mut shares = Vec::new();
    for item in selection.split(',') {
        let index = item.trim().parse::<usize>()?;
        if index == 0 {
            if !prompt_yes_no("Explicitly authorize root for this Client?", false)? {
                continue;
            }
            shares.push(ShareAccount {
                user: "root".to_string(),
                allow_root: true,
                local_sshd: valley_remote::v3::config::default_local_sshd(),
            });
        } else if let Some(account) = candidates.get(index - 1) {
            shares.push(ShareAccount::new(account.name.clone()));
        }
    }
    if shares.is_empty() {
        anyhow::bail!("no accounts selected");
    }
    Ok(shares)
}

fn pam_check(user: &str, state_file: &Path) -> Result<()> {
    let mut password = String::new();
    io::stdin().read_line(&mut password)?;
    let password = password.trim_end_matches(['\r', '\n']);
    let pam = PamUsers::load(state_file)?;
    if pam.authenticate(user, password) {
        Ok(())
    } else {
        std::process::exit(1);
    }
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
    Ok(match value.trim().to_ascii_lowercase().as_str() {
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

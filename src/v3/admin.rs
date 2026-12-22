use std::collections::HashMap;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::io::AsyncBufReadExt;
use tokio::net::{UnixListener, UnixStream};
use tokio_util::sync::CancellationToken;

use crate::v3::crypto::{hash_password, random_valley_password};
use crate::v3::framing::{read_frame, write_frame, MAX_CONTROL_FRAME};
use crate::v3::opaque;
use crate::v3::runtime::AppState;
use crate::v3::state::now_unix;
use crate::v3::store::AccountRecord;
use crate::v3::vault::Vault;
use crate::v3::wire::{
    AccountView, AdminRequest, AdminResponse, ClientDetails, ClientView, ControlEvent,
    ControlServer,
};

const META_OPAQUE_SETUP: &str = "opaque_server_setup";
const META_SHARED_REGISTRATION: &str = "opaque_shared_registration";

pub fn bind_control_socket(path: &Path) -> Result<UnixListener> {
    if path.exists() {
        std::fs::remove_file(path)
            .with_context(|| format!("remove stale control socket {}", path.display()))?;
    }
    if let Some(parent) = path.parent() {
        crate::util::ensure_dir(parent, 0o700)?;
    }
    let listener = UnixListener::bind(path)
        .with_context(|| format!("bind control socket {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("secure control socket {}", path.display()))?;
    Ok(listener)
}

pub async fn serve(
    state: Arc<AppState>,
    listener: UnixListener,
    shutdown: CancellationToken,
) -> Result<()> {
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            accepted = listener.accept() => {
                let (stream, _) = accepted.context("accept control connection")?;
                let state = state.clone();
                tokio::spawn(async move {
                    if let Err(error) = handle_connection(stream, state).await {
                        tracing::debug!(%error, "control connection ended");
                    }
                });
            }
        }
    }
    Ok(())
}

struct AdminSession {
    vault: Option<Vault>,
}

async fn handle_connection(mut stream: UnixStream, state: Arc<AppState>) -> Result<()> {
    let mut session = AdminSession { vault: None };
    loop {
        let request: AdminRequest = match read_frame(&mut stream, MAX_CONTROL_FRAME).await {
            Ok(request) => request,
            Err(_) => break,
        };
        let response = match handle_request(&state, &mut session, request).await {
            Ok(response) => response,
            Err(error) => AdminResponse::Error {
                message: error.to_string(),
            },
        };
        let stop =
            matches!(response, AdminResponse::Ok { ref message } if message == "server stopping");
        write_frame(&mut stream, &response).await?;
        if stop {
            break;
        }
    }
    Ok(())
}

async fn handle_request(
    state: &Arc<AppState>,
    session: &mut AdminSession,
    request: AdminRequest,
) -> Result<AdminResponse> {
    match request {
        AdminRequest::UnlockVault { password } => {
            let vault = Vault::unlock(&password, &state.vault_file)?;
            session.vault = Some(vault);
            state.store.audit("vault_unlocked", None, None, None)?;
            Ok(AdminResponse::Ok {
                message: "vault unlocked".to_string(),
            })
        }
        AdminRequest::LockVault => {
            session.vault = None;
            Ok(AdminResponse::Ok {
                message: "vault locked".to_string(),
            })
        }
        AdminRequest::ListClients => Ok(AdminResponse::Clients {
            clients: list_clients(state).await?,
        }),
        AdminRequest::ClientDetails { id } => {
            let client = client_view(state, &id).await?;
            let audit = state
                .store
                .list_audit(1000)?
                .into_iter()
                .filter(|entry| entry.client_id.as_deref() == Some(&id))
                .collect();
            Ok(AdminResponse::Client {
                client: ClientDetails { client, audit },
            })
        }
        AdminRequest::Disconnect { id } => {
            let removed = state
                .disconnect_client(&id, "administrator disconnected the tunnel")
                .await;
            state
                .store
                .audit("tunnel_disconnected", Some(&id), None, None)?;
            Ok(AdminResponse::Ok {
                message: if removed {
                    format!("client {id} disconnected")
                } else {
                    format!("client {id} was already offline")
                },
            })
        }
        AdminRequest::RenewClient { id } => {
            if state.store.get_client(&id)?.is_none() {
                anyhow::bail!("client {id} was not found");
            }
            let auth_expires_at = state.auth_expiry();
            state.store.renew_auth(&id, auth_expires_at)?;
            if let Some(tunnel) = state.tunnels.get(&id).await {
                let _ = tunnel
                    .events
                    .send(ControlServer::AuthRenewed { auth_expires_at })
                    .await;
            }
            state
                .store
                .audit("authorization_renewed_by_admin", Some(&id), None, None)?;
            Ok(AdminResponse::Ok {
                message: format!("authorization for {id} renewed until {auth_expires_at}"),
            })
        }
        AdminRequest::RevokeClient { id } => {
            let revoked = state.store.revoke_client(&id)?;
            if let Some(tunnel) = state.tunnels.get(&id).await {
                let _ = tunnel
                    .events
                    .send(ControlServer::Event {
                        event: ControlEvent::AuthorizationRevoked {
                            reason: "administrator revoked authorization".to_string(),
                        },
                    })
                    .await;
            }
            state.disconnect_client(&id, "authorization revoked").await;
            state
                .store
                .audit("authorization_revoked", Some(&id), None, None)?;
            Ok(AdminResponse::Ok {
                message: if revoked {
                    format!("authorization for {id} revoked")
                } else {
                    format!("client {id} was not found")
                },
            })
        }
        AdminRequest::TerminateSession { session_id } => {
            let found = state.sessions.terminate(&session_id).await;
            state
                .store
                .audit("session_terminated", None, None, Some(&session_id))?;
            Ok(AdminResponse::Ok {
                message: if found {
                    format!("session {session_id} terminated")
                } else {
                    format!("session {session_id} was not active")
                },
            })
        }
        AdminRequest::RevokeAccount { id, user } => {
            let removed = state.store.remove_account(&id, &user)?;
            state.sessions.terminate_account(&id, &user).await;
            if let Some(tunnel) = state.tunnels.get(&id).await {
                let _ = tunnel
                    .events
                    .send(ControlServer::Event {
                        event: ControlEvent::AccountRevoked { user: user.clone() },
                    })
                    .await;
            }
            state
                .store
                .audit("account_revoked", Some(&id), Some(&user), None)?;
            Ok(AdminResponse::Ok {
                message: if removed {
                    format!("account {id}_{user} revoked")
                } else {
                    format!("account {id}_{user} was not found")
                },
            })
        }
        AdminRequest::RotateAccountPassword { id, user } => {
            let account = state
                .store
                .get_account(&id, &user)?
                .with_context(|| format!("account {id}_{user} was not found"))?;
            let password = random_valley_password();
            let hash = hash_password(&password)?;
            let encrypted = state.vault.encrypt(password.as_bytes())?;
            state.store.upsert_account(&AccountRecord {
                client_id: id.clone(),
                linux_user: user.clone(),
                password_hash: hash,
                password_nonce: Some(encrypted.nonce),
                password_ciphertext: Some(encrypted.ciphertext),
                allow_root: account.allow_root,
                created_at: account.created_at,
                rotated_at: now_unix(),
            })?;
            if let Some(tunnel) = state.tunnels.get(&id).await {
                let _ = tunnel
                    .events
                    .send(ControlServer::Event {
                        event: ControlEvent::AccountProvisioned {
                            user: user.clone(),
                            allow_root: account.allow_root,
                            password,
                            rotated_at: now_unix(),
                        },
                    })
                    .await;
            }
            state
                .store
                .audit("account_password_rotated", Some(&id), Some(&user), None)?;
            Ok(AdminResponse::Ok {
                message: format!("Valley credential for {id}_{user} rotated"),
            })
        }
        AdminRequest::RevealPassword { id, user } => {
            let vault = session
                .vault
                .as_ref()
                .context("vault is locked; unlock it first")?;
            let account = state
                .store
                .get_account(&id, &user)?
                .with_context(|| format!("account {id}_{user} was not found"))?;
            let (Some(nonce), Some(ciphertext)) = (
                account.password_nonce.as_deref(),
                account.password_ciphertext.as_deref(),
            ) else {
                anyhow::bail!("stored Valley credential is unavailable");
            };
            let password = String::from_utf8(vault.decrypt(nonce, ciphertext)?)
                .context("stored Valley credential is not UTF-8")?;
            state
                .store
                .audit("password_revealed", Some(&id), Some(&user), None)?;
            Ok(AdminResponse::Password { password })
        }
        AdminRequest::RotateSharedPassword { password } => {
            if password.len() < 16 {
                anyhow::bail!("shared password must contain at least 16 characters");
            }
            let setup_bytes = state
                .store
                .meta_get(META_OPAQUE_SETUP)?
                .context("OPAQUE setup is missing")?;
            let setup = opaque::deserialize_server_setup(&setup_bytes)?;
            let registration =
                opaque::register_password(&setup, opaque::SHARED_PASSWORD_IDENTIFIER, &password)?;
            state
                .store
                .meta_set(META_SHARED_REGISTRATION, &registration)?;
            state
                .store
                .audit("shared_password_rotated", None, None, None)?;
            Ok(AdminResponse::Ok {
                message: "shared password rotated; new pairings require the new password"
                    .to_string(),
            })
        }
        AdminRequest::Audit { limit } => Ok(AdminResponse::Audit {
            entries: state.store.list_audit(limit)?,
        }),
        AdminRequest::Stop => {
            state.shutdown.cancel();
            state.store.audit("server_stopped", None, None, None)?;
            Ok(AdminResponse::Ok {
                message: "server stopping".to_string(),
            })
        }
    }
}

async fn list_clients(state: &Arc<AppState>) -> Result<Vec<ClientView>> {
    let mut clients = Vec::new();
    for record in state.store.list_clients()? {
        clients.push(build_client_view(state, record).await?);
    }
    Ok(clients)
}

async fn client_view(state: &Arc<AppState>, id: &str) -> Result<ClientView> {
    let record = state
        .store
        .get_client(id)?
        .with_context(|| format!("client {id} was not found"))?;
    build_client_view(state, record).await
}

async fn build_client_view(
    state: &Arc<AppState>,
    record: crate::v3::store::ClientRecord,
) -> Result<ClientView> {
    let tunnel = state.tunnels.get(&record.id).await;
    let accounts = state
        .store
        .list_accounts(&record.id)?
        .into_iter()
        .map(|account| AccountView {
            user: account.linux_user,
            allow_root: account.allow_root,
            created_at: account.created_at,
            rotated_at: account.rotated_at,
        })
        .collect();
    let sessions = state.sessions.for_client(&record.id).await;
    let now = now_unix();
    let online = tunnel.is_some() && !record.revoked;
    let status = if record.revoked {
        "REVOKED"
    } else if !online {
        "OFFLINE"
    } else if record.auth_expires_at - now < 7 * 86_400 {
        "EXPIRING"
    } else {
        "ONLINE"
    };
    Ok(ClientView {
        id: record.id.clone(),
        status: status.to_string(),
        online,
        revoked: record.revoked,
        auth_expires_at: record.auth_expires_at,
        created_at: record.created_at,
        last_seen_at: record.last_seen_at,
        last_ping_at: tunnel
            .as_ref()
            .map(|tunnel| tunnel.last_ping.load(std::sync::atomic::Ordering::Relaxed))
            .unwrap_or(record.last_ping_at),
        connected_at: tunnel.as_ref().map(|tunnel| tunnel.connected_at),
        source_addr: tunnel
            .as_ref()
            .map(|tunnel| tunnel.source_addr.clone())
            .or(record.source_addr),
        accounts,
        sessions,
    })
}

pub async fn run_ui(socket: &Path) -> Result<()> {
    let mut stream = UnixStream::connect(socket)
        .await
        .with_context(|| format!("failed to connect to control socket {}", socket.display()))?;
    let password =
        rpassword::prompt_password("Admin vault password: ").context("read admin password")?;
    let response = request(&mut stream, AdminRequest::UnlockVault { password }).await?;
    match response {
        AdminResponse::Ok { .. } => {}
        AdminResponse::Error { message } => anyhow::bail!("{message}"),
        _ => anyhow::bail!("unexpected unlock response"),
    }

    let mut stdin = tokio::io::BufReader::new(tokio::io::stdin()).lines();
    let mut revealed = HashMap::new();
    let mut refresh = tokio::time::interval(std::time::Duration::from_secs(5));
    loop {
        tokio::select! {
            _ = refresh.tick() => {
                print_clients(&mut stream).await?;
            }
            line = stdin.next_line() => {
                let Some(line) = line? else { break; };
                let command = line.trim();
                if command.is_empty() {
                    continue;
                }
                if command == "q" || command == "quit" {
                    break;
                }
                match run_command(&mut stream, command, &mut revealed).await {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(error) => eprintln!("error: {error:#}"),
                }
            }
        }
    }
    Ok(())
}

async fn print_clients(stream: &mut UnixStream) -> Result<()> {
    let response = request(stream, AdminRequest::ListClients).await?;
    let AdminResponse::Clients { clients } = response else {
        anyhow::bail!("unexpected list response");
    };
    println!("\x1b[2J\x1b[HValley Remote v3 - clients");
    println!("ID    STATUS    ONLINE  ACCOUNTS  SESSIONS  SOURCE                 AUTH EXPIRES");
    for client in clients {
        println!(
            "{:<4}  {:<8}  {:<6}  {:<8}  {:<8}  {:<21}  {}",
            client.id,
            client.status,
            client.online,
            client.accounts.len(),
            client.sessions.len(),
            client.source_addr.unwrap_or_else(|| "-".to_string()),
            client.auth_expires_at,
        );
        if client.accounts.iter().any(|account| account.allow_root) {
            println!("      root explicitly authorized");
        }
    }
    println!();
    println!("Commands: r refresh, d <id> details, x <id> disconnect, n <id> renew auth,");
    println!("          v <id> revoke auth,");
    println!("          t <session> terminate session, a <id> <user> revoke account,");
    println!("          p <id> <user> rotate credential, s <id> <user> reveal,");
    println!("          h <id> <user> hide, w rotate shared password, q quit");
    Ok(())
}

async fn run_command(
    stream: &mut UnixStream,
    command: &str,
    revealed: &mut HashMap<(String, String), String>,
) -> Result<bool> {
    let parts: Vec<&str> = command.split_whitespace().collect();
    match parts.as_slice() {
        ["r"] => print_clients(stream).await?,
        ["d", id] => {
            let response =
                request(stream, AdminRequest::ClientDetails { id: id.to_string() }).await?;
            match response {
                AdminResponse::Client { client } => print_details(&client, revealed),
                AdminResponse::Error { message } => anyhow::bail!("{message}"),
                _ => anyhow::bail!("unexpected details response"),
            }
        }
        ["x", id] => {
            if confirm(&format!("Disconnect client {id}?"))? {
                print_response(
                    request(stream, AdminRequest::Disconnect { id: id.to_string() }).await?,
                )?;
            }
        }
        ["n", id] => {
            if confirm(&format!("Renew authorization for {id}?"))? {
                print_response(
                    request(stream, AdminRequest::RenewClient { id: id.to_string() }).await?,
                )?;
            }
        }
        ["v", id] => {
            if confirm(&format!("Revoke authorization for {id}?"))? {
                print_response(
                    request(stream, AdminRequest::RevokeClient { id: id.to_string() }).await?,
                )?;
            }
        }
        ["t", session_id] => {
            if confirm(&format!("Terminate session {session_id}?"))? {
                print_response(
                    request(
                        stream,
                        AdminRequest::TerminateSession {
                            session_id: session_id.to_string(),
                        },
                    )
                    .await?,
                )?;
            }
        }
        ["a", id, user] => {
            if confirm(&format!("Revoke account {id}_{user}?"))? {
                print_response(
                    request(
                        stream,
                        AdminRequest::RevokeAccount {
                            id: id.to_string(),
                            user: user.to_string(),
                        },
                    )
                    .await?,
                )?;
            }
        }
        ["p", id, user] => {
            if confirm(&format!("Rotate Valley credential for {id}_{user}?"))? {
                print_response(
                    request(
                        stream,
                        AdminRequest::RotateAccountPassword {
                            id: id.to_string(),
                            user: user.to_string(),
                        },
                    )
                    .await?,
                )?;
            }
        }
        ["s", id, user] => {
            let response = request(
                stream,
                AdminRequest::RevealPassword {
                    id: id.to_string(),
                    user: user.to_string(),
                },
            )
            .await?;
            match response {
                AdminResponse::Password { password } => {
                    revealed.insert((id.to_string(), user.to_string()), password.clone());
                    println!("Valley gateway credential for {id}_{user}: {password}");
                    println!("This is not the Linux password.");
                }
                AdminResponse::Error { message } => anyhow::bail!("{message}"),
                _ => anyhow::bail!("unexpected reveal response"),
            }
        }
        ["h", id, user] => {
            revealed.remove(&(id.to_string(), user.to_string()));
            println!("Credential {id}_{user} hidden from the local display.");
        }
        ["w"] => {
            let password = rpassword::prompt_password("New shared password: ")?;
            let confirmation = rpassword::prompt_password("Confirm new shared password: ")?;
            if password != confirmation {
                anyhow::bail!("passwords do not match");
            }
            if confirm("Rotate the shared password? New pairings will require it.")? {
                print_response(
                    request(stream, AdminRequest::RotateSharedPassword { password }).await?,
                )?;
            }
        }
        _ => println!("unknown command; use r, d, x, n, v, t, a, p, s, h, w, q"),
    }
    let _ = std::io::stdout().flush();
    Ok(true)
}

fn print_details(details: &ClientDetails, revealed: &HashMap<(String, String), String>) {
    let client = &details.client;
    println!("ID: {}", client.id);
    println!("Status: {} (online={})", client.status, client.online);
    println!("Source: {}", client.source_addr.as_deref().unwrap_or("-"));
    println!("Authorization expires: {}", client.auth_expires_at);
    println!(
        "Last seen: {}  Last ping: {}",
        client.last_seen_at, client.last_ping_at
    );
    println!("Accounts:");
    for account in &client.accounts {
        println!(
            "  {}  root={}  rotated={}",
            account.user, account.allow_root, account.rotated_at
        );
        match revealed.get(&(client.id.clone(), account.user.clone())) {
            Some(password) => println!("    Valley credential (revealed): {password}"),
            None => println!(
                "    Valley credential: hidden (use s {id} {user})",
                id = client.id,
                user = account.user
            ),
        }
    }
    println!("Sessions:");
    for session in &client.sessions {
        println!(
            "  {}  account={}  up={} down={}",
            session.session_id, session.account, session.bytes_up, session.bytes_down
        );
    }
    println!("Recent audit:");
    for entry in details.audit.iter().take(20) {
        println!(
            "  {}  {}  {}",
            entry.at,
            entry.action,
            entry.detail.as_deref().unwrap_or("")
        );
    }
}

fn print_response(response: AdminResponse) -> Result<()> {
    match response {
        AdminResponse::Ok { message } => println!("{message}"),
        AdminResponse::Error { message } => anyhow::bail!("{message}"),
        _ => anyhow::bail!("unexpected response"),
    }
    Ok(())
}

fn confirm(prompt: &str) -> Result<bool> {
    print!("{prompt} Type 'yes' to confirm: ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(answer.trim() == "yes")
}

async fn request(stream: &mut UnixStream, request: AdminRequest) -> Result<AdminResponse> {
    write_frame(stream, &request).await?;
    read_frame(stream, MAX_CONTROL_FRAME).await
}

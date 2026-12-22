use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::v3::state::now_unix;

#[derive(Debug, Clone)]
pub struct ClientRecord {
    pub id: String,
    pub auth_public_key: Vec<u8>,
    pub auth_expires_at: i64,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub last_ping_at: i64,
    pub online: bool,
    pub source_addr: Option<String>,
    pub revoked: bool,
    pub sshd_host_key_fingerprint: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AccountRecord {
    pub client_id: String,
    pub linux_user: String,
    pub password_hash: String,
    pub password_nonce: Option<Vec<u8>>,
    pub password_ciphertext: Option<Vec<u8>>,
    pub allow_root: bool,
    pub created_at: i64,
    pub rotated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEntry {
    pub id: i64,
    pub at: i64,
    pub action: String,
    pub client_id: Option<String>,
    pub account: Option<String>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SessionRecord {
    pub session_id: String,
    pub client_id: String,
    pub linux_user: String,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub error: Option<String>,
}

#[derive(Clone)]
pub struct Store {
    connection: Arc<Mutex<Connection>>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            crate::util::ensure_dir(parent, 0o700)?;
        }
        let connection = Connection::open(path)
            .with_context(|| format!("failed to open database {}", path.display()))?;
        connection
            .execute_batch(
                "PRAGMA journal_mode=WAL;
                 PRAGMA foreign_keys=ON;
                 CREATE TABLE IF NOT EXISTS meta (
                     key TEXT PRIMARY KEY,
                     value BLOB NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS clients (
                     id TEXT PRIMARY KEY,
                     auth_public_key BLOB NOT NULL,
                     auth_expires_at INTEGER NOT NULL,
                     created_at INTEGER NOT NULL,
                     last_seen_at INTEGER NOT NULL,
                     last_ping_at INTEGER NOT NULL DEFAULT 0,
                     online INTEGER NOT NULL DEFAULT 0,
                     source_addr TEXT,
                     revoked INTEGER NOT NULL DEFAULT 0,
                     sshd_host_key_fingerprint TEXT
                 );
                 CREATE TABLE IF NOT EXISTS accounts (
                     client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
                     linux_user TEXT NOT NULL,
                     password_hash TEXT NOT NULL,
                     password_nonce BLOB,
                     password_ciphertext BLOB,
                     allow_root INTEGER NOT NULL DEFAULT 0,
                     created_at INTEGER NOT NULL,
                     rotated_at INTEGER NOT NULL,
                     PRIMARY KEY (client_id, linux_user)
                 );
                 CREATE TABLE IF NOT EXISTS sessions (
                     session_id TEXT PRIMARY KEY,
                     client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
                     linux_user TEXT NOT NULL,
                     started_at INTEGER NOT NULL,
                     ended_at INTEGER,
                     bytes_up INTEGER NOT NULL DEFAULT 0,
                     bytes_down INTEGER NOT NULL DEFAULT 0,
                     error TEXT
                 );
                 CREATE TABLE IF NOT EXISTS audit_log (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     at INTEGER NOT NULL,
                     action TEXT NOT NULL,
                     client_id TEXT,
                     account TEXT,
                     detail TEXT
                 );",
            )
            .context("initialize database schema")?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to secure database {}", path.display()))?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    pub fn meta_get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        connection
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |row| {
                row.get(0)
            })
            .optional()
            .context("read metadata")
    }

    pub fn meta_set(&self, key: &str, value: &[u8]) -> Result<()> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        connection
            .execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )
            .context("write metadata")?;
        Ok(())
    }

    pub fn id_exists(&self, id: &str) -> Result<bool> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        let count: i64 = connection
            .query_row("SELECT COUNT(*) FROM clients WHERE id = ?1", [id], |row| {
                row.get(0)
            })
            .context("check client id")?;
        Ok(count > 0)
    }

    pub fn create_client(
        &self,
        id: &str,
        auth_public_key: &[u8],
        auth_expires_at: i64,
        source_addr: Option<&str>,
        sshd_host_key_fingerprint: Option<&str>,
    ) -> Result<()> {
        let now = now_unix();
        let connection = self.connection.lock().expect("database mutex poisoned");
        connection
            .execute(
                "INSERT INTO clients
                 (id, auth_public_key, auth_expires_at, created_at, last_seen_at, last_ping_at,
                  online, source_addr, revoked, sshd_host_key_fingerprint)
                 VALUES (?1, ?2, ?3, ?4, ?4, 0, 0, ?5, 0, ?6)",
                params![
                    id,
                    auth_public_key,
                    auth_expires_at,
                    now,
                    source_addr,
                    sshd_host_key_fingerprint
                ],
            )
            .context("create client")?;
        Ok(())
    }

    pub fn get_client(&self, id: &str) -> Result<Option<ClientRecord>> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        connection
            .query_row(
                "SELECT id, auth_public_key, auth_expires_at, created_at, last_seen_at,
                        last_ping_at, online, source_addr, revoked, sshd_host_key_fingerprint
                 FROM clients WHERE id = ?1",
                [id],
                map_client,
            )
            .optional()
            .context("read client")
    }

    pub fn list_clients(&self) -> Result<Vec<ClientRecord>> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        let mut statement = connection
            .prepare(
                "SELECT id, auth_public_key, auth_expires_at, created_at, last_seen_at,
                        last_ping_at, online, source_addr, revoked, sshd_host_key_fingerprint
                 FROM clients ORDER BY created_at ASC",
            )
            .context("prepare client list")?;
        let rows = statement
            .query_map([], map_client)
            .context("list clients")?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("collect clients")
    }

    pub fn renew_auth(&self, id: &str, auth_expires_at: i64) -> Result<()> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        connection
            .execute(
                "UPDATE clients SET auth_expires_at = ?2 WHERE id = ?1 AND revoked = 0",
                params![id, auth_expires_at],
            )
            .context("renew authorization")?;
        Ok(())
    }

    pub fn pin_sshd_host_key(&self, id: &str, fingerprint: &str) -> Result<bool> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        let changed = connection
            .execute(
                "UPDATE clients SET sshd_host_key_fingerprint = ?2
                 WHERE id = ?1 AND sshd_host_key_fingerprint IS NULL",
                params![id, fingerprint],
            )
            .context("pin client sshd host key")?;
        Ok(changed > 0)
    }

    pub fn set_online(&self, id: &str, online: bool, source_addr: Option<&str>) -> Result<()> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        let now = now_unix();
        connection
            .execute(
                "UPDATE clients
                 SET online = ?2, last_seen_at = ?3,
                     last_ping_at = CASE WHEN ?2 = 1 THEN ?3 ELSE last_ping_at END,
                     source_addr = COALESCE(?4, source_addr)
                 WHERE id = ?1",
                params![id, i64::from(online), now, source_addr],
            )
            .context("update online state")?;
        Ok(())
    }

    pub fn touch_ping(&self, id: &str) -> Result<()> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        let now = now_unix();
        connection
            .execute(
                "UPDATE clients SET last_ping_at = ?2, last_seen_at = ?2 WHERE id = ?1",
                params![id, now],
            )
            .context("record heartbeat")?;
        Ok(())
    }

    pub fn revoke_client(&self, id: &str) -> Result<bool> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        let changed = connection
            .execute(
                "UPDATE clients SET revoked = 1, online = 0 WHERE id = ?1",
                [id],
            )
            .context("revoke client")?;
        Ok(changed > 0)
    }

    pub fn upsert_account(&self, account: &AccountRecord) -> Result<()> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        connection
            .execute(
                "INSERT INTO accounts
                 (client_id, linux_user, password_hash, password_nonce, password_ciphertext,
                  allow_root, created_at, rotated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(client_id, linux_user) DO UPDATE SET
                   password_hash = excluded.password_hash,
                   password_nonce = excluded.password_nonce,
                   password_ciphertext = excluded.password_ciphertext,
                   allow_root = excluded.allow_root,
                   rotated_at = excluded.rotated_at",
                params![
                    account.client_id,
                    account.linux_user,
                    account.password_hash,
                    account.password_nonce,
                    account.password_ciphertext,
                    i64::from(account.allow_root),
                    account.created_at,
                    account.rotated_at
                ],
            )
            .context("upsert account")?;
        Ok(())
    }

    pub fn get_account(&self, client_id: &str, user: &str) -> Result<Option<AccountRecord>> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        connection
            .query_row(
                "SELECT client_id, linux_user, password_hash, password_nonce,
                        password_ciphertext, allow_root, created_at, rotated_at
                 FROM accounts WHERE client_id = ?1 AND linux_user = ?2",
                params![client_id, user],
                map_account,
            )
            .optional()
            .context("read account")
    }

    pub fn list_accounts(&self, client_id: &str) -> Result<Vec<AccountRecord>> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        let mut statement = connection
            .prepare(
                "SELECT client_id, linux_user, password_hash, password_nonce,
                        password_ciphertext, allow_root, created_at, rotated_at
                 FROM accounts WHERE client_id = ?1 ORDER BY linux_user ASC",
            )
            .context("prepare account list")?;
        let rows = statement
            .query_map([client_id], map_account)
            .context("list accounts")?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("collect accounts")
    }

    pub fn remove_account(&self, client_id: &str, user: &str) -> Result<bool> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        let changed = connection
            .execute(
                "DELETE FROM accounts WHERE client_id = ?1 AND linux_user = ?2",
                params![client_id, user],
            )
            .context("remove account")?;
        Ok(changed > 0)
    }

    pub fn delete_accounts_except(&self, client_id: &str, users: &[String]) -> Result<()> {
        for account in self.list_accounts(client_id)? {
            if !users.iter().any(|user| user == &account.linux_user) {
                self.remove_account(client_id, &account.linux_user)?;
            }
        }
        Ok(())
    }

    pub fn create_session(
        &self,
        session_id: &str,
        client_id: &str,
        linux_user: &str,
    ) -> Result<()> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        connection
            .execute(
                "INSERT INTO sessions (session_id, client_id, linux_user, started_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![session_id, client_id, linux_user, now_unix()],
            )
            .context("create session record")?;
        Ok(())
    }

    pub fn finish_session(
        &self,
        session_id: &str,
        bytes_up: u64,
        bytes_down: u64,
        error: Option<&str>,
    ) -> Result<()> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        connection
            .execute(
                "UPDATE sessions SET ended_at = ?2, bytes_up = ?3, bytes_down = ?4, error = ?5
                 WHERE session_id = ?1",
                params![
                    session_id,
                    now_unix(),
                    bytes_up as i64,
                    bytes_down as i64,
                    error
                ],
            )
            .context("finish session record")?;
        Ok(())
    }

    pub fn list_sessions(&self, client_id: &str) -> Result<Vec<SessionRecord>> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        let mut statement = connection
            .prepare(
                "SELECT session_id, client_id, linux_user, started_at, ended_at,
                        bytes_up, bytes_down, error
                 FROM sessions WHERE client_id = ?1 ORDER BY started_at DESC LIMIT 100",
            )
            .context("prepare session list")?;
        let rows = statement
            .query_map([client_id], |row| {
                Ok(SessionRecord {
                    session_id: row.get(0)?,
                    client_id: row.get(1)?,
                    linux_user: row.get(2)?,
                    started_at: row.get(3)?,
                    ended_at: row.get(4)?,
                    bytes_up: row.get::<_, i64>(5)? as u64,
                    bytes_down: row.get::<_, i64>(6)? as u64,
                    error: row.get(7)?,
                })
            })
            .context("list sessions")?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("collect sessions")
    }

    pub fn audit(
        &self,
        action: &str,
        client_id: Option<&str>,
        account: Option<&str>,
        detail: Option<&str>,
    ) -> Result<()> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        connection
            .execute(
                "INSERT INTO audit_log (at, action, client_id, account, detail)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![now_unix(), action, client_id, account, detail],
            )
            .context("write audit log")?;
        Ok(())
    }

    pub fn list_audit(&self, limit: usize) -> Result<Vec<AuditEntry>> {
        let connection = self.connection.lock().expect("database mutex poisoned");
        let mut statement = connection
            .prepare(
                "SELECT id, at, action, client_id, account, detail
                 FROM audit_log ORDER BY id DESC LIMIT ?1",
            )
            .context("prepare audit list")?;
        let rows = statement
            .query_map([limit.min(10_000) as i64], |row| {
                Ok(AuditEntry {
                    id: row.get(0)?,
                    at: row.get(1)?,
                    action: row.get(2)?,
                    client_id: row.get(3)?,
                    account: row.get(4)?,
                    detail: row.get(5)?,
                })
            })
            .context("list audit log")?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("collect audit log")
    }
}

fn map_client(row: &rusqlite::Row<'_>) -> rusqlite::Result<ClientRecord> {
    Ok(ClientRecord {
        id: row.get(0)?,
        auth_public_key: row.get(1)?,
        auth_expires_at: row.get(2)?,
        created_at: row.get(3)?,
        last_seen_at: row.get(4)?,
        last_ping_at: row.get(5)?,
        online: row.get::<_, i64>(6)? != 0,
        source_addr: row.get(7)?,
        revoked: row.get::<_, i64>(8)? != 0,
        sshd_host_key_fingerprint: row.get(9)?,
    })
}

fn map_account(row: &rusqlite::Row<'_>) -> rusqlite::Result<AccountRecord> {
    Ok(AccountRecord {
        client_id: row.get(0)?,
        linux_user: row.get(1)?,
        password_hash: row.get(2)?,
        password_nonce: row.get(3)?,
        password_ciphertext: row.get(4)?,
        allow_root: row.get::<_, i64>(5)? != 0,
        created_at: row.get(6)?,
        rotated_at: row.get(7)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_account_session_and_audit_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("valley.db")).unwrap();
        store
            .create_client("ABCD", b"public-key", 100, Some("127.0.0.1"), None)
            .unwrap();
        assert!(store.id_exists("ABCD").unwrap());
        let client = store.get_client("ABCD").unwrap().unwrap();
        assert_eq!(client.id, "ABCD");
        assert_eq!(client.auth_public_key, b"public-key");

        store
            .upsert_account(&AccountRecord {
                client_id: "ABCD".to_string(),
                linux_user: "alice".to_string(),
                password_hash: "hash".to_string(),
                password_nonce: Some(vec![1, 2, 3]),
                password_ciphertext: Some(vec![4, 5, 6]),
                allow_root: false,
                created_at: 1,
                rotated_at: 1,
            })
            .unwrap();
        assert_eq!(store.list_accounts("ABCD").unwrap().len(), 1);

        store.create_session("session", "ABCD", "alice").unwrap();
        store.finish_session("session", 10, 20, None).unwrap();
        assert_eq!(store.list_sessions("ABCD").unwrap().len(), 1);

        store
            .audit("test", Some("ABCD"), Some("alice"), Some("ok"))
            .unwrap();
        assert_eq!(store.list_audit(10).unwrap().len(), 1);
    }
}

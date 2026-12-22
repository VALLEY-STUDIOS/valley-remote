use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::util::{ensure_dir, write_secure};
use crate::v3::crypto::verify_password;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ClientState {
    pub protocol: u32,
    pub id: String,
    pub auth_secret: String,
    pub auth_expires_at: i64,
    pub server_cert_fingerprint: String,
    pub server_host: String,
    pub server_port: u16,
    pub accounts: Vec<AccountState>,
    #[serde(default)]
    pub sshd_host_key_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountState {
    pub user: String,
    pub allow_root: bool,
}

impl ClientState {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed to read client state {}", path.display()))?;
        serde_json::from_str(&text)
            .with_context(|| format!("invalid client state {}", path.display()))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            ensure_dir(parent, 0o700)?;
        }
        let data = serde_json::to_vec_pretty(self).context("serialize client state")?;
        write_secure(path, &data, 0o600)
    }

    pub fn is_valid(&self, now: i64) -> bool {
        self.protocol == crate::v3::PROTOCOL_VERSION
            && crate::v3::ids::is_valid_id(&self.id)
            && !self.auth_secret.is_empty()
            && self.auth_expires_at > now
            && !self.server_cert_fingerprint.is_empty()
    }

    pub fn accounts_for_protocol(&self) -> Vec<crate::v3::wire::AccountRequest> {
        self.accounts
            .iter()
            .map(|account| crate::v3::wire::AccountRequest {
                user: account.user.clone(),
                allow_root: account.allow_root,
            })
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PamUsers {
    pub users: BTreeMap<String, PamUser>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PamUser {
    pub hash: String,
    pub allow_root: bool,
    pub updated_at: i64,
}

impl PamUsers {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed to read PAM state {}", path.display()))?;
        serde_json::from_str(&text).with_context(|| format!("invalid PAM state {}", path.display()))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            ensure_dir(parent, 0o700)?;
        }
        let data = serde_json::to_vec_pretty(self).context("serialize PAM state")?;
        write_secure(path, &data, 0o600)
    }

    pub fn upsert(&mut self, user: &str, hash: String, allow_root: bool) {
        self.users.insert(
            user.to_string(),
            PamUser {
                hash,
                allow_root,
                updated_at: now_unix(),
            },
        );
    }

    pub fn remove(&mut self, user: &str) -> bool {
        self.users.remove(user).is_some()
    }

    pub fn retain_users(&mut self, users: &[String]) {
        self.users
            .retain(|user, _| users.iter().any(|allowed| allowed == user));
    }

    pub fn authenticate(&self, user: &str, password: &str) -> bool {
        let Some(entry) = self.users.get(user) else {
            return false;
        };
        if user == "root" && !entry.allow_root {
            return false;
        }
        verify_password(&entry.hash, password)
    }
}

pub fn now_unix() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn client_state_uses_private_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/client.json");
        let state = ClientState {
            protocol: crate::v3::PROTOCOL_VERSION,
            id: "AB12".to_string(),
            auth_secret: "secret".to_string(),
            auth_expires_at: 10,
            server_cert_fingerprint: "fingerprint".to_string(),
            server_host: "server".to_string(),
            server_port: 8558,
            accounts: Vec::new(),
            sshd_host_key_fingerprint: None,
        };
        state.save(&path).unwrap();
        assert_eq!(
            fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn pam_denies_root_by_default() {
        let mut pam = PamUsers::default();
        pam.upsert(
            "root",
            crate::v3::crypto::hash_password("gateway-password").unwrap(),
            false,
        );
        assert!(!pam.authenticate("root", "gateway-password"));
        pam.users.get_mut("root").unwrap().allow_root = true;
        assert!(pam.authenticate("root", "gateway-password"));
        assert!(!pam.authenticate("root", "wrong"));
    }
}

use serde::{Deserialize, Serialize};

use crate::v3::store::AuditEntry;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecureBlob {
    pub nonce: String,
    pub ciphertext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountRequest {
    pub user: String,
    #[serde(default)]
    pub allow_root: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountProvision {
    pub user: String,
    pub allow_root: bool,
    pub password: String,
    pub rotated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientHandshake {
    Enroll {
        protocol: u32,
        opaque_request: String,
        client_nonce: String,
        accounts: Vec<AccountRequest>,
        #[serde(default)]
        sshd_host_key_fingerprint: Option<String>,
    },
    EnrollFinalize {
        opaque_finalize: String,
        secure_finish: SecureBlob,
    },
    EnrollConfirm {
        id: String,
    },
    Resume {
        protocol: u32,
        id: String,
        client_nonce: String,
    },
    ResumeProof {
        signature: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerHandshake {
    EnrollChallenge {
        opaque_response: String,
        server_nonce: String,
    },
    EnrollOk {
        secure_ok: SecureBlob,
    },
    ResumeChallenge {
        challenge: String,
        server_nonce: String,
    },
    ResumeOk(LoginOk),
    Error {
        code: String,
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LoginOk {
    pub protocol: u32,
    pub id: String,
    pub auth_expires_at: i64,
    pub accounts: Vec<AccountProvision>,
    pub server_version: String,
    pub heartbeat_interval_secs: u64,
    pub heartbeat_timeout_secs: u64,
    pub server_cert_fingerprint: String,
    pub resumed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollFinish {
    pub client_nonce: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollOk {
    pub login: LoginOk,
    pub auth_secret: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlClient {
    Hello {
        protocol: u32,
        id: String,
        accounts: Vec<String>,
    },
    Heartbeat {
        seq: u64,
        unix_ms: i64,
    },
    Bye {
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlServer {
    Hello {
        server_version: String,
        heartbeat_interval_secs: u64,
        heartbeat_timeout_secs: u64,
        auth_expires_at: i64,
    },
    HeartbeatAck {
        seq: u64,
    },
    AuthRenewed {
        auth_expires_at: i64,
    },
    Event {
        event: ControlEvent,
    },
    Error {
        code: String,
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlEvent {
    Disconnect {
        reason: String,
    },
    AuthorizationRevoked {
        reason: String,
    },
    AccountRevoked {
        user: String,
    },
    AccountProvisioned {
        user: String,
        allow_root: bool,
        password: String,
        rotated_at: i64,
    },
    TerminateSession {
        session_id: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StreamHeader {
    Control { id: String },
    Session(SessionHeader),
    Reject { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionHeader {
    pub session_id: String,
    pub client_id: String,
    pub account: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AdminRequest {
    UnlockVault { password: String },
    LockVault,
    ListClients,
    ClientDetails { id: String },
    Disconnect { id: String },
    RenewClient { id: String },
    RevokeClient { id: String },
    TerminateSession { session_id: String },
    RevokeAccount { id: String, user: String },
    RotateAccountPassword { id: String, user: String },
    RevealPassword { id: String, user: String },
    RotateSharedPassword { password: String },
    Audit { limit: usize },
    Stop,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AdminResponse {
    Clients { clients: Vec<ClientView> },
    Client { client: ClientDetails },
    Password { password: String },
    Audit { entries: Vec<AuditEntry> },
    Ok { message: String },
    Error { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientView {
    pub id: String,
    pub status: String,
    pub online: bool,
    pub revoked: bool,
    pub auth_expires_at: i64,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub last_ping_at: i64,
    pub connected_at: Option<i64>,
    pub source_addr: Option<String>,
    pub accounts: Vec<AccountView>,
    pub sessions: Vec<SessionView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientDetails {
    pub client: ClientView,
    pub audit: Vec<AuditEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountView {
    pub user: String,
    pub allow_root: bool,
    pub created_at: i64,
    pub rotated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionView {
    pub session_id: String,
    pub account: String,
    pub started_at: i64,
    pub bytes_up: u64,
    pub bytes_down: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_header_roundtrip() {
        let header = StreamHeader::Session(SessionHeader {
            session_id: "session".to_string(),
            client_id: "ABCD".to_string(),
            account: "alice".to_string(),
        });
        let encoded = serde_json::to_vec(&header).unwrap();
        let decoded: StreamHeader = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(header, decoded);
    }
}

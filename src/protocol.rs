use anyhow::{Context, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const PROTOCOL_VERSION: u32 = 2;
pub const MAX_CONTROL_FRAME: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShareRequest {
    pub user: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub client_ref: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShareInfo {
    pub share_id: String,
    pub user: String,
    pub name: String,
    pub gateway_bind: String,
    pub gateway_port: u16,
    pub status: String,
    pub ssh_command: String,
    #[serde(default)]
    pub client_ref: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMessage {
    Hello {
        protocol: u32,
        device_id: String,
        #[serde(default)]
        token: String,
        shares: Vec<ShareRequest>,
    },
    Heartbeat {
        seq: u64,
    },
    Bye {
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    Hello {
        protocol: u32,
        server_version: String,
        shares: Vec<ShareInfo>,
        #[serde(default)]
        heartbeat_interval_secs: Option<u64>,
        #[serde(default)]
        heartbeat_timeout_secs: Option<u64>,
    },
    HeartbeatAck {
        seq: u64,
    },
    Revoked {
        share_id: String,
        reason: String,
    },
    Error {
        code: String,
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StreamHeader {
    Control,
    Data { share_id: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlRequest {
    Status,
    Connections,
    Metrics,
    Revoke { id: String },
    Stop,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlResponse {
    Status {
        version: String,
        uptime_secs: u64,
        active_clients: usize,
        active_shares: usize,
    },
    Connections {
        shares: Vec<ShareInfo>,
    },
    Metrics {
        text: String,
    },
    Ok {
        message: String,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollRequest {
    pub protocol: u32,
    pub device_id: String,
    pub token: String,
    pub csr_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollResponse {
    pub ok: bool,
    pub message: String,
    #[serde(default)]
    pub cert_pem: Option<String>,
    #[serde(default)]
    pub cert_expires_at_secs: Option<u64>,
}

pub async fn read_json_line<R, T>(reader: &mut R) -> Result<T>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut buffer = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let read = reader.read(&mut byte).await.context("read frame")?;
        if read == 0 {
            anyhow::bail!("connection closed while reading frame");
        }
        if byte[0] == b'\n' {
            break;
        }
        if buffer.len() >= MAX_CONTROL_FRAME {
            anyhow::bail!("control frame too large");
        }
        buffer.push(byte[0]);
    }
    serde_json::from_slice(&buffer).context("invalid JSON frame")
}

pub async fn write_json_line<W, T>(writer: &mut W, value: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let mut data = serde_json::to_vec(value).context("serialize frame")?;
    if data.len() > MAX_CONTROL_FRAME {
        anyhow::bail!("control frame too large");
    }
    data.push(b'\n');
    writer.write_all(&data).await.context("write frame")?;
    writer.flush().await.context("flush frame")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn frame_roundtrip() {
        let (mut a, mut b) = duplex(4096);
        let message = ClientMessage::Hello {
            protocol: PROTOCOL_VERSION,
            device_id: "device-test".to_string(),
            token: "secret".to_string(),
            shares: vec![ShareRequest {
                user: "reizon".to_string(),
                name: "laptop".to_string(),
                client_ref: "share-0".to_string(),
            }],
        };
        write_json_line(&mut a, &message).await.unwrap();
        let decoded: ClientMessage = read_json_line(&mut b).await.unwrap();
        assert_eq!(message, decoded);
    }

    #[tokio::test]
    async fn rejects_oversized_frame() {
        let (mut a, mut b) = duplex(MAX_CONTROL_FRAME + 1024);
        tokio::spawn(async move {
            let data = vec![b'a'; MAX_CONTROL_FRAME + 1];
            let _ = a.write_all(&data).await;
            let _ = a.write_all(b"\n").await;
        });
        let result: Result<ClientMessage> = read_json_line(&mut b).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn enrollment_roundtrip() {
        let (mut a, mut b) = duplex(4096);
        let request = EnrollRequest {
            protocol: PROTOCOL_VERSION,
            device_id: "device-test".to_string(),
            token: "one-time".to_string(),
            csr_pem: "csr".to_string(),
        };
        write_json_line(&mut a, &request).await.unwrap();
        let decoded: EnrollRequest = read_json_line(&mut b).await.unwrap();
        assert_eq!(request, decoded);
    }
}

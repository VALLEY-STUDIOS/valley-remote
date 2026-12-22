use anyhow::{Context, Result};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_CONTROL_FRAME: usize = 1024 * 1024;
pub const MAX_SESSION_HEADER: usize = 16 * 1024;

pub async fn read_frame<R, T>(reader: &mut R, limit: usize) -> Result<T>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let len = reader.read_u32().await.context("read frame length")? as usize;
    if len == 0 || len > limit {
        anyhow::bail!("invalid frame length {len}");
    }
    let mut data = vec![0u8; len];
    reader
        .read_exact(&mut data)
        .await
        .context("read frame payload")?;
    serde_json::from_slice(&data).context("invalid JSON frame")
}

pub async fn write_frame<W, T>(writer: &mut W, value: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let data = serde_json::to_vec(value).context("serialize frame")?;
    if data.is_empty() || data.len() > MAX_CONTROL_FRAME {
        anyhow::bail!("frame too large");
    }
    writer
        .write_u32(data.len() as u32)
        .await
        .context("write frame length")?;
    writer
        .write_all(&data)
        .await
        .context("write frame payload")?;
    writer.flush().await.context("flush frame")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn roundtrip() {
        let (mut a, mut b) = duplex(4096);
        write_frame(&mut a, &serde_json::json!({"ok": true}))
            .await
            .unwrap();
        let value: serde_json::Value = read_frame(&mut b, MAX_CONTROL_FRAME).await.unwrap();
        assert_eq!(value["ok"], true);
    }
}

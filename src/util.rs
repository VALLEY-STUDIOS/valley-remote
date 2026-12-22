use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

pub fn ensure_dir(path: &Path, mode: u32) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(mode)
        .create(path)
        .with_context(|| format!("failed to create directory {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .with_context(|| format!("failed to set permissions on {}", path.display()))?;
    Ok(())
}

pub fn write_secure(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_dir(parent, 0o700)?;
        }
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(&tmp)
            .with_context(|| format!("failed to create {}", tmp.display()))?;
        file.write_all(data)
            .with_context(|| format!("failed to write {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to sync {}", tmp.display()))?;
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))
        .with_context(|| format!("failed to set permissions on {}", tmp.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("failed to replace {}", path.display()))?;
    Ok(())
}

pub fn read_trimmed(path: &Path) -> Result<String> {
    let value =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    Ok(value.trim().to_string())
}

pub fn resolve_path(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

pub fn parse_host_port(value: &str) -> Result<(String, u16)> {
    let value = value.trim();
    if value.is_empty() {
        anyhow::bail!("address is empty");
    }

    if let Some(rest) = value.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .with_context(|| format!("invalid IPv6 address: {value}"))?;
        let port = if let Some(port) = tail.strip_prefix(':') {
            port.parse::<u16>()
                .with_context(|| format!("invalid port in {value}"))?
        } else if tail.is_empty() {
            anyhow::bail!("missing port in {value}");
        } else {
            anyhow::bail!("invalid address: {value}");
        };
        return Ok((host.to_string(), port));
    }

    let (host, port) = value
        .rsplit_once(':')
        .with_context(|| format!("missing port in {value}"))?;
    let port = port
        .parse::<u16>()
        .with_context(|| format!("invalid port in {value}"))?;
    Ok((host.to_string(), port))
}

pub fn parse_bind(value: &str, default_port: u16) -> Result<(String, u16)> {
    let value = value.trim();
    if value.is_empty() {
        anyhow::bail!("bind address is empty");
    }
    if value.starts_with('[') {
        return parse_host_port(value);
    }
    if value.parse::<std::net::IpAddr>().is_ok() {
        return Ok((value.to_string(), default_port));
    }
    parse_host_port(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_host_port() {
        assert_eq!(
            parse_host_port("127.0.0.1:2222").unwrap(),
            ("127.0.0.1".to_string(), 2222)
        );
    }

    #[test]
    fn parses_ipv6_host_port() {
        assert_eq!(
            parse_host_port("[::1]:2222").unwrap(),
            ("::1".to_string(), 2222)
        );
    }

    #[test]
    fn rejects_missing_port() {
        assert!(parse_host_port("localhost").is_err());
    }
}

use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Default)]
pub struct Metrics {
    pub connection_attempts_total: AtomicU64,
    pub tls_handshake_failures_total: AtomicU64,
    pub auth_failures_total: AtomicU64,
    pub rate_limited_total: AtomicU64,
    pub shares_registered_total: AtomicU64,
    pub share_revocations_total: AtomicU64,
    pub heartbeat_timeouts_total: AtomicU64,
    pub enrollment_requests_total: AtomicU64,
    pub enrollment_success_total: AtomicU64,
    pub enrollment_failures_total: AtomicU64,
    pub gateway_sessions_total: AtomicU64,
    pub gateway_sessions_active: AtomicU64,
    pub gateway_bytes_up_total: AtomicU64,
    pub gateway_bytes_down_total: AtomicU64,
}

impl Metrics {
    pub fn render(&self, uptime_secs: u64, active_clients: usize, active_shares: usize) -> String {
        let load = |value: &AtomicU64| value.load(Ordering::Relaxed);
        format!(
            concat!(
                "# HELP valley_remote_build_info Valley Remote build information.\n",
                "# TYPE valley_remote_build_info gauge\n",
                "valley_remote_build_info{{version=\"{version}\"}} 1\n",
                "# HELP valley_remote_uptime_seconds Server uptime in seconds.\n",
                "# TYPE valley_remote_uptime_seconds gauge\n",
                "valley_remote_uptime_seconds {uptime_secs}\n",
                "# HELP valley_remote_active_clients Active authenticated clients.\n",
                "# TYPE valley_remote_active_clients gauge\n",
                "valley_remote_active_clients {active_clients}\n",
                "# HELP valley_remote_active_shares Active shares.\n",
                "# TYPE valley_remote_active_shares gauge\n",
                "valley_remote_active_shares {active_shares}\n",
                "# HELP valley_remote_connection_attempts_total Accepted TCP connection attempts.\n",
                "# TYPE valley_remote_connection_attempts_total counter\n",
                "valley_remote_connection_attempts_total {connection_attempts}\n",
                "# HELP valley_remote_tls_handshake_failures_total TLS handshake failures.\n",
                "# TYPE valley_remote_tls_handshake_failures_total counter\n",
                "valley_remote_tls_handshake_failures_total {tls_failures}\n",
                "# HELP valley_remote_auth_failures_total Device authentication failures.\n",
                "# TYPE valley_remote_auth_failures_total counter\n",
                "valley_remote_auth_failures_total {auth_failures}\n",
                "# HELP valley_remote_rate_limited_total Connections dropped by the per-IP rate limiter.\n",
                "# TYPE valley_remote_rate_limited_total counter\n",
                "valley_remote_rate_limited_total {rate_limited}\n",
                "# HELP valley_remote_shares_registered_total Shares registered.\n",
                "# TYPE valley_remote_shares_registered_total counter\n",
                "valley_remote_shares_registered_total {shares_registered}\n",
                "# HELP valley_remote_share_revocations_total Shares revoked.\n",
                "# TYPE valley_remote_share_revocations_total counter\n",
                "valley_remote_share_revocations_total {share_revocations}\n",
                "# HELP valley_remote_heartbeat_timeouts_total Heartbeat timeouts.\n",
                "# TYPE valley_remote_heartbeat_timeouts_total counter\n",
                "valley_remote_heartbeat_timeouts_total {heartbeat_timeouts}\n",
                "# HELP valley_remote_enrollment_requests_total Enrollment requests.\n",
                "# TYPE valley_remote_enrollment_requests_total counter\n",
                "valley_remote_enrollment_requests_total {enrollment_requests}\n",
                "# HELP valley_remote_enrollment_success_total Successful enrollments.\n",
                "# TYPE valley_remote_enrollment_success_total counter\n",
                "valley_remote_enrollment_success_total {enrollment_success}\n",
                "# HELP valley_remote_enrollment_failures_total Failed enrollments.\n",
                "# TYPE valley_remote_enrollment_failures_total counter\n",
                "valley_remote_enrollment_failures_total {enrollment_failures}\n",
                "# HELP valley_remote_gateway_sessions_total Gateway sessions started.\n",
                "# TYPE valley_remote_gateway_sessions_total counter\n",
                "valley_remote_gateway_sessions_total {gateway_sessions}\n",
                "# HELP valley_remote_gateway_sessions_active Gateway sessions currently active.\n",
                "# TYPE valley_remote_gateway_sessions_active gauge\n",
                "valley_remote_gateway_sessions_active {gateway_sessions_active}\n",
                "# HELP valley_remote_gateway_bytes_up_total Bytes sent from gateway clients to shared sshd.\n",
                "# TYPE valley_remote_gateway_bytes_up_total counter\n",
                "valley_remote_gateway_bytes_up_total {bytes_up}\n",
                "# HELP valley_remote_gateway_bytes_down_total Bytes sent from shared sshd to gateway clients.\n",
                "# TYPE valley_remote_gateway_bytes_down_total counter\n",
                "valley_remote_gateway_bytes_down_total {bytes_down}\n"
            ),
            version = crate::VERSION,
            uptime_secs = uptime_secs,
            active_clients = active_clients,
            active_shares = active_shares,
            connection_attempts = load(&self.connection_attempts_total),
            tls_failures = load(&self.tls_handshake_failures_total),
            auth_failures = load(&self.auth_failures_total),
            rate_limited = load(&self.rate_limited_total),
            shares_registered = load(&self.shares_registered_total),
            share_revocations = load(&self.share_revocations_total),
            heartbeat_timeouts = load(&self.heartbeat_timeouts_total),
            enrollment_requests = load(&self.enrollment_requests_total),
            enrollment_success = load(&self.enrollment_success_total),
            enrollment_failures = load(&self.enrollment_failures_total),
            gateway_sessions = load(&self.gateway_sessions_total),
            gateway_sessions_active = load(&self.gateway_sessions_active),
            bytes_up = load(&self.gateway_bytes_up_total),
            bytes_down = load(&self.gateway_bytes_down_total),
        )
    }
}

pub async fn handle_http(stream: &mut TcpStream, metrics: &str) -> Result<()> {
    let mut buffer = vec![0u8; 8192];
    let mut used = 0usize;
    loop {
        if used == buffer.len() {
            break;
        }
        let read = stream
            .read(&mut buffer[used..])
            .await
            .context("read HTTP request")?;
        if read == 0 {
            break;
        }
        used += read;
        if buffer[..used]
            .windows(4)
            .any(|window| window == b"\r\n\r\n")
            || buffer[..used].windows(2).any(|window| window == b"\n\n")
        {
            break;
        }
    }
    let request = String::from_utf8_lossy(&buffer[..used]);
    let mut parts = request
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace();
    let method = parts.next().unwrap_or_default();
    let path = parts.next().unwrap_or_default();
    let (status, content_type, body) = match (method, path) {
        ("GET", "/metrics") => ("200 OK", "text/plain; version=0.0.4", metrics),
        ("GET", "/healthz") => ("200 OK", "text/plain", "ok\n"),
        ("GET", _) => ("404 Not Found", "text/plain", "not found\n"),
        _ => (
            "405 Method Not Allowed",
            "text/plain",
            "method not allowed\n",
        ),
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(response.as_bytes())
        .await
        .context("write HTTP response")?;
    stream.shutdown().await.ok();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_prometheus_metrics() {
        let metrics = Metrics::default();
        metrics
            .connection_attempts_total
            .fetch_add(3, Ordering::Relaxed);
        let text = metrics.render(42, 2, 5);
        assert!(text.contains("valley_remote_uptime_seconds 42"));
        assert!(text.contains("valley_remote_active_shares 5"));
        assert!(text.contains("valley_remote_connection_attempts_total 3"));
    }
}

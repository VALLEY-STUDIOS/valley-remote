# Changelog

## [0.1.0] - 2026-12-21

### Added

- Rust workspace with `valley-server` and `valley-client` binaries.
- TLS 1.3 with local CA and pinned server certificate.
- Device authentication with 256-bit bearer tokens stored as SHA-256.
- yamux multiplexing over TLS.
- Port-per-share gateway with end-to-end SSH passthrough.
- Share revocation, device revocation, status, connections and stop over a
  Unix control socket.
- Heartbeat, timeout and exponential reconnect with a new share after reconnect.
- IPv4 and IPv6 support.
- Local Linux user validation and root refusal by default.
- Example configs, isolated sshd config and systemd units.
- Tests: unit, TCP smoke, real SSH (command/PTY/SFTP/host key), reconnect and
  network-namespace NAT.

### Security

- Server and network client do not require root.
- Gateway is loopback-only by default.
- Tokens and private keys are never logged.
- State directory 0700, key/token files 0600.
- `NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp` and capability
  bounding in the example systemd unit.

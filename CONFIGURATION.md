# Configuração

Exemplos:

- `config/server.example.toml`
- `config/client.example.toml`
- `config/sshd-valley.conf.example`

Referência completa: `PROMPT.md` (seções 8 e 9) e `docs/OPERATIONS.md`.

Campos importantes do Server:

- `server.bind`, `server.port`: listener público.
- `gateway.bind`: mantenha `127.0.0.1`.
- `gateway.port_start..port_end`: faixa de portas por share.
- `state.dir`: CA, certificado, chaves, devices e control socket.
- `security.heartbeat_*`: heartbeat e timeout.
- `security.allow_public_gateway`: só habilite conscientemente.
- `security.allow_root`: padrão `false`.

Campos importantes do Client:

- `server.host`, `server.port`, `server.server_name`, `server.ca_cert`.
- `auth.device_id`, `auth.token_file`.
- `share.user`, `share.local_sshd`.
- `reconnect.*` e `heartbeat_interval_secs`.

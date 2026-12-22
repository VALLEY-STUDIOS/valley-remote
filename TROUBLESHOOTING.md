# Troubleshooting

Guia detalhado: `docs/OPERATIONS.md`.

## `auth_failed`

- Confira `device_id` e token.
- `valley-server devices` lista os IDs.
- Crie um novo token com `valley-server enroll` se necessário.

## `failed to connect to local sshd`

- Confira `share.local_sshd`.
- Teste `nc -vz 127.0.0.1 2222`.
- Verifique `AllowUsers`, `AuthorizedKeysFile` e permissões.

## Host key mudou

- Verifique o fingerprint por um canal fora de banda.
- Em produção, não use `StrictHostKeyChecking=no`.

## Gateway não abre

- Confira `valley-server connections`.
- Veja se a faixa `gateway.port_start..port_end` tem portas livres.
- Confira o firewall local da VPS.

## Timeout de heartbeat

- Aumente `heartbeat_timeout_secs` no Server.
- Reduza `heartbeat_interval_secs` no Client.
- Verifique perda de pacotes/MTU.

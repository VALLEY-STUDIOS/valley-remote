# Valley Remote

Gateway SSH reverso open-source para máquinas Linux atrás de NAT. O Client abre
uma conexão de saída para uma VPS; a VPS expõe o SSH do Client em uma porta local
do gateway. O SSH viaja de ponta a ponta: o Server transporta bytes e nunca
descriptografa a sessão.

Status: **v0.2**. Inclui mTLS, enrollment de uso único, múltiplos shares,
heartbeat negociado, métricas Prometheus, rate limit por IP e autorização
explícita de root.

## Releases e downloads

Cada tag `vX.Y.Z` publica uma release em
<https://github.com/VALLEY-STUDIOS/valley-remote/releases>. A página mostra as
versões, os arquivos para download, checksums e o que mudou em cada uma.

Assets publicados:

- `valley-remote-vX.Y.Z-linux-x86_64.tar.gz` (glibc, x86_64);
- `valley-remote-vX.Y.Z-linux-x86_64-musl.tar.gz` (estático, x86_64);
- `valley-remote-vX.Y.Z-linux-aarch64.tar.gz` (glibc, ARM64);
- `valley-remote-vX.Y.Z-linux-aarch64-musl.tar.gz` (estático, ARM64);
- `SHA256SUMS` para verificar todos os pacotes.

Cada pacote inclui `valley-server`, `valley-client`, `README.md`, `LICENSE`,
`config/` e `systemd/`. A seção "What's Changed" é gerada automaticamente a
partir dos commits desde a release anterior.

Para publicar uma versão:

```bash
# Atualize version em Cargo.toml e faça commit
git tag -a v0.2.0 -m "Valley Remote v0.2.0"
git push origin v0.2.0
```

O workflow valida que a tag coincide com `version` no `Cargo.toml`, compila,
empacota, gera os checksums e cria a release. Tags com sufixo, como
`v0.3.0-rc.1`, são publicadas como pré-release. Uma tag existente também pode
ser reprocessada em **Actions → Release → Run workflow**.

## Server e Client no mesmo repositório

Sim. O projeto é um único crate Rust com dois binários:

```text
src/lib.rs                 biblioteca compartilhada
src/bin/valley-server.rs   binário do Server
src/bin/valley-client.rs   binário do Client
```

Os dois compartilham protocolo, TLS, configuração, PKI e utilitários. O Server
roda na VPS; o Client roda na máquina compartilhada. Não é necessário publicar
dois repositórios separados.

## O que funciona

- TLS 1.3 com CA local e certificado do Server.
- Enrollment de uso único: o Client gera a chave e o CSR; o Server assina o
  certificado com a CA.
- mTLS por fingerprint de certificado vinculado ao `device_id`.
- Token legado de 256 bits para migração; pode ser desabilitado no Server.
- Multiplexação com `tokio-yamux` e ALPN separando túnel e enrollment.
- Gateway com uma porta local por share.
- Vários shares por Client, cada um roteado ao seu próprio `sshd` local.
- SSH ponta a ponta: a host key vista pelo usuário final é a do `sshd` do Client.
- Comando remoto, PTY e SFTP.
- Revogação de share, revogação de dispositivo, status, connections e stop via
  Unix socket.
- Heartbeat negociado, reconexão com backoff e novo share após reconexão.
- Métricas Prometheus em `/metrics` e via `valley-server metrics`.
- Rate limit por IP antes do handshake TLS.
- IPv4, IPv6 e Client atrás de NAT.
- Root recusado por padrão, com autorização explícita no Client e no Server.

## Arquitetura

```text
┌──────────────────────── Client ────────────────────────┐
│ valley-client (sem root)                               │
│   TLS 1.3 + yamux  ──────────────┐                     │
│                                  │                     │
│ sshd isolado 127.0.0.1:2222 ◄────┘                     │
└──────────────────────────────────┬─────────────────────┘
                                   │ conexão de saída
                                   ▼
┌──────────────────────── Server (VPS) ──────────────────┐
│ valley-server (sem root)                               │
│   listener 0.0.0.0:8558                                │
│   gateway 127.0.0.1:22100  ──►  stream yamux           │
│   métricas 127.0.0.1:9090                              │
└──────────────────────────────────┬─────────────────────┘
                                   │
                                   ▼
                 ssh -p 22100 reizon@127.0.0.1
```

O gateway **não** usa o username SSH para rotear. Cada share tem uma porta
própria. Isso preserva a host key e a autenticação do `sshd` do Client.

## Build

Requisitos: Rust stable, `cc` e Linux x86_64.

```bash
cargo build
cargo build --release
cargo build --example echo_server
```

## Quickstart

### 1. Server na VPS

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin valley
sudo install -d -o valley -g valley -m 700 /etc/valley /var/lib/valley
sudo install -m 755 target/release/valley-server /usr/local/bin/valley-server
sudo cp config/server.example.toml /etc/valley/server.toml
sudo chown valley:valley /etc/valley/server.toml
```

Inicialize a CA, o certificado do Server, o config e o token inicial:

```bash
sudo -u valley valley-server --config /etc/valley/server.toml init
```

O CA público fica em `/var/lib/valley/ca.pem`. Guarde `ca-key.pem`,
`server-key.pem` e `devices.json` com o mesmo cuidado de uma chave SSH.

Para rodar em foreground:

```bash
sudo -u valley valley-server --config /etc/valley/server.toml run
```

Ou instale a unit systemd:

```bash
sudo cp systemd/valley-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now valley-server
```

### 2. `sshd` isolado no Client

O modo recomendado é um `sshd` separado, só em loopback, com host key e
`authorized_keys` próprios:

```bash
sudo install -d -m 700 /etc/valley/ssh
sudo ssh-keygen -q -t ed25519 -N '' -f /etc/valley/ssh/ssh_host_ed25519_key
sudo cp config/sshd-valley.conf.example /etc/valley/sshd_config
# edite AllowUsers para o usuário compartilhado
sudo cp systemd/valley-sshd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now valley-sshd
```

Adicione a chave pública do usuário final:

```bash
sudo install -m 600 -o root -g root client.pub /etc/valley/ssh/authorized_keys
```

### 3. Enrollment do Client

Copie o CA do Server por um canal confiável. Na VPS, crie um token de uso único:

```bash
sudo -u valley valley-server --config /etc/valley/server.toml enroll --device-id device-laptop
```

No Client:

```bash
valley-client enroll \
  --host 203.0.113.10 \
  --port 8558 \
  --ca-cert ./ca.pem \
  --device-id device-laptop \
  --token '<token-de-enrollment>' \
  --device-cert ./device.pem \
  --device-key ./device-key.pem
```

O token é consumido após o sucesso. O Client grava a chave privada com `0600` e
o certificado com `0644`.

### 4. Conectar com mTLS

```bash
valley-client \
  --host 203.0.113.10 \
  --port 8558 \
  --user reizon \
  --local-sshd 127.0.0.1:2222 \
  --ca-cert ./ca.pem \
  --device-id device-laptop \
  --device-cert ./device.pem \
  --device-key ./device-key.pem
```

O Client imprime algo como:

```text
[OK] Share valley-... for user reizon on 127.0.0.1:22100
     ssh -p 22100 reizon@127.0.0.1
```

### 5. Exigir mTLS no Server

Depois de enrollar os dispositivos, edite o Server:

```toml
[security]
allow_token_auth = false
```

Reinicie o serviço. Tokens de enrollment continuam válidos no ALPN de
enrollment; tokens legados deixam de autenticar o túnel.

### 6. Acessar

Na VPS:

```bash
ssh -p 22100 reizon@127.0.0.1
```

O gateway escuta apenas em loopback por padrão. Para acessar de outra máquina,
use túnel SSH, WireGuard/Tailscale, ou exponha conscientemente com
`security.allow_public_gateway = true` e firewall.

## Autorizar root

Root continua desabilitado por padrão. Para autorizar explicitamente:

1. No Server:

```toml
[security]
allow_root = true
```

2. No `sshd` isolado, restrinja a autenticação de root por chave:

```text
PermitRootLogin prohibit-password
PasswordAuthentication no
AllowUsers root
```

3. No Client:

```bash
valley-client \
  --host 203.0.113.10 \
  --user root \
  --allow-root \
  --local-sshd 127.0.0.1:2222 \
  --ca-cert ./ca.pem \
  --device-id device-laptop \
  --device-cert ./device.pem \
  --device-key ./device-key.pem
```

Ou, em config:

```toml
[share]
user = "root"
allow_root = true
```

O Valley apenas transporta a sessão. O `sshd` do Client continua sendo quem
autentica o usuário final e aplica as restrições de root.

## Múltiplos shares

Use `[[shares]]` em vez de `[share]`:

```toml
[[shares]]
user = "reizon"
local_sshd = "127.0.0.1:2222"
name = "laptop"
allow_root = false

[[shares]]
user = "build"
local_sshd = "127.0.0.1:2223"
name = "builder"
allow_root = false
```

Cada share recebe uma porta de gateway e um `share_id`. O Client mantém o mapa
`share_id -> sshd local` e não mistura rotas.

## Configuração do Server

```toml
[server]
bind = "0.0.0.0"
port = 8558

[gateway]
bind = "127.0.0.1"
port_start = 20000
port_end = 20100

[state]
dir = "/var/lib/valley"

[security]
heartbeat_interval_secs = 15
heartbeat_timeout_secs = 60
max_clients = 100
max_shares_per_client = 4
max_connections_per_share = 10
allow_public_gateway = false
allow_root = false
allow_token_auth = true
enrollment_token_ttl_secs = 86400
device_cert_validity_days = 365
max_connection_attempts_per_ip_per_minute = 60

[tls]
ca_cert = "ca.pem"
server_cert = "server.pem"
server_key = "server-key.pem"
server_name = "valley-server"

[metrics]
enabled = true
bind = "127.0.0.1"
port = 9090

[logging]
level = "info"
```

Observações:

- `allow_token_auth = true` é modo de migração. Use `false` em produção após o
  enrollment mTLS.
- `max_connection_attempts_per_ip_per_minute = 0` desabilita o rate limit.
- `metrics.bind` deve continuar em loopback, salvo se você proteger o endpoint.
- A faixa `gateway.port_start..port_end` deve ter portas livres.

## Configuração do Client

```toml
[server]
host = "203.0.113.10"
port = 8558
server_name = "valley-server"
ca_cert = "ca.pem"

[auth]
device_id = "device-laptop"
token_file = "token"
device_cert = "device.pem"
device_key = "device-key.pem"

[share]
user = "reizon"
local_sshd = "127.0.0.1:2222"
name = "laptop"
allow_root = false

[reconnect]
enabled = true
initial_backoff_ms = 500
max_backoff_ms = 30000

heartbeat_interval_secs = 15

[logging]
level = "info"
```

Se `device_cert` e `device_key` estiverem configurados, o Client usa mTLS. O
token pode ser omitido. Os dois campos precisam ser definidos juntos.

## CLI

```text
valley-server init [--device-id ID] [--force]
valley-server run
valley-server status
valley-server connections
valley-server metrics
valley-server revoke <share-id>
valley-server stop
valley-server enroll [--device-id ID]
valley-server devices
valley-server revoke-device <device-id>
valley-server version

valley-client --host HOST --user USER [--port 8558]
              [--local-sshd 127.0.0.1:22]
              [--ca-cert ca.pem] [--server-name valley-server]
              [--device-id ID] [--token TOKEN | --token-file FILE]
              [--device-cert device.pem --device-key device-key.pem]
              [--status-file status.json] [--no-reconnect] [--once]
              [--allow-root] [--verbose | --quiet]

valley-client enroll --host HOST [--port 8558] [--ca-cert ca.pem]
                     --device-id ID [--token TOKEN | --token-file FILE]
                     [--device-cert device.pem] [--device-key device-key.pem]
```

Comandos administrativos usam `<state>/control.sock` com permissão `0600`.

## Protocolo v2

- TCP + TLS 1.3 com `rustls` e provider `ring`.
- ALPN `valley-remote/2` para o túnel.
- ALPN `valley-enroll/2` para enrollment na mesma porta TCP.
- `tokio-yamux` multiplexa streams de controle e dados.
- JSON por linha no controle, máximo de 64 KiB.
- Depois do header de dados, o stream é binário puro.

Mensagens principais:

```text
ClientMessage::Hello { protocol, device_id, token, shares[] }
ClientMessage::Heartbeat { seq }
ClientMessage::Bye { reason }

ServerMessage::Hello { protocol, server_version, shares[], heartbeat_interval_secs, heartbeat_timeout_secs }
ServerMessage::HeartbeatAck { seq }
ServerMessage::Revoked { share_id, reason }
ServerMessage::Error { code, message }
```

Enrollment:

```text
EnrollRequest { protocol, device_id, token, csr_pem }
EnrollResponse { ok, message, cert_pem, cert_expires_at_secs }
```

Códigos de erro: `bad_hello`, `protocol_mismatch`, `auth_failed`,
`expected_hello`, `too_many_shares`, `share_failed`, `unexpected_hello` e
`unexpected_stream`.

## Métricas

Com `metrics.enabled = true`:

```bash
curl http://127.0.0.1:9090/metrics
curl http://127.0.0.1:9090/healthz
sudo -u valley valley-server --config /etc/valley/server.toml metrics
```

Métricas incluem:

- clients e shares ativos;
- sessões de gateway e bytes em cada direção;
- falhas de TLS/autenticação;
- conexões recusadas por rate limit;
- heartbeats perdidos;
- enrollment e revogações;
- uptime e versão.

O endpoint HTTP não tem autenticação própria. Mantenha-o em loopback ou proteja
com firewall/reverse proxy autenticado.

## Segurança

Modelo de confiança:

- O Server pode ver metadados, não o payload SSH.
- O `sshd` do Client é a única entidade que autentica o usuário final.
- A host key apresentada ao usuário final é a do `sshd` do Client.
- O dono do Client autoriza usuários finais via `authorized_keys`.
- O operador da VPS não aprova chaves SSH de usuários finais.

Mitigações implementadas:

- TLS 1.3 e CA pinada.
- Enrollment de uso único com CSR e fingerprint SHA-256.
- mTLS com certificado assinado pela CA.
- Token legado armazenado como SHA-256, comparado em tempo constante.
- Arquivos de chave com `0600`; estado com `0700`.
- Gateway loopback por padrão.
- Root recusado por padrão no Client e no Server.
- Validação do usuário Linux local.
- Rate limit por IP antes do TLS.
- Limites de clients, shares e conexões.
- Revogação de share e dispositivo.
- Server sem root; units systemd com `NoNewPrivileges`,
  `ProtectSystem=strict`, `PrivateTmp`, `CapabilityBoundingSet=` e
  `RestrictAddressFamilies`.

Nunca logue payload SSH, tokens, CSRs ou chaves privadas.

## Operações

Portas:

| Onde | Porta | Direção | Obrigatória |
|---|---|---|---|
| VPS | `8558/tcp` | entrada | sim |
| VPS | `9090/tcp` | loopback | opcional (métricas) |
| VPS | `gateway.port_start..port_end` | loopback | sim, local |
| Client | `sshd` local | loopback | sim, local |
| Client | saída para `8558/tcp` | saída | sim |

Firewall mínimo na VPS:

```bash
sudo ufw allow 8558/tcp
sudo ufw allow 22/tcp
sudo ufw enable
```

Backup do Server:

- `/var/lib/valley/ca.pem`
- `/var/lib/valley/ca-key.pem`
- `/var/lib/valley/server.pem`
- `/var/lib/valley/server-key.pem`
- `/var/lib/valley/devices.json`
- `/etc/valley/server.toml`

Rotação:

- Novo dispositivo: `valley-server enroll` + `valley-client enroll`.
- Revogar dispositivo: `valley-server revoke-device <id>`.
- Revogar share: `valley-server revoke <share-id>`.
- Nova CA: `valley-server init --force` invalida todos os Clients.

Upgrade coordenado: a v0.2 usa protocolo `2` e rejeita versões incompatíveis.

## Migração para mTLS

1. Atualize Server e Client para a v0.2.
2. Rode `valley-server enroll --device-id <id>`.
3. No Client, rode `valley-client enroll` e gere `device.pem`/`device-key.pem`.
4. Configure `auth.device_cert` e `auth.device_key`.
5. Confirme mTLS em `valley-server devices`.
6. Configure `security.allow_token_auth = false` e reinicie o Server.

## Testes

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
cargo build && cargo build --example echo_server
bash scripts/smoke-test.sh
bash scripts/v2-test.sh
bash scripts/e2e-ssh-test.sh
bash scripts/e2e-root-test.sh
bash scripts/reconnect-test.sh
sudo bash scripts/netns-nat-test.sh
```

Cobertura:

- unitários: config, framing, IDs, tokens, PKI/CSR, TLS, métricas, rate limit e
  store de dispositivos;
- smoke: túnel TCP, auth, status, token errado, revogação e stop;
- v2: enrollment de uso único, mTLS com token desabilitado, múltiplos shares,
  métricas HTTP/controle e rate limit;
- SSH E2E: comando, PTY, SFTP e host key do Client;
- root E2E: SSH real como root com autorização explícita;
- reconexão: queda do Server, restart e novo share;
- NAT: network namespaces + nftables MASQUERADE.

## Troubleshooting

`auth_failed`:

- Confira `device_id`, certificado, chave e validade.
- Se usar token legado, confira o token e `allow_token_auth`.
- Veja `valley-server devices`.

`enrollment failed`:

- O token é de uso único e expira; gere outro.
- Confira o `device_id` e o CA usado pelo Client.

`failed to connect to local sshd`:

- Confira `share.local_sshd`.
- Teste `nc -vz 127.0.0.1 2222` no Client.
- Verifique `AllowUsers`, `AuthorizedKeysFile` e permissões.

`Host key verification failed`:

- Verifique o fingerprint por um canal fora de banda.
- Em produção, não use `StrictHostKeyChecking=no`.

`heartbeat timeout`:

- Verifique perda de pacotes/MTU.
- Ajuste `heartbeat_interval_secs` e `heartbeat_timeout_secs` no Server.

`gateway port still accepts after revoke`:

- Confira `valley-server connections`.
- Veja os logs do Server; o listener deve fechar imediatamente.

## Limitações da v0.2

- O token legado continua habilitado por padrão; desative após o enrollment.
- Não há rotação automática de certificado; faça novo enrollment antes do
  vencimento.
- Rate limit é por IP; Clients atrás do mesmo NAT compartilham a cota.
- O listener de métricas não tem autenticação própria.
- O Client não instala/configura o `sshd` automaticamente.
- ARM64 Linux é compilado nas releases, mas a cobertura E2E atual é x86_64.
- Sem ARMv7/i686, Windows, macOS ou Android.
- Sem QUIC, TUI ou CA SSH de curta duração.

## Roadmap

- Rotação automática de certificado antes do vencimento.
- Limites de banda por share.
- Empacotamento `.deb`/`.rpm`.
- Fuzzing de frames e testes de abuso.
- ARM64, QUIC opcional com fallback TCP e CA SSH opcional.

## Licença

MIT. Veja `LICENSE`.

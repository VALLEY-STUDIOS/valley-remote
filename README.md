# Valley Remote

Gateway SSH reverso open-source para máquinas Linux atrás de NAT. O Client abre
uma conexão de saída para uma VPS; a VPS expõe o SSH do Client em uma porta local
do gateway. O SSH vai de ponta a ponta: o Server transporta bytes e nunca
descriptografa a sessão.

Status: **v0.1 (MVP funcional e testado)**. A especificação madura está em
`PROMPT.md`. As decisões de arquitetura, segurança e protocolo estão em `docs/`.

## O que funciona hoje

- TLS 1.3 com CA local e certificado do Server.
- Autenticação de dispositivo com token de 256 bits armazenado como hash.
- Multiplexação com `tokio-yamux`.
- Gateway com uma porta local por share.
- SSH ponta a ponta: a host key vista pelo usuário final é a do `sshd` do Client.
- Comando remoto, PTY e SFTP.
- Revogação de share, revogação de dispositivo, status e stop via Unix socket.
- Heartbeat, reconexão com backoff e novo share após reconexão.
- IPv4, IPv6 e Client atrás de NAT.
- Recusa de root por padrão e validação do usuário Linux local.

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
└──────────────────────────────────┬─────────────────────┘
                                   │
                                   ▼
                 ssh -p 22100 reizon@127.0.0.1
```

O gateway **não** usa o username SSH para rotear. Cada share tem uma porta
própria. Isso preserva a host key e a autenticação do `sshd` do Client.

## Quickstart

### 1. Build

```bash
git clone <este-repo> valley-remote
cd valley-remote
cargo build --release
```

### 2. Server na VPS

Crie um usuário de serviço e os diretórios:

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin valley
sudo install -d -o valley -g valley -m 700 /etc/valley /var/lib/valley
sudo install -m 755 target/release/valley-server /usr/local/bin/valley-server
sudo cp config/server.example.toml /etc/valley/server.toml
sudo chown valley:valley /etc/valley/server.toml
```

Inicialize a CA, o certificado, o config e o primeiro token:

```bash
sudo -u valley valley-server --config /etc/valley/server.toml init
```

Guarde o token exibido. Ele não é mostrado novamente. O CA fica em
`/var/lib/valley/ca.pem`.

Rode em foreground para testar:

```bash
sudo -u valley valley-server --config /etc/valley/server.toml run
```

Ou instale a unit systemd:

```bash
sudo cp systemd/valley-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now valley-server
```

### 3. `sshd` isolado no Client

O modo recomendado é um `sshd` separado, só em loopback, com host key e
`authorized_keys` próprios. Veja `config/sshd-valley.conf.example` e
`systemd/valley-sshd.service`.

```bash
sudo install -d -m 700 /etc/valley/ssh
sudo ssh-keygen -q -t ed25519 -N '' -f /etc/valley/ssh/ssh_host_ed25519_key
sudo cp config/sshd-valley.conf.example /etc/valley/sshd_config
# edite AllowUsers para o seu usuário
sudo cp systemd/valley-sshd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now valley-sshd
```

Adicione a chave pública do usuário final:

```bash
sudo install -m 600 -o root -g root client.pub /etc/valley/ssh/authorized_keys
```

### 4. Client

Copie o CA do Server por um canal confiável e rode:

```bash
printf '%s\n' '<token-do-init>' > token
chmod 600 token

valley-client \
  --host 203.0.113.10 \
  --port 8558 \
  --user reizon \
  --local-sshd 127.0.0.1:2222 \
  --ca-cert ./ca.pem \
  --device-id device-default \
  --token-file ./token
```

O Client imprime algo como:

```text
[OK] Share valley-... for user reizon on 127.0.0.1:22100
     ssh -p 22100 reizon@127.0.0.1
```

### 5. Acesso

Na VPS:

```bash
ssh -p 22100 reizon@127.0.0.1
```

Para comandos administrativos quando o Server roda como `valley`:

```bash
sudo -u valley valley-server --config /etc/valley/server.toml status
sudo -u valley valley-server --config /etc/valley/server.toml connections
sudo -u valley valley-server --config /etc/valley/server.toml revoke <share-id>
```

O gateway escuta apenas em loopback por padrão. Para acessar de outra máquina,
use um túnel SSH para a VPS, WireGuard/Tailscale, ou exponha o gateway
conscientemente com `security.allow_public_gateway = true` e firewall.

## CLI

```text
valley-server init [--device-id ID] [--force]
valley-server run
valley-server status
valley-server connections
valley-server revoke <share-id>
valley-server stop
valley-server enroll [--device-id ID]
valley-server devices
valley-server revoke-device <device-id>

valley-client --host HOST --user USER [--port 8558]
              [--local-sshd 127.0.0.1:22]
              [--ca-cert ca.pem] [--server-name valley-server]
              [--device-id ID] [--token TOKEN | --token-file FILE]
              [--status-file status.json] [--no-reconnect] [--once]
```

## Testes

```bash
cargo test
cargo build && cargo build --example echo_server
bash scripts/smoke-test.sh
bash scripts/e2e-ssh-test.sh          # requer sudo para iniciar o sshd de teste
bash scripts/reconnect-test.sh
sudo bash scripts/netns-nat-test.sh   # requer root; usa netns + nftables
```

Resultados esperados nesta máquina:

- `cargo test`: 15 testes unitários.
- `smoke-test.sh`: túnel TCP, auth, status, token errado, revogação e stop.
- `e2e-ssh-test.sh`: SSH real, PTY, SFTP e host key do Client.
- `reconnect-test.sh`: queda e retorno do Server com novo share.
- `netns-nat-test.sh`: Client atrás de NAT com MASQUERADE.

## Segurança

Leia `docs/SECURITY.md`. Resumo:

- O Server pode ver metadados, não o payload SSH.
- O dono do Client autoriza o usuário final via `authorized_keys`; o operador da
  VPS não aprova chaves de usuários finais.
- Rode o Server sem root e o Client de rede sem root.
- Use o `sshd` isolado, com `PermitRootLogin no`, `PasswordAuthentication no` e
  `AllowUsers`.
- Não compartilhe root. O padrão é recusar.

## Limitações da v0.1

- Token de dispositivo é bearer de longa duração; ainda não há mTLS/expiração.
- Sem rate limit por IP, métricas Prometheus ou TUI.
- Sem ARM64/ARMv7/i686, Windows, macOS ou Android.
- O Client não instala/configura o `sshd` automaticamente.
- O gateway é localhost-only por padrão.

O roadmap está em `PROMPT.md` e `docs/OPERATIONS.md`.

## Licença

MIT. Veja `LICENSE`.

# Valley Remote — especificação madura (v0.1)

## 1. Resumo

Valley Remote é um gateway SSH reverso open-source para máquinas Linux que não
possuem IP público. O Client abre uma conexão de saída para uma VPS, registra um
compartilhamento e a VPS expõe o SSH do Client em uma porta local do gateway.

O SSH é transportado de ponta a ponta. O Server não termina, não descriptografa e
não reimplementa SSH. O gateway é um proxy de bytes com roteamento por porta.

Este documento substitui a especificação original. Ele registra as decisões que
eliminam as contradições do prompt anterior e define o escopo real da v0.1.

## 2. Objetivo

Permitir que uma máquina Linux atrás de NAT disponibilize seu `sshd` para um
usuário autorizado sem:

- IP público no Client;
- port forwarding no roteador;
- abrir portas de entrada no Client;
- instalar um runtime externo;
- substituir o OpenSSH por uma implementação fictícia.

O fluxo é sempre:

```text
Client  ────── TLS 1.3 + yamux ──────►  Server (VPS)
   │                                      │
   └── sshd local 127.0.0.1:2222          └── gateway 127.0.0.1:<porta>
                                              │
                                              └── ssh -p <porta> user@127.0.0.1
```

## 3. Não objetivos da v0.1

- Forkar ou modificar o OpenSSH.
- Implementar criptografia ou multiplexação próprias.
- Roteamento por username em uma porta SSH compartilhada.
- Interface web.
- mTLS com CA de dispositivos (roadmap).
- Windows, macOS, Android ou iOS.
- Builds ARMv7/i686.
- Gateway público por padrão.
- Compartilhamento de root por padrão.

## 4. Modelo de confiança

### 4.1 Partes

- **Dono do Client**: controla a máquina compartilhada e o `sshd` local.
- **Operador do Server**: controla a VPS e o listener público.
- **Usuário final**: acessa o SSH do Client pelo gateway.

### 4.2 Premissas

- A VPS pode ser de terceiros e não deve ver o conteúdo da sessão SSH.
- O canal Client → Server é autenticado e criptografado com TLS 1.3.
- O `sshd` do Client é a única entidade que autentica o usuário final.
- A host key apresentada ao usuário final é a host key do `sshd` do Client.
- O Server pode ver metadados: IPs, horários, IDs, usuário compartilhado e
  volume aproximado. Ele não pode ver payload SSH.
- O dono do Client é quem autoriza o acesso do usuário final, adicionando a
  chave pública em um `authorized_keys` dedicado. O operador da VPS não aprova
  chaves de usuários finais.

### 4.3 Fora do modelo de ameaça

- Client comprometido: o atacante já controla a máquina compartilhada.
- `sshd` local mal configurado, com `PermitRootLogin yes` ou senhas fracas.
- Usuário compartilhado com `sudo`: o Valley não impede escalada local.
- VPS comprometida: ela pode negar serviço e ver metadados, mas não o payload
  SSH. A disponibilidade não é garantida.

## 5. Decisões de arquitetura

### 5.1 Transporte

- TLS 1.3 com `rustls` e provider `ring`.
- Certificado do Server assinado por uma CA local gerada no `init`.
- O Client confia na CA copiada por canal seguro.
- O nome TLS é `valley-server` (SAN), independente do IP da VPS.
- Multiplexação com `tokio-yamux` sobre o stream TLS.
- Nada de criptografia, framing criptográfico ou multiplexer caseiro.

### 5.2 Roteamento do gateway

O gateway **não** usa o username SSH para rotear. Em SSH, o username só é
conhecido depois do key exchange, e o KEX já apresenta a host key do servidor.
Um gateway que lesse o username teria que terminar o SSH e apresentar a própria
host key, quebrando a verificação ponta a ponta.

Decisão:

- Cada share recebe uma porta local exclusiva, por exemplo `127.0.0.1:22100`.
- O gateway abre um novo stream yamux por conexão TCP recebida.
- O Client conecta esse stream ao `sshd` local.
- O usuário final roda `ssh -p 22100 reizon@127.0.0.1`.
- A host key exibida é a do `sshd` do Client.

Alternativas descartadas:

- `ssh valley-a83f21@127.0.0.1 -p 8888` com roteamento por username: incompatível
  com SSH ponta a ponta e com `ssh` puro.
- Gateway terminando SSH: perde a verificação da host key do Client e aumenta
  muito a superfície de ataque.
- `ProxyCommand` com header de roteamento: viável, mas exige instalar um wrapper
  no usuário final. Fica como opção futura, não como padrão.

### 5.3 OpenSSH

- A v0.1 usa o `sshd` do sistema ou uma instância isolada não modificada.
- O Client não inicia nem gerencia o `sshd` por padrão; ele conecta em
  `127.0.0.1:22` ou em um `sshd` dedicado em `127.0.0.1:2222`.
- Um `sshd` dedicado, com config própria, `AuthorizedKeysFile` própria,
  `AllowUsers` e host key própria, é o modo recomendado.
- Não há fork do OpenSSH. Empacotar um `sshd` não modificado é permitido no
  futuro; modificar o código não é objetivo.

### 5.4 Privilégios

- O Server roda como usuário dedicado. A porta 8558 é > 1024; não precisa de
  root.
- O Client de rede roda sem privilégios.
- O `sshd` isolado roda como root em uma unit systemd separada e faz o drop de
  privilégios para o usuário compartilhado.
- O processo de rede nunca deve ser root.

### 5.5 Identificadores

- Share ID: 128 bits aleatórios, prefixo `valley-`, codificação base64url.
- Device ID: 128 bits aleatórios, prefixo `device-`.
- IDs não são segredos. A autenticação SSH continua sendo feita pelo `sshd`.
- Rate limit e respostas constantes devem ser adicionados na v0.2 para evitar
  enumeração e probing.

### 5.6 Autenticação de dispositivos

v0.1:

- `valley-server init` cria a CA, o certificado do Server, o config e o primeiro
  device token.
- `valley-server enroll` cria novos tokens.
- O token tem 256 bits, é exibido uma vez e armazenado apenas como SHA-256.
- O Client envia `device_id` + token dentro do TLS.
- `valley-server revoke-device <id>` remove o dispositivo.

v0.2 (roadmap):

- Enrollment de uso único.
- mTLS com certificado de dispositivo.
- Rotação automática e expiração.

### 5.7 Heartbeat e reconexão

- Client envia heartbeat a cada 15 s (configurável).
- Server considera a conexão morta após 60 s sem mensagem (configurável).
- Timeout deve ser maior que o intervalo; o config valida isso.
- Client reconecta com backoff exponencial e jitter.
- Após reconectar, o share antigo é descartado e um novo share/porta é criado.
- Sessões SSH antigas nunca são reutilizadas.

### 5.8 Revogação

- `valley-server revoke <share>` fecha o listener do gateway, cancela as
  conexões ativas e envia `Revoked` ao Client.
- O Client não reconecta após revogação explícita.
- `valley-server revoke-device <id>` remove o token; novas conexões falham.

## 6. Protocolo

O protocolo Valley é uma camada de controle sobre TLS 1.3 + yamux. O payload SSH
não é interpretado.

### 6.1 Streams

- O Client abre um stream de controle e envia `StreamHeader::Control`.
- O Server abre um stream por conexão do gateway e envia
  `StreamHeader::Data { share_id }`.
- Depois do header JSON (uma linha, máximo 64 KiB), o stream vira um pipe de
  bytes.

### 6.2 Mensagens de controle

```text
ClientMessage::Hello { protocol, device_id, token, shares }
ClientMessage::Heartbeat { seq }
ClientMessage::Bye { reason }

ServerMessage::Hello { protocol, server_version, shares }
ServerMessage::HeartbeatAck { seq }
ServerMessage::Revoked { share_id, reason }
ServerMessage::Error { code, message }
```

### 6.3 Regras

- Versão de protocolo incompatível encerra a conexão.
- Token inválido retorna `auth_failed`.
- O primeiro stream deve ser de controle.
- O Server não aceita streams de dados iniciados pelo Client.
- Limites: máximo de shares por Client, máximo de conexões por share, máximo de
  Clientes.
- Heartbeat é autenticado pelo TLS; não há MAC caseiro.

## 7. CLI

### 7.1 Server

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
valley-server version
```

`status`, `connections`, `revoke` e `stop` usam um Unix socket de controle em
`<state>/control.sock`, com permissão 0600. Isso funciona em systemd/headless,
sem TTY.

### 7.2 Client

```text
valley-client [--host HOST[:PORT]] [--port PORT] --user USER
              [--local-sshd 127.0.0.1:22]
              [--ca-cert ca.pem] [--server-name valley-server]
              [--device-id ID] [--token TOKEN | --token-file FILE]
              [--status-file status.json] [--no-reconnect] [--once]
              [--allow-root] [--verbose | --quiet]
```

Sem `--host` e sem `--config`, abre um assistente interativo.

## 8. Configuração

### 8.1 Server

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

[tls]
ca_cert = "ca.pem"
server_cert = "server.pem"
server_key = "server-key.pem"
server_name = "valley-server"

[logging]
level = "info"
```

### 8.2 Client

```toml
[server]
host = "203.0.113.10"
port = 8558
server_name = "valley-server"
ca_cert = "ca.pem"

[auth]
device_id = "device-default"
token_file = "token"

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

## 9. Segurança

Obrigatório:

- TLS 1.3 com CA pinada; nunca aceitar certificado desconhecido em silêncio.
- Token de dispositivo com 256 bits, armazenado como hash, nunca logado.
- Arquivos de chave com 0600; diretório de estado com 0700.
- Gateway em loopback por padrão.
- Root recusado por padrão no Client e no Server.
- Validar o usuário Linux local (nome/UID, existência, UID 0, shell).
- Não logar payload SSH, tokens ou chaves privadas.
- Não permitir que um share acesse outro share.
- `NoNewPrivileges`, `ProtectSystem`, `PrivateTmp`, `CapabilityBoundingSet=` e
  cgroup por share no Server.
- Um `sshd` isolado por instância, com `AllowUsers`, `AuthorizedKeysFile` e host
  key próprios.

Limitações conhecidas da v0.1:

- Token de dispositivo é bearer de longa duração; não expira automaticamente.
- Sem mTLS de dispositivo.
- Sem rate limit por IP no listener público.
- Sem métricas Prometheus.
- Sem integração automática com `sshd`.
- Sem suporte a Android/Windows/macOS.

## 10. Distribuição

- v0.1: Linux x86_64, binários dinâmicos.
- Pacote recomendado: tarball com `valley-server`, `valley-client`, configs,
  units systemd, `sshd_config` de exemplo e licenças.
- Checksums SHA-256 e assinatura (minisign/sigstore) no release.
- SBOM e `cargo deny` no CI.
- Não prometer binário único com OpenSSH embutido enquanto isso não for
  implementado e testado.

## 11. Testes

Automatizados:

- Unitários: config, framing, IDs, tokens, PKI, TLS, parsing de `/etc/passwd`.
- Smoke: túnel TCP, autenticação, status, connections, token errado, revogação,
  stop.
- SSH E2E: `sshd` real, comando, PTY, SFTP e comparação da host key.
- NAT: network namespaces + nftables MASQUERADE, provando que o Client só inicia
  conexão de saída.
- Reconexão: queda do Server, restart e novo share.

Manuais/nightly:

- VPS real e rede doméstica.
- IPv6 nativo.
- Perda de pacotes, latência e MTU 1280.
- UDP bloqueado (se/quando houver transporte QUIC).
- Testes de abuso: fuzzing de frames, slowloris, exaustão de conexões.

## 12. Critérios de aceitação da v0.1

1. `valley-server init` gera CA, certificado, config e token.
2. `valley-server run` escuta em `0.0.0.0:8558` com TLS.
3. `valley-client --host <vps> --user reizon` conecta, autentica e registra um
   share.
4. O Client imprime `ssh -p <porta> reizon@127.0.0.1`.
5. O usuário final autentica com a própria chave no `sshd` do Client.
6. A host key vista pelo usuário final é a do `sshd` do Client.
7. PTY, comando e SFTP funcionam.
8. `valley-server revoke <id>` fecha o gateway e as sessões.
9. Client reconecta após queda do Server e recebe novo share.
10. O Client funciona atrás de NAT, sem porta de entrada.
11. IPv4 e IPv6 funcionam quando configurados.
12. Root é recusado por padrão.

## 13. Roadmap

v0.2:

- mTLS de dispositivo e enrollment de uso único.
- Rate limit por IP/dispositivo, limites de banda e métricas.
- Config de heartbeat negociada no Hello.
- Suporte a múltiplos shares por Client.
- Empacotamento `.deb`/`.rpm` e units endurecidas.
- Testes de fuzzing e abuso.

v0.3:

- ARM64.
- QUIC como transporte alternativo (com fallback TCP).
- CA SSH opcional para emissão de certificados de curta duração.
- Interface TUI para aprovação/gestão.
- Assinatura de releases e builds reproduzíveis.

## 14. Anti-objetivos explícitos

- Não implementar `ssh valley-<id>@127.0.0.1 -p 8888` com roteamento por
  username.
- Não terminar SSH no gateway.
- Não gerar chave SSH no Client para o Server autorizar.
- Não rodar o Server como root.
- Não usar IDs de 24 bits.
- Não usar criptografia ou multiplexer caseiro.
- Não declarar “standalone” sem documentar dependências de runtime.
- Não declarar suporte a arquiteturas/plataformas sem teste real.

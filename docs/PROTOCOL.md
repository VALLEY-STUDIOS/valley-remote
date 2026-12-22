# Protocolo Valley v1

## Transporte

- TCP.
- TLS 1.3 com `rustls`.
- Certificado do Server assinado por uma CA local.
- Nome TLS: `valley-server` (SAN), configurável.
- Multiplexação: `tokio-yamux`.

O payload SSH nunca é interpretado. O Valley só define mensagens de controle e
um header de stream.

## Framing

Mensagens de controle e headers são JSON em uma linha, terminados por `\n`,
com máximo de 64 KiB. Depois do header de dados, o stream é binário puro.

## Streams

### Controle

O Client abre o primeiro stream e envia:

```json
{"type":"control"}
```

### Dados

O Server abre um stream por conexão do gateway e envia:

```json
{"type":"data","share_id":"valley-..."}
```

O Client responde conectando ao `sshd` local e copiando bytes.

## Mensagens do Client

```json
{"type":"hello","protocol":1,"device_id":"device-default","token":"...","shares":[{"user":"reizon","name":"laptop"}]}
{"type":"heartbeat","seq":1}
{"type":"bye","reason":"shutdown"}
```

## Mensagens do Server

```json
{"type":"hello","protocol":1,"server_version":"0.1.0","shares":[{"share_id":"valley-...","user":"reizon","name":"laptop","gateway_bind":"127.0.0.1","gateway_port":22100,"status":"online","ssh_command":"ssh -p 22100 reizon@127.0.0.1"}]}
{"type":"heartbeat_ack","seq":1}
{"type":"revoked","share_id":"valley-...","reason":"revoked by operator"}
{"type":"error","code":"auth_failed","message":"device id or token is invalid"}
```

## Máquina de estados

```text
TCP connect
  └─ TLS handshake
      └─ yamux session
          └─ control stream
              ├─ Hello
              │   ├─ auth ok  → Server Hello → ONLINE
              │   └─ auth bad → Error → CLOSED
              ├─ Heartbeat ↔ HeartbeatAck
              ├─ Revoked → CLOSED (sem reconexão)
              └─ EOF/timeout → CLOSED (reconexão com backoff)
```

## Regras

- `protocol` diferente de 1 encerra a conexão.
- O primeiro stream deve ser de controle.
- O Server rejeita streams de dados iniciados pelo Client.
- `device_id` + token são validados antes de criar shares.
- O token é transportado apenas dentro do TLS.
- O Server limita shares por Client e conexões por share.
- Heartbeat é uma mensagem de controle autenticada pelo TLS; não há MAC
  adicional caseiro.

## Códigos de erro

| Código | Significado |
|---|---|
| `bad_hello` | primeira mensagem inválida ou ilegível |
| `protocol_mismatch` | versão de protocolo incompatível |
| `auth_failed` | device id ou token inválido |
| `expected_hello` | primeira mensagem não foi Hello |
| `too_many_shares` | limite de shares por Client excedido |
| `share_failed` | falha ao alocar share/porta |
| `unexpected_hello` | segundo Hello na mesma conexão |
| `unexpected_stream` | Client abriu stream de dados |

## Versionamento

- Versão atual: `1`.
- Mudanças incompatíveis exigem nova versão e rejeição explícita.
- Campos novos devem ser opcionais (`serde(default)`) sempre que possível.
- Downgrade não é permitido: o Client e o Server precisam concordar na versão.

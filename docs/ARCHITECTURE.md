# Arquitetura

## Componentes

### `valley-server`

- Escuta TLS em `server.bind:server.port` (padrão `0.0.0.0:8558`).
- Autentica dispositivos por `device_id` + token.
- Mantém o registro de shares em memória.
- Aloca uma porta de gateway por share dentro de `gateway.port_start..port_end`.
- Abre streams yamux para o Client quando uma conexão chega no gateway.
- Expõe um Unix socket de controle para status, connections, revoke e stop.

### `valley-client`

- Conecta ao Server com TLS 1.3 e valida a CA configurada.
- Abre o stream de controle e registra um share.
- Escuta streams de dados vindos do Server.
- Para cada stream, conecta ao `sshd` local e faz `copy_bidirectional`.
- Mantém heartbeat e reconexão.

### `sshd` local

- Não é iniciado pelo Valley na v0.1.
- Deve escutar apenas em loopback.
- É a única entidade que autentica o usuário final.
- A host key dele é a host key que o usuário final vê.

## Fluxo de conexão

```text
1. Client → Server: TCP + TLS 1.3
2. Client → Server: yamux control stream
3. Client → Server: Hello(device_id, token, share)
4. Server → Client: Hello(share_id, gateway_port)
5. Usuário → Server: TCP 127.0.0.1:gateway_port
6. Server → Client: novo stream yamux + Data{share_id}
7. Client → sshd local: TCP 127.0.0.1:2222
8. Bytes SSH fluem nos dois sentidos, sem interpretação
```

## Por que porta por share

SSH não tem um campo de roteamento antes do key exchange. O username só chega
depois do KEX, e o KEX já apresenta a host key do servidor. Para ler o username,
o gateway teria que terminar o SSH e apresentar a própria host key. Isso quebra
a verificação ponta a ponta.

Porta por share resolve o problema sem tocar no SSH:

- `ssh -p 22100 reizon@127.0.0.1` é OpenSSH puro.
- A host key é a do `sshd` do Client.
- PTY, SFTP e `scp` funcionam sem código específico.
- O gateway é um proxy de bytes, não um servidor SSH.

## Multiplexação

`tokio-yamux` multiplexa streams independentes sobre um único stream TLS. Cada
conexão do gateway vira um stream. Uma sessão SSH lenta não bloqueia as demais
além do head-of-line blocking inerente ao TCP/TLS.

Backpressure e controle de fluxo são responsabilidade do yamux e do TCP. O
Valley limita o número de conexões por share e o número de shares por Client.

## Estado

O Server mantém em memória:

- `share_id`, usuário, device, porta, status, `CancellationToken` e canal de
  controle.
- O `DeviceStore` lê `devices.json` a cada autenticação, então `enroll` e
  `revoke-device` funcionam sem reiniciar o Server.

O Client mantém:

- Config, token, conexão TLS, sessão yamux e tasks de heartbeat/reconexão.
- Nenhum estado persistente de sessão SSH. Após reconectar, o share é novo.

## Arquivos

```text
/etc/valley/server.toml          config do Server
/etc/valley/client.toml          config do Client
/etc/valley/sshd_config          sshd isolado (opcional)
/etc/valley/ssh/authorized_keys  chaves dos usuários finais
/var/lib/valley/ca.pem           CA pública
/var/lib/valley/ca-key.pem       chave da CA (0600; guarde bem)
/var/lib/valley/server.pem       certificado do Server
/var/lib/valley/server-key.pem   chave do Server (0600)
/var/lib/valley/devices.json     device ids + hashes de token (0600)
/var/lib/valley/control.sock     Unix socket de controle (0600)
```

## Falhas e recuperação

- Queda do Client: Server remove os shares, fecha os listeners do gateway e
  cancela as conexões ativas.
- Queda do Server: Client detecta EOF/timeout, reconecta com backoff e recebe
  novo share.
- Revogação: Server fecha o listener, cancela conexões e envia `Revoked`; o
  Client não reconecta.
- Token errado: Server responde `auth_failed` e fecha o stream de controle.
- Timeout de heartbeat: Server remove o share e libera a porta.

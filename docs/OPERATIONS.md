# Operações

## Portas

| Onde | Porta | Direção | Obrigatória |
|---|---|---|---|
| VPS | `8558/tcp` | entrada | sim |
| VPS | `gateway.port_start..port_end` | loopback | sim, local |
| Client | `sshd` local (ex. `2222/tcp`) | loopback | sim, local |
| Client | saída para `8558/tcp` | saída | sim |
| Client | nenhuma porta de entrada | — | — |

Firewall mínimo na VPS:

```bash
sudo ufw allow 8558/tcp
sudo ufw allow 22/tcp   # administração
sudo ufw enable
```

Não abra a faixa do gateway na interface pública. Use um túnel SSH, WireGuard ou
Tailscale para acessar o gateway de outra máquina.

## Instalação do Server

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin valley
sudo install -d -o valley -g valley -m 700 /etc/valley /var/lib/valley
sudo install -m 755 target/release/valley-server /usr/local/bin/
sudo cp config/server.example.toml /etc/valley/server.toml
sudo chown valley:valley /etc/valley/server.toml
sudo -u valley valley-server --config /etc/valley/server.toml init
sudo cp systemd/valley-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now valley-server
```

## Instalação do Client

```bash
sudo install -m 755 target/release/valley-client /usr/local/bin/
```

O Client não precisa de root. O `sshd` isolado é uma unit separada.

## systemd

Server:

```bash
sudo systemctl status valley-server
sudo journalctl -u valley-server -f
```

`valley-server status`, `connections`, `revoke` e `stop` funcionam via Unix
socket e podem ser usados com o serviço rodando.

Com o serviço rodando como `valley`, use `sudo -u valley` para acessar o socket
0600:

```bash
sudo -u valley valley-server --config /etc/valley/server.toml status
sudo -u valley valley-server --config /etc/valley/server.toml connections
sudo -u valley valley-server --config /etc/valley/server.toml revoke <share-id>
```

## Backup

Backup do Server:

- `/var/lib/valley/ca.pem`
- `/var/lib/valley/ca-key.pem`
- `/var/lib/valley/server.pem`
- `/var/lib/valley/server-key.pem`
- `/var/lib/valley/devices.json`
- `/etc/valley/server.toml`

Sem a CA e as chaves, os Clients existentes não conseguem validar o Server após
um rebuild. Guarde o backup com o mesmo cuidado de uma chave SSH.

## Rotação

- Novo dispositivo: `valley-server enroll`.
- Revogar dispositivo: `valley-server revoke-device <id>`.
- Revogar share: `valley-server revoke <share-id>`.
- Nova CA: `valley-server init --force` (invalida todos os Clients; redistribua
  o novo `ca.pem`).

## Upgrade

1. Pare o serviço.
2. Substitua o binário.
3. Rode `cargo test`/`scripts/smoke-test.sh` em staging.
4. Inicie e confira `status`/`connections`.
5. O protocolo v1 rejeita versões incompatíveis; faça upgrade coordenado.

## Troubleshooting

`server rejected connection (auth_failed)`:

- Confira `device_id` e token.
- Rode `valley-server devices` para ver os IDs.
- Se necessário, `valley-server enroll` e atualize o token do Client.

`failed to connect to local sshd`:

- Confira `share.local_sshd` e se o `sshd` está escutando.
- Teste `nc -vz 127.0.0.1 2222` no Client.
- Confira `AllowUsers`, `AuthorizedKeysFile` e permissões.

`Host key verification failed`:

- O usuário final deve confiar na host key do `sshd` do Client.
- Em teste, use `-o StrictHostKeyChecking=no`; em produção, verifique o
  fingerprint por um canal fora de banda.

`gateway port still accepts after revoke`:

- Confira se o share ainda aparece em `connections`.
- Veja logs do Server; a porta deve ser fechada imediatamente.

`heartbeat timeout`:

- Aumente `heartbeat_timeout_secs` no Server.
- Reduza `heartbeat_interval_secs` no Client.
- Verifique perda de pacotes/MTU entre Client e VPS.

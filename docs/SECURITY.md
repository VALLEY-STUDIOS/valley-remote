# Segurança

## Modelo de confiança

| Parte | Confiável para | Não confiável para |
|---|---|---|
| Dono do Client | autorizar usuários finais, configurar o `sshd` | proteger uma máquina já comprometida |
| Operador da VPS | disponibilidade, metadados, roteamento | ver o payload SSH |
| Usuário final | autenticar com a própria chave | acessar outros shares/usuários |

O Server não deve terminar SSH. O gateway é um proxy de bytes. A host key que o
usuário final vê é a host key do `sshd` do Client.

## Ativos

- Token de dispositivo.
- Chave privada da CA e do certificado do Server.
- Chaves privadas SSH dos usuários finais (ficam com eles).
- Conteúdo da sessão SSH.
- Metadados de conexão.

## Mitigações implementadas

- TLS 1.3 com `rustls`/`ring` e CA pinada.
- Token de 256 bits, armazenado como SHA-256, comparado em tempo constante.
- Token nunca é logado; o `init`/`enroll` mostra uma única vez.
- Arquivos de chave com 0600 e diretório de estado com 0700.
- Gateway em loopback por padrão; `allow_public_gateway` precisa ser explícito.
- Root recusado por padrão no Client e no Server.
- Validação do usuário local: nome/UID, existência, UID 0 e shell de login.
- Heartbeat com timeout; shares órfãos são removidos.
- Revogação de share e de dispositivo.
- Limites de Clientes, shares por Client e conexões por share.
- Server sem root; systemd com `NoNewPrivileges`, `ProtectSystem=strict`,
  `PrivateTmp`, `CapabilityBoundingSet=` e `RestrictAddressFamilies`.
- `sshd` isolado recomendado, com `AllowUsers`, `AuthorizedKeysFile` e host key
  próprios.

## O que o Server vê

- IP e porta de origem do Client.
- Device ID, share ID, usuário compartilhado, horários e duração.
- Volumes aproximados de bytes por stream.
- Eventos de autenticação, revogação e timeout.

O Server **não** vê:

- Senhas ou chaves SSH.
- Conteúdo de comandos, arquivos ou terminal.
- Host key privada do Client.

## Limitações da v0.1

- Token de dispositivo é bearer de longa duração. Se vazar, é necessário
  `revoke-device` e `enroll` de um novo token.
- Sem mTLS de dispositivo, sem expiração automática e sem enrollment de uso
  único.
- Sem rate limit por IP no listener público. Coloque um firewall/IDS na frente
  ou aguarde a v0.2.
- Sem métricas Prometheus.
- O `sshd` local não é configurado automaticamente. Uma configuração insegura
  do `sshd` anula as proteções do Valley.
- Compartilhar um usuário com `sudo` dá a ele os privilégios desse usuário. O
  Valley não é um sandbox de privilégios Linux.

## Checklist de hardening

Server:

- [ ] Rodar como usuário `valley`, nunca root.
- [ ] Firewall: permitir apenas `8558/tcp` (e ICMP/SSH administrativo).
- [ ] `gateway.bind = "127.0.0.1"`.
- [ ] `allow_public_gateway = false`.
- [ ] `allow_root = false`.
- [ ] CA privada (`ca-key.pem`) offline ou com backup seguro.
- [ ] `devices.json` e chaves com 0600.
- [ ] Logs sem tokens/payload.
- [ ] Backup de `ca.pem`, `server.pem`, `server-key.pem`, `devices.json`.

Client:

- [ ] `sshd` em loopback, `PasswordAuthentication no`, `PermitRootLogin no`.
- [ ] `AllowUsers` restrito.
- [ ] `authorized_keys` dedicado e com 0600.
- [ ] Host key própria do `sshd` do Client.
- [ ] Usuário compartilhado sem `sudo` desnecessário.
- [ ] Token com 0600, idealmente fora do repositório.

Usuário final:

- [ ] Verificar a host key do `sshd` do Client por um canal fora de banda.
- [ ] Usar chave SSH com passphrase/agent.
- [ ] Não usar `StrictHostKeyChecking=no` em produção.

## Resposta a incidente

1. `valley-server revoke <share-id>` para cortar a sessão.
2. `valley-server revoke-device <device-id>` para impedir novas conexões.
3. Remover a chave do usuário final de `/etc/valley/ssh/authorized_keys`.
4. Rotacionar o token do dispositivo com `enroll`.
5. Se a CA vazou, gerar nova PKI (`init --force`) e redistribuir o CA.
6. Revisar logs de autenticação e conexões.

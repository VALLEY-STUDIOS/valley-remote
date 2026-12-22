# Valley Remote

**Valley Remote** é um gateway SSH reverso para máquinas Linux atrás de NAT. O Client abre um único túnel de saída persistente para o Server; o Server publica um gateway SSH na porta `8888` e multiplexa sessões de usuários pelo túnel já existente.

O nome público do projeto é **Valley Remote** e o repositório recomendado no GitHub é **`valley-remote`** em `VALLEY-STUDIOS`. Server e Client vivem no mesmo crate/repositório; a separação é feita pelos binários `valley-server` e `valley-client`.

Versão atual: **v0.3.1**, protocolo **v3**.

## Por que existe

Uma máquina doméstica ou de escritório normalmente não pode aceitar SSH de fora por causa de NAT, CGNAT, firewall ou falta de IP público. O Valley Remote evita abrir portas de entrada no Client:

```text
Operador SSH
    |  ssh -p 8888 ID_usuario@servidor
    v
+---------------------+       TLS 1.3 + OPAQUE/Ed25519       +----------------------+
| Valley Server        | <======== túnel yamux único ========> | Valley Client        |
| :8558 túnel          |                                      | rede de saída        |
| :8888 gateway SSH    |                                      | :2222 sshd Valley    |
+---------------------+                                      +----------+-----------+
                                                                        |
                                                                        v
                                                               conta Linux real
                                                               (shell/PTY/SFTP)
```

O gateway do Server termina a conexão SSH do operador, valida a credencial Valley do par `(ID, conta Linux)` e abre um stream dentro do túnel. O Client entrega esse stream ao `sshd` Valley dedicado. O PAM Valley valida a credencial e o `sshd` inicia a sessão com o UID/GID real da conta Linux.

## Fluxos e credenciais

### Primeiro pareamento

Na primeira conexão, o operador do Client fornece somente:

1. IP ou hostname do Server;
2. porta do túnel, com default `8558`;
3. senha compartilhada do Server, por prompt sem eco, stdin ou arquivo protegido.

Não é necessário copiar CA, certificado, token, device ID ou chave manualmente.

```text
Client                         Server
  |  TLS 1.3 (certificado self-signed, TOFU)
  |----------------------------->|
  |  OPAQUE: prova da senha compartilhada
  |<---------------------------->|
  |  ID dinâmico + autorização Ed25519
  |<---------------------------->|
  |  confirmação de persistência
  |----------------------------->|
  |  stream de controle + heartbeat
  |<============================>|
```

O Server atribui um ID aleatório de quatro caracteres `[A-Z0-9]`, verifica colisões e persiste a associação ID, autorização, validade, estado e contas. O Client guarda ID e segredo de autorização em `client.json` com diretório `0700` e arquivo `0600`. A senha compartilhada não é gravada no TOML nem no estado do Client.

### Reconexão

O Client usa a autorização persistente para provar posse do ID com uma assinatura Ed25519 sobre challenge, client nonce, server nonce e ID. A autorização vale 60 dias, é renovada durante uma conexão autenticada e não é enviada como bearer token reutilizável.

Se a autorização expirar ou for revogada, é necessário um novo pareamento com a senha compartilhada. Revogar um ID não impede que alguém que ainda conheça a senha compartilhada crie um novo ID; para bloquear novos pareamentos, rotacione a senha compartilhada.

### Gateway SSH

O operador conecta com:

```bash
ssh -p 8888 <ID>_<usuario_linux>@<servidor>
```

`<ID>` é sempre um placeholder. Um valor concreto, como `XLZ3`, é apenas exemplo. A senha digitada é a **credencial Valley do gateway**, não a senha Linux e não a senha compartilhada do túnel.

O gateway:

1. termina o SSH de entrada;
2. valida a senha Valley para aquele `(ID, conta)`;
3. encontra o túnel online daquele ID;
4. abre um stream yamux novo;
5. conecta ao `sshd` Valley local do Client;
6. encaminha comando, shell, PTY e SFTP.

### Credenciais e quem vê cada uma

| Credencial | Quem conhece | Onde fica | Não é |
|---|---|---|---|
| Senha compartilhada | operadores que pareiam Clients | arquivo protegido/prompt; OPAQUE no Server | não é senha de usuário SSH |
| Autorização do ID | Client e Server | segredo local do Client; chave pública/verificador no Server | não é bearer token de rede |
| Senha Valley do gateway | pessoa que usa o SSH | verificador no Server e PAM do Client; cópia cifrada no cofre local | não é senha Linux |
| Senha Linux | usuário e PAM/SSH normal do sistema | base de usuários do Linux | o Valley nunca lê, altera ou redefine |

O payload SSH do usuário final é transportado por streams TLS/yamux e pelo SSH de backend. O Server termina o SSH de entrada, portanto ele vê o payload SSH daquela sessão; o Client também vê o stream que entrega ao seu `sshd`. Essa é uma consequência deliberada de terminar SSH no gateway e deve ser considerada no threat model.

## Segurança

- TLS 1.3 com ALPN `valley-remote/3` e certificado self-signed fixado por TOFU na primeira conexão.
- OPAQUE com `opaque-ke` 5.0.0-pre.0 fixado para a senha compartilhada inicial; a linha usa as dependências RustCrypto atuais e nunca faz fallback silencioso para v2.
- Autorização de reconexão Ed25519 com challenge-response e nonces dos dois lados.
- Rate limiting no túnel, no gateway por IP e por conta/ID, com backoff de reconnect e jitter.
- IDs são identificadores, não credenciais. Não são reutilizados enquanto a autorização anterior for válida.
- Um único túnel principal por ID: uma conexão duplicada substitui a anterior e encerra as sessões antigas.
- Heartbeat padrão de 10 s; ausência de ping por 20 s marca o ID offline e encerra streams/sessões.
- Atualização atômica de estado e permissões restritas para estado, autorização, cofre, socket e PAM.
- Nenhuma senha compartilhada, autorização, senha Valley ou payload SSH aparece em logs de auditoria.

### TOFU

Na primeira conexão não existe uma CA manual para verificar o certificado do Server. O Client fixa o fingerprint do certificado recebido e passa a rejeitar mudanças inesperadas. Se o estado local for perdido, o próximo pareamento faz novo TOFU. O fingerprint do Server é exibido por `valley-server init`; o fingerprint do `sshd` Valley do Client é fixado na primeira sessão de backend e também pode ser definido em `sshd_host_key_fingerprint`.

TOFU protege contra mudança posterior, não contra um ataque no exato primeiro pareamento. Para ambientes de alta exigência, confirme o fingerprint por um canal independente.

### Root

Root é recusado por padrão em duas camadas independentes:

- o Client não compartilha root sem `allow_root = true`;
- o Server recusa root sem `security.allow_root = true`.

Os dois opt-ins são obrigatórios. O PAM Valley também mantém o estado `allow_root` por conta e não aceita root quando ele é falso.

## `sshd` Valley e PAM

O Valley não altera o `sshd` normal da máquina. O Client usa uma instância dedicada, normalmente em `127.0.0.1:2222`, com um PAM stack próprio:

```pam
# /etc/valley/pam.d/valley-sshd
auth required pam_valley.so helper=/usr/local/libexec/valley-pam-check state=/var/lib/valley/pam/users.json
account required pam_permit.so
session required pam_permit.so
```

O helper `valley-pam-check` apenas compara a senha recebida pelo SSH de backend com o verificador Argon2 provisionado para a conta. O stack não usa `pam_unix` e não faz fallback para a senha Linux. O `sshd` inicia a sessão com o UID/GID real da conta autorizada.

O unit `valley-sshd.service` usa `BindPaths` para montar `/etc/valley/pam.d/valley-sshd` sobre `/etc/pam.d/sshd` somente no namespace daquele serviço. Assim o `sshd` normal do host continua intacto.

## Instalação rápida

### Build

Requisitos de build: Rust 1.89+, Linux, OpenSSH, `libpam0g-dev` e um compilador C.

```bash
cargo build --release
make -C pam
```

### Server

```bash
sudo install -d -m 0755 /etc/valley /usr/local/bin
sudo useradd --system --home-dir /var/lib/valley --shell /usr/sbin/nologin valley 2>/dev/null || true
sudo install -m 0755 target/release/valley-server /usr/local/bin/
sudo install -m 0755 target/release/valley-client /usr/local/bin/
sudo install -d -m 0755 /usr/local/libexec
sudo ln -sfn /usr/local/bin/valley-client /usr/local/libexec/valley-pam-check
sudo install -m 0755 pam/pam_valley.so /lib/security/pam_valley.so
sudo install -d -m 0700 /etc/valley/pam.d /var/lib/valley
sudo install -m 0644 config/pam.d/valley-sshd /etc/valley/pam.d/valley-sshd
sudo install -m 0644 config/sshd-valley.conf.example /etc/valley/sshd_config
```

Inicialize o Server e mostre as credenciais geradas uma única vez:

```bash
sudo valley-server \
  --config /etc/valley/server.toml \
  --bind 0.0.0.0 --port 8558 \
  --gateway-bind 0.0.0.0 --gateway-port 8888 \
  --state-dir /var/lib/valley/server \
  init
```

O comando cria OPAQUE, cofre administrativo, certificado TLS, host key do gateway e o banco de estado. Senhas geradas são exibidas somente na inicialização. Para usar arquivos, configure `security.shared_password_file`, `security.admin_password_file` ou `vault.password_file` e omita as flags de senha.

Inicie:

```bash
valley-server --config /etc/valley/server.toml run
```

### Client

O primeiro pareamento pode ser feito pelo assistente interativo (sem argumentos, em TTY), ou por flags:

```bash
valley-client \
  --host 203.0.113.10 --port 8558 \
  --state-dir /var/lib/valley/client \
  --account alice \
  --local-sshd 127.0.0.1:2222 \
  --password-file /etc/valley/shared-password
```

O TOML equivalente está em `config/client.example.toml`. Para várias contas, use `[[shares]]`. A senha pode vir de `--password-file`, `--password-stdin` ou `state.password_file`; nunca de argumento literal.

Após o pareamento, o Client exibe o ID e as credenciais Valley do gateway. O Client mantém o túnel, envia heartbeat a cada 10 s e reconecta automaticamente usando a autorização persistente.

### `sshd` dedicado no Client

Crie a host key e instale o unit, depois habilite:

```bash
sudo install -d -m 0700 /etc/valley/ssh /run/valley-sshd
sudo ssh-keygen -q -t ed25519 -N '' -f /etc/valley/ssh/ssh_host_ed25519_key
sudo install -m 0644 systemd/valley-sshd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now valley-sshd
```

O cliente e o `sshd` devem estar ativos. O `valley-client` é quem instala os verificadores em `/var/lib/valley/pam/users.json`; o `sshd` apenas consome o arquivo pelo helper.

## Configuração

Precedência, do menor para o maior:

1. defaults seguros;
2. TOML;
3. flags explícitas.

As senhas não entram no TOML. TOML v2 conhecido é lido com avisos sempre que possível; `[share]` vira `[[shares]]` e `[server] bind/port` vira `[tunnel]`. Não existe downgrade de protocolo v3 para v2.

### Server (`config/server.example.toml`)

```toml
[tunnel]
bind = "0.0.0.0"
port = 8558

[gateway]
bind = "0.0.0.0"
port = 8888

[state]
dir = "/var/lib/valley/server"

[security]
heartbeat_interval_secs = 10
heartbeat_timeout_secs = 20
authorization_days = 60
allow_root = false
```

Flags úteis: `--bind`, `--port`, `--gateway-bind`, `--gateway-port`, `--state-dir`, `--log-level`, `--allow-root`, `--view-users`.

### Client (`config/client.example.toml`)

```toml
[server]
host = "203.0.113.10"
port = 8558

[state]
dir = "/var/lib/valley/client"
# password_file = "/etc/valley/shared-password"

[pam]
state_file = "/var/lib/valley/pam/users.json"

[[shares]]
user = "alice"
allow_root = false
local_sshd = "127.0.0.1:2222"
```

Flags úteis: `--host`, `--port`, `--state-dir`, `--account`, `--allow-root`, `--local-sshd`, `--pam-state-file`, `--password-file`, `--password-stdin`, `--once`.

## Administração local

O Server abre um socket Unix local de controle; não há porta administrativa pública. A UI é:

```bash
valley-server --config /etc/valley/server.toml --view-users
```

Ela pede a senha administrativa local do cofre e permite:

- listar IDs, estado online/offline/expirado/revogado, último ping e contagem de sessões;
- ver detalhes de contas, sessões, bytes e audit log;
- desconectar túnel, renovar/revogar autorização, encerrar sessão e revogar conta;
- rotacionar a credencial Valley de uma conta;
- revelar/ocultar a credencial Valley depois de desbloquear o cofre (nunca a senha Linux);
- rotacionar a senha compartilhada, invalidando novos pareamentos com a senha antiga.

Comandos: `r` atualiza a lista; `d <id>` mostra detalhes; `x <id>` desconecta; `n <id>` renova a autorização; `v <id>` revoga autorização; `t <sessão>` termina uma sessão; `a <id> <user>` revoga a conta; `p <id> <user>` rotaciona a credencial; `s <id> <user>` revela; `h <id> <user>` oculta; `w` rotaciona a senha compartilhada; `q` sai. Ações destrutivas pedem `yes`.

## Releases e download

Cada tag `v*` publica uma GitHub Release com:

- binários Linux x86_64 e aarch64 (glibc e musl);
- `README.md`, `LICENSE`, exemplos, units systemd, fontes do PAM e script E2E;
- `SHA256SUMS`;
- notas automáticas com as mudanças desde a release anterior.

Na aba **Releases** do GitHub, abra a versão desejada, baixe o `.tar.gz` da plataforma e verifique:

```bash
sha256sum -c SHA256SUMS
```

As releases anteriores, incluindo `v0.3.0` e `v0.2.0`, permanecem disponíveis para consulta e download. O protocolo v3 não usa v2 como fallback.

## Migração v2 → v3

1. Preserve o estado v2 e faça backup do TOML.
2. Instale os binários e o PAM v3.
3. Revise o TOML: `[share]` passa a `[[shares]]`; `[server] bind/port` passa a `[tunnel] bind/port`; campos de CA, mTLS, device token e gateway com faixa de portas não têm equivalente direto e geram aviso.
4. Crie o novo estado com `valley-server init` e faça um novo pareamento do Client.
5. Confirme o fingerprint TLS e a host key do `sshd` Valley.
6. Teste comando, shell, PTY e SFTP antes de remover o estado antigo.

A autorização e as credenciais v2 não são convertidas silenciosamente em credenciais v3. O pareamento v3 é explícito.

## Testes

Comandos executados na validação desta versão:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build
cargo audit
make -C pam clean all
bash scripts/e2e-v3.sh
```

O E2E v3 usa OpenSSH real e cobre:

- `exec_request` e comando remoto;
- shell interativo;
- PTY real (`-tt`, `test -t 0`);
- SFTP;
- multiplexação de sessões pelo mesmo túnel;
- root negado por padrão e autorizado após opt-in duplo;
- senha Valley errada;
- Client offline recusando novas sessões;
- reconexão mantendo o mesmo ID;
- fallback de senha por arquivo configurado no TOML.

O `sshd` isolado do teste usa PAM Valley real, host key própria e bind mount temporário de `/etc/pam.d/sshd`. O script requer `sudo -n`, `openssh-server`, `sshpass` e `libpam0g-dev`.

## Limitações conhecidas

- TOFU tem a limitação do primeiro contato; confirme fingerprints em ambientes sensíveis.
- Quem conhece a senha compartilhada pode criar um novo pareamento; rotacione-a para bloquear novos Clients.
- O Server termina SSH por projeto; o payload SSH não é opaco para o operador do Server.
- O Client precisa de um `sshd` Valley dedicado e de um PAM stack instalado; ele não reutiliza a senha Linux.
- O `valley-sshd` precisa de privilégios do OpenSSH para trocar de usuário; o processo de rede do `valley-client` não recebe shell root geral.
- A UI administrativa é local e intencionalmente não é uma API remota.
- `cargo audit` não encontra vulnerabilidades conhecidas; o único aviso residual é `chrono` não mantido, trazido transitivamente por `russh-util`. Não há upgrade disponível dentro da versão atual de `russh`, e o Valley não usa `chrono` diretamente.

## Licença

MIT. Veja `LICENSE`.

# Instalação

O guia completo está no `README.md` e em `docs/OPERATIONS.md`.

## Server (VPS)

```bash
cargo build --release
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

## Client

```bash
sudo install -m 755 target/release/valley-client /usr/local/bin/
```

O Client não precisa de root. O `sshd` isolado é instalado separadamente com
`config/sshd-valley.conf.example` e `systemd/valley-sshd.service`.

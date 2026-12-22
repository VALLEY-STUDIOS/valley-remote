# Contributing

## Build and test

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build && cargo build --example echo_server
bash scripts/smoke-test.sh
bash scripts/e2e-ssh-test.sh
bash scripts/reconnect-test.sh
sudo bash scripts/netns-nat-test.sh
```

## Regras

- Não adicione funcionalidades simuladas.
- Não declare testes aprovados sem executá-los.
- Não faça fork do OpenSSH para a v0.1.
- Não adicione criptografia ou multiplexer caseiro.
- Não faça o gateway rotear por username SSH.
- Não rode o Server como root.
- Mantenha o gateway em loopback por padrão.
- Toda mudança de protocolo precisa atualizar `docs/PROTOCOL.md`.
- Toda mudança de segurança precisa atualizar `docs/SECURITY.md`.

## Divulgação de segurança

Abra um advisory privado no GitHub ou contate os mantenedores antes de publicar
detalhes exploráveis.

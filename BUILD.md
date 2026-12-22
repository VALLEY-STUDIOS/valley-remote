# Build

Requisitos: Rust stable, `cc`, Linux x86_64.

```bash
cargo build
cargo build --release
cargo build --example echo_server
```

Testes:

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
bash scripts/smoke-test.sh
bash scripts/e2e-ssh-test.sh
bash scripts/reconnect-test.sh
sudo bash scripts/netns-nat-test.sh
```

O projeto usa `rustls` com provider `ring`; não é necessário OpenSSL de
desenvolvimento.

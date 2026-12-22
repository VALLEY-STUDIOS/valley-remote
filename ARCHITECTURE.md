# Architecture

Documentação completa: `docs/ARCHITECTURE.md`.

Resumo:

- `valley-client` abre TLS 1.3 + yamux para `valley-server`.
- O Server aloca uma porta local por share.
- Cada conexão no gateway abre um stream yamux; o Client conecta ao `sshd`
  local e copia bytes.
- O SSH é ponta a ponta; o gateway não termina SSH nem roteia por username.
- O `sshd` isolado é a única entidade que autentica o usuário final.

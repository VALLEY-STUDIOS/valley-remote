# Security Policy

Leia o modelo de ameaça e o checklist completo em `docs/SECURITY.md`.

Resumo:

- O Server não termina SSH; ele transporta bytes.
- O dono do Client autoriza usuários finais via `authorized_keys`.
- Rode o Server e o Client de rede sem root.
- Use o `sshd` isolado com `PermitRootLogin no`, `PasswordAuthentication no` e
  `AllowUsers`.
- Root é recusado por padrão.
- Tokens e chaves privadas nunca são logados.

Para reportar uma vulnerabilidade, abra um advisory privado no GitHub ou
contate os mantenedores antes de publicar detalhes exploráveis.

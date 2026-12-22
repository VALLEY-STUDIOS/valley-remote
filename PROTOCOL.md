# Protocol

Documentação completa: `docs/PROTOCOL.md`.

Resumo:

- TLS 1.3 + `tokio-yamux`.
- Stream de controle com JSON por linha.
- Stream de dados com `StreamHeader::Data { share_id }` e depois bytes puros.
- Mensagens: `hello`, `heartbeat`, `heartbeat_ack`, `revoked`, `error`, `bye`.
- Versão atual: 1.

# ruoyi — Rust Reimplementation of Pojun (English)

`ruoyi` is a Rust reimplementation of the Pojun autonomous penetration-testing platform. It keeps the same workflow — planner/worker agents, FreeHand + EDG + GDR/CCS harness, BabelTele agent communication, Chinese reports — and adds a PostgreSQL-backed RuoYi-style console.

- Language: [中文](README.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Русский](README.ru.md)
- License: [AGPL-3.0](LICENSE) (full text included)

## Quick start

```bash
cp .env.example .env
cargo run -p ruoyi-cli -- migrate
cargo run -p ruoyi-cli -- serve
# console: cd frontend && npm run dev
```

Requires Rust 1.100.1 (edition 2024) and PostgreSQL 12+. See `README.md` (Chinese) for the full feature list, deployment, S3/MinIO, LDAP/OIDC, egress-guard and verification commands.

## Verification

```bash
cargo test --workspace --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cd frontend && npm run check && npm run typecheck && npm test
```

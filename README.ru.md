# ruoyi — Rust-реализация Pojun (Русский)

`ruoyi` — это Rust-реализация платформы автономного пентестинга Pojun. Сохранены рабочий процесс агентов Planner/Worker, harness FreeHand + EDG + GDR/CCS, коммуникация BabelTele и китайские отчёты; добавлены хранение в PostgreSQL и консоль в стиле RuoYi.

- Языки: [中文](README.md) · [English](README.en.md) · [日本語](README.ja.md) · [한국어](README.ko.md)
- Лицензия: [AGPL-3.0](LICENSE) (полный текст включён)

## Быстрый старт

```bash
cp .env.example .env
cargo run -p ruoyi-cli -- migrate
cargo run -p ruoyi-cli -- serve
# консоль: cd frontend && npm run dev
```

Требуется Rust 1.100.1 (edition 2024) и PostgreSQL 12+. Полный перечень возможностей, S3/MinIO, LDAP/OIDC, egress-guard и процедуры проверки — в китайской версии README.

## Проверки

```bash
cargo test --workspace --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cd frontend && npm run check && npm run typecheck && npm test
```

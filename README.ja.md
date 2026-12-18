# ruoyi — Pojun の Rust 再実装（日本語）

`ruoyi` は Pojun 自律ペネトレーションテスト基盤の Rust 再実装です。Planner/Worker エージェント、FreeHand + EDG + GDR/CCS ハーネス、BabelTele エージェント通信、中国語レポートという工作流を維持し、PostgreSQL 永続化と若依スタイルのコンソールを追加しています。

- 言語: [中文](README.md) · [English](README.en.md) · [한국어](README.ko.md) · [Русский](README.ru.md)
- ライセンス: [AGPL-3.0](LICENSE)（全文同梱）

## クイックスタート

```bash
cp .env.example .env
cargo run -p ruoyi-cli -- migrate
cargo run -p ruoyi-cli -- serve
# コンソール: cd frontend && npm run dev
```

Rust 1.100.1（edition 2024）と PostgreSQL 12+ が必要です。詳細は中文 README を参照してください（機能一覧、S3/MinIO、LDAP/OIDC、egress-guard、検証手順）。

## 検証

```bash
cargo test --workspace --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cd frontend && npm run check && npm run typecheck && npm test
```

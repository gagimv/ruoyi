# ruoyi — Pojun의 Rust 재구현 (한국어)

`ruoyi`는 Pojun 자율 침투 테스트 플랫폼의 Rust 재구현입니다. Planner/Worker 에이전트, FreeHand + EDG + GDR/CCS 하네스, BabelTele 에이전트 통신, 중국어 보고서 워크플로를 유지하면서 PostgreSQL 영속성과 RuoYi 스타일 콘솔을 추가했습니다.

- 언어: [中文](README.md) · [English](README.en.md) · [日本語](README.ja.md) · [Русский](README.ru.md)
- 라이선스: [AGPL-3.0](LICENSE) (전문 포함)

## 빠른 시작

```bash
cp .env.example .env
cargo run -p ruoyi-cli -- migrate
cargo run -p ruoyi-cli -- serve
# 콘솔: cd frontend && npm run dev
```

Rust 1.100.1(edition 2024)과 PostgreSQL 12+가 필요합니다. 전체 기능, S3/MinIO, LDAP/OIDC, egress-guard, 검증 절차는 중국어 README를 참고하세요.

## 검증

```bash
cargo test --workspace --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cd frontend && npm run check && npm run typecheck && npm test
```

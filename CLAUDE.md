# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

**SaladVault API** — Zero-knowledge, **self-hosted** backend for the SaladVault password manager. The server never sees plaintext email, password, or vault data. All sensitive data is encrypted client-side before transmission. Licensed AGPL-3.0-or-later. Documentation and UI strings are in French.

SaladVault is a **free, community-driven** project: there is no official server, no subscription and no paid tier. Every user may run their own instance (see `SELF_HOSTING.md`); the server exists only to sync an encrypted vault between devices and, optionally, to run the Dead Man's Switch. **Never reintroduce billing, plan gating or trial logic.**

## Tech Stack

Rust (edition 2021) / Actix-web 4 / SQLite (WAL mode, bundled rusqlite, `rusqlite_migration`) / r2d2 connection pooling / JWT auth (jsonwebtoken) / Argon2id verification / HMAC-SHA256 blind indexing / AES-256-GCM (TOTP secrets at rest) / TOTP MFA / lettre SMTP (optional)

## Commands

```bash
# Build & run (reads .env for config)
cargo run

# Tests (integration tests use in-memory SQLite)
cargo test

# Lint
cargo clippy -- -D warnings

# Type check only
cargo check

# Security audit
cargo audit

# Docker (self-hosting)
cp .env.example .env && docker compose up -d --build
```

CI runs on GitHub Actions (`.github/workflows/ci.yml`): check, clippy, test, audit, docker build.

## Architecture

```
src/
├── main.rs          # Entry point: .env load, logger, secret validation, pool init, background tasks, CORS, Actix server
├── config.rs        # Config struct loaded from env vars (+ validate_for_prod, email_verification_enabled)
├── crypto.rs        # AES-256-GCM at-rest helpers
├── db.rs            # Connection pool creation + embedded migrations (run_migrations)
├── error.rs         # ApiError enum implementing Actix ResponseError (generic messages to prevent info leakage)
├── models.rs        # Request/Response DTOs (serde)
├── routes.rs        # Route registration
├── middleware/
│   └── auth.rs      # JWT creation & validation (per-handler extraction, not middleware wrapper)
└── handlers/
    ├── auth/        # register_flow (register, MFA setup, email verification), login_flow, account (delete), helpers
    ├── sync.rs      # GET/PUT encrypted vault blob with version-based conflict detection
    ├── deadman.rs   # Dead Man's Switch: heartbeat, config, recovery blob
    └── health.rs    # /health + /server/info (public capabilities)
```

### Key Patterns

- **Zero-knowledge**: Client sends `blind_id` (HMAC-SHA256 of email) and `auth_hash` (Argon2id). Server never stores plaintext identifiers.
- **Free & self-hosted**: sync is open to every account — no plan check anywhere. `GET /server/info` advertises what this instance can do so clients adapt their flows.
- **SMTP is optional** (`Config::email_verification_enabled()` = `SMTP_HOST` non-empty). Without SMTP, `/auth/register` skips the email-verification gate and `/auth/email/send-code` returns 400; the Dead Man's Switch endpoints exist but cannot deliver.
- **Secure-by-default**: `validate_for_prod()` refuses to boot on empty/short/placeholder `JWT_SECRET` or all-zero `MFA_ENCRYPTION_KEY`, unless `SALADVAULT_ENV=development`.
- **No ORM**: Direct `rusqlite` with parameterized queries (`params![]` macro). Migrations embedded in `db.rs` — append only, never edit a past migration.
- **Database**: 7 live tables — `server_users`, `sync_vaults`, `deadman_config`, `refresh_tokens`, `mfa_secrets`, `mfa_tokens`, `email_verifications`. WAL mode + foreign keys via PRAGMA. (M4 dropped the Stripe-era `subscriptions` / `processed_stripe_events`.)
- **Background tasks**: Dead Man's Switch checker + orphan cleanup spawned at startup via `tokio::spawn`, runs every 60 minutes.
- **Vault sync**: Version-based conflict detection — server rejects PUT if server version >= client version. Blob stored as-is (encrypted client-side). Explicit 10 MB JSON limit.
- **MFA**: TOTP with 30-second window, ±1 step skew, per-account lockout (`mfa_failed_attempts` / `mfa_locked_until`). Secrets encrypted at rest with AES-256-GCM (random nonce prepended to ciphertext).
- **Token rotation**: Refresh tokens rotated on use; old token invalidated. Tokens stored as SHA256 hashes.
- **CORS**: Configured for browser extensions only (chrome-extension://, moz-extension://, ms-browser-extension://).
- **Rate limiting**: per real client IP via `X-Forwarded-For` — must run behind a trusted reverse proxy.

### Auth Flow

1. Client derives `blind_id` from email via HMAC-SHA256
2. Client calls `GET /server/info`; **only if** `email_verification_required` → send 6-digit code via SMTP → verify code
3. Register: server stores `blind_id` + `auth_hash` + `auth_salt`, generates encrypted TOTP secret
4. MFA setup: client confirms with TOTP code → JWT + refresh token issued
5. Login: `blind_id` + `auth_hash` → MFA challenge token (5 min, 5 attempts, account lockout 15 min) → TOTP verify → JWT + refresh token

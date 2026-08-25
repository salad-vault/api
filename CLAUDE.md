# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

**SaladVault API** — Zero-knowledge backend for the SaladVault password manager. The server never sees plaintext email, password, or vault data. All sensitive data is encrypted client-side before transmission. Licensed AGPL-3.0-or-later. Documentation and UI strings are in French.

## Tech Stack

Rust (edition 2021) / Actix-web 4 / SQLite (WAL mode, bundled rusqlite) / r2d2 connection pooling / JWT auth (jsonwebtoken) / Argon2id verification / HMAC-SHA256 blind indexing / AES-256-GCM (TOTP secrets at rest) / TOTP MFA / Stripe payments / lettre SMTP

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

# Docker
docker build -t saladvault-api .
docker run -p 3001:3001 -v saladvault-data:/data saladvault-api
```

CI runs on GitHub Actions (`.github/workflows/ci.yml`): check, clippy, test, audit, docker build.

## Architecture

```
src/
├── main.rs          # Entry point: .env load, logger, pool init, background tasks, CORS, Actix server
├── config.rs        # Config struct loaded from env vars
├── db.rs            # Connection pool creation + embedded migrations (run_migrations)
├── error.rs         # ApiError enum implementing Actix ResponseError (generic messages to prevent info leakage)
├── models.rs        # Request/Response DTOs (serde)
├── routes.rs        # Route registration
├── middleware/
│   └── auth.rs      # JWT creation & validation (per-handler extraction, not middleware wrapper)
└── handlers/
    ├── auth.rs      # Register, login, MFA setup/verify, email verification, token refresh
    ├── sync.rs      # GET/PUT encrypted vault blob with version-based conflict detection
    ├── deadman.rs   # Dead Man's Switch: heartbeat, config, recovery blob
    ├── subscription.rs  # Stripe checkout, webhook (HMAC-SHA256 verified), subscription CRUD
    └── health.rs    # Health check
```

### Key Patterns

- **Zero-knowledge**: Client sends `blind_id` (HMAC-SHA256 of email) and `auth_hash` (Argon2id). Server never stores plaintext identifiers.
- **No ORM**: Direct `rusqlite` with parameterized queries (`params![]` macro). Migrations embedded in `db.rs`.
- **Database**: 8 tables — `server_users`, `sync_vaults`, `deadman_config`, `refresh_tokens`, `mfa_secrets`, `mfa_tokens`, `subscriptions`, `email_verifications`. WAL mode + foreign keys via PRAGMA.
- **Background tasks**: Dead Man's Switch checker + orphan cleanup spawned at startup via `tokio::spawn`, runs every 60 minutes.
- **Vault sync**: Version-based conflict detection — server rejects PUT if server version >= client version. Blob stored as-is (encrypted client-side).
- **MFA**: TOTP with 30-second window, ±1 step skew. Secrets encrypted at rest with AES-256-GCM (random nonce prepended to ciphertext).
- **Token rotation**: Refresh tokens rotated on use; old token invalidated. Tokens stored as SHA256 hashes.
- **CORS**: Configured for browser extensions only (chrome-extension://, moz-extension://, ms-browser-extension://).
- **Subscriptions**: Two tiers — "jardinier" (free, no cloud sync), "maraicher" (pro, 14-day trial, Stripe-managed).

### Auth Flow

1. Client derives `blind_id` from email via HMAC-SHA256
2. Email verification: send 6-digit code via SMTP → verify code
3. Register: server stores `blind_id` + `auth_hash` + `auth_salt`, generates encrypted TOTP secret
4. MFA setup: client confirms with TOTP code → JWT + refresh token issued
5. Login: `blind_id` + `auth_hash` → MFA challenge token (5 min, 5 attempts) → TOTP verify → JWT + refresh token

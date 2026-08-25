# SaladVault API

Backend Zero-Knowledge **auto-hébergé** pour le gestionnaire de mots de passe [SaladVault](https://github.com/salad-vault).

SaladVault est un projet **communautaire et 100 % gratuit** : il n'y a pas de serveur officiel ni d'abonnement. Ce serveur est optionnel — il ne sert qu'a synchroniser votre coffre chiffre entre vos appareils. Chacun heberge le sien : voir **[SELF_HOSTING.md](SELF_HOSTING.md)**.

Le serveur ne voit **jamais** d'email, de mot de passe ou d'entree en clair. Toutes les donnees sont chiffrees cote client avant d'etre transmises.

## Stack

- **Langage :** Rust
- **Framework :** Actix Web
- **Base de donnees :** SQLite (WAL mode) via `rusqlite` bundled + migrations versionnees (`rusqlite_migration`)
- **Authentification :** JWT (access + refresh tokens) + MFA TOTP obligatoire
- **Crypto serveur :** Argon2id (verification), HMAC-SHA256 (blind index), AES-256-GCM (secrets TOTP at-rest)

## Prerequisites

- [Rust](https://rustup.rs/) (edition 2021) — ou Docker pour l'auto-hebergement

## Configuration

Copier `.env.example` en `.env` et renseigner les variables :

| Variable | Description | Default |
|----------|-------------|---------|
| `HOST` | Adresse d'ecoute (`0.0.0.0` en Docker) | `127.0.0.1` |
| `PORT` | Port d'ecoute | `3001` |
| `DATABASE_PATH` | Chemin vers le fichier SQLite | `saladvault_server.db` |
| `JWT_SECRET` | Cle secrete pour signer les JWT — **obligatoire** (`openssl rand -hex 64`) | *(refus de demarrage)* |
| `JWT_ACCESS_LIFETIME` | Duree access token (secondes) | `900` (15 min) |
| `JWT_REFRESH_LIFETIME` | Duree refresh token (secondes) | `2592000` (30 jours) |
| `MFA_ENCRYPTION_KEY` | Cle 32 bytes hex pour chiffrer les secrets TOTP — **obligatoire** (`openssl rand -hex 32`) | *(refus de demarrage)* |
| `SMTP_HOST` | Serveur SMTP — **optionnel** (vide = pas de verification email, pas de Dead Man's Switch) | *(vide)* |
| `SMTP_PORT` | Port SMTP (STARTTLS) | `587` |
| `SMTP_USER` / `SMTP_PASS` | Identifiants SMTP | *(vide)* |
| `SMTP_FROM` | Adresse expediteur | `noreply@localhost` |
| `SALADVAULT_ENV` | `development` desactive la validation des secrets — **jamais en production** | *(non defini)* |

Le serveur est **secure-by-default** : il refuse de demarrer si `JWT_SECRET` ou `MFA_ENCRYPTION_KEY` sont vides, trop courts ou laisses a un placeholder.

## Endpoints

| Methode | Route | Auth | Description |
|---------|-------|------|-------------|
| GET | `/health` | non | Etat du serveur |
| GET | `/server/info` | non | Capacites (`email_verification_required`, `deadman_switch_available`) |
| POST | `/auth/email/send-code` / `/auth/email/verify-code` | non | Verification email (seulement si SMTP configure) |
| POST | `/auth/register` → `/auth/mfa/setup/confirm` | non | Inscription + activation TOTP |
| GET | `/auth/salt/{blind_id}` | non | Sel Argon2id du compte (sel-leurre pour les inconnus) |
| POST | `/auth/login` → `/auth/mfa/verify` | non | Connexion en deux etapes |
| POST | `/auth/refresh` / `/auth/logout` | refresh / JWT | Rotation / revocation des tokens |
| POST | `/auth/account/delete` | JWT + TOTP | Suppression du compte |
| GET / PUT | `/sync/vault` | JWT | Telecharger / envoyer le blob chiffre (conflit par version) |
| GET | `/sync/status` | JWT | Version courante |
| POST / GET / PUT | `/deadman/heartbeat` / `/deadman/status` / `/deadman/config` | JWT | Dead Man's Switch |

## Lancement

```bash
cargo run
```

## Tests

```bash
cargo test
cargo clippy -- -D warnings
```

## Docker (auto-hebergement)

```bash
cp .env.example .env   # puis remplacer JWT_SECRET et MFA_ENCRYPTION_KEY
docker compose up -d --build
```

Guide complet (reverse proxy TLS, SMTP optionnel, sauvegardes) : [SELF_HOSTING.md](SELF_HOSTING.md).

## Licence

[AGPL-3.0-or-later](LICENSE)

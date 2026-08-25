# Héberger son propre serveur SaladVault / Self-hosting guide

> SaladVault est **100 % gratuit** et fonctionne entièrement en local. Le serveur
> n'est nécessaire que si vous voulez **synchroniser** votre coffre chiffré entre
> plusieurs appareils (et, en option, activer le Dead Man's Switch). Il n'existe
> pas de serveur officiel : chacun héberge le sien, chez soi, sur un VPS, un NAS…
>
> SaladVault is **100% free** and fully usable offline. The server is only needed
> to **sync** your encrypted vault across devices (and optionally run the Dead
> Man's Switch). There is no official server: everyone hosts their own.

Le serveur ne voit **jamais** vos emails, mots de passe ou entrées en clair : il
ne stocke que des blobs chiffrés côté client (Zero-Knowledge).

---

## 🇫🇷 Français

### 1. Prérequis

- Docker + Docker Compose (recommandé), **ou** Rust stable pour compiler vous-même
- Un nom de domaine et un certificat TLS si le serveur est accessible depuis Internet
  (reverse proxy Caddy / nginx / Traefik). En LAN ou via un VPN (Tailscale, WireGuard),
  `http://` fonctionne aussi — l'application desktop l'accepte.

### 2. Installation (Docker)

```bash
git clone https://github.com/salad-vault/api.git
cd api
cp .env.example .env

# Générer les deux secrets obligatoires
sed -i "s|^JWT_SECRET=.*|JWT_SECRET=$(openssl rand -hex 64)|" .env
sed -i "s|^MFA_ENCRYPTION_KEY=.*|MFA_ENCRYPTION_KEY=$(openssl rand -hex 32)|" .env

docker compose up -d --build
curl http://127.0.0.1:3001/health        # → {"status":"ok","version":"…"}
curl http://127.0.0.1:3001/server/info   # → capacités du serveur (SMTP, deadman)
```

Le serveur **refuse de démarrer** si `JWT_SECRET` ou `MFA_ENCRYPTION_KEY` sont vides,
trop courts ou laissés à leur placeholder — c'est voulu (secure-by-default).

### 3. Reverse proxy TLS (exemple Caddy)

```caddyfile
vault.example.org {
    reverse_proxy 127.0.0.1:3001
}
```

Caddy gère automatiquement le certificat Let's Encrypt et transmet `X-Forwarded-For`,
dont le limiteur de débit du serveur a besoin pour identifier les clients. Avec nginx,
ajoutez `proxy_set_header X-Forwarded-For $remote_addr;`.

> ⚠️ N'exposez pas le port 3001 directement sur Internet : sans proxy de confiance,
> un client peut forger `X-Forwarded-For` et contourner le rate-limit.

### 4. SMTP (optionnel)

| `SMTP_HOST` | Inscription | Dead Man's Switch |
|---|---|---|
| vide (défaut) | sans vérification d'email | endpoints présents, mais aucun email ne peut partir |
| configuré | un code à 6 chiffres est envoyé et doit être saisi | envoie le kit de secours au destinataire chiffré |

L'application desktop interroge `GET /server/info` et adapte automatiquement son
parcours d'inscription.

### 5. Connecter l'application

Dans SaladVault desktop : **Paramètres → Serveur personnel** → saisir l'URL
(`https://vault.example.org`) → *Créer un compte* (mot de passe serveur + TOTP) ou
*Se connecter*. Ensuite *Envoyer le coffre* / *Récupérer le coffre*.

L'extension navigateur peut aussi pointer vers ce serveur (**Paramètres → URL de l'API**),
mais l'appairage direct avec l'application desktop fonctionne sans aucun serveur.

### 6. Sauvegardes et mises à jour

- Les données vivent dans le volume Docker `saladvault_data` (fichier SQLite `/data/saladvault.db`).
  Sauvegarde à chaud : `docker compose exec api sqlite3 /data/saladvault.db ".backup /data/backup.db"`
  ou simplement copier le volume — le contenu est déjà chiffré côté client.
- Mise à jour : `git pull && docker compose up -d --build`. Les migrations SQL
  s'appliquent automatiquement au démarrage (`PRAGMA user_version`).

### 7. Sans Docker

```bash
cargo build --release
HOST=127.0.0.1 PORT=3001 DATABASE_PATH=./saladvault.db \
JWT_SECRET=$(openssl rand -hex 64) MFA_ENCRYPTION_KEY=$(openssl rand -hex 32) \
./target/release/saladvault-api
```

---

## 🇬🇧 English

### Quick start (Docker)

```bash
git clone https://github.com/salad-vault/api.git && cd api
cp .env.example .env
sed -i "s|^JWT_SECRET=.*|JWT_SECRET=$(openssl rand -hex 64)|" .env
sed -i "s|^MFA_ENCRYPTION_KEY=.*|MFA_ENCRYPTION_KEY=$(openssl rand -hex 32)|" .env
docker compose up -d --build
curl http://127.0.0.1:3001/server/info
```

The server fails closed if `JWT_SECRET` / `MFA_ENCRYPTION_KEY` are missing, too
short, or still placeholders. Put a TLS reverse proxy in front (Caddy example above);
it must forward `X-Forwarded-For` for the per-IP rate limiter to work, and port 3001
should never be exposed directly to the internet.

**SMTP is optional.** Leave `SMTP_HOST` empty and registration skips email
verification; configure it and both email verification and the Dead Man's Switch
become available. Clients read `GET /server/info` to adapt.

In the desktop app: **Settings → Personal server** → enter your URL → create an
account (server password + TOTP) → push / pull your encrypted vault. Data lives in
the `saladvault_data` volume (`/data/saladvault.db`); back it up by copying the
volume — it only contains client-side encrypted blobs. Update with
`git pull && docker compose up -d --build`; migrations run automatically.

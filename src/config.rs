use std::path::PathBuf;

/// Server configuration loaded from environment variables.
#[derive(Clone)]
pub struct Config {
    /// Server listen address (e.g. "127.0.0.1")
    pub host: String,
    /// Server listen port (e.g. 8080)
    pub port: u16,
    /// Path to the SQLite database file
    pub db_path: PathBuf,
    /// Secret key for signing JWT tokens
    pub jwt_secret: String,
    /// JWT access token lifetime in seconds (default: 900 = 15 min)
    pub jwt_access_lifetime_secs: i64,
    /// JWT refresh token lifetime in seconds (default: 2592000 = 30 days)
    pub jwt_refresh_lifetime_secs: i64,
    /// SMTP server host for Dead Man's Switch emails
    pub smtp_host: String,
    /// SMTP server port
    pub smtp_port: u16,
    /// SMTP username
    pub smtp_user: String,
    /// SMTP password
    pub smtp_pass: String,
    /// Sender email address
    pub smtp_from: String,
    /// 32-byte key for encrypting TOTP secrets at rest (hex-encoded in env)
    pub mfa_encryption_key: [u8; 32],
    /// Stripe secret API key
    pub stripe_secret_key: String,
    /// Stripe webhook signing secret
    pub stripe_webhook_secret: String,
    /// Stripe Price ID for Maraicher Pro plan
    pub stripe_price_id_maraicher: String,
}

impl Config {
    /// Load configuration from environment variables (with defaults).
    pub fn from_env() -> Self {
        Self {
            host: std::env::var("HOST").unwrap_or_else(|_| "127.0.0.1".to_string()),
            port: std::env::var("PORT")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(3001),
            db_path: PathBuf::from(
                std::env::var("DATABASE_PATH").unwrap_or_else(|_| "saladvault_server.db".to_string()),
            ),
            jwt_secret: std::env::var("JWT_SECRET")
                .unwrap_or_else(|_| "CHANGE_THIS_JWT_SECRET_IN_PRODUCTION".to_string()),
            jwt_access_lifetime_secs: std::env::var("JWT_ACCESS_LIFETIME")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(900),
            jwt_refresh_lifetime_secs: std::env::var("JWT_REFRESH_LIFETIME")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(2_592_000),
            smtp_host: std::env::var("SMTP_HOST").unwrap_or_default(),
            smtp_port: std::env::var("SMTP_PORT")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(587),
            smtp_user: std::env::var("SMTP_USER").unwrap_or_default(),
            smtp_pass: std::env::var("SMTP_PASS").unwrap_or_default(),
            smtp_from: std::env::var("SMTP_FROM")
                .unwrap_or_else(|_| "noreply@saladvault.com".to_string()),
            stripe_secret_key: std::env::var("STRIPE_SECRET_KEY").unwrap_or_default(),
            stripe_webhook_secret: std::env::var("STRIPE_WEBHOOK_SECRET").unwrap_or_default(),
            stripe_price_id_maraicher: std::env::var("STRIPE_PRICE_ID_MARAICHER").unwrap_or_default(),
            mfa_encryption_key: {
                let key_hex = std::env::var("MFA_ENCRYPTION_KEY").unwrap_or_else(|_| {
                    "0000000000000000000000000000000000000000000000000000000000000000"
                        .to_string()
                });
                let bytes = hex::decode(&key_hex).expect(
                    "MFA_ENCRYPTION_KEY must be hex-encoded (64 hex chars = 32 bytes). \
                     Generate one with: openssl rand -hex 32"
                );
                bytes
                    .try_into()
                    .expect(
                        "MFA_ENCRYPTION_KEY must be exactly 32 bytes (64 hex chars). \
                         Generate one with: openssl rand -hex 32"
                    )
            },
        }
    }

    /// Validate that production-critical secrets are neither empty, too short,
    /// nor left at an obvious default/placeholder value. Called at startup
    /// unless the operator explicitly opts into development mode
    /// (`SALADVAULT_ENV=development`).
    ///
    /// The server refuses to boot (fail-closed) if any check fails, so a
    /// missing override cannot silently leave a forgeable JWT secret or an
    /// all-zero MFA key in place (SV-H2). The previous implementation only
    /// compared the JWT secret against a single hard-coded constant, so it
    /// missed the placeholder actually shipped in `.env.docker`.
    pub fn validate_for_prod(&self) -> Result<(), String> {
        let mut problems: Vec<&str> = Vec::new();

        // JWT secret: a weak or predictable value lets an attacker forge access
        // tokens. Require a non-empty, sufficiently long, non-placeholder value.
        let jwt = self.jwt_secret.trim();
        if jwt.is_empty() {
            problems.push("JWT_SECRET (vide)");
        } else if jwt.len() < 32 {
            problems.push("JWT_SECRET (trop court : minimum 32 caracteres)");
        } else if looks_like_placeholder(jwt) {
            problems.push("JWT_SECRET (valeur placeholder/par defaut)");
        }

        // MFA encryption key: all-zero is the insecure built-in default and
        // would make TOTP secrets trivially decryptable at rest.
        if self.mfa_encryption_key == [0u8; 32] {
            problems.push("MFA_ENCRYPTION_KEY (cle nulle par defaut)");
        }

        // Stripe secrets: required for billing and for verifying webhook
        // signatures; empty values disable those protections.
        if self.stripe_webhook_secret.trim().is_empty() {
            problems.push("STRIPE_WEBHOOK_SECRET (vide)");
        }
        if self.stripe_secret_key.trim().is_empty() {
            problems.push("STRIPE_SECRET_KEY (vide)");
        }

        if problems.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "Refus de demarrage : secret(s) de production invalide(s) ou laisse(s) a leur \
                 valeur par defaut : {}. Definissez des valeurs robustes (ex. `openssl rand -hex 32`). \
                 Pour le developpement local uniquement, lancez avec SALADVAULT_ENV=development.",
                problems.join(", ")
            ))
        }
    }
}

/// Heuristic placeholder detector: returns true when a secret value contains a
/// distinctive dev/placeholder marker that essentially never occurs in a real
/// high-entropy hex/base64 secret (every marker contains an underscore or is a
/// long distinctive word, so random secrets are not false-flagged). Catches the
/// built-in default ("CHANGE_THIS_JWT_SECRET_IN_PRODUCTION"), the value shipped
/// in `.env.docker` ("dev_jwt_secret_CHANGER_AVANT_DEPLOIEMENT"), and the
/// example env placeholders ("replace_me_with_...").
fn looks_like_placeholder(value: &str) -> bool {
    let v = value.to_ascii_lowercase();
    const MARKERS: &[&str] = &[
        "change_this",
        "change_me",
        "dev_jwt",
        "dev_secret",
        "in_production",
        "avant_deploiement",
        "replace_me",
        "replace_with",
        "replace_this",
        "example_secret",
        "placeholder",
    ];
    MARKERS.iter().any(|m| v.contains(m))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A config whose secrets are all robust (should pass validation).
    fn valid_config() -> Config {
        Config {
            host: "127.0.0.1".to_string(),
            port: 3001,
            db_path: PathBuf::from(":memory:"),
            jwt_secret: "k7Qx2v9TfL4mWz8pR1nB6sJ0hC3dG5yA".to_string(), // 32 chars, non-placeholder
            jwt_access_lifetime_secs: 900,
            jwt_refresh_lifetime_secs: 2_592_000,
            smtp_host: String::new(),
            smtp_port: 587,
            smtp_user: String::new(),
            smtp_pass: String::new(),
            smtp_from: "noreply@saladvault.com".to_string(),
            mfa_encryption_key: [7u8; 32],
            stripe_secret_key: "sk_test_abc123".to_string(),
            stripe_webhook_secret: "whsec_abc123".to_string(),
            stripe_price_id_maraicher: "price_abc123".to_string(),
        }
    }

    #[test]
    fn accepts_robust_secrets() {
        assert!(valid_config().validate_for_prod().is_ok());
    }

    #[test]
    fn rejects_builtin_default_jwt_secret() {
        let mut c = valid_config();
        c.jwt_secret = "CHANGE_THIS_JWT_SECRET_IN_PRODUCTION".to_string();
        assert!(c.validate_for_prod().is_err());
    }

    #[test]
    fn rejects_env_docker_jwt_placeholder() {
        // The exact value shipped in .env.docker must be rejected (SV-H2):
        // the old equality-only check let this one through.
        let mut c = valid_config();
        c.jwt_secret = "dev_jwt_secret_CHANGER_AVANT_DEPLOIEMENT".to_string();
        assert!(c.validate_for_prod().is_err());
    }

    #[test]
    fn rejects_short_jwt_secret() {
        let mut c = valid_config();
        c.jwt_secret = "too_short".to_string();
        assert!(c.validate_for_prod().is_err());
    }

    #[test]
    fn rejects_all_zero_mfa_key() {
        let mut c = valid_config();
        c.mfa_encryption_key = [0u8; 32];
        assert!(c.validate_for_prod().is_err());
    }

    #[test]
    fn rejects_empty_stripe_secrets() {
        let mut c = valid_config();
        c.stripe_secret_key = String::new();
        assert!(c.validate_for_prod().is_err());

        let mut c2 = valid_config();
        c2.stripe_webhook_secret = "   ".to_string();
        assert!(c2.validate_for_prod().is_err());
    }

    #[test]
    fn random_secret_is_not_flagged_as_placeholder() {
        assert!(!looks_like_placeholder(
            "k7Qx2v9TfL4mWz8pR1nB6sJ0hC3dG5yA"
        ));
    }
}

use actix_web::{post, web, HttpResponse};
use base64::Engine;
use rusqlite::params;

use crate::config::Config;
use crate::error::ApiError;
use crate::middleware::auth::{create_access_token, create_refresh_token};
use crate::models::{
    AuthResponse, MfaSetupConfirmRequest, MfaSetupResponse, RegisterRequest,
    SendVerificationCodeRequest, SendVerificationCodeResponse, VerifyCodeRequest,
    VerifyCodeResponse,
};

use super::helpers::{
    base32_encode, cleanup_orphan_registration, constant_time_eq, decrypt_mfa_secret,
    encrypt_mfa_secret, generate_totp_secret, hash_token, verify_totp,
};

type DbPool = web::Data<crate::db::DbPool>;

/// POST /auth/register
///
/// Register a new server account. The client sends:
/// - blind_id: HMAC-SHA256 of email (same as desktop)
/// - auth_hash: Argon2id hash of the server password (computed client-side)
/// - auth_salt: base64-encoded salt used for Argon2id
///
/// Returns MFA setup data (TOTP secret + QR URI). No JWT is issued yet.
/// The client must call POST /auth/mfa/setup/confirm to complete registration.
#[post("/auth/register")]
pub async fn register(
    db: DbPool,
    config: web::Data<Config>,
    body: web::Json<RegisterRequest>,
) -> Result<HttpResponse, ApiError> {
    let conn = db.get().map_err(|e| ApiError::Internal(e.to_string()))?;

    // Check if user already exists
    let exists: bool = conn.query_row(
        "SELECT COUNT(*) > 0 FROM server_users WHERE blind_id = ?1",
        params![body.blind_id],
        |row| row.get(0),
    )?;

    if exists {
        return Err(ApiError::Conflict("Account already exists".to_string()));
    }

    // Check email verification — only when this server can send emails.
    // Self-hosted servers without SMTP skip the step entirely (the client
    // learns this from GET /server/info before registering).
    if config.email_verification_enabled() {
        let verified: bool = conn
            .query_row(
                "SELECT verified FROM email_verifications WHERE blind_id = ?1",
                params![body.blind_id],
                |row| row.get(0),
            )
            .unwrap_or(false);

        if !verified {
            return Err(ApiError::BadRequest("Email not verified".to_string()));
        }
    }

    // Decode auth_salt from base64
    let salt_bytes = base64::engine::general_purpose::STANDARD
        .decode(&body.auth_salt)
        .map_err(|_| ApiError::BadRequest("Invalid base64 salt".to_string()))?;

    // Store user
    conn.execute(
        "INSERT INTO server_users (blind_id, auth_hash, auth_salt) VALUES (?1, ?2, ?3)",
        params![body.blind_id, body.auth_hash, salt_bytes],
    )?;

    // Generate TOTP secret (20 bytes for SHA-1 HMAC)
    let totp_secret = generate_totp_secret();

    // Encrypt TOTP secret for at-rest storage
    let totp_secret_enc = encrypt_mfa_secret(&totp_secret, &config.mfa_encryption_key)?;

    // Store in mfa_secrets (not yet enabled)
    conn.execute(
        "INSERT INTO mfa_secrets (blind_id, totp_secret_enc, enabled) VALUES (?1, ?2, 0)",
        params![body.blind_id, totp_secret_enc],
    )?;

    // Generate MFA setup token
    let setup_token = uuid::Uuid::new_v4().to_string();
    let setup_token_hash = hash_token(&setup_token);
    let expires_at = chrono::Utc::now() + chrono::Duration::minutes(5);
    conn.execute(
        "INSERT INTO mfa_tokens (token_hash, blind_id, token_type, expires_at) VALUES (?1, ?2, 'setup', ?3)",
        params![setup_token_hash, body.blind_id, expires_at.to_rfc3339()],
    )?;

    // Build otpauth URI
    let secret_b32 = base32_encode(&totp_secret);
    let blind_id_short = &body.blind_id[..8.min(body.blind_id.len())];
    let totp_uri = format!(
        "otpauth://totp/SaladVault:{}?secret={}&issuer=SaladVault&algorithm=SHA1&digits=6&period=30",
        blind_id_short, secret_b32
    );

    // Clean up email verification record
    conn.execute(
        "DELETE FROM email_verifications WHERE blind_id = ?1",
        params![body.blind_id],
    )?;

    Ok(HttpResponse::Created().json(MfaSetupResponse {
        mfa_setup_token: setup_token,
        totp_secret_base32: secret_b32,
        totp_uri,
    }))
}

/// POST /auth/mfa/setup/confirm
///
/// Confirm MFA setup during registration. Validates the first TOTP code,
/// enables MFA, and issues JWT + refresh tokens.
#[post("/auth/mfa/setup/confirm")]
pub async fn mfa_setup_confirm(
    db: DbPool,
    config: web::Data<Config>,
    body: web::Json<MfaSetupConfirmRequest>,
) -> Result<HttpResponse, ApiError> {
    let conn = db.get().map_err(|e| ApiError::Internal(e.to_string()))?;

    let token_hash = hash_token(&body.mfa_setup_token);

    // Look up the setup token
    let (blind_id, expires_at_str, attempt_count): (String, String, i32) = conn
        .query_row(
            "SELECT blind_id, expires_at, attempt_count FROM mfa_tokens WHERE token_hash = ?1 AND token_type = 'setup'",
            params![token_hash],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(|_| ApiError::Unauthorized("Invalid MFA token".to_string()))?;

    // Check expiry
    let expires_at = chrono::DateTime::parse_from_rfc3339(&expires_at_str)
        .map_err(|_| ApiError::Internal("Invalid expiry format".to_string()))?;
    if chrono::Utc::now() > expires_at {
        cleanup_orphan_registration(&conn, &token_hash, &blind_id)?;
        return Err(ApiError::Unauthorized("MFA setup expired".to_string()));
    }

    // Check rate limit (5 attempts max)
    if attempt_count >= 5 {
        cleanup_orphan_registration(&conn, &token_hash, &blind_id)?;
        return Err(ApiError::TooManyRequests("Too many attempts".to_string()));
    }

    // Load and decrypt TOTP secret
    let totp_secret_enc: Vec<u8> = conn
        .query_row(
            "SELECT totp_secret_enc FROM mfa_secrets WHERE blind_id = ?1",
            params![blind_id],
            |row| row.get(0),
        )
        .map_err(|_| ApiError::Internal("MFA secret not found".to_string()))?;
    let totp_secret = decrypt_mfa_secret(&totp_secret_enc, &config.mfa_encryption_key)?;

    // Verify TOTP code
    if !verify_totp(&totp_secret, &body.totp_code, 1) {
        conn.execute(
            "UPDATE mfa_tokens SET attempt_count = attempt_count + 1 WHERE token_hash = ?1",
            params![token_hash],
        )?;
        return Err(ApiError::Unauthorized("Invalid TOTP code".to_string()));
    }

    // Success: enable MFA
    conn.execute(
        "UPDATE mfa_secrets SET enabled = 1 WHERE blind_id = ?1",
        params![blind_id],
    )?;

    // Delete the setup token
    conn.execute(
        "DELETE FROM mfa_tokens WHERE token_hash = ?1",
        params![token_hash],
    )?;

    // Issue JWT + refresh tokens
    let access_token = create_access_token(&blind_id, &config)?;
    let refresh_token = create_refresh_token();
    let refresh_hash = hash_token(&refresh_token);
    let rt_expires =
        chrono::Utc::now() + chrono::Duration::seconds(config.jwt_refresh_lifetime_secs);
    conn.execute(
        "INSERT INTO refresh_tokens (token_hash, blind_id, expires_at) VALUES (?1, ?2, ?3)",
        params![refresh_hash, blind_id, rt_expires.to_rfc3339()],
    )?;

    Ok(HttpResponse::Ok().json(AuthResponse {
        access_token,
        refresh_token,
    }))
}

// ── Email verification ──

/// POST /auth/email/send-code
///
/// Send a 6-digit verification code to the provided email address.
/// The email is used only for sending and is NOT stored in the database.
/// This is the only controlled exception to zero-knowledge, during registration only.
#[post("/auth/email/send-code")]
pub async fn send_verification_code(
    db: DbPool,
    config: web::Data<Config>,
    body: web::Json<SendVerificationCodeRequest>,
) -> Result<HttpResponse, ApiError> {
    // SV-L5: stricter email plausibility check than the previous `contains('@')`
    // (exactly one '@', non-empty local part, a dotted domain). The address is
    // also RFC-parsed by `lettre` before the SMTP send.
    fn is_plausible_email(email: &str) -> bool {
        let email = email.trim();
        if email.len() < 6 || email.len() > 254 {
            return false;
        }
        let mut parts = email.split('@');
        match (parts.next(), parts.next(), parts.next()) {
            (Some(local), Some(domain), None) => {
                !local.is_empty()
                    && domain.len() >= 3
                    && domain.contains('.')
                    && !domain.starts_with('.')
                    && !domain.ends_with('.')
                    && !domain.contains("..")
            }
            _ => false,
        }
    }

    if !config.email_verification_enabled() {
        return Err(ApiError::BadRequest(
            "Email verification is not enabled on this server".to_string(),
        ));
    }

    if !is_plausible_email(&body.email) {
        return Err(ApiError::BadRequest("Invalid email format".to_string()));
    }

    let conn = db.get().map_err(|e| ApiError::Internal(e.to_string()))?;

    // Rate limit: max one code per blind_id per 60 seconds
    let recent: bool = conn
        .query_row(
            "SELECT created_at > datetime('now', '-60 seconds') FROM email_verifications WHERE blind_id = ?1",
            params![body.blind_id],
            |row| row.get(0),
        )
        .unwrap_or(false);

    if recent {
        return Err(ApiError::TooManyRequests(
            "Please wait before requesting a new code".to_string(),
        ));
    }

    // Generate 6-digit code
    let code = {
        use rand::Rng;
        rand::thread_rng().gen_range(100_000..=999_999).to_string()
    };
    let code_hash = hash_token(&code);
    let expires_at = chrono::Utc::now() + chrono::Duration::minutes(5);

    // Upsert verification record
    conn.execute(
        "INSERT INTO email_verifications (blind_id, code_hash, expires_at, verified, attempt_count)
         VALUES (?1, ?2, ?3, 0, 0)
         ON CONFLICT(blind_id) DO UPDATE SET
            code_hash = excluded.code_hash,
            expires_at = excluded.expires_at,
            verified = 0,
            attempt_count = 0,
            created_at = datetime('now')",
        params![body.blind_id, code_hash, expires_at.to_rfc3339()],
    )?;

    // Send email via SMTP — the email address is NOT stored, only used for sending
    send_verification_email(&config, &body.email, &code).await?;

    Ok(HttpResponse::Ok().json(SendVerificationCodeResponse { sent: true }))
}

/// POST /auth/email/verify-code
///
/// Verify a 6-digit code previously sent via send-code.
/// On success, marks the blind_id as verified (required before /auth/register).
#[post("/auth/email/verify-code")]
pub async fn verify_code(
    db: DbPool,
    body: web::Json<VerifyCodeRequest>,
) -> Result<HttpResponse, ApiError> {
    let conn = db.get().map_err(|e| ApiError::Internal(e.to_string()))?;

    // Look up verification record
    let (code_hash, expires_at_str, attempt_count, verified): (String, String, i32, bool) = conn
        .query_row(
            "SELECT code_hash, expires_at, attempt_count, verified FROM email_verifications WHERE blind_id = ?1",
            params![body.blind_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .map_err(|_| ApiError::BadRequest("No verification pending".to_string()))?;

    // Already verified
    if verified {
        return Ok(HttpResponse::Ok().json(VerifyCodeResponse { verified: true }));
    }

    // Check expiry
    let expires_at = chrono::DateTime::parse_from_rfc3339(&expires_at_str)
        .map_err(|_| ApiError::Internal("Invalid expiry format".to_string()))?;
    if chrono::Utc::now() > expires_at {
        conn.execute(
            "DELETE FROM email_verifications WHERE blind_id = ?1",
            params![body.blind_id],
        )?;
        return Err(ApiError::Unauthorized("Verification code expired".to_string()));
    }

    // Rate limit: 5 attempts
    if attempt_count >= 5 {
        conn.execute(
            "DELETE FROM email_verifications WHERE blind_id = ?1",
            params![body.blind_id],
        )?;
        return Err(ApiError::TooManyRequests("Too many attempts".to_string()));
    }

    // Verify code (constant-time comparison)
    let provided_hash = hash_token(&body.code);
    if !constant_time_eq(provided_hash.as_bytes(), code_hash.as_bytes()) {
        conn.execute(
            "UPDATE email_verifications SET attempt_count = attempt_count + 1 WHERE blind_id = ?1",
            params![body.blind_id],
        )?;
        return Err(ApiError::Unauthorized("Invalid verification code".to_string()));
    }

    // Mark as verified
    conn.execute(
        "UPDATE email_verifications SET verified = 1 WHERE blind_id = ?1",
        params![body.blind_id],
    )?;

    Ok(HttpResponse::Ok().json(VerifyCodeResponse { verified: true }))
}

/// Send a verification email with a 6-digit code via SMTP.
async fn send_verification_email(
    config: &Config,
    recipient: &str,
    code: &str,
) -> Result<(), ApiError> {
    use lettre::message::header::ContentType;
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

    let email = Message::builder()
        .from(
            config
                .smtp_from
                .parse()
                .map_err(|_| ApiError::Internal("Invalid SMTP_FROM address".to_string()))?,
        )
        .to(recipient
            .parse()
            .map_err(|_| ApiError::BadRequest("Invalid recipient email".to_string()))?)
        .subject("SaladVault - Code de vérification")
        .header(ContentType::TEXT_PLAIN)
        .body(format!(
            "Votre code de vérification SaladVault : {code}\n\nCe code expire dans 5 minutes.\nSi vous n'avez pas demandé ce code, ignorez cet email."
        ))
        .map_err(|e| ApiError::Internal(format!("Failed to build email: {e}")))?;

    let creds = Credentials::new(config.smtp_user.clone(), config.smtp_pass.clone());

    let mailer = AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&config.smtp_host)
        .map_err(|e| ApiError::Internal(format!("SMTP relay error: {e}")))?
        .port(config.smtp_port)
        .credentials(creds)
        .build();

    mailer
        .send(email)
        .await
        .map_err(|e| ApiError::Internal(format!("Failed to send verification email: {e}")))?;

    Ok(())
}

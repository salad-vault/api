use actix_web::{post, web, HttpRequest, HttpResponse};
use base64::Engine;
use hmac::{Hmac, Mac};
use rusqlite::{params, OptionalExtension};
use sha2::Sha256;

use crate::config::Config;
use crate::error::ApiError;
use crate::middleware::auth::{create_access_token, create_refresh_token};
use crate::models::{
    AuthResponse, LoginRequest, MfaLoginChallengeResponse, MfaVerifyRequest, RefreshRequest,
};

use super::helpers::{
    constant_time_eq, decrypt_mfa_secret, extract_blind_id_from_request, hash_token,
    mfa_lock_active, record_mfa_failure, reset_mfa_failures, verify_totp,
};

type DbPool = web::Data<crate::db::DbPool>;

/// POST /auth/login
///
/// Authenticate with blind_id + auth_hash.
/// Returns an MFA challenge token instead of JWT tokens.
/// The client must call POST /auth/mfa/verify to complete login.
#[post("/auth/login")]
pub async fn login(db: DbPool, body: web::Json<LoginRequest>) -> Result<HttpResponse, ApiError> {
    let conn = db.get().map_err(|e| ApiError::Internal(e.to_string()))?;

    // Fetch stored auth_hash
    let stored_hash: String = conn
        .query_row(
            "SELECT auth_hash FROM server_users WHERE blind_id = ?1",
            params![body.blind_id],
            |row| row.get(0),
        )
        .map_err(|_| ApiError::Unauthorized("Invalid credentials".to_string()))?;

    // Constant-time comparison
    if !constant_time_eq(stored_hash.as_bytes(), body.auth_hash.as_bytes()) {
        return Err(ApiError::Unauthorized("Invalid credentials".to_string()));
    }

    // SV-H3: if this account's MFA stage is in a lockout window, refuse to issue
    // a fresh challenge. Otherwise an attacker holding a valid auth_hash could
    // loop login -> mfa_verify(x5) -> login ... to brute-force the 6-digit TOTP
    // without limit (the per-challenge attempt counter alone does not stop this).
    if mfa_lock_active(&conn, &body.blind_id)? {
        return Err(ApiError::TooManyRequests(
            "MFA temporarily locked".to_string(),
        ));
    }

    // Update last_seen_at
    conn.execute(
        "UPDATE server_users SET last_seen_at = datetime('now') WHERE blind_id = ?1",
        params![body.blind_id],
    )?;

    // Generate MFA challenge token
    let challenge_token = uuid::Uuid::new_v4().to_string();
    let challenge_hash = hash_token(&challenge_token);
    let expires_at = chrono::Utc::now() + chrono::Duration::minutes(5);

    // Clean up any existing challenge tokens for this user
    conn.execute(
        "DELETE FROM mfa_tokens WHERE blind_id = ?1 AND token_type = 'challenge'",
        params![body.blind_id],
    )?;

    conn.execute(
        "INSERT INTO mfa_tokens (token_hash, blind_id, token_type, expires_at) VALUES (?1, ?2, 'challenge', ?3)",
        params![challenge_hash, body.blind_id, expires_at.to_rfc3339()],
    )?;

    Ok(HttpResponse::Ok().json(MfaLoginChallengeResponse {
        mfa_challenge_token: challenge_token,
    }))
}

/// POST /auth/mfa/verify
///
/// Verify TOTP code during login. Issues JWT + refresh tokens on success.
#[post("/auth/mfa/verify")]
pub async fn mfa_verify(
    db: DbPool,
    config: web::Data<Config>,
    body: web::Json<MfaVerifyRequest>,
) -> Result<HttpResponse, ApiError> {
    let conn = db.get().map_err(|e| ApiError::Internal(e.to_string()))?;

    let token_hash = hash_token(&body.mfa_challenge_token);

    // Look up challenge token
    let (blind_id, expires_at_str, attempt_count): (String, String, i32) = conn
        .query_row(
            "SELECT blind_id, expires_at, attempt_count FROM mfa_tokens WHERE token_hash = ?1 AND token_type = 'challenge'",
            params![token_hash],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(|_| ApiError::Unauthorized("Invalid MFA token".to_string()))?;

    // Check expiry
    let expires_at = chrono::DateTime::parse_from_rfc3339(&expires_at_str)
        .map_err(|_| ApiError::Internal("Invalid expiry format".to_string()))?;
    if chrono::Utc::now() > expires_at {
        conn.execute(
            "DELETE FROM mfa_tokens WHERE token_hash = ?1",
            params![token_hash],
        )?;
        return Err(ApiError::Unauthorized("MFA challenge expired".to_string()));
    }

    // SV-H3: authoritative per-account lockout (survives challenge re-issuance).
    if mfa_lock_active(&conn, &blind_id)? {
        return Err(ApiError::TooManyRequests(
            "MFA temporarily locked".to_string(),
        ));
    }

    // Per-challenge rate limit (defense-in-depth, in addition to the per-account
    // counter above): 5 attempts on a single challenge token.
    if attempt_count >= 5 {
        conn.execute(
            "DELETE FROM mfa_tokens WHERE token_hash = ?1",
            params![token_hash],
        )?;
        return Err(ApiError::TooManyRequests("Too many attempts".to_string()));
    }

    // Load TOTP secret
    let totp_secret_enc: Vec<u8> = conn
        .query_row(
            "SELECT totp_secret_enc FROM mfa_secrets WHERE blind_id = ?1 AND enabled = 1",
            params![blind_id],
            |row| row.get(0),
        )
        .map_err(|_| ApiError::Internal("MFA not configured".to_string()))?;
    let totp_secret = decrypt_mfa_secret(&totp_secret_enc, &config.mfa_encryption_key)?;

    // Verify TOTP
    if !verify_totp(&totp_secret, &body.totp_code, 1) {
        conn.execute(
            "UPDATE mfa_tokens SET attempt_count = attempt_count + 1 WHERE token_hash = ?1",
            params![token_hash],
        )?;
        // SV-H3: count the failure against the account, not just the challenge.
        record_mfa_failure(&conn, &blind_id)?;
        return Err(ApiError::Unauthorized("Invalid TOTP code".to_string()));
    }

    // Success: delete challenge token and clear the per-account failure counter.
    conn.execute(
        "DELETE FROM mfa_tokens WHERE token_hash = ?1",
        params![token_hash],
    )?;
    reset_mfa_failures(&conn, &blind_id)?;

    // Issue tokens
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

/// POST /auth/refresh
///
/// Exchange a valid refresh token for a new access + refresh token pair.
/// The old refresh token is invalidated (rotation).
#[post("/auth/refresh")]
pub async fn refresh(
    db: DbPool,
    config: web::Data<Config>,
    body: web::Json<RefreshRequest>,
) -> Result<HttpResponse, ApiError> {
    let conn = db.get().map_err(|e| ApiError::Internal(e.to_string()))?;

    let refresh_hash = hash_token(&body.refresh_token);

    // Look up the refresh token
    let (blind_id, expires_at_str): (String, String) = conn
        .query_row(
            "SELECT blind_id, expires_at FROM refresh_tokens WHERE token_hash = ?1",
            params![refresh_hash],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|_| ApiError::Unauthorized("Invalid refresh token".to_string()))?;

    // Check expiry
    let expires_at = chrono::DateTime::parse_from_rfc3339(&expires_at_str)
        .map_err(|_| ApiError::Internal("Invalid expiry format".to_string()))?;
    if chrono::Utc::now() > expires_at {
        conn.execute(
            "DELETE FROM refresh_tokens WHERE token_hash = ?1",
            params![refresh_hash],
        )?;
        return Err(ApiError::Unauthorized("Refresh token expired".to_string()));
    }

    // Rotate: delete old, create new
    conn.execute(
        "DELETE FROM refresh_tokens WHERE token_hash = ?1",
        params![refresh_hash],
    )?;

    let access_token = create_access_token(&blind_id, &config)?;
    let new_refresh = create_refresh_token();
    let new_hash = hash_token(&new_refresh);
    let new_expires =
        chrono::Utc::now() + chrono::Duration::seconds(config.jwt_refresh_lifetime_secs);

    conn.execute(
        "INSERT INTO refresh_tokens (token_hash, blind_id, expires_at) VALUES (?1, ?2, ?3)",
        params![new_hash, blind_id, new_expires.to_rfc3339()],
    )?;

    Ok(HttpResponse::Ok().json(AuthResponse {
        access_token,
        refresh_token: new_refresh,
    }))
}

/// POST /auth/logout
///
/// Invalidate all refresh tokens for the current user.
/// Requires a valid JWT.
#[post("/auth/logout")]
pub async fn logout(
    db: DbPool,
    config: web::Data<Config>,
    req: HttpRequest,
) -> Result<HttpResponse, ApiError> {
    let blind_id = extract_blind_id_from_request(&req, &config)?;

    let conn = db.get().map_err(|e| ApiError::Internal(e.to_string()))?;

    conn.execute(
        "DELETE FROM refresh_tokens WHERE blind_id = ?1",
        params![blind_id],
    )?;

    Ok(HttpResponse::NoContent().finish())
}

/// GET /auth/salt/{blind_id}
///
/// Return the auth_salt for a given blind_id so the client can
/// derive the auth_hash before calling /auth/login.
#[actix_web::get("/auth/salt/{blind_id}")]
pub async fn get_salt(
    db: DbPool,
    config: web::Data<Config>,
    path: web::Path<String>,
) -> Result<HttpResponse, ApiError> {
    let blind_id = path.into_inner();
    let conn = db.get().map_err(|e| ApiError::Internal(e.to_string()))?;

    let salt_bytes: Vec<u8> = conn
        .query_row(
            "SELECT auth_salt FROM server_users WHERE blind_id = ?1",
            params![blind_id],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or_else(|| {
            // SV-L10: for an unknown account, return a deterministic pseudo-random
            // salt (HMAC of the blind_id under a server secret) instead of 404, so
            // this endpoint is not an account-existence oracle. A subsequent
            // /auth/login still returns a generic 401 for both unknown and bad-hash.
            let mut mac = <Hmac<Sha256>>::new_from_slice(config.jwt_secret.as_bytes())
                .expect("HMAC accepts any key length");
            mac.update(b"saladvault:auth_salt_decoy:");
            mac.update(blind_id.as_bytes());
            mac.finalize().into_bytes().to_vec()
        });

    let salt_b64 = base64::engine::general_purpose::STANDARD.encode(&salt_bytes);

    Ok(HttpResponse::Ok().json(serde_json::json!({ "auth_salt": salt_b64 })))
}

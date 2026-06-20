use actix_web::HttpRequest;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rusqlite::{params, OptionalExtension};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::config::Config;
use crate::error::ApiError;
use crate::middleware::auth::validate_token;

/// SHA-256 hex digest of the input token. Used to store tokens at rest so a
/// read-only DB leak cannot reveal the raw token values.
pub(super) fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

/// Constant-time byte equality. Use for comparing hashes, TOTP codes, etc.
pub(super) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Extract blind_id from JWT in Authorization header.
pub fn extract_blind_id_from_request(
    req: &HttpRequest,
    config: &Config,
) -> Result<String, ApiError> {
    let auth_header = req
        .headers()
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::Unauthorized("Missing Authorization header".to_string()))?;

    let token = auth_header
        .strip_prefix("Bearer ")
        .ok_or_else(|| ApiError::Unauthorized("Invalid Authorization format".to_string()))?;

    let claims = validate_token(token, config)?;
    Ok(claims.sub)
}

// ── TOTP ──

/// Generate a 20-byte random TOTP secret (SHA-1 HMAC key size).
pub(super) fn generate_totp_secret() -> [u8; 20] {
    let mut secret = [0u8; 20];
    rand::thread_rng().fill_bytes(&mut secret);
    secret
}

/// Base32-encode bytes (RFC 4648, no padding, uppercase).
pub(super) fn base32_encode(data: &[u8]) -> String {
    data_encoding::BASE32_NOPAD.encode(data)
}

/// Encrypt a TOTP secret for at-rest storage (AES-256-GCM via the shared
/// at-rest crypto helper).
pub(super) fn encrypt_mfa_secret(secret: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, ApiError> {
    crate::crypto::encrypt_at_rest(secret, key)
}

/// Decrypt a TOTP secret from at-rest storage.
pub(super) fn decrypt_mfa_secret(data: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, ApiError> {
    crate::crypto::decrypt_at_rest(data, key)
}

/// Verify a TOTP code with the given ±skew tolerance (number of 30-second steps).
pub(super) fn verify_totp(secret: &[u8], code: &str, skew: u64) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let current_step = now / 30;

    for step in (current_step.saturating_sub(skew))..=(current_step + skew) {
        let expected = generate_totp_code(secret, step);
        if constant_time_eq(expected.as_bytes(), code.as_bytes()) {
            return true;
        }
    }
    false
}

/// Generate a 6-digit TOTP code for a given time step (RFC 6238 / RFC 4226).
fn generate_totp_code(secret: &[u8], step: u64) -> String {
    let step_bytes = step.to_be_bytes();
    let mut mac =
        <Hmac<Sha1> as Mac>::new_from_slice(secret).expect("HMAC-SHA1 accepts any key length");
    mac.update(&step_bytes);
    let result = mac.finalize().into_bytes();

    let offset = (result[19] & 0x0f) as usize;
    let code = ((result[offset] as u32 & 0x7f) << 24)
        | ((result[offset + 1] as u32) << 16)
        | ((result[offset + 2] as u32) << 8)
        | (result[offset + 3] as u32);
    let code = code % 1_000_000;
    format!("{:06}", code)
}

// ── MFA lockout (SV-H3) ──

/// Max consecutive failed TOTP verifications, per account (blind_id), before the
/// MFA stage is temporarily locked. Keyed on the account rather than the
/// disposable challenge token so re-issuing a challenge via /auth/login cannot
/// reset the count (SV-H3).
pub(super) const MAX_MFA_FAILURES: i64 = 5;

/// Cooldown window (minutes) applied once `MAX_MFA_FAILURES` is reached.
pub(super) const MFA_LOCKOUT_MINUTES: i64 = 15;

/// Returns true if the account's MFA stage is currently within a lockout window.
/// A missing row or NULL lock timestamp means "not locked".
pub(super) fn mfa_lock_active(
    conn: &rusqlite::Connection,
    blind_id: &str,
) -> Result<bool, ApiError> {
    let locked_until: Option<String> = conn
        .query_row(
            "SELECT mfa_locked_until FROM server_users WHERE blind_id = ?1",
            params![blind_id],
            |row| row.get(0),
        )
        .optional()?
        .flatten();

    match locked_until {
        Some(ts) => {
            let until = chrono::DateTime::parse_from_rfc3339(&ts)
                .map_err(|_| ApiError::Internal("Invalid MFA lock timestamp".to_string()))?;
            Ok(chrono::Utc::now() < until)
        }
        None => Ok(false),
    }
}

/// Record a failed TOTP verification for an account. Once the threshold is
/// reached, the account's MFA stage is locked for `MFA_LOCKOUT_MINUTES` and the
/// counter is reset so the next window starts fresh.
pub(super) fn record_mfa_failure(
    conn: &rusqlite::Connection,
    blind_id: &str,
) -> Result<(), ApiError> {
    conn.execute(
        "UPDATE server_users SET mfa_failed_attempts = mfa_failed_attempts + 1 WHERE blind_id = ?1",
        params![blind_id],
    )?;

    let attempts: i64 = conn
        .query_row(
            "SELECT mfa_failed_attempts FROM server_users WHERE blind_id = ?1",
            params![blind_id],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or(0);

    if attempts >= MAX_MFA_FAILURES {
        let locked_until = chrono::Utc::now() + chrono::Duration::minutes(MFA_LOCKOUT_MINUTES);
        conn.execute(
            "UPDATE server_users SET mfa_locked_until = ?2, mfa_failed_attempts = 0 WHERE blind_id = ?1",
            params![blind_id, locked_until.to_rfc3339()],
        )?;
    }
    Ok(())
}

/// Clear an account's MFA failure counter and lock (called after a successful
/// TOTP verification).
pub(super) fn reset_mfa_failures(
    conn: &rusqlite::Connection,
    blind_id: &str,
) -> Result<(), ApiError> {
    conn.execute(
        "UPDATE server_users SET mfa_failed_attempts = 0, mfa_locked_until = NULL WHERE blind_id = ?1",
        params![blind_id],
    )?;
    Ok(())
}

// ── Orphan cleanup ──

/// Cleanup a single orphaned registration (user + mfa_secret + mfa_token).
pub(super) fn cleanup_orphan_registration(
    conn: &rusqlite::Connection,
    token_hash: &str,
    blind_id: &str,
) -> Result<(), ApiError> {
    conn.execute(
        "DELETE FROM mfa_tokens WHERE token_hash = ?1",
        params![token_hash],
    )?;
    conn.execute(
        "DELETE FROM mfa_secrets WHERE blind_id = ?1",
        params![blind_id],
    )?;
    conn.execute(
        "DELETE FROM server_users WHERE blind_id = ?1",
        params![blind_id],
    )?;
    Ok(())
}

/// Cleanup orphaned registrations (called periodically from background task).
/// Deletes users whose MFA was never enabled and whose setup token has expired.
pub fn cleanup_orphan_registrations(pool: &crate::db::DbPool) {
    let Ok(conn) = pool.get() else { return };
    let result = conn.execute_batch(
        "DELETE FROM server_users WHERE blind_id IN (
            SELECT ms.blind_id FROM mfa_secrets ms
            LEFT JOIN mfa_tokens mt ON ms.blind_id = mt.blind_id AND mt.token_type = 'setup'
            WHERE ms.enabled = 0
            AND (mt.token_hash IS NULL OR mt.expires_at < datetime('now'))
        );
        DELETE FROM mfa_tokens WHERE expires_at < datetime('now');
        DELETE FROM email_verifications WHERE expires_at < datetime('now') AND verified = 0;",
    );
    if let Err(e) = result {
        log::error!("Failed to cleanup orphan registrations: {e}");
    }
}

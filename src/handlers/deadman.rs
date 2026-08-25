use actix_web::{get, post, put, web, HttpRequest, HttpResponse};
use base64::Engine;
use rusqlite::params;

use crate::config::Config;
use crate::error::ApiError;
use crate::handlers::auth::extract_blind_id_from_request;
use crate::models::{DeadmanConfigRequest, DeadmanStatusResponse, HeartbeatResponse};

type DbPool = web::Data<crate::db::DbPool>;

/// Tag prefixing an at-rest-encrypted recipient email, so reads can tell
/// encrypted values apart from legacy plaintext ones (SV-H7).
const RECIPIENT_ENC_PREFIX: &str = "enc:v1:";

/// Encrypt a recipient email for at-rest storage (SV-H7). Empty stays empty
/// (the "unset" sentinel used by the trigger query). Format: `enc:v1:<base64>`.
fn encrypt_recipient(email: &str, key: &[u8; 32]) -> Result<String, ApiError> {
    if email.is_empty() {
        return Ok(String::new());
    }
    let ct = crate::crypto::encrypt_at_rest(email.as_bytes(), key)?;
    Ok(format!(
        "{RECIPIENT_ENC_PREFIX}{}",
        base64::engine::general_purpose::STANDARD.encode(ct)
    ))
}

/// Decrypt a stored recipient email. Legacy plaintext values (written before
/// SV-H7, without the prefix) are returned unchanged for backward compatibility.
fn decrypt_recipient(stored: &str, key: &[u8; 32]) -> Result<String, ApiError> {
    match stored.strip_prefix(RECIPIENT_ENC_PREFIX) {
        Some(b64) => {
            let ct = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|_| ApiError::Internal("Invalid recipient ciphertext".to_string()))?;
            let pt = crate::crypto::decrypt_at_rest(&ct, key)?;
            String::from_utf8(pt)
                .map_err(|_| ApiError::Internal("Invalid recipient encoding".to_string()))
        }
        None => Ok(stored.to_string()),
    }
}

/// One-time migration (SV-H7): encrypt any legacy plaintext recipient emails at
/// rest. Safe to run on every startup — only touches rows still in clear.
pub fn migrate_plaintext_recipient_emails(pool: &crate::db::DbPool, key: &[u8; 32]) {
    let Ok(conn) = pool.get() else {
        return;
    };

    let legacy: Vec<(String, String)> = {
        let mut stmt = match conn.prepare(
            "SELECT blind_id, recipient_email FROM deadman_config
             WHERE recipient_email != '' AND recipient_email NOT LIKE 'enc:v1:%'",
        ) {
            Ok(s) => s,
            Err(e) => {
                log::error!("Deadman email migration query error: {e}");
                return;
            }
        };
        let rows = match stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?))) {
            Ok(it) => it.filter_map(|r| r.ok()).collect(),
            Err(e) => {
                log::error!("Deadman email migration iteration error: {e}");
                return;
            }
        };
        rows
    };

    let mut migrated = 0u32;
    for (blind_id, plaintext) in legacy {
        match encrypt_recipient(&plaintext, key) {
            Ok(enc) => {
                if conn
                    .execute(
                        "UPDATE deadman_config SET recipient_email = ?2 WHERE blind_id = ?1",
                        params![blind_id, enc],
                    )
                    .is_ok()
                {
                    migrated += 1;
                }
            }
            Err(e) => log::error!("Deadman email migration encrypt error: {e}"),
        }
    }

    if migrated > 0 {
        log::info!("Encrypted {migrated} legacy Dead Man's Switch recipient email(s) at rest");
    }
}

/// POST /deadman/heartbeat
///
/// Update the user's last_seen_at timestamp.
/// Called by the desktop client after each unlock or periodically.
#[post("/deadman/heartbeat")]
pub async fn heartbeat(
    db: DbPool,
    config: web::Data<Config>,
    req: HttpRequest,
) -> Result<HttpResponse, ApiError> {
    let blind_id = extract_blind_id_from_request(&req, &config)?;

    let conn = db
        .get()
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    conn.execute(
        "UPDATE server_users SET last_seen_at = datetime('now') WHERE blind_id = ?1",
        params![blind_id],
    )?;

    let last_seen_at: String = conn
        .query_row(
            "SELECT last_seen_at FROM server_users WHERE blind_id = ?1",
            params![blind_id],
            |row| row.get(0),
        )
        .map_err(|_| ApiError::NotFound("User not found".to_string()))?;

    Ok(HttpResponse::Ok().json(HeartbeatResponse { last_seen_at }))
}

/// GET /deadman/status
///
/// Return the Dead Man's Switch status for the authenticated user.
#[get("/deadman/status")]
pub async fn status(
    db: DbPool,
    config: web::Data<Config>,
    req: HttpRequest,
) -> Result<HttpResponse, ApiError> {
    let blind_id = extract_blind_id_from_request(&req, &config)?;

    let conn = db
        .get()
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    let last_seen_at: String = conn
        .query_row(
            "SELECT last_seen_at FROM server_users WHERE blind_id = ?1",
            params![blind_id],
            |row| row.get(0),
        )
        .map_err(|_| ApiError::NotFound("User not found".to_string()))?;

    // Check if deadman config exists
    let dm_config: Option<(bool, u32)> = conn
        .query_row(
            "SELECT enabled, inactivity_days FROM deadman_config WHERE blind_id = ?1",
            params![blind_id],
            |row| {
                let enabled: bool = row.get(0)?;
                let days: u32 = row.get(1)?;
                Ok((enabled, days))
            },
        )
        .ok();

    let (enabled, inactivity_days) = dm_config.unwrap_or((false, 90));

    Ok(HttpResponse::Ok().json(DeadmanStatusResponse {
        enabled,
        inactivity_days,
        last_seen_at,
    }))
}

/// PUT /deadman/config
///
/// Update the Dead Man's Switch configuration.
/// SV-H7: the recipient_email is encrypted at rest (AES-256-GCM, server key)
/// before storage. It is not zero-knowledge — the server must read it to send
/// the recovery email — but a read-only database leak no longer reveals it.
/// The recovery_blob_enc is an opaque encrypted blob the server cannot read.
#[put("/deadman/config")]
pub async fn update_config(
    db: DbPool,
    config: web::Data<Config>,
    req: HttpRequest,
    body: web::Json<DeadmanConfigRequest>,
) -> Result<HttpResponse, ApiError> {
    let blind_id = extract_blind_id_from_request(&req, &config)?;

    // SV-L11: reject a malformed recovery blob instead of silently storing NULL,
    // which would leave the Dead Man's Switch permanently unable to fire while
    // the API still returned 200 ("config saved").
    let recovery_blob: Option<Vec<u8>> = match body.recovery_blob_enc.as_ref() {
        Some(b64) => Some(
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|_| ApiError::BadRequest("Invalid recovery blob encoding".to_string()))?,
        ),
        None => None,
    };

    // SV-H7: encrypt the recipient email at rest before it touches the DB.
    let recipient_email_enc = encrypt_recipient(&body.recipient_email, &config.mfa_encryption_key)?;

    let conn = db
        .get()
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    conn.execute(
        "INSERT INTO deadman_config (blind_id, enabled, inactivity_days, recipient_email, recovery_blob_enc)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(blind_id) DO UPDATE SET
            enabled = excluded.enabled,
            inactivity_days = excluded.inactivity_days,
            recipient_email = excluded.recipient_email,
            recovery_blob_enc = excluded.recovery_blob_enc,
            triggered = 0",
        params![
            blind_id,
            body.enabled,
            body.inactivity_days,
            recipient_email_enc,
            recovery_blob,
        ],
    )?;

    Ok(HttpResponse::Ok().finish())
}

/// Check all Dead Man's Switch configurations and send emails
/// for users who exceeded their inactivity threshold.
///
/// This function is meant to be called periodically (e.g. every hour)
/// from a background task spawned at server startup.
pub async fn check_deadman_triggers(
    db: &crate::db::DbPool,
    config: &Config,
) {
    let results = {
        let conn = match db.get() {
            Ok(c) => c,
            Err(_) => return,
        };

        let mut stmt = match conn.prepare(
            "SELECT dc.blind_id, dc.inactivity_days, dc.recipient_email, dc.recovery_blob_enc,
                    su.last_seen_at
             FROM deadman_config dc
             JOIN server_users su ON su.blind_id = dc.blind_id
             WHERE dc.enabled = 1
               AND dc.triggered = 0
               AND dc.recipient_email != ''
               AND dc.recovery_blob_enc IS NOT NULL",
        ) {
            Ok(s) => s,
            Err(e) => {
                log::error!("Dead Man's Switch query error: {e}");
                return;
            }
        };

        let rows: Vec<(String, u32, String, Vec<u8>, String)> = match stmt.query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        }) {
            Ok(iter) => iter.filter_map(|r| r.ok()).collect(),
            Err(e) => {
                log::error!("Dead Man's Switch row iteration error: {e}");
                return;
            }
        };

        rows
    };

    for (blind_id, inactivity_days, recipient_email_stored, recovery_blob, last_seen_at) in results {
        // Parse last_seen_at
        let last_seen = match chrono::NaiveDateTime::parse_from_str(&last_seen_at, "%Y-%m-%d %H:%M:%S") {
            Ok(dt) => dt.and_utc(),
            Err(_) => continue,
        };

        let threshold = chrono::Utc::now()
            - chrono::Duration::days(inactivity_days as i64);

        if last_seen < threshold {
            // SV-H7: decrypt the recipient email (stored encrypted at rest).
            let recipient_email =
                match decrypt_recipient(&recipient_email_stored, &config.mfa_encryption_key) {
                    Ok(e) => e,
                    Err(e) => {
                        log::error!("Dead Man's Switch recipient decrypt failed: {e}");
                        continue;
                    }
                };

            // SV-H7: do not log account identifiers (blind_id) or PII in a
            // Zero-Knowledge product. A generic line is enough for operations.
            log::warn!("Dead Man's Switch threshold exceeded; sending recovery email");

            // Send email
            if send_recovery_email(config, &recipient_email, &recovery_blob).await {
                // Mark as triggered so we don't send again
                if let Ok(conn) = db.get() {
                    let _ = conn.execute(
                        "UPDATE deadman_config SET triggered = 1 WHERE blind_id = ?1",
                        params![blind_id],
                    );
                }
            }
        }
    }
}

/// Send the encrypted recovery blob to the recipient via SMTP.
async fn send_recovery_email(config: &Config, recipient: &str, recovery_blob: &[u8]) -> bool {
    use lettre::message::header::ContentType;
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

    if config.smtp_host.is_empty() {
        log::warn!("SMTP not configured, skipping Dead Man's Switch email");
        return false;
    }

    let blob_b64 = base64::engine::general_purpose::STANDARD.encode(recovery_blob);

    let email = match Message::builder()
        .from(
            config
                .smtp_from
                .parse()
                .unwrap_or_else(|_| "noreply@saladvault.com".parse().unwrap()),
        )
        .to(match recipient.parse() {
            Ok(addr) => addr,
            Err(_) => {
                // SV-H7: never log the recipient email (third-party PII).
                log::error!("Invalid recipient email format in Dead Man's Switch config");
                return false;
            }
        })
        .subject("SaladVault - Kit de Secours (Dead Man's Switch)")
        .header(ContentType::TEXT_PLAIN)
        .body(format!(
            "Ce message a ete envoye automatiquement par SaladVault.\n\n\
             Le proprietaire de ce coffre-fort n'a pas ete actif depuis la periode configuree.\n\n\
             Voici le kit de secours chiffre (base64) :\n\n\
             {blob_b64}\n\n\
             Pour dechiffrer ces donnees, vous aurez besoin du mot de passe \
             que le proprietaire vous a communique."
        )) {
        Ok(e) => e,
        Err(err) => {
            log::error!("Failed to build email: {err}");
            return false;
        }
    };

    let creds = Credentials::new(config.smtp_user.clone(), config.smtp_pass.clone());

    let mailer = match AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&config.smtp_host) {
        Ok(builder) => builder
            .port(config.smtp_port)
            .credentials(creds)
            .build(),
        Err(err) => {
            log::error!("Failed to create SMTP transport: {err}");
            return false;
        }
    };

    match mailer.send(email).await {
        Ok(_) => {
            // SV-H7: do not log the recipient email (third-party PII).
            log::info!("Dead Man's Switch recovery email sent");
            true
        }
        Err(err) => {
            log::error!("Failed to send Dead Man's Switch email: {err}");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recipient_round_trip_is_encrypted() {
        let key = [5u8; 32];
        let enc = encrypt_recipient("contact@example.com", &key).unwrap();
        assert!(enc.starts_with(RECIPIENT_ENC_PREFIX));
        assert!(!enc.contains("contact@example.com"));
        assert_eq!(decrypt_recipient(&enc, &key).unwrap(), "contact@example.com");
    }

    #[test]
    fn empty_recipient_stays_empty() {
        // Empty is the "unset" sentinel the trigger query relies on.
        assert_eq!(encrypt_recipient("", &[5u8; 32]).unwrap(), "");
    }

    #[test]
    fn legacy_plaintext_passes_through() {
        // Values stored before SV-H7 have no prefix and must remain readable.
        assert_eq!(
            decrypt_recipient("legacy@example.com", &[5u8; 32]).unwrap(),
            "legacy@example.com"
        );
    }
}

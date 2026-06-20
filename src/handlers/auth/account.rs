use actix_web::{post, web, HttpRequest, HttpResponse};
use rusqlite::params;

use crate::config::Config;
use crate::error::ApiError;
use crate::models::{DeleteAccountRequest, DeleteAccountResponse};

use super::helpers::{
    decrypt_mfa_secret, extract_blind_id_from_request, mfa_lock_active, record_mfa_failure,
    verify_totp,
};

type DbPool = web::Data<crate::db::DbPool>;

/// POST /auth/account/delete
///
/// Delete the authenticated user's account. Requires a valid TOTP code.
/// Cancels any active Stripe subscription (best-effort) and deletes all
/// user data from the database (cascading FKs handle related tables).
#[post("/auth/account/delete")]
pub async fn delete_account(
    db: DbPool,
    config: web::Data<Config>,
    req: HttpRequest,
    body: web::Json<DeleteAccountRequest>,
) -> Result<HttpResponse, ApiError> {
    let blind_id = extract_blind_id_from_request(&req, &config)?;

    let conn = db.get().map_err(|e| ApiError::Internal(e.to_string()))?;

    // SV-M8: per-account MFA lockout (shared with login MFA via SV-H3). Account
    // deletion is destructive, so throttle TOTP guessing here too.
    if mfa_lock_active(&conn, &blind_id)? {
        return Err(ApiError::TooManyRequests("Too many attempts".to_string()));
    }

    // Load and decrypt TOTP secret
    let totp_secret_enc: Vec<u8> = conn
        .query_row(
            "SELECT totp_secret_enc FROM mfa_secrets WHERE blind_id = ?1 AND enabled = 1",
            params![blind_id],
            |row| row.get(0),
        )
        .map_err(|_| ApiError::Unauthorized("Invalid credentials".to_string()))?;
    let totp_secret = decrypt_mfa_secret(&totp_secret_enc, &config.mfa_encryption_key)?;

    // Verify TOTP code
    if !verify_totp(&totp_secret, &body.totp_code, 1) {
        record_mfa_failure(&conn, &blind_id)?; // SV-M8
        return Err(ApiError::Unauthorized("Invalid credentials".to_string()));
    }

    // Cancel Stripe subscription if active (best-effort)
    if !config.stripe_secret_key.is_empty() {
        let stripe_data: Option<(String, Option<String>)> = conn
            .query_row(
                "SELECT stripe_customer_id, stripe_subscription_id FROM subscriptions WHERE blind_id = ?1",
                params![blind_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .ok();

        if let Some((customer_id, sub_id)) = stripe_data {
            let client = reqwest::Client::new();

            // Cancel subscription if exists
            if let Some(ref sid) = sub_id {
                if !sid.is_empty() {
                    let _ = client
                        .delete(format!("https://api.stripe.com/v1/subscriptions/{sid}"))
                        .header("Authorization", format!("Bearer {}", config.stripe_secret_key))
                        .send()
                        .await;
                }
            }

            // Delete Stripe customer
            if !customer_id.is_empty() {
                let _ = client
                    .delete(format!("https://api.stripe.com/v1/customers/{customer_id}"))
                    .header("Authorization", format!("Bearer {}", config.stripe_secret_key))
                    .send()
                    .await;
            }
        }
    }

    // Delete user — CASCADE handles all related tables
    conn.execute(
        "DELETE FROM server_users WHERE blind_id = ?1",
        params![blind_id],
    )?;

    log::info!(
        "Account deleted: blind_id={}",
        &blind_id[..8.min(blind_id.len())]
    );

    Ok(HttpResponse::Ok().json(DeleteAccountResponse { deleted: true }))
}

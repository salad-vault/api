//! Integration tests for the SaladVault API.
//!
//! Uses actix_web::test with an in-memory SQLite database.
//! Tests the full flow: health → register → MFA confirm → login → sync.

use actix_web::{test, web, App};
use base64::Engine;
use hmac::{Hmac, Mac};
use sha1::Sha1;

use crate::config::Config;
use crate::db;
use crate::routes;

/// Build a test config with known secrets.
fn test_config() -> Config {
    Config {
        host: "127.0.0.1".to_string(),
        port: 3001,
        db_path: std::path::PathBuf::from(":memory:"),
        jwt_secret: "test_jwt_secret_for_integration_tests".to_string(),
        jwt_access_lifetime_secs: 900,
        jwt_refresh_lifetime_secs: 2_592_000,
        smtp_host: String::new(),
        smtp_port: 587,
        smtp_user: String::new(),
        smtp_pass: String::new(),
        smtp_from: "test@saladvault.com".to_string(),
        mfa_encryption_key: [0x42u8; 32],
        stripe_secret_key: String::new(),
        stripe_webhook_secret: String::new(),
        stripe_price_id_maraicher: String::new(),
    }
}

/// Generate a 6-digit TOTP code for a given secret and time step (RFC 6238).
fn generate_test_totp(secret: &[u8], step: u64) -> String {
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
    format!("{:06}", code % 1_000_000)
}

/// Decrypt a TOTP secret encrypted with AES-256-GCM (same as handlers::auth).
fn decrypt_totp_secret(data: &[u8], key: &[u8; 32]) -> Vec<u8> {
    use aes_gcm::aead::Aead;
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
    let (nonce_bytes, ciphertext) = data.split_at(12);
    let cipher = Aes256Gcm::new_from_slice(key).unwrap();
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher.decrypt(nonce, ciphertext).unwrap()
}

/// Seed a verified `email_verifications` row so `/auth/register` passes its
/// email-verification gate. The real flow performs this via the
/// send-code / verify-code endpoints; tests short-circuit it.
fn seed_verified_email(pool: &db::DbPool, blind_id: &str) {
    let conn = pool.get().unwrap();
    conn.execute(
        "INSERT INTO email_verifications (blind_id, code_hash, expires_at, verified)
         VALUES (?1, '', datetime('now', '+5 minutes'), 1)",
        rusqlite::params![blind_id],
    )
    .unwrap();
}

/// Build a valid Stripe webhook signature header (`t=…,v1=…`) for a payload.
fn stripe_sig(secret: &str, ts: i64, payload: &str) -> String {
    use sha2::Sha256;
    let signed = format!("{ts}.{payload}");
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(signed.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    format!("t={ts},v1={sig}")
}

// ── Tests ──

#[actix_web::test]
async fn test_health_endpoint() {
    let pool = db::create_pool_in_memory().unwrap();
    let db_data = web::Data::new(pool);
    let config_data = web::Data::new(test_config());
    let app = test::init_service(
        App::new()
            .app_data(db_data)
            .app_data(config_data)
            .configure(routes::configure),
    )
    .await;

    let req = test::TestRequest::get().uri("/health").to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["status"], "ok");
}

#[actix_web::test]
async fn test_register_duplicate_rejected() {
    let pool = db::create_pool_in_memory().unwrap();
    let db_data = web::Data::new(pool);
    let config_data = web::Data::new(test_config());
    let app = test::init_service(
        App::new()
            .app_data(db_data.clone())
            .app_data(config_data)
            .configure(routes::configure),
    )
    .await;

    let b64 = base64::engine::general_purpose::STANDARD;
    let salt = b64.encode([0u8; 32]);

    // /auth/register requires a prior verified email (real flow: send/verify code).
    seed_verified_email(db_data.get_ref(), "test_blind_id_001");

    let register_body = serde_json::json!({
        "blind_id": "test_blind_id_001",
        "auth_hash": "fakehash123",
        "auth_salt": salt,
    });

    // First registration should succeed (201)
    let req = test::TestRequest::post()
        .uri("/auth/register")
        .set_json(&register_body)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 201);

    // Second registration with same blind_id should fail (409 Conflict)
    let req = test::TestRequest::post()
        .uri("/auth/register")
        .set_json(&register_body)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 409);
}

#[actix_web::test]
async fn test_full_register_mfa_login_sync_flow() {
    let pool = db::create_pool_in_memory().expect("Failed to create in-memory pool");
    let db_data = web::Data::new(pool);
    let config = test_config();
    let config_data = web::Data::new(config.clone());

    let app = test::init_service(
        App::new()
            .app_data(db_data.clone())
            .app_data(config_data)
            .configure(routes::configure),
    )
    .await;

    let b64 = base64::engine::general_purpose::STANDARD;
    let salt = b64.encode([0u8; 32]);
    let blind_id = "full_flow_test_blind_id";
    seed_verified_email(db_data.get_ref(), blind_id);

    // ── Step 1: Register ──
    let req = test::TestRequest::post()
        .uri("/auth/register")
        .set_json(serde_json::json!({
            "blind_id": blind_id,
            "auth_hash": "argon2_hash_placeholder",
            "auth_salt": salt,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 201);
    let body: serde_json::Value = test::read_body_json(resp).await;
    let mfa_setup_token = body["mfa_setup_token"].as_str().unwrap().to_string();

    // ── Step 2: Retrieve TOTP secret from DB and generate valid code ──
    let totp_secret = {
        let conn = db_data.get().unwrap();
        let enc: Vec<u8> = conn
            .query_row(
                "SELECT totp_secret_enc FROM mfa_secrets WHERE blind_id = ?1",
                rusqlite::params![blind_id],
                |row| row.get(0),
            )
            .unwrap();
        decrypt_totp_secret(&enc, &config.mfa_encryption_key)
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let totp_code = generate_test_totp(&totp_secret, now / 30);

    // ── Step 3: Confirm MFA setup ──
    let req = test::TestRequest::post()
        .uri("/auth/mfa/setup/confirm")
        .set_json(serde_json::json!({
            "mfa_setup_token": mfa_setup_token,
            "totp_code": totp_code,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    let _initial_access = body["access_token"].as_str().unwrap().to_string();
    let refresh_token = body["refresh_token"].as_str().unwrap().to_string();

    // ── Step 4: Login (step 1 — get MFA challenge) ──
    let req = test::TestRequest::post()
        .uri("/auth/login")
        .set_json(serde_json::json!({
            "blind_id": blind_id,
            "auth_hash": "argon2_hash_placeholder",
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    let mfa_challenge_token = body["mfa_challenge_token"].as_str().unwrap().to_string();

    // ── Step 5: Verify MFA to complete login ──
    let totp_code = generate_test_totp(&totp_secret, now / 30);
    let req = test::TestRequest::post()
        .uri("/auth/mfa/verify")
        .set_json(serde_json::json!({
            "mfa_challenge_token": mfa_challenge_token,
            "totp_code": totp_code,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    let access_token = body["access_token"].as_str().unwrap().to_string();

    // ── Step 5b: Insert active subscription for sync tests ──
    {
        let conn = db_data.get().unwrap();
        conn.execute(
            "INSERT INTO subscriptions (blind_id, stripe_customer_id, plan, status) VALUES (?1, 'cus_test', 'maraicher', 'active')",
            rusqlite::params![blind_id],
        ).unwrap();
    }

    // ── Step 6: Sync — push a vault blob ──
    let vault_data = b64.encode(b"encrypted_vault_data_here");
    let req = test::TestRequest::put()
        .uri("/sync/vault")
        .insert_header(("Authorization", format!("Bearer {access_token}")))
        .set_json(serde_json::json!({
            "vault_blob": vault_data,
            "version": 1,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["version"], 1);

    // ── Step 7: Sync — pull the vault back ──
    let req = test::TestRequest::get()
        .uri("/sync/vault")
        .insert_header(("Authorization", format!("Bearer {access_token}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["vault_blob"], vault_data);
    assert_eq!(body["version"], 1);

    // ── Step 8: Sync status ──
    let req = test::TestRequest::get()
        .uri("/sync/status")
        .insert_header(("Authorization", format!("Bearer {access_token}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["version"], 1);

    // ── Step 8b: Dead Man's Switch config — recipient email encrypted at rest (SV-H7) ──
    let req = test::TestRequest::put()
        .uri("/deadman/config")
        .insert_header(("Authorization", format!("Bearer {access_token}")))
        .set_json(serde_json::json!({
            "enabled": true,
            "inactivity_days": 30,
            "recipient_email": "heir@example.com",
            "recovery_blob_enc": b64.encode(b"opaque_recovery_blob"),
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 200);
    {
        let conn = db_data.get().unwrap();
        let stored: String = conn
            .query_row(
                "SELECT recipient_email FROM deadman_config WHERE blind_id = ?1",
                rusqlite::params![blind_id],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            stored.starts_with("enc:v1:"),
            "recipient email must be encrypted at rest"
        );
        assert!(
            !stored.contains("heir@example.com"),
            "plaintext recipient email must not be stored"
        );
    }

    // ── Step 9: Refresh token ──
    let req = test::TestRequest::post()
        .uri("/auth/refresh")
        .set_json(serde_json::json!({
            "refresh_token": refresh_token,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 200);

    // ── Step 10: Logout ──
    let req = test::TestRequest::post()
        .uri("/auth/logout")
        .insert_header(("Authorization", format!("Bearer {access_token}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 204);
}

#[actix_web::test]
async fn test_sync_without_auth_rejected() {
    let pool = db::create_pool_in_memory().unwrap();
    let db_data = web::Data::new(pool);
    let config_data = web::Data::new(test_config());
    let app = test::init_service(
        App::new()
            .app_data(db_data)
            .app_data(config_data)
            .configure(routes::configure),
    )
    .await;

    // No Authorization header → should fail
    let req = test::TestRequest::get().uri("/sync/vault").to_request();
    let resp: actix_web::dev::ServiceResponse = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 401);
}

#[actix_web::test]
async fn test_login_nonexistent_user_rejected() {
    let pool = db::create_pool_in_memory().unwrap();
    let db_data = web::Data::new(pool);
    let config_data = web::Data::new(test_config());
    let app = test::init_service(
        App::new()
            .app_data(db_data)
            .app_data(config_data)
            .configure(routes::configure),
    )
    .await;

    let req = test::TestRequest::post()
        .uri("/auth/login")
        .set_json(serde_json::json!({
            "blind_id": "nonexistent_user",
            "auth_hash": "fakehash",
        }))
        .to_request();
    let resp: actix_web::dev::ServiceResponse = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 401);
}

#[actix_web::test]
async fn test_mfa_lockout_blocks_challenge_reissue() {
    // SV-H3: after 5 wrong TOTP attempts the account's MFA stage is locked, and
    // a fresh /auth/login must refuse to issue a new challenge (429). This is the
    // core guarantee: re-issuing a challenge cannot reset the per-account
    // attempt counter to brute-force the 6-digit TOTP.
    let pool = db::create_pool_in_memory().expect("Failed to create in-memory pool");
    let db_data = web::Data::new(pool);
    let config = test_config();
    let config_data = web::Data::new(config.clone());

    let app = test::init_service(
        App::new()
            .app_data(db_data.clone())
            .app_data(config_data)
            .configure(routes::configure),
    )
    .await;

    let b64 = base64::engine::general_purpose::STANDARD;
    let salt = b64.encode([0u8; 32]);
    let blind_id = "mfa_lockout_blind_id";
    let auth_hash = "argon2_hash_placeholder";
    seed_verified_email(db_data.get_ref(), blind_id);

    // ── Register + enable MFA ──
    let req = test::TestRequest::post()
        .uri("/auth/register")
        .set_json(serde_json::json!({
            "blind_id": blind_id,
            "auth_hash": auth_hash,
            "auth_salt": salt,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 201);
    let body: serde_json::Value = test::read_body_json(resp).await;
    let mfa_setup_token = body["mfa_setup_token"].as_str().unwrap().to_string();

    let totp_secret = {
        let conn = db_data.get().unwrap();
        let enc: Vec<u8> = conn
            .query_row(
                "SELECT totp_secret_enc FROM mfa_secrets WHERE blind_id = ?1",
                rusqlite::params![blind_id],
                |row| row.get(0),
            )
            .unwrap();
        decrypt_totp_secret(&enc, &config.mfa_encryption_key)
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let step = now / 30;

    let req = test::TestRequest::post()
        .uri("/auth/mfa/setup/confirm")
        .set_json(serde_json::json!({
            "mfa_setup_token": mfa_setup_token,
            "totp_code": generate_test_totp(&totp_secret, step),
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 200);

    // ── Login → obtain a challenge ──
    let req = test::TestRequest::post()
        .uri("/auth/login")
        .set_json(serde_json::json!({ "blind_id": blind_id, "auth_hash": auth_hash }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    let challenge = body["mfa_challenge_token"].as_str().unwrap().to_string();

    // Build a code guaranteed wrong across the ±1 skew window.
    let valid: Vec<String> = (step - 1..=step + 1)
        .map(|s| generate_test_totp(&totp_secret, s))
        .collect();
    let mut wrong = "000000".to_string();
    let mut n = 0;
    while valid.contains(&wrong) {
        n += 1;
        wrong = format!("{n:06}");
    }

    // ── 5 wrong TOTP attempts → account locked on the 5th ──
    for _ in 0..5 {
        let req = test::TestRequest::post()
            .uri("/auth/mfa/verify")
            .set_json(serde_json::json!({
                "mfa_challenge_token": challenge,
                "totp_code": wrong,
            }))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert!(
            resp.status() == 401 || resp.status() == 429,
            "wrong TOTP attempt should be rejected, got {}",
            resp.status()
        );
    }

    // ── A fresh login must now be refused (429) — SV-H3 core assertion ──
    let req = test::TestRequest::post()
        .uri("/auth/login")
        .set_json(serde_json::json!({ "blind_id": blind_id, "auth_hash": auth_hash }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status(),
        429,
        "re-issuing a challenge during lockout must be blocked"
    );
}

#[actix_web::test]
async fn test_webhook_subscription_downgrade_and_idempotency() {
    // SV-H4 + SV-M9: a customer.subscription.updated with status 'past_due' must
    // revoke access (status persisted, gate denies), and a replayed event id is
    // an idempotent no-op.
    let pool = db::create_pool_in_memory().unwrap();
    let db_data = web::Data::new(pool);
    let mut config = test_config();
    config.stripe_webhook_secret = "whsec_test".to_string();
    let config_data = web::Data::new(config);

    {
        let conn = db_data.get().unwrap();
        conn.execute(
            "INSERT INTO server_users (blind_id, auth_hash, auth_salt) VALUES ('wb_user', 'h', X'00')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO subscriptions (blind_id, stripe_customer_id, stripe_subscription_id, plan, status)
             VALUES ('wb_user', 'cus_x', 'sub_test', 'maraicher', 'active')",
            [],
        )
        .unwrap();
    }

    let app = test::init_service(
        App::new()
            .app_data(db_data.clone())
            .app_data(config_data)
            .configure(routes::configure),
    )
    .await;

    let payload = serde_json::json!({
        "id": "evt_1",
        "type": "customer.subscription.updated",
        "data": { "object": { "id": "sub_test", "status": "past_due", "current_period_end": 1_900_000_000_i64 } }
    })
    .to_string();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let sig = stripe_sig("whsec_test", now, &payload);

    // ── First delivery → processed, access revoked ──
    let req = test::TestRequest::post()
        .uri("/subscription/webhook")
        .insert_header(("Stripe-Signature", sig.clone()))
        .set_payload(payload.clone())
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status(), 200);

    {
        let conn = db_data.get().unwrap();
        let status: String = conn
            .query_row(
                "SELECT status FROM subscriptions WHERE blind_id = 'wb_user'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(status, "past_due", "status must reflect the Stripe downgrade");
        assert!(
            crate::handlers::subscription::require_active_subscription(&conn, "wb_user").is_err(),
            "cloud sync must be denied after a downgrade"
        );
    }

    // ── Replay the same event id → idempotent no-op (still 200) ──
    let req2 = test::TestRequest::post()
        .uri("/subscription/webhook")
        .insert_header(("Stripe-Signature", sig))
        .set_payload(payload)
        .to_request();
    assert_eq!(test::call_service(&app, req2).await.status(), 200);
}

#[actix_web::test]
async fn test_delete_account_requires_valid_totp() {
    // SV-L8 coverage (+ exercises the SV-M8 lockout path): account deletion
    // requires a valid TOTP — a wrong code is rejected, a correct one deletes.
    let pool = db::create_pool_in_memory().unwrap();
    let db_data = web::Data::new(pool);
    let config = test_config();
    let config_data = web::Data::new(config.clone());

    let totp_secret = [0x11u8; 20];
    {
        let conn = db_data.get().unwrap();
        conn.execute(
            "INSERT INTO server_users (blind_id, auth_hash, auth_salt) VALUES ('del_user', 'h', X'00')",
            [],
        )
        .unwrap();
        let enc = crate::crypto::encrypt_at_rest(&totp_secret, &config.mfa_encryption_key).unwrap();
        conn.execute(
            "INSERT INTO mfa_secrets (blind_id, totp_secret_enc, enabled) VALUES ('del_user', ?1, 1)",
            rusqlite::params![enc],
        )
        .unwrap();
    }

    let app = test::init_service(
        App::new()
            .app_data(db_data.clone())
            .app_data(config_data)
            .configure(routes::configure),
    )
    .await;

    let token = crate::middleware::auth::create_access_token("del_user", &config).unwrap();
    let auth = format!("Bearer {token}");

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let step = now / 30;
    let valid: Vec<String> = (step - 1..=step + 1)
        .map(|s| generate_test_totp(&totp_secret, s))
        .collect();
    let mut wrong = "000000".to_string();
    let mut n = 0;
    while valid.contains(&wrong) {
        n += 1;
        wrong = format!("{n:06}");
    }

    // ── Wrong TOTP → 401, account preserved ──
    let req = test::TestRequest::post()
        .uri("/auth/account/delete")
        .insert_header(("Authorization", auth.clone()))
        .set_json(serde_json::json!({ "totp_code": wrong }))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status(), 401);
    {
        let conn = db_data.get().unwrap();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM server_users WHERE blind_id = 'del_user'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 1, "account must survive a wrong TOTP");
    }

    // ── Correct TOTP → 200, account deleted (CASCADE) ──
    let code = generate_test_totp(&totp_secret, step);
    let req = test::TestRequest::post()
        .uri("/auth/account/delete")
        .insert_header(("Authorization", auth))
        .set_json(serde_json::json!({ "totp_code": code }))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status(), 200);
    {
        let conn = db_data.get().unwrap();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM server_users WHERE blind_id = 'del_user'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 0, "account must be deleted");
    }
}

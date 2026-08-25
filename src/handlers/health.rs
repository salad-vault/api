use actix_web::{get, web, HttpResponse};
use serde::Serialize;

use crate::config::Config;

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
}

#[get("/health")]
pub async fn health() -> HttpResponse {
    HttpResponse::Ok().json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
    })
}

/// Public capabilities of this (self-hosted) server, so clients can adapt
/// their flows before creating an account. Contains no secrets.
#[derive(Serialize)]
pub struct ServerInfoResponse {
    /// API version (Cargo package version).
    pub version: &'static str,
    /// `true` when SMTP is configured: registration then requires a verified
    /// email. `false` on servers without SMTP: clients skip the send-code /
    /// verify-code steps and call `/auth/register` directly.
    pub email_verification_required: bool,
    /// `true` when the Dead Man's Switch can actually send its recovery
    /// email (requires SMTP). The endpoints always exist, but without SMTP
    /// a triggered switch cannot deliver anything.
    pub deadman_switch_available: bool,
}

/// GET /server/info — no authentication required.
#[get("/server/info")]
pub async fn server_info(config: web::Data<Config>) -> HttpResponse {
    let smtp = config.email_verification_enabled();
    HttpResponse::Ok().json(ServerInfoResponse {
        version: env!("CARGO_PKG_VERSION"),
        email_verification_required: smtp,
        deadman_switch_available: smtp,
    })
}

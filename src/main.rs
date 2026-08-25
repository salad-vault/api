mod config;
mod crypto;
mod db;
mod error;
mod handlers;
mod middleware;
mod models;
mod routes;

use actix_cors::Cors;
use actix_governor::{Governor, GovernorConfigBuilder, KeyExtractor, SimpleKeyExtractionError};
use actix_web::dev::ServiceRequest;
use actix_web::middleware::DefaultHeaders;
use actix_web::{web, App, HttpServer};
use std::net::{IpAddr, SocketAddr};

/// Rate-limiter key extractor that buckets requests by the real client IP.
///
/// Uses Actix's `realip_remote_addr()`, which reads the `Forwarded` /
/// `X-Forwarded-For` headers and falls back to the raw TCP peer address.
///
/// SECURITY: this MUST run behind a trusted reverse proxy (nginx, Caddy, Traefik…
/// — see SELF_HOSTING.md) that overwrites `X-Forwarded-For` with the genuine
/// client IP. If the API is
/// ever exposed directly to the internet, a client could forge that header to
/// rotate fake IPs and bypass the limit — in that case key on the peer address
/// instead (actix-governor's default `PeerIpKeyExtractor`).
#[derive(Clone)]
struct RealIpKeyExtractor;

impl KeyExtractor for RealIpKeyExtractor {
    type Key = IpAddr;
    type KeyExtractionError = SimpleKeyExtractionError<&'static str>;

    fn extract(&self, req: &ServiceRequest) -> Result<Self::Key, Self::KeyExtractionError> {
        let info = req.connection_info();
        let realip = info
            .realip_remote_addr()
            .ok_or_else(|| SimpleKeyExtractionError::new("Could not determine client IP"))?;
        // `realip_remote_addr()` yields either a bare IP (from X-Forwarded-For)
        // or an "IP:port" socket address (from the TCP peer). Accept both forms.
        realip
            .parse::<IpAddr>()
            .or_else(|_| realip.parse::<SocketAddr>().map(|sa| sa.ip()))
            .map_err(|_| SimpleKeyExtractionError::new("Could not parse client IP"))
    }
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    // Load .env if present
    let _ = dotenvy::dotenv();

    // Initialize logger
    env_logger::init_from_env(env_logger::Env::default().default_filter_or("info"));

    let config = config::Config::from_env();

    // Secure-by-default (SV-H2): validate production-critical secrets at startup
    // UNLESS the operator has EXPLICITLY opted into development mode. The
    // previous logic validated only when SALADVAULT_ENV=production, so forgetting
    // that flag silently booted with insecure defaults (forgeable JWT, all-zero
    // MFA key). Now a missing flag fails closed.
    if std::env::var("SALADVAULT_ENV").as_deref() == Ok("development") {
        log::warn!(
            "SALADVAULT_ENV=development : validation des secrets de production DESACTIVEE. \
             Ne JAMAIS utiliser ce mode en production."
        );
    } else if let Err(e) = config.validate_for_prod() {
        log::error!("{e}");
        std::process::exit(1);
    }

    let bind_addr = format!("{}:{}", config.host, config.port);

    log::info!("Starting SaladVault API server on {bind_addr}");

    // Open database connection pool
    let pool = db::create_pool(&config.db_path)
        .expect("Failed to create database connection pool");

    // SV-H7: encrypt any legacy plaintext Dead Man's Switch recipient emails at
    // rest. Safe to run on every startup — only touches rows still in clear.
    handlers::deadman::migrate_plaintext_recipient_emails(&pool, &config.mfa_encryption_key);

    let db_data = web::Data::new(pool);
    let config_data = web::Data::new(config.clone());

    // Spawn Dead Man's Switch background checker (every hour)
    {
        let db_check = db_data.clone();
        let config_check = config.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(3600));
            loop {
                interval.tick().await;
                log::info!("Running Dead Man's Switch check...");
                handlers::deadman::check_deadman_triggers(
                    db_check.get_ref(),
                    &config_check,
                )
                .await;

                log::info!("Cleaning up orphaned MFA registrations...");
                handlers::auth::cleanup_orphan_registrations(db_check.get_ref());
            }
        });
    }

    // Per-IP rate limiter (defense-in-depth: slows auth brute-force and abuse).
    // ~1 req/second sustained per client IP, with bursts up to 30. Tune as needed.
    let governor_conf = GovernorConfigBuilder::default()
        .seconds_per_request(1)
        .burst_size(30)
        .key_extractor(RealIpKeyExtractor)
        .finish()
        .expect("Failed to build rate-limiter configuration");

    HttpServer::new(move || {
        let cors = Cors::default()
            .allowed_origin_fn(|origin, _req_head| {
                let o = origin.as_bytes();
                o.starts_with(b"chrome-extension://")
                    || o.starts_with(b"moz-extension://")
                    || o.starts_with(b"ms-browser-extension://")
            })
            .allowed_methods(vec!["GET", "POST", "PUT"])
            .allowed_headers(vec!["Authorization", "Content-Type"])
            .max_age(3600);

        App::new()
            .wrap(Governor::new(&governor_conf))
            .wrap(cors)
            // SV-L7: defense-in-depth security headers shipped in-binary so they
            // hold even if the reverse proxy is misconfigured. HSTS is
            // intentionally omitted — it belongs at the nginx TLS layer.
            .wrap(
                DefaultHeaders::new()
                    .add(("X-Content-Type-Options", "nosniff"))
                    .add(("X-Frame-Options", "DENY"))
                    .add(("Referrer-Policy", "no-referrer")),
            )
            .app_data(db_data.clone())
            .app_data(config_data.clone())
            // SV-M4: set an explicit JSON body limit. The actix default for
            // `web::Json` is 2 MB, which would reject legitimately large
            // encrypted vault blobs on /sync/vault (base64 ~+33%). 10 MB leaves
            // headroom while still bounding memory per request.
            .app_data(web::JsonConfig::default().limit(10 * 1024 * 1024))
            .configure(routes::configure)
    })
    .bind(&bind_addr)?
    .run()
    .await
}

#[cfg(test)]
mod tests;

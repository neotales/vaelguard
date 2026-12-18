//! GCRA HTTP rate-limiting middleware powered by `vaelx-laravel-resilience` / `neotales-resilience`.
//!
//! Applies separate `"auth"` (tighter) and `"api"` (broader) GCRA buckets keyed by the
//! trusted-proxy-resolved client IP, fails closed with `429 Too Many Requests` (`Retry-After`
//! and `Cache-Control: no-store`), and emits deduplicated `Severity::Warn` alerts via
//! [`neotales_notification_sinks::AlertHandle`].

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::Json;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use neotales_notification_sinks::{AlertHandle, Severity};
use serde_json::json;
use vaelx_laravel_resilience::{
    GcraRateLimiter, InMemoryRateLimitStore, RateLimit, RateLimitDecision, TokioRateLimitSleeper,
};

use crate::audit::notify_security_event;
use crate::config::RateLimitSettings;
use crate::proxy::TrustedProxySet;

/// Shared GCRA rate-limiter state attached to Axum router middleware.
#[derive(Clone)]
pub struct RateLimitState {
    enabled: bool,
    limiter: Arc<GcraRateLimiter<InMemoryRateLimitStore>>,
    auth_limit: RateLimit,
    api_limit: RateLimit,
    trusted_proxies: Arc<TrustedProxySet>,
    alert_handle: AlertHandle,
}

impl std::fmt::Debug for RateLimitState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimitState")
            .field("enabled", &self.enabled)
            .field("auth_limit", &self.auth_limit)
            .field("api_limit", &self.api_limit)
            .finish_non_exhaustive()
    }
}

impl RateLimitState {
    /// Construct an isolated per-router GCRA rate limiter from [`RateLimitSettings`].
    ///
    /// # Panics
    /// Never panics because `0` values are clamped to `1` when disabled and validated when enabled.
    #[must_use]
    pub fn new(
        settings: &RateLimitSettings,
        trusted_proxies: Arc<TrustedProxySet>,
        alert_handle: AlertHandle,
    ) -> Self {
        let auth_max = settings.auth_per_minute.max(1);
        let api_max = settings.api_per_minute.max(1);
        let limiter = GcraRateLimiter::new(InMemoryRateLimitStore::new())
            .with_sleeper(Arc::new(TokioRateLimitSleeper));
        Self {
            enabled: settings.enabled,
            limiter: Arc::new(limiter),
            auth_limit: RateLimit::per_minute(auth_max).expect("auth_max >= 1"),
            api_limit: RateLimit::per_minute(api_max).expect("api_max >= 1"),
            trusted_proxies,
            alert_handle,
        }
    }
}

fn is_auth_sensitive_path(path: &str) -> bool {
    matches!(
        path,
        "/sign-in"
            | "/api/v1/auth/vaelspire"
            | "/api/v1/auth/vaelspire/callback"
            | "/sign-up"
            | "/password/reset"
            | "/email/verify"
            | "/invitations/accept"
            | "/api/v1/system/unlock"
            | "/api/v1/system/rotate-kek"
            | "/api/v1/system/quorum/share"
            | "/api/v1/mfa/verify"
            | "/api/v1/passkey/login/finish"
    ) || path.starts_with("/mfa/")
        || path.starts_with("/passkey/")
        || path.starts_with("/passkeys/")
}

fn is_rate_limited_path(path: &str) -> bool {
    is_auth_sensitive_path(path) || path.starts_with("/api/v1/")
}

/// Axum middleware enforcing GCRA rate limits on auth-sensitive and `/api/v1/**` routes.
pub async fn gcra_rate_limit_middleware(
    State(rl): State<RateLimitState>,
    request: Request,
    next: Next,
) -> Response {
    if !rl.enabled {
        return next.run(request).await;
    }

    let path = request.uri().path();
    if !is_rate_limited_path(path) {
        return next.run(request).await;
    }

    let peer_ip: IpAddr = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::V4(Ipv4Addr::LOCALHOST), |ci| ci.0.ip());
    let client_ip = rl
        .trusted_proxies
        .resolve_client_ip(peer_ip, request.headers());

    let (bucket, limit) = if is_auth_sensitive_path(path) {
        ("auth", rl.auth_limit)
    } else {
        ("api", rl.api_limit)
    };
    let key = format!("vk:{bucket}:{client_ip}");

    match rl.limiter.attempt(&key, limit).await {
        Ok(RateLimitDecision::Allowed(quota)) => {
            let mut resp = next.run(request).await;
            let headers = resp.headers_mut();
            if let Ok(v) = HeaderValue::from_str(&quota.limit().to_string()) {
                headers.insert("x-ratelimit-limit", v);
            }
            if let Ok(v) = HeaderValue::from_str(&quota.remaining().to_string()) {
                headers.insert("x-ratelimit-remaining", v);
            }
            resp
        }
        Ok(RateLimitDecision::Denied(too_many)) => {
            let retry_secs = too_many.retry_after().as_secs().max(1);
            notify_security_event(
                &rl.alert_handle,
                Severity::Warn,
                "http.rate_limit.exceeded",
                "Rate limit exceeded",
                &format!("GCRA rate limit exceeded on bucket '{bucket}'"),
            );
            let mut resp = (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({
                    "error": "rate_limited",
                    "retry_after_seconds": retry_secs,
                })),
            )
                .into_response();
            let headers = resp.headers_mut();
            if let Ok(v) = HeaderValue::from_str(&retry_secs.to_string()) {
                headers.insert(header::RETRY_AFTER, v);
            }
            headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Err(_) => {
            // Fail closed on rate-limit store error.
            let mut resp = (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "rate_limiter_unavailable" })),
            )
                .into_response();
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Ok(_) => {
            // Unknown decisions fail closed rather than bypassing throttling.
            let mut resp = (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "rate_limiter_unavailable" })),
            )
                .into_response();
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Body;
    use axum::middleware;
    use axum::routing::post;
    use tower::ServiceExt;

    #[tokio::test]
    async fn gcra_enforces_auth_limit_and_returns_429_with_retry_after() {
        let rl = RateLimitState::new(
            &RateLimitSettings {
                enabled: true,
                auth_per_minute: 2,
                api_per_minute: 100,
            },
            Arc::new(TrustedProxySet::default()),
            crate::audit::build_alert_handle().0,
        );
        let app = Router::new()
            .route("/sign-in", post(|| async { StatusCode::OK }))
            .layer(middleware::from_fn_with_state(
                rl,
                gcra_rate_limit_middleware,
            ));

        for _ in 0..2 {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/sign-in")
                        .body(Body::empty())
                        .expect("req"),
                )
                .await
                .expect("resp");
            assert_eq!(resp.status(), StatusCode::OK);
        }

        let denied = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/sign-in")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(denied.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(denied.headers().contains_key(header::RETRY_AFTER));
        assert_eq!(
            denied.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
    }
}

//! Integration tests for Track 2A: `ServerConfig` TOML loading & validation,
//! GCRA rate limiting (`429` + `Retry-After`), trusted-proxy IP resolution,
//! webhook alert validation, and `GET /api/v1/audit/verify`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use vaelguard_server::{RateLimitSettings, ServerConfig, Settings, app_with};

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    serde_json::from_slice(&bytes).expect("valid json body")
}

#[test]
fn server_config_loads_toml_and_validates_fail_closed() {
    let tmp = canonical_tempdir().expect("tempdir");
    let cfg_path = tmp.path().join("vaelguard.toml");
    std::fs::write(
        &cfg_path,
        r#"
listen_addr = "127.0.0.1:9443"
trusted_proxies = ["127.0.0.0/8", "10.0.0.0/8"]
auto_lock_secs = 900

[rate_limits]
enabled = true
auth_per_minute = 15
api_per_minute = 600

[logging]
format = "json"
level = "info"

[alerts]
min_log_severity = "warn"

[[alerts.webhooks]]
name = "siem"
url = "https://alerts.example.com/vaelguard"
min_severity = "critical"
timeout_secs = 5
"#,
    )
    .expect("write toml");

    let loaded = ServerConfig::load(cfg_path.to_str()).expect("valid toml config");
    assert_eq!(loaded.listen_addr, "127.0.0.1:9443");
    assert_eq!(loaded.trusted_proxies, vec!["127.0.0.0/8", "10.0.0.0/8"]);
    assert_eq!(loaded.auto_lock_secs, 900);
    assert_eq!(loaded.rate_limits.auth_per_minute, 15);
    assert_eq!(loaded.rate_limits.api_per_minute, 600);
    assert_eq!(loaded.logging.format, "json");
    assert_eq!(loaded.alerts.webhooks.len(), 1);

    // Non-HTTPS non-loopback webhook URL must fail validation.
    let bad_path = tmp.path().join("bad.toml");
    std::fs::write(
        &bad_path,
        r#"
[[alerts.webhooks]]
name = "insecure"
url = "http://alerts.example.com/hook"
"#,
    )
    .expect("write bad toml");
    assert!(ServerConfig::load(bad_path.to_str()).is_err());

    // Malformed CIDR must fail validation.
    let bad_cidr = tmp.path().join("bad_cidr.toml");
    std::fs::write(&bad_cidr, "trusted_proxies = [\"not-a-cidr/99\"]\n").expect("write");
    assert!(ServerConfig::load(bad_cidr.to_str()).is_err());
}

#[tokio::test]
async fn gcra_rate_limits_auth_and_respects_trusted_proxies_only() {
    let tmp = canonical_tempdir().expect("tempdir");
    let rl = RateLimitSettings {
        enabled: true,
        auth_per_minute: 2,
        api_per_minute: 60,
    };

    // Case 1: No trusted proxies -> spoofed X-Forwarded-For cannot bypass the per-peer bucket.
    let settings = Settings::new(tmp.path().join("untrusted.sqlite"))
        .with_key([0x11u8; 32])
        .with_admin("rl@example.com", "CorrectHorseBatteryStaple!42")
        .with_rate_limits(rl.clone());
    let app = app_with(settings).await.expect("boot app");
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42000);

    for (i, spoof_ip) in ["198.51.100.1", "198.51.100.2", "198.51.100.3"]
        .iter()
        .enumerate()
    {
        let mut req = Request::builder()
            .method("POST")
            .uri("/sign-in")
            .header(header::HOST, "127.0.0.1:8787")
            .header(header::ORIGIN, "http://127.0.0.1:8787")
            .header("x-forwarded-for", *spoof_ip)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"email": "rl@example.com", "password": "wrong"}).to_string(),
            ))
            .expect("req");
        req.extensions_mut().insert(ConnectInfo(peer));
        let resp = app.clone().oneshot(req).await.expect("resp");
        if i < 2 {
            assert_ne!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
            assert!(resp.headers().contains_key("x-ratelimit-limit"));
        } else {
            assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
            assert!(resp.headers().contains_key(header::RETRY_AFTER));
            let body = body_json(resp).await;
            assert_eq!(body["error"], "rate_limited");
        }
    }

    // Health endpoint stays exempt even when auth bucket is exhausted.
    let mut health_req = Request::builder()
        .uri("/health")
        .header(header::HOST, "127.0.0.1:8787")
        .body(Body::empty())
        .expect("health req");
    health_req.extensions_mut().insert(ConnectInfo(peer));
    let health = app.clone().oneshot(health_req).await.expect("health resp");
    assert_eq!(health.status(), StatusCode::OK);

    // Case 2: Loopback trusted proxy -> distinct client IPs receive independent buckets.
    let trusted_settings = Settings::new(tmp.path().join("trusted.sqlite"))
        .with_key([0x22u8; 32])
        .with_admin("rl2@example.com", "CorrectHorseBatteryStaple!42")
        .with_trusted_proxies(vec!["127.0.0.0/8".to_owned()])
        .with_rate_limits(rl);
    let trusted_app = app_with(trusted_settings).await.expect("boot trusted app");

    for client_ip in ["203.0.113.10", "203.0.113.11", "203.0.113.12"] {
        let mut req = Request::builder()
            .method("POST")
            .uri("/sign-in")
            .header(header::HOST, "127.0.0.1:8787")
            .header(header::ORIGIN, "http://127.0.0.1:8787")
            .header("x-forwarded-for", client_ip)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"email": "rl2@example.com", "password": "wrong"}).to_string(),
            ))
            .expect("req");
        req.extensions_mut().insert(ConnectInfo(peer));
        let resp = trusted_app.clone().oneshot(req).await.expect("resp");
        assert_ne!(
            resp.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "distinct client {client_ip} behind trusted proxy should get its own bucket"
        );
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn audit_verify_endpoint_validates_tenant_hash_chain() {
    let tmp = canonical_tempdir().expect("tempdir");
    let settings = Settings::new(tmp.path().join("audit.sqlite"))
        .with_key([0x33u8; 32])
        .with_admin("audit-admin@example.com", "CorrectHorseBatteryStaple!42");
    let app = app_with(settings).await.expect("boot app");

    // Sign in as admin
    let init_csrf = "csrf-audit-verify-0123456789abcdef";
    let signin = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/sign-in")
                .header(header::HOST, "127.0.0.1:8787")
                .header(header::ORIGIN, "http://127.0.0.1:8787")
                .header(header::COOKIE, format!("neotales.csrf={init_csrf}"))
                .header("x-csrf-token", init_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "email": "audit-admin@example.com",
                        "password": "CorrectHorseBatteryStaple!42"
                    })
                    .to_string(),
                ))
                .expect("signin req"),
        )
        .await
        .expect("signin resp");
    assert_eq!(signin.status(), StatusCode::OK);

    let mut session_cookie = String::new();
    let mut csrf_cookie = init_csrf.to_owned();
    for val in signin.headers().get_all(header::SET_COOKIE) {
        let s = val.to_str().expect("cookie str");
        let pair = s.split(';').next().unwrap_or("");
        if pair.starts_with("neotales.session=") {
            session_cookie = pair.to_owned();
        } else if let Some(v) = pair.strip_prefix("neotales.csrf=") {
            csrf_cookie = v.to_owned();
        }
    }
    assert_ne!(session_cookie, "");
    let cookie_hdr = format!("{session_cookie}; neotales.csrf={csrf_cookie}");

    // Unlock vault so audit entries get appended
    let unlock = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/system/unlock")
                .header(header::HOST, "127.0.0.1:8787")
                .header(header::ORIGIN, "http://127.0.0.1:8787")
                .header(header::COOKIE, &cookie_hdr)
                .header("x-csrf-token", &csrf_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"kek_hex": "aa".repeat(32)}).to_string()))
                .expect("unlock req"),
        )
        .await
        .expect("unlock resp");
    assert_eq!(unlock.status(), StatusCode::OK);

    // Create a vault to add another audit chain entry
    let create_vault = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/vaults")
                .header(header::HOST, "127.0.0.1:8787")
                .header(header::ORIGIN, "http://127.0.0.1:8787")
                .header(header::COOKIE, &cookie_hdr)
                .header("x-csrf-token", &csrf_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "slug": "verify-chain",
                        "name": "Verify Chain Vault",
                        "vault_kind": "shared"
                    })
                    .to_string(),
                ))
                .expect("create vault req"),
        )
        .await
        .expect("create vault resp");
    assert_eq!(create_vault.status(), StatusCode::CREATED);

    // Verify audit chain via GET /api/v1/audit/verify
    let verify = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/audit/verify")
                .header(header::HOST, "127.0.0.1:8787")
                .header(header::COOKIE, &cookie_hdr)
                .body(Body::empty())
                .expect("verify req"),
        )
        .await
        .expect("verify resp");
    assert_eq!(verify.status(), StatusCode::OK);
    let report = body_json(verify).await;
    assert_eq!(report["valid"], true);
    let checked = report["checked"].as_u64().expect("checked count");
    assert!(checked >= 2, "expected >= 2 audit entries, got {checked}");
    assert_eq!(report["last_chain_seq"].as_u64(), Some(checked));
    assert!(
        report["last_entry_hash_hex"]
            .as_str()
            .is_some_and(|h| h.len() == 64)
    );
    assert!(report.get("first_invalid_seq").is_none());
}

fn canonical_tempdir() -> std::io::Result<tempfile::TempDir> {
    #[cfg(target_os = "macos")]
    {
        tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)
    }
    #[cfg(not(target_os = "macos"))]
    {
        tempfile::tempdir()
    }
}

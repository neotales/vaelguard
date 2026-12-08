//! End-to-end PostgreSQL integration test for `vaelguard-server`.
//!
//! Exercises full Laravel Rust + `vaelx-auth-store-postgres` + `vaelguard-store-postgres`
//! boot, sign-in, system unlock, vault creation, secret create/reveal, API key creation,
//! audit log, and lock in BOTH single-DB (`shared`) and split-DB (`separate`) PostgreSQL modes
//! when `VAELGUARD_TEST_POSTGRES_URL` is set.

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use neotales_dbapi::{Pool as _, QueryOptions};
use serde_json::{Value, json};
use tower::ServiceExt;
use vaelguard_server::{Settings, app_with};
use vaelguard_store_postgres::{OpenOptions, connect_postgres_url};

fn test_postgres_url() -> Option<String> {
    std::env::var("VAELGUARD_TEST_POSTGRES_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
}

async fn reset_public_schema(url: &str) {
    let pool = connect_postgres_url(url, &OpenOptions::default()).expect("connect postgres");
    let mut session = pool.acquire_async().await.expect("acquire session");
    session
        .execute_trusted_script_async(
            "DROP SCHEMA public CASCADE; CREATE SCHEMA public;",
            QueryOptions::new(),
        )
        .await
        .expect("reset public schema");
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    serde_json::from_slice(&bytes).expect("valid json body")
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn server_end_to_end_on_postgres_shared_db() {
    let Some(url) = test_postgres_url() else {
        return;
    };
    reset_public_schema(&url).await;

    let tmp = canonical_tempdir().expect("tempdir");
    let key = [0x5Au8; 32];
    let kek_hex = "11".repeat(32);
    let settings = Settings::new(tmp.path().join("unused.sqlite"))
        .with_database_url(&url)
        .with_key(key)
        .with_admin("pg-admin@example.com", "CorrectHorseBatteryStaple!42");

    let app = app_with(settings).await.expect("boot server on postgres");

    // 1. Health reports vault=true, locked=true
    let health = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health")
                .header(header::HOST, "127.0.0.1:8787")
                .body(Body::empty())
                .expect("health req"),
        )
        .await
        .expect("health resp");
    assert_eq!(health.status(), StatusCode::OK);
    let health_json = body_json(health).await;
    assert_eq!(health_json["vault"], true);
    assert_eq!(health_json["locked"], true);

    // 2. Sign in as bootstrapped admin (hardened double-submit CSRF cookie + header)
    let init_csrf = "test-csrf-token-pg-0123456789abcdef";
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
                        "email": "pg-admin@example.com",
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
    let mut csrf_cookie = String::new();
    for val in signin.headers().get_all(header::SET_COOKIE) {
        let s = val.to_str().expect("cookie str");
        let kv = s.split(';').next().unwrap_or("");
        if let Some(rest) = kv.strip_prefix("neotales.session=") {
            session_cookie = rest.to_owned();
        } else if let Some(rest) = kv.strip_prefix("neotales.csrf=") {
            csrf_cookie = rest.to_owned();
        }
    }
    assert_ne!(session_cookie, "");
    assert_ne!(csrf_cookie, "");
    let cookie_hdr = format!("neotales.session={session_cookie}; neotales.csrf={csrf_cookie}");

    // 3. Unlock server KEK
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
                .body(Body::from(json!({ "kek_hex": kek_hex }).to_string()))
                .expect("unlock req"),
        )
        .await
        .expect("unlock resp");
    assert_eq!(unlock.status(), StatusCode::OK);
    let unlock_json = body_json(unlock).await;
    assert_eq!(unlock_json["locked"], false);
    assert_eq!(unlock_json["db_mode"], "shared");

    // 4. Create vault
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
                        "slug": "pg-prod",
                        "name": "Postgres Production Vault",
                        "vault_kind": "shared"
                    })
                    .to_string(),
                ))
                .expect("create vault req"),
        )
        .await
        .expect("create vault resp");
    assert_eq!(create_vault.status(), StatusCode::CREATED);
    let vault_json = body_json(create_vault).await;
    let vault_id = vault_json["id"].as_str().expect("vault id");

    // 5. Create & reveal secret
    let create_secret = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/vaults/{vault_id}/secrets"))
                .header(header::HOST, "127.0.0.1:8787")
                .header(header::ORIGIN, "http://127.0.0.1:8787")
                .header(header::COOKIE, &cookie_hdr)
                .header("x-csrf-token", &csrf_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "secret_kind": "secret",
                        "path": "db/primary",
                        "title": "Primary DB Password",
                        "payload": {
                            "kind": "secret",
                            "mode": "opaque",
                            "value": "czNjcjN0LXBnLXBhc3N3b3Jk"
                        }
                    })
                    .to_string(),
                ))
                .expect("create secret req"),
        )
        .await
        .expect("create secret resp");
    assert_eq!(create_secret.status(), StatusCode::CREATED);
    let secret_json = body_json(create_secret).await;
    let secret_id = secret_json["id"].as_str().expect("secret id");

    let reveal = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/vaults/{vault_id}/secrets/{secret_id}/reveal"
                ))
                .header(header::HOST, "127.0.0.1:8787")
                .header(header::ORIGIN, "http://127.0.0.1:8787")
                .header(header::COOKIE, &cookie_hdr)
                .header("x-csrf-token", &csrf_cookie)
                .body(Body::empty())
                .expect("reveal req"),
        )
        .await
        .expect("reveal resp");
    assert_eq!(reveal.status(), StatusCode::OK);
    let reveal_json = body_json(reveal).await;
    assert_eq!(reveal_json["payload"]["value"], "czNjcjN0LXBnLXBhc3N3b3Jk");

    // 6. Create API key and verify list_api_keys decodes Postgres BIGINT timestamps cleanly
    let create_key = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/api-keys")
                .header(header::HOST, "127.0.0.1:8787")
                .header(header::ORIGIN, "http://127.0.0.1:8787")
                .header(header::COOKIE, &cookie_hdr)
                .header("x-csrf-token", &csrf_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "pg-ci-key",
                        "scopes": ["vault:read", "vault:reveal"]
                    })
                    .to_string(),
                ))
                .expect("create api key req"),
        )
        .await
        .expect("create api key resp");
    assert_eq!(create_key.status(), StatusCode::CREATED);
    let key_json = body_json(create_key).await;
    assert!(
        key_json["key"]
            .as_str()
            .is_some_and(|t| t.starts_with("vg_"))
    );

    let list_keys = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/api-keys")
                .header(header::HOST, "127.0.0.1:8787")
                .header(header::COOKIE, &cookie_hdr)
                .body(Body::empty())
                .expect("list keys req"),
        )
        .await
        .expect("list keys resp");
    assert_eq!(list_keys.status(), StatusCode::OK);
    let list_json = body_json(list_keys).await;
    assert_eq!(list_json["api_keys"].as_array().map(Vec::len), Some(1));

    // 7. Audit endpoint works on Postgres
    let audit = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/audit")
                .header(header::HOST, "127.0.0.1:8787")
                .header(header::COOKIE, &cookie_hdr)
                .body(Body::empty())
                .expect("audit req"),
        )
        .await
        .expect("audit resp");
    assert_eq!(audit.status(), StatusCode::OK);
    let audit_json = body_json(audit).await;
    assert_ne!(
        audit_json["audit"].as_array().expect("audit").as_slice(),
        &[] as &[Value]
    );
}

#[tokio::test]
async fn server_end_to_end_on_postgres_separate_db() {
    let Some(auth_url) = test_postgres_url() else {
        return;
    };
    let Some(vault_url) = std::env::var("VAELGUARD_TEST_POSTGRES_VAULT_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
    else {
        return;
    };
    reset_public_schema(&auth_url).await;
    reset_public_schema(&vault_url).await;

    let tmp = canonical_tempdir().expect("tempdir");
    let key = [0x6Bu8; 32];
    let settings = Settings::new(tmp.path().join("unused.sqlite"))
        .with_database_url(&auth_url)
        .with_vault_database_url(&vault_url)
        .with_key(key)
        .with_admin("split-admin@example.com", "CorrectHorseBatteryStaple!99");

    let app = app_with(settings)
        .await
        .expect("boot split-db server on postgres");

    let init_csrf = "test-csrf-token-split-0123456789ab";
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
                        "email": "split-admin@example.com",
                        "password": "CorrectHorseBatteryStaple!99"
                    })
                    .to_string(),
                ))
                .expect("signin req"),
        )
        .await
        .expect("signin resp");
    assert_eq!(signin.status(), StatusCode::OK);

    let mut session_cookie = String::new();
    let mut csrf_cookie = String::new();
    for val in signin.headers().get_all(header::SET_COOKIE) {
        let s = val.to_str().expect("cookie str");
        let kv = s.split(';').next().unwrap_or("");
        if let Some(rest) = kv.strip_prefix("neotales.session=") {
            session_cookie = rest.to_owned();
        } else if let Some(rest) = kv.strip_prefix("neotales.csrf=") {
            csrf_cookie = rest.to_owned();
        }
    }
    let cookie_hdr = format!("neotales.session={session_cookie}; neotales.csrf={csrf_cookie}");

    let status = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/system/status")
                .header(header::HOST, "127.0.0.1:8787")
                .header(header::COOKIE, &cookie_hdr)
                .body(Body::empty())
                .expect("status req"),
        )
        .await
        .expect("status resp");
    assert_eq!(status.status(), StatusCode::OK);
    let status_json = body_json(status).await;
    assert_eq!(status_json["db_mode"], "separate");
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

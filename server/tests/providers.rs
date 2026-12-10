//! Provider dispatch, portable migrations, and opt-in live MySQL lifecycle coverage.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use neotales_dbapi::{ConstraintKind, QueryOptions};
use serde_json::{Value, json};
use tower::ServiceExt;
use vaelguard_server::schema::{
    PORTABLE_DIALECTS, vaelguard_audit_sink_module, vaelguard_bootstrap_module,
    vaelguard_vault_module,
};
use vaelguard_server::{Settings, StartupError, app_with};
use vaelx_laravel_dbapi::{DbapiConfig, DbapiConnectionConfig, DbapiManager};

const D1_ERROR: &str = "Cloudflare D1 (d1://) requires a Workers wasm32 runtime; neotales-dbapi-d1 fails closed on interactive server Pool transactions";

#[test]
fn migration_modules_cover_all_seven_dialects() {
    assert_eq!(PORTABLE_DIALECTS.len(), 7);
    for module in [
        vaelguard_vault_module().expect("vault module"),
        vaelguard_bootstrap_module().expect("bootstrap module"),
        vaelguard_audit_sink_module().expect("audit module"),
        vaelguard_migrations::ext::wrap::vaelguard_vault_ext_wrap().expect("wrap module"),
    ] {
        for dialect in PORTABLE_DIALECTS {
            assert!(module.supports_dialect(dialect), "{dialect:?}");
        }
    }
}

#[tokio::test]
async fn auth_url_dispatch_fails_closed() {
    let tmp = canonical_tempdir().expect("tempdir");
    for (url, expected) in [
        ("d1://VAULT_DB", D1_ERROR),
        ("D1://VAULT_DB", D1_ERROR),
        (
            "libsql://vault.example.com",
            "libsql:// is supported for VAELGUARD_VAULT_DATABASE_URL (split-DB); vaelx-auth-store-libsql is not yet published",
        ),
        (
            "mariadb://user@127.0.0.1/vault",
            "mariadb:// is supported for VAELGUARD_VAULT_DATABASE_URL (split-DB); use mysql:// for MariaDB auth until vaelx-auth-store-mariadb is published",
        ),
        (
            "unsupported://user:do-not-log@example.com/db",
            "unsupported VAELGUARD_DATABASE_URL scheme (auth: postgres://, postgresql://, mysql://, mssql://, sqlserver://; vault-only: mariadb://, libsql://; Workers-only: d1://; omit URL for SQLite)",
        ),
    ] {
        let settings = Settings::new(tmp.path().join("unused.sqlite"))
            .with_key([0x53; 32])
            .with_database_url(url);
        let error = app_with(settings).await.expect_err("unsupported auth URL");
        assert!(matches!(error, StartupError::Key(message) if message == expected));
    }
}

#[tokio::test]
async fn malformed_provider_urls_are_validated_before_runtime_errors() {
    let tmp = canonical_tempdir().expect("tempdir");
    for url in [
        "mysql://user@127.0.0.1/db?tls=invalid",
        "mssql://user@127.0.0.1/db?tls=invalid",
        "sqlserver://user@127.0.0.1/db?tls=invalid",
        "d1://VAULT_DB/unexpected",
        "d1://VAULT_DB?token=invalid",
        "libsql://user:password@vault.example.com",
        "mariadb://user@127.0.0.1/db?tls=invalid",
    ] {
        let settings = Settings::new(tmp.path().join("unused.sqlite"))
            .with_key([0x53; 32])
            .with_database_url(url);
        assert!(matches!(app_with(settings).await, Err(StartupError::Query)));
    }
}

#[tokio::test]
async fn sqlite_auth_dispatches_split_vault_url_before_vault_path() {
    for (url, expected) in [
        ("  d1://VAULT_DB  ", D1_ERROR),
        (
            "unsupported://user:do-not-log@example.com/db",
            "unsupported VAELGUARD_VAULT_DATABASE_URL scheme (supported: postgres://, mysql://, mariadb://, mssql://, libsql://, d1://)",
        ),
    ] {
        let tmp = canonical_tempdir().expect("tempdir");
        let vault_path = tmp.path().join("must-not-be-created.sqlite");
        let settings = Settings::new(tmp.path().join("auth.sqlite"))
            .with_key([0x53; 32])
            .with_admin("providers@example.com", "CorrectHorseBatteryStaple!42")
            .with_vault_database(&vault_path)
            .with_vault_database_url(url);
        let error = app_with(settings).await.expect_err("unsupported vault URL");
        assert!(matches!(error, StartupError::Key(message) if message == expected));
        assert!(!vault_path.exists(), "vault URL must take precedence");
    }
}

#[tokio::test]
async fn d1_split_vault_is_rejected_before_auth_connects() {
    let tmp = canonical_tempdir().expect("tempdir");
    let path = tmp.path().join("must-not-be-created.sqlite");
    for auth_url in [
        None,
        Some("postgres://user@127.0.0.1/db"),
        Some("mysql://user@127.0.0.1/db"),
        Some("mssql://user@127.0.0.1/db"),
    ] {
        for vault_url in ["d1://VAULT_DB", "D1://VAULT_DB"] {
            let mut settings = Settings::new(&path)
                .with_key([0x53; 32])
                .with_vault_database_url(vault_url);
            if let Some(url) = auth_url {
                settings = settings.with_database_url(url);
            }
            let error = app_with(settings).await.expect_err("D1 requires Workers");
            assert!(matches!(error, StartupError::Key(D1_ERROR)));
            assert!(!path.exists(), "auth storage must not be opened");
        }
    }
}

async fn body_json(response: axum::response::Response) -> Value {
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("response body")
        .to_bytes();
    serde_json::from_slice(&bytes).expect("JSON response")
}

async fn api_request(
    app: &Router,
    method: &str,
    uri: &str,
    cookie: &str,
    csrf: &str,
    body: Option<Value>,
) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header(header::HOST, "127.0.0.1:8787")
                .header(header::ORIGIN, "http://127.0.0.1:8787")
                .header(header::COOKIE, cookie)
                .header("x-csrf-token", csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
                .expect("request"),
        )
        .await
        .expect("response")
}

async fn verify_mysql_schema(url: &str) {
    let connection = DbapiConnectionConfig::mysql_url(url).expect("MySQL connection config");
    let manager =
        DbapiManager::connect(&DbapiConfig::with_default("mysql", connection).auto_migrate(false))
            .await
            .expect("MySQL manager");
    let pool = manager.default_pool().expect("MySQL pool");
    let mut session = pool.acquire_async().await.expect("schema session");
    for table in ["vg_system_bootstrap", "vault_sync_remote"] {
        let sql = format!(
            "SELECT COUNT(*) AS n FROM information_schema.table_constraints WHERE table_schema=DATABASE() AND table_name='{table}' AND constraint_type='FOREIGN KEY'"
        );
        let row = session
            .fetch_first_async(&sql, QueryOptions::new())
            .await
            .expect("foreign key metadata")
            .expect("metadata row");
        assert_eq!(row.read::<i64>("n").expect("count"), 1, "{table}");
    }
    let error = session
        .execute_async(
            "UPDATE vault_meta SET min_reader_version=schema_version+1 WHERE singleton=1",
            QueryOptions::new(),
        )
        .await
        .expect_err("cross-column CHECK must remain enforced");
    assert_eq!(error.constraint_kind(), Some(ConstraintKind::Check));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn mysql_live_full_vault_lifecycle() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::ERROR)
        .with_test_writer()
        .try_init();
    let Some(url) = std::env::var("VAELGUARD_TEST_MYSQL_URL")
        .ok()
        .filter(|value| !value.trim().is_empty())
    else {
        eprintln!("skipping mysql_live_full_vault_lifecycle: VAELGUARD_TEST_MYSQL_URL is unset");
        return;
    };
    // Use a dedicated test database. Existing data is never dropped; unique vault names permit reruns.
    let tmp = canonical_tempdir().expect("tempdir");
    let settings = || {
        Settings::new(tmp.path().join("unused.sqlite"))
            .with_database_url(&url)
            .with_admin("mysql-admin@example.com", "CorrectHorseBatteryStaple!42")
            .with_key([0x53; 32])
    };
    let app = app_with(settings()).await.expect("boot MySQL server");
    // Native auth and application modules must reopen the same ledger cleanly.
    drop(app_with(settings()).await.expect("repeat MySQL boot"));
    verify_mysql_schema(&url).await;
    let initial_csrf = "mysql-provider-test-csrf-0123456789abcdef";
    let signin = api_request(
        &app,
        "POST",
        "/sign-in",
        &format!("neotales.csrf={initial_csrf}"),
        initial_csrf,
        Some(json!({
            "email": "mysql-admin@example.com",
            "password": "CorrectHorseBatteryStaple!42"
        })),
    )
    .await;
    assert_eq!(signin.status(), StatusCode::OK);
    let mut session = None;
    let mut csrf = None;
    for value in signin.headers().get_all(header::SET_COOKIE) {
        let pair = value
            .to_str()
            .expect("cookie text")
            .split(';')
            .next()
            .expect("cookie pair");
        if let Some(value) = pair.strip_prefix("neotales.session=") {
            session = Some(value.to_owned());
        } else if let Some(value) = pair.strip_prefix("neotales.csrf=") {
            csrf = Some(value.to_owned());
        }
    }
    let csrf = csrf.expect("CSRF cookie");
    let cookie = format!(
        "neotales.session={}; neotales.csrf={csrf}",
        session.expect("session cookie")
    );
    let unlock = api_request(
        &app,
        "POST",
        "/api/v1/system/unlock",
        &cookie,
        &csrf,
        Some(json!({"kek_hex": "11".repeat(32)})),
    )
    .await;
    assert_eq!(unlock.status(), StatusCode::OK);
    let unlocked = body_json(unlock).await;
    assert_eq!(unlocked["locked"], false);
    assert_eq!(unlocked["db_mode"], "shared");
    let create_vault = api_request(
        &app,
        "POST",
        "/api/v1/vaults",
        &cookie,
        &csrf,
        Some(json!({
            "slug": format!("mysql-{}", uuid::Uuid::now_v7()),
            "name": "MySQL lifecycle test",
            "vault_kind": "shared"
        })),
    )
    .await;
    assert_eq!(create_vault.status(), StatusCode::CREATED);
    let vault = body_json(create_vault).await;
    let vault_id = vault["id"].as_str().expect("vault id");
    let create_secret = api_request(
        &app,
        "POST",
        &format!("/api/v1/vaults/{vault_id}/secrets"),
        &cookie,
        &csrf,
        Some(json!({
            "secret_kind": "secret",
            "path": "test/password",
            "title": "Test credential",
            "payload": {"kind": "secret", "mode": "opaque", "value": "dGVzdC12YWx1ZQ=="}
        })),
    )
    .await;
    let status = create_secret.status();
    let secret = body_json(create_secret).await;
    assert_eq!(status, StatusCode::CREATED, "{secret}");
    let secret_id = secret["id"].as_str().expect("secret id");
    let reveal = api_request(
        &app,
        "POST",
        &format!("/api/v1/vaults/{vault_id}/secrets/{secret_id}/reveal"),
        &cookie,
        &csrf,
        None,
    )
    .await;
    assert_eq!(reveal.status(), StatusCode::OK);
    assert_eq!(
        body_json(reveal).await["payload"]["value"],
        "dGVzdC12YWx1ZQ=="
    );
    let verify = api_request(&app, "GET", "/api/v1/audit/verify", &cookie, &csrf, None).await;
    assert_eq!(verify.status(), StatusCode::OK);
    assert_eq!(body_json(verify).await["valid"], true);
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

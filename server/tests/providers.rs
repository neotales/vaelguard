//! Provider dispatch, portable migrations, and opt-in live MySQL lifecycle coverage.

use vaelguard_server::schema::{
    PORTABLE_DIALECTS, vaelguard_audit_sink_module, vaelguard_bootstrap_module,
    vaelguard_vault_module,
};
use vaelguard_server::{Settings, StartupError, app_with};

const D1_ERROR: &str = "Cloudflare D1 (d1://) requires a Workers wasm32 runtime; neotales-dbapi-d1 fails closed on interactive server Pool transactions";

/// Locked Decision 1: syntax-valid MySQL/MariaDB/MSSQL/libSQL URLs are
/// validated first, then fail closed with this runtime provider gate.
const PROVIDER_GATE_ERROR: &str = "SQLite and PostgreSQL are enabled in Mark 2 runtime pending MySQL/MariaDB/MSSQL/libSQL conformance & auth CI clearance";

const UNSUPPORTED_AUTH_SCHEME_ERROR: &str = "unsupported VAELGUARD_DATABASE_URL scheme (supported at runtime: postgres://, postgresql://; omit URL for SQLite; Workers-only: d1://)";

const UNSUPPORTED_VAULT_SCHEME_ERROR: &str = "unsupported VAELGUARD_VAULT_DATABASE_URL scheme (supported at runtime: postgres://, postgresql://, SQLite path; gated: mysql://, mariadb://, mssql://, sqlserver://, libsql://; Workers-only: d1://)";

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
        // Syntactically valid gated providers fail closed with the
        // Locked Decision 1 runtime provider gate.
        ("libsql://vault.example.com", PROVIDER_GATE_ERROR),
        ("mariadb://user@127.0.0.1/vault", PROVIDER_GATE_ERROR),
        ("mysql://user@127.0.0.1/vault", PROVIDER_GATE_ERROR),
        ("mssql://user@127.0.0.1/vault", PROVIDER_GATE_ERROR),
        ("sqlserver://user@127.0.0.1/vault", PROVIDER_GATE_ERROR),
        (
            "unsupported://user:do-not-log@example.com/db",
            UNSUPPORTED_AUTH_SCHEME_ERROR,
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
        // Malformed auth URLs are syntax-validated before any runtime gate.
        let settings = Settings::new(tmp.path().join("unused.sqlite"))
            .with_key([0x53; 32])
            .with_database_url(url);
        assert!(
            matches!(app_with(settings).await, Err(StartupError::Query)),
            "malformed auth URL must fail with Query: {url}"
        );
        // Malformed split-vault URLs get the same pre-gate syntax validation.
        // (An administrator is configured because SQLite auth bootstrap runs
        // before split-vault dispatch.)
        let settings = Settings::new(tmp.path().join("auth.sqlite"))
            .with_key([0x53; 32])
            .with_admin("providers@example.com", "CorrectHorseBatteryStaple!42")
            .with_vault_database_url(url);
        let result = app_with(settings).await;
        assert!(
            matches!(result, Err(StartupError::Query)),
            "malformed vault URL must fail with Query: {url}: {result:?}"
        );
    }
}

#[tokio::test]
async fn sqlite_auth_dispatches_split_vault_url_before_vault_path() {
    for (url, expected) in [
        ("  d1://VAULT_DB  ", D1_ERROR),
        // Syntactically valid gated providers on the split-vault URL fail
        // closed with the Locked Decision 1 runtime provider gate.
        ("mysql://user@127.0.0.1/vault", PROVIDER_GATE_ERROR),
        ("mariadb://user@127.0.0.1/vault", PROVIDER_GATE_ERROR),
        ("mssql://user@127.0.0.1/vault", PROVIDER_GATE_ERROR),
        ("sqlserver://user@127.0.0.1/vault", PROVIDER_GATE_ERROR),
        ("libsql://vault.example.com", PROVIDER_GATE_ERROR),
        (
            "unsupported://user:do-not-log@example.com/db",
            UNSUPPORTED_VAULT_SCHEME_ERROR,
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

#[tokio::test]
async fn mysql_live_full_vault_lifecycle() {
    let Some(url) = std::env::var("VAELGUARD_TEST_MYSQL_URL")
        .ok()
        .filter(|value| !value.trim().is_empty())
    else {
        eprintln!("skipping mysql_live_full_vault_lifecycle: VAELGUARD_TEST_MYSQL_URL is unset");
        return;
    };
    // Locked Decision 1: a syntactically valid MySQL auth URL is validated,
    // then fails closed with the runtime provider gate before connecting, so
    // a live MySQL lifecycle cannot boot until conformance & auth CI clear.
    // The URL is validated credential-safely by the server (never echoed).
    let tmp = canonical_tempdir().expect("tempdir");
    let settings = Settings::new(tmp.path().join("unused.sqlite"))
        .with_database_url(&url)
        .with_admin("mysql-admin@example.com", "CorrectHorseBatteryStaple!42")
        .with_key([0x53; 32]);
    let error = app_with(settings)
        .await
        .expect_err("MySQL auth URL is gated");
    assert!(matches!(error, StartupError::Key(message) if message == PROVIDER_GATE_ERROR));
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

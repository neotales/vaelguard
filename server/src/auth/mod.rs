//! The authenticated application: SQLite-backed identity via `vaelx-auth` and
//! `vaelx-laravel-auth`, bootstrap administrator, hardened root auth routes on Laravel's
//! router, and Laravel [`DbModel`] list routes.
//!
//! By default on loopback HTTP (`cookie_secure = false`), the session cookie, CSRF cookie,
//! and CSRF header keep the Vael Auth defaults (`neotales.session`, `neotales.csrf`,
//! `x-csrf-token`); when `cookie_secure = true`, cookies use `__Host-` prefixes.
//!
//! The accounts, groups, and permissions the routes create are not secrets. The lists project
//! identifiers and names only: no password hash, session token digest, API-key secret digest,
//! or TOTP column is ever read, and the digest key is never logged or returned.

#![allow(clippy::result_large_err)]

use axum::{Json, Router};
use laravel::container::Inject;
use laravel::routing::Router as LaravelRouter;
use vaelguard_core::api::VaultHealthDto;

use crate::vault_state::VaultServerState;

mod bootstrap;
mod middleware;
mod routes;
mod settings;
pub mod vaelspire;

use bootstrap::{auth_now_param, id_parameter, text_parameter};
pub(crate) use bootstrap::{bootstrap_network_db, bootstrap_postgres, bootstrap_sqlite};
pub use middleware::{
    constant_time_eq, cookie, host_matches, normalized_email, origin_matches, presented_key,
};
pub(crate) use middleware::{
    extend_session_if_sliding, host_allowlist, resolve_session_readonly, security_headers,
};
use routes::{
    accept_invitation, add_group_member, create_group, create_membership, create_permission,
    create_role, create_user, email_verify, fail, get_session, list_groups, list_permissions,
    list_users, password_reset, remove_group_member, sign_in, sign_out, vaelspire_callback,
    vaelspire_login,
};
pub(crate) use settings::load_or_create_key;
use settings::{Admin, admin_from_env};
pub use settings::{DigestKey, Settings, StartupError, decode_hex};

pub use crate::app::app_with;

/// Database file the process opens when no other path is given.
pub const DEFAULT_DATABASE: &str = "vaelguard.sqlite";

/// File beside the database that holds the 32-byte digest key when
/// `VAELGUARD_AUTH_KEY` is not set.
pub const KEY_FILE: &str = "auth.key";

/// Length in bytes of the session and proof digest key.
pub const KEY_LEN: usize = 32;

/// Maximum JSON request body accepted by root auth endpoints (`256 KiB`).
pub(super) const MAX_AUTH_BODY_BYTES: usize = 256 * 1024;

/// Environment variable holding the digest key as 64 hexadecimal characters.
pub(crate) const KEY_VARIABLE: &str = "VAELGUARD_AUTH_KEY";
/// Environment variable holding the first administrator's email.
pub(super) const ADMIN_EMAIL_VARIABLE: &str = "VAELGUARD_ADMIN_EMAIL";
/// Environment variable holding the first administrator's password.
pub(super) const ADMIN_PASSWORD_VARIABLE: &str = "VAELGUARD_ADMIN_PASSWORD";
/// Optional environment toggle (`1`/`true`) to include Vite's loopback dev origins.
pub(super) const VITE_DEV_ORIGIN_VARIABLE: &str = "VAELGUARD_VITE_DEV_ORIGIN";
/// Environment variable specifying an optional PostgreSQL (or SQL) connection URL for `auth_*` (and default `vault_*`).
pub(crate) const DATABASE_URL_VARIABLE: &str = "VAELGUARD_DATABASE_URL";
/// Environment variable specifying an optional separate PostgreSQL connection URL for `vault_*` tables.
pub(crate) const VAULT_DATABASE_URL_VARIABLE: &str = "VAELGUARD_VAULT_DATABASE_URL";
/// Environment variable specifying an optional separate SQLite file for `vault_*` tables.
pub(crate) const VAULT_DB_VARIABLE: &str = "VAELGUARD_VAULT_DB";
/// Environment variable enabling Litestream WAL management (`1`/`true`).
pub(super) const LITESTREAM_VARIABLE: &str = "VAELGUARD_LITESTREAM";
/// Environment variable holding an optional initial 64-hex server KEK (boots locked if unset).
pub(crate) const VAULT_KEK_VARIABLE: &str = "VAELGUARD_VAULT_KEK";
/// Default `Host` header values accepted by the loopback listener.
pub(super) const DEFAULT_ALLOWED_HOSTS: [&str; 3] =
    ["127.0.0.1:8787", "localhost:8787", "[::1]:8787"];
/// Default exact `Origin` values accepted on state-changing requests.
pub(super) const DEFAULT_ALLOWED_ORIGINS: [&str; 3] = [
    "http://127.0.0.1:8787",
    "http://localhost:8787",
    "http://[::1]:8787",
];
/// Vite development origins enabled when `with_vite_dev_origin(true)` or `VAELGUARD_VITE_DEV_ORIGIN` is set.
pub(super) const VITE_DEV_ORIGINS: [&str; 3] = [
    "http://127.0.0.1:5173",
    "http://localhost:5173",
    "http://[::1]:5173",
];
/// Tenant name used when the store has no tenant yet. Not a secret.
pub(super) const TENANT_NAME: &str = "vaelguard";
pub(super) const CSP_HEADER_VALUE: &str =
    "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'";

/// Build the application: open the store at `DEFAULT_DATABASE`, bootstrap the tenant and
/// administrator, and mount the health, auth, list, and `/api/v1/**` routes via Laravel Rust.
///
/// # Errors
/// Returns [`StartupError`] when the store cannot be opened, the key is
/// malformed, or a new store has no administrator variables.
pub async fn app() -> Result<Router, StartupError> {
    app_with(Settings::new(DEFAULT_DATABASE)).await
}

/// Mount `/health` and `vaelguard`'s hardened root auth and list routes onto Laravel's router.
///
/// Proof-issuing routes (`POST /invitations`, `POST /email/verify/request`,
/// `POST /password/reset/request`) are intentionally not registered until a real delivery sink
/// exists, so they answer `404`.
pub(crate) fn mount_hardened_auth_routes(route: &mut LaravelRouter, mode: crate::config::AuthMode) {
    route.get("/health", vault_health);
    route.get("/session", get_session);
    route.post("/sign-out", sign_out);
    route.get("/api/v1/auth/vaelspire", vaelspire_login);
    route.get("/api/v1/auth/vaelspire/callback", vaelspire_callback);
    if !mode.standalone_enabled() {
        route.post("/sign-in", disabled_auth);
        route.post("/sign-up", disabled_auth);
        return;
    }
    route.post("/sign-in", sign_in);
    route.post("/mfa/verify", crate::mfa_passkey::post_root_mfa_verify);
    route.post(
        "/passkeys/login/begin",
        crate::mfa_passkey::post_root_passkey_login_begin,
    );
    route.post(
        "/passkeys/login/finish",
        crate::mfa_passkey::post_root_passkey_login_finish,
    );
    route.post("/sign-up", create_user);
    route.post("/roles", create_role);
    route.post("/permissions", create_permission);
    route.post("/groups", create_group);
    route.post("/groups/{id}/members", add_group_member);
    route.delete("/groups/{id}/members/{membership_id}", remove_group_member);
    route.post("/memberships", create_membership);
    route.post("/invitations/accept", accept_invitation);
    route.post("/email/verify", email_verify);
    route.post("/password/reset", password_reset);
    route.get("/users", list_users);
    route.get("/groups", list_groups);
    route.get("/permissions", list_permissions);
}

async fn disabled_auth() -> axum::response::Response {
    fail(axum::http::StatusCode::FORBIDDEN, "auth_mode_disabled")
}

async fn vault_health(state: Inject<VaultServerState>) -> Json<VaultHealthDto> {
    let locked = state.is_locked().await;
    Json(VaultHealthDto {
        status: "ok".to_owned(),
        vault: true,
        locked: Some(locked),
    })
}

#[cfg(test)]
mod tests {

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

    use super::{
        KEY_LEN, Settings, StartupError, app_with, decode_hex, host_matches, load_or_create_key,
    };

    #[test]
    fn a_sixty_four_character_hex_key_decodes() {
        let key = decode_hex(&"ab".repeat(32)).expect("valid hex");
        assert_eq!(*key.as_bytes(), [0xab; KEY_LEN]);
        assert_eq!(format!("{key:?}"), "DigestKey([redacted])");
        assert_eq!(
            *decode_hex(&"AB".repeat(32)).expect("uppercase").as_bytes(),
            [0xab; 32]
        );
    }

    #[test]
    fn a_key_that_is_not_sixty_four_hex_characters_is_refused() {
        assert!(decode_hex(&"ab".repeat(31)).is_none());
        assert!(decode_hex(&"ab".repeat(33)).is_none());
        assert!(decode_hex(&"zz".repeat(32)).is_none());
        assert!(decode_hex(&format!("+a{}", "00".repeat(31))).is_none());
        assert!(decode_hex("").is_none());
    }

    #[test]
    fn settings_debug_redacts_key_and_admin() {
        let settings = Settings::new("vaelguard.sqlite")
            .with_key([0xab; KEY_LEN])
            .with_admin("secret-admin@example.test", "secret-passphrase");
        let debug = format!("{settings:?}");
        assert!(!debug.contains("secret-admin@example.test"));
        assert!(!debug.contains("secret-passphrase"));
        assert!(!debug.contains("171"));
        assert!(debug.contains("[redacted]"));
    }

    #[test]
    fn the_key_file_is_created_once_and_reused() {
        let directory = canonical_tempdir().expect("temp dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
                .expect("0700 dir");
        }
        let database = directory.path().join("vaelguard.sqlite");
        let first = load_or_create_key(&database).expect("created key");
        let second = load_or_create_key(&database).expect("reused key");
        assert_eq!(first.as_bytes(), second.as_bytes());
        let stored = std::fs::read(directory.path().join("auth.key")).expect("key file");
        assert_eq!(stored.len(), KEY_LEN);
    }

    #[cfg(unix)]
    #[test]
    fn auth_key_refuses_symlinks_and_group_or_world_permissions() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let directory = canonical_tempdir().expect("temp dir");
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
            .expect("0700 dir");
        let db = directory.path().join("vaelguard.sqlite");
        let key_path = directory.path().join("auth.key");
        let target = directory.path().join("other.key");
        std::fs::write(&target, [0x55u8; KEY_LEN]).expect("target");
        symlink(&target, &key_path).expect("symlink");
        assert!(matches!(load_or_create_key(&db), Err(StartupError::Key(_))));
        std::fs::remove_file(&key_path).expect("remove symlink");

        std::fs::write(&key_path, [0x44u8; KEY_LEN]).expect("write key");
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).expect("0644");
        assert!(matches!(load_or_create_key(&db), Err(StartupError::Key(_))));

        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).expect("0600");
        assert_eq!(
            *load_or_create_key(&db).expect("0600 allowed").as_bytes(),
            [0x44u8; KEY_LEN]
        );

        // Permissive parent directory (0755) must be refused on both read and create.
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o755))
            .expect("0755 dir");
        assert!(matches!(load_or_create_key(&db), Err(StartupError::Key(_))));
        std::fs::remove_file(&key_path).expect("remove key");
        assert!(matches!(load_or_create_key(&db), Err(StartupError::Key(_))));
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
            .expect("restore 0700");
    }

    #[test]
    fn host_matches_rejects_ports_paths_and_userinfo() {
        assert!(host_matches("127.0.0.1:8787", "127.0.0.1:8787"));
        assert!(host_matches("localhost:8787", "LOCALHOST:8787"));
        assert!(host_matches("[::1]:8787", "[::1]:8787"));
        for bad in [
            "127.0.0.1",
            "127.0.0.1:3000",
            "127.0.0.1:0",
            "127.0.0.1:0008787",
            "127.0.0.1:8787/path",
            "127.0.0.1:8787?q=1",
            "127.0.0.1:8787@evil.test",
            "[not-ipv6]:8787",
            "[::1::2]:8787",
            "evil.test:8787",
            "",
        ] {
            assert!(!host_matches("127.0.0.1:8787", bad), "{bad}");
        }
        assert!(!host_matches("[not-ipv6]:8787", "[not-ipv6]:8787"));
    }

    #[tokio::test]
    async fn security_headers_overwrites_existing_cache_control_on_non_static_routes() {
        use axum::Router;
        use axum::body::Body;
        use axum::http::{HeaderValue, Request, StatusCode, header};
        use axum::middleware;
        use axum::response::IntoResponse;
        use axum::routing::get;
        use tower::ServiceExt as _;

        let app = Router::new()
            .route(
                "/health",
                get(|| async {
                    let mut resp = StatusCode::OK.into_response();
                    resp.headers_mut().insert(
                        header::CACHE_CONTROL,
                        HeaderValue::from_static("public, max-age=3600"),
                    );
                    resp
                }),
            )
            .route(
                "/_app/chunk.js",
                get(|| async {
                    let mut resp = StatusCode::OK.into_response();
                    resp.headers_mut().insert(
                        header::CACHE_CONTROL,
                        HeaderValue::from_static("public, max-age=31536000, immutable"),
                    );
                    resp
                }),
            )
            .layer(middleware::from_fn(super::security_headers));

        let api_resp = app
            .clone()
            .oneshot(Request::get("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(api_resp.headers()[header::CACHE_CONTROL], "no-store");

        let static_resp = app
            .oneshot(Request::get("/_app/chunk.js").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            static_resp.headers()[header::CACHE_CONTROL],
            "public, max-age=31536000, immutable"
        );
    }

    #[tokio::test]
    async fn anonymous_state_changing_routes_are_unauthorized_and_proof_routes_are_absent() {
        use axum::body::Body;
        use axum::http::{Method, Request, StatusCode, header};
        use tower::ServiceExt as _;
        use vaelx_auth_core::Id;

        let directory = canonical_tempdir().expect("temp dir");
        let app = app_with(
            Settings::new(directory.path().join("vaelguard.sqlite"))
                .with_key([0x11; KEY_LEN])
                .with_admin("admin@example.test", "correct horse battery staple"),
        )
        .await
        .expect("app");

        let response = app
            .clone()
            .oneshot(
                Request::get("/session")
                    .header(header::HOST, "127.0.0.1:8787")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        let csrf = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find_map(|text| text.strip_prefix("neotales.csrf="))
            .and_then(|rest| rest.split(';').next())
            .expect("csrf cookie")
            .to_owned();
        assert_ne!(csrf, "");

        let group = Id::now_v7();
        let membership = Id::now_v7();
        let mounted_routes = [
            (Method::POST, format!("/groups/{group}/members")),
            (
                Method::DELETE,
                format!("/groups/{group}/members/{membership}"),
            ),
            (Method::POST, "/password/reset".to_owned()),
            (Method::POST, "/email/verify".to_owned()),
            (Method::POST, "/invitations/accept".to_owned()),
            (Method::POST, "/sign-out".to_owned()),
        ];
        for (method, path) in mounted_routes {
            let request = Request::builder()
                .method(method.clone())
                .uri(&path)
                .header(header::HOST, "127.0.0.1:8787")
                .header(header::ORIGIN, "http://127.0.0.1:8787")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, format!("neotales.csrf={csrf}"))
                .header("x-csrf-token", &csrf)
                .body(Body::from("{}"))
                .expect("request");
            let response = app.clone().oneshot(request).await.expect("response");
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{method} {path} needs a session"
            );
        }

        // Without a real proof-delivery sink, token-issuing routes are unregistered (404).
        for path in [
            "/password/reset/request",
            "/email/verify/request",
            "/invitations",
        ] {
            let request = Request::builder()
                .method(Method::POST)
                .uri(path)
                .header(header::HOST, "127.0.0.1:8787")
                .header(header::ORIGIN, "http://127.0.0.1:8787")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, format!("neotales.csrf={csrf}"))
                .header("x-csrf-token", &csrf)
                .body(Body::from("{}"))
                .expect("request");
            let response = app.clone().oneshot(request).await.expect("response");
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path} is absent");
        }
    }
}

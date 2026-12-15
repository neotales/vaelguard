//! Loopback health listener and Laravel Rust API server for `vaelguard`.
//!
//! [`build_laravel_app`] and [`app`] mount the authenticated application on
//! `laravel-rust` using `vaelx-laravel-config` (`neotales-config`),
//! `vaelx-laravel-dbapi` (`neotales-dbapi` + `MigrationRegistry`, zero `sqlx`),
//! `vaelx-laravel-auth` (`vaelx-auth`), `vaelx-laravel-resilience`, `vaelx-audit`,
//! and `neotales-notification-sinks`.

#![forbid(unsafe_code)]

pub mod agent_proxy;
mod app;
mod audit;
mod auth;
pub mod backends;
pub mod config;
pub mod ext_state;
pub mod jit_service;
pub mod lifecycle;
pub mod mfa_passkey;
pub use vaelguard_migrations as migrations;
pub mod models;
pub mod otel;
pub mod pki_ssh_signer;
pub mod proxy;
pub mod quorum;
pub mod schema;
pub mod search_query;
pub mod throttle;
pub mod tls;
mod vault_api;
mod vault_auth;
mod vault_query;
mod vault_state;

pub use agent_proxy::{
    AgentProxyRequest, ProxyHeaderInjection, REDACTED_MARKER, ValidatedProxyTarget,
    is_forbidden_upstream_ip, parse_agent_proxy_request, scrub_secrets_from_text,
    validate_proxy_target_url,
};
pub use app::{
    AUTH_MIGRATION_LEDGER, BuiltApp, VAULT_MIGRATION_LEDGER, VaultServiceProvider,
    app_with_handles, build_laravel_app,
};
pub use audit::{
    AuditChainVerificationDto, VaelxAuditHook, build_alert_handle, build_alert_handle_from_config,
    build_audit_pipeline, flush_audit_bounded, notify_security_event, verify_scope_audit_chain,
    verify_tenant_audit_chain,
};
pub use auth::{
    DEFAULT_DATABASE, DigestKey, KEY_FILE, KEY_LEN, Settings, StartupError, app, app_with,
};
pub use backends::{
    BackendError, BackendRegistry, BackendSummaryDto, ExternalSecretBackend, HttpJsonBackend,
    MemoryBackend, NeotalesVaultsBackend,
};
pub use config::{
    AgentProxySettings, AlertsSettings, AuthMode, AuthSettings, CONFIG_FILE_VARIABLE,
    ExternalBackendSettings, LISTEN_ADDR_VARIABLE, LoggingSettings, RateLimitSettings,
    ServerConfig, TlsSettings, WebhookSinkSettings, validate_outbound_url,
};
pub use mfa_passkey::{
    MFA_KEY_ID, ProofDelivery, ProofDeliveryEvent, ProofPurpose, SharedProofDelivery,
    derive_mfa_key, passkey_signing_digest,
};
// The header, auth-channel, query, email, proxy, trace, and hex parsers are public so the fuzz targets can call them.
pub use auth::vaelspire;
pub use auth::{
    constant_time_eq, cookie, decode_hex, host_matches, normalized_email, origin_matches,
    presented_key,
};
pub use lifecycle::{
    SHUTDOWN_ALERT_DRAIN_DEADLINE, SHUTDOWN_AUDIT_FLUSH_DEADLINE, init_logging,
    run_graceful_shutdown, serve_with_config, shutdown_signal,
};
pub use otel::{TraceParent, extract_otel_context, parse_traceparent, parse_tracestate};
pub use proxy::{
    CidrNet, TrustedProxySet, parse_forwarded_for_str, parse_forwarded_ip_token,
    parse_forwarded_proto, parse_x_forwarded_for_str,
};
pub use quorum::{
    QUORUM_SHARE_PREFIX, QuorumError, QuorumShare, QuorumSubmission, QuorumUnlockSession,
    derive_quorum_mac_key, parse_quorum_share, parse_quorum_share_authenticated,
    reconstruct_kek_from_shares, split_kek_into_shares, split_kek_into_shares_authenticated,
};
pub use throttle::{RateLimitState, gcra_rate_limit_middleware};
pub use tls::{load_rustls_server_config, serve_tls_with_shutdown};
pub use vault_api::parse_composite_link_id;
pub use vault_api::validate_jit_http_json;
pub use vault_api::validate_pki_http_json;
pub use vault_api::validate_upload_json;
pub use vault_auth::{AuthChannel, AuthChannelError, cookie_from_headers, parse_auth_channel};
pub use vault_auth::{AuthSource, CallerContext};
pub use vault_query::{
    AuditQueryFilter, ChangesQueryFilter, DEFAULT_AUDIT_LIMIT, DEFAULT_CHANGES_LIMIT,
    ItemsQueryFilter, MAX_PAGE_LIMIT, MAX_SEARCH_QUERY_BYTES, QueryParseError, VersionSelector,
    parse_audit_query, parse_changes_query, parse_delete_secret_query, parse_items_query,
    parse_optional_secret_id_query, parse_purge_query, parse_row_version_query,
    parse_version_selector,
};
pub use vault_state::{RotateKekError, decode_key_hex};

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;

/// Default loopback address the process binds when `VAELGUARD_CONFIG` / `VAELGUARD_LISTEN`
/// do not specify another address.
pub const LISTEN_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8787);

/// Health body. `vault` is always false. There is no constructor that says otherwise.
#[derive(Debug, Serialize)]
pub struct Health {
    status: &'static str,
    vault: bool,
}

impl Health {
    /// The only health report this process is allowed to make.
    #[must_use]
    pub const fn not_a_vault() -> Self {
        Self {
            status: "ok",
            vault: false,
        }
    }
}

/// Routes this process serves without a store. `/health` is always present.
///
/// The `embed-ui` feature also serves the built web client. That client is
/// not a vault. The page is one route: `/` and an empty path serve
/// `index.html`. Any other missing path, including `/secrets`, is 404.
/// [`app`] mounts this health route together with the auth routes and sets
/// the file handler last, so a matched route still wins.
pub fn router() -> Router {
    let router = Router::new().route("/health", get(health));
    #[cfg(feature = "embed-ui")]
    let router = router.fallback(ui::file);
    router.layer(axum::middleware::from_fn(auth::security_headers))
}

#[cfg(feature = "embed-ui")]
mod ui {
    use std::fmt::Write as _;
    use std::sync::OnceLock;

    use axum::body::Body;
    use axum::http::{HeaderValue, StatusCode, Uri, header};
    use axum::response::Response;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use include_dir::{Dir, include_dir};
    use sha2::{Digest, Sha256};

    static UI: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/../web/build");
    static HTML_CSP: OnceLock<HeaderValue> = OnceLock::new();

    /// Private response marker: only the embedded index handler can opt in.
    #[derive(Clone)]
    pub(crate) struct EmbeddedHtml;

    pub(crate) fn html_csp() -> &'static HeaderValue {
        HTML_CSP.get_or_init(|| {
            UI.get_file("index.html")
                .and_then(|file| file.contents_utf8())
                .and_then(script_csp)
                .unwrap_or_else(|| HeaderValue::from_static(crate::auth::CSP_HEADER_VALUE))
        })
    }

    // Tokenize only the static adapter's small, non-SSR HTML grammar. Source
    // slices preserve script bytes; a context stack excludes comments, raw-text
    // elements, quoted tag lookalikes, and unsupported script spellings.
    // This is build-time trusted input, never request data.
    fn script_csp(html: &str) -> Option<HeaderValue> {
        let mut rest = html.strip_prefix("<!doctype html>")?;
        let mut policy = String::from("default-src 'self'; script-src 'self'");
        let mut stack = Vec::new();
        let mut sections = Vec::new();
        let mut count = 0;
        while !rest.trim_matches(html_whitespace).is_empty() {
            rest = rest.trim_start_matches(html_whitespace);
            let (tag, tail) = rest.strip_prefix('<')?.split_once('>')?;
            if let Some(name) = tag.strip_prefix('/') {
                if stack.pop() != Some(name) {
                    return None;
                }
                rest = tail;
                continue;
            }
            let name_end = tag
                .find(|c| html_whitespace(c) || c == '/')
                .unwrap_or(tag.len());
            let (name, attributes) = tag.split_at(name_end);
            let attributes = if matches!(name, "meta" | "link") {
                attributes.strip_suffix('/').unwrap_or(attributes)
            } else {
                attributes
            };
            let parent = stack.last().copied();
            let valid_context = match name {
                "html" => parent.is_none() && sections.is_empty(),
                "head" => parent == Some("html") && sections == ["html"],
                "body" => parent == Some("html") && sections == ["html", "head"],
                "meta" | "link" => parent == Some("head"),
                "div" | "script" => matches!(parent, Some("body" | "div")),
                _ => false,
            };
            if !valid_context || !valid_attributes(attributes) {
                return None;
            }
            if name == "script" {
                if !attributes.is_empty() {
                    return None;
                }
                let (script, tail) = tail.split_once("</script>")?;
                // Chromium preprocesses CR; hash only unambiguous source bytes.
                if script.contains(['<', '\r', '\0']) {
                    return None;
                }
                write!(
                    policy,
                    " 'sha256-{}'",
                    STANDARD.encode(Sha256::digest(script.as_bytes()))
                )
                .ok()?;
                count += 1;
                rest = tail;
            } else {
                if matches!(name, "html" | "head" | "body") {
                    sections.push(name);
                }
                if !matches!(name, "meta" | "link") {
                    stack.push(name);
                }
                rest = tail;
            }
        }
        if count == 0 || !stack.is_empty() || sections != ["html", "head", "body"] {
            return None;
        }
        // SvelteKit's accessibility live region has one fixed inline style.
        // Permit that exact attribute, not arbitrary inline styles or scripts.
        let announcer = "position: absolute; left: 0; top: 0; clip: rect(0 0 0 0); clip-path: inset(50%); overflow: hidden; white-space: nowrap; width: 1px; height: 1px";
        write!(policy, "; style-src 'self'; style-src-attr 'unsafe-hashes' 'sha256-{}'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'", STANDARD.encode(Sha256::digest(announcer.as_bytes()))).ok()?;
        HeaderValue::from_str(&policy).ok()
    }

    fn html_whitespace(c: char) -> bool {
        matches!(c, ' ' | '\t' | '\n' | '\u{000C}' | '\r')
    }

    fn valid_attributes(mut rest: &str) -> bool {
        let mut names = Vec::new();
        while !rest.is_empty() {
            if !rest.starts_with(html_whitespace) {
                return false;
            }
            rest = rest.trim_start_matches(html_whitespace);
            if rest.is_empty() {
                return true;
            }
            let Some((name, value)) = rest.split_once('=') else {
                return false;
            };
            if name.is_empty()
                || !name.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
                || name.starts_with("on")
                || name == "style"
            {
                return false;
            }
            if names.contains(&name) {
                return false;
            }
            names.push(name);
            let Some(quote @ ('"' | '\'')) = value.chars().next() else {
                return false;
            };
            let Some((value, tail)) = value[1..].split_once(quote) else {
                return false;
            };
            if value.contains(['<', '>', '\0']) {
                return false;
            }
            rest = tail;
        }
        true
    }

    /// Serve one built file.
    ///
    /// `/` and an empty path are the page (`index.html`). An existing file in
    /// the build is served as itself. Any other path is 404. This is not a
    /// client-side router: `/secrets` is not the page.
    pub async fn file(uri: Uri) -> Response {
        let path = uri.path().trim_start_matches('/');
        let path = if path.is_empty() { "index.html" } else { path };
        if let Some(file) = UI.get_file(path) {
            return response(StatusCode::OK, path, file.contents());
        }
        Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::empty())
            .expect("empty response")
    }

    fn response(status: StatusCode, path: &str, bytes: &[u8]) -> Response {
        let mut response = Response::builder().status(status);
        if let Some(kind) = content_type(path) {
            response = response.header(header::CONTENT_TYPE, HeaderValue::from_static(kind));
        }
        let mut response = response.body(Body::from(bytes.to_vec())).expect("body");
        if path == "index.html" {
            response.extensions_mut().insert(EmbeddedHtml);
        }
        response
    }

    fn content_type(path: &str) -> Option<&'static str> {
        match path.rsplit('.').next() {
            Some("html") => Some("text/html; charset=utf-8"),
            Some("css") => Some("text/css; charset=utf-8"),
            Some("js") => Some("text/javascript; charset=utf-8"),
            Some("svg") => Some("image/svg+xml"),
            Some("json") => Some("application/json"),
            Some("txt") => Some("text/plain; charset=utf-8"),
            Some("woff2") => Some("font/woff2"),
            Some("woff") => Some("font/woff"),
            Some("wasm") => Some("application/wasm"),
            _ => None,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn html(scripts: &str) -> String {
            format!("<!doctype html><html><head></head><body><div>{scripts}</div></body></html>")
        }

        #[test]
        fn content_type_maps_static_ui_extensions() {
            for (path, expected) in [
                ("index.html", Some("text/html; charset=utf-8")),
                ("app.css", Some("text/css; charset=utf-8")),
                ("app.js", Some("text/javascript; charset=utf-8")),
                ("icon.svg", Some("image/svg+xml")),
                ("manifest.json", Some("application/json")),
                ("robots.txt", Some("text/plain; charset=utf-8")),
                ("font.woff2", Some("font/woff2")),
                ("font.woff", Some("font/woff")),
                ("module.wasm", Some("application/wasm")),
                ("asset.unknown", None),
            ] {
                assert_eq!(content_type(path), expected, "{path}");
            }
        }

        #[test]
        fn hashes_exact_inline_script_bytes_and_fails_closed() {
            let csp =
                script_csp(&html("<script>one();</script><script>\n two();\n</script>")).unwrap();
            let csp = csp.to_str().unwrap();
            for script in ["one();", "\n two();\n"] {
                assert!(csp.contains(&format!(
                    "'sha256-{}'",
                    STANDARD.encode(Sha256::digest(script.as_bytes()))
                )));
            }
            assert!(!csp.contains("'unsafe-inline'"));
            assert!(script_csp("<!doctype html><html><head><meta charset=\"utf-8\" /><link href=\"/app.css\" rel=\"stylesheet\"/></head><body><script>ok();</script></body></html>").is_some());
            let theme_boot = "document.documentElement.dataset.theme='dark';";
            let bootstrap = "start();";
            let document = format!(
                "<!doctype html><html><head></head><body><script>{theme_boot}</script><div class=\"contents\"></div><script>{bootstrap}</script></body></html>"
            );
            let csp = script_csp(&document).unwrap();
            let csp = csp.to_str().unwrap();
            for script in [theme_boot, bootstrap] {
                assert!(csp.contains(&format!(
                    "'sha256-{}'",
                    STANDARD.encode(Sha256::digest(script.as_bytes()))
                )));
            }
            let script_src = csp.split("; style-src").next().unwrap();
            assert_eq!(script_src.matches("'sha256-").count(), 2);
            assert!(!csp.contains("'unsafe-inline'"));
            for scripts in [
                "",
                "<script>unclosed",
                "<script src='x'></script>",
                "<script>\r\nx</script>",
                "<SCRIPT>one();</SCRIPT><script>two();</script>",
                "<!-- <script>one();</script> --><script>two();</script>",
                "<textarea><script>one();</script></textarea><script>two();</script>",
                "<div title='<script>one();</script>'></div><script>two();</script>",
                "<div\u{00A0}class='x'></div><script>two();</script>",
                "<div/><script>two();</script>",
                "<div class='x' class='y'></div><script>two();</script>",
            ] {
                assert!(script_csp(&html(scripts)).is_none());
            }
            assert!(
                html_csp()
                    .to_str()
                    .unwrap()
                    .contains("script-src 'self' 'sha256-")
            );
        }
    }
}

pub(crate) async fn health() -> Json<Health> {
    Json(Health::not_a_vault())
}

/// Load [`ServerConfig`], initialize structured logging, bind the configured address (HTTP or
/// native `rustls` TLS), serve the application, and run graceful `SIGTERM`/`SIGINT` shutdown
/// with immediate KEK zeroization and bounded audit/alert flushing.
///
/// # Errors
///
/// Returns [`StartupError`] when config, TLS, store, key, bootstrap, or listener setup fails.
/// No error message contains a password, secret, or digest key.
pub async fn serve() -> Result<(), StartupError> {
    let cfg = ServerConfig::load(None)
        .map_err(|_| StartupError::Key("invalid VAELGUARD_CONFIG or environment settings"))?;
    Box::pin(serve_with_config(cfg, shutdown_signal())).await
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::{Health, LISTEN_ADDR, router};

    #[test]
    fn version_is_alpha() {
        assert_eq!(env!("CARGO_PKG_VERSION"), "0.0.0-alpha.0");
    }

    #[test]
    fn listen_addr_is_loopback() {
        assert!(LISTEN_ADDR.ip().is_loopback());
        assert_eq!(LISTEN_ADDR.port(), 8787);
    }

    #[test]
    fn health_cannot_claim_a_vault() {
        let health = Health::not_a_vault();
        assert!(!health.vault);
        let body = serde_json::to_string(&health).expect("health serializes");
        assert_eq!(body, r#"{"status":"ok","vault":false}"#);
    }

    #[tokio::test]
    async fn health_route_is_not_a_vault() {
        let response = router()
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");

        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let text = String::from_utf8(bytes.to_vec()).expect("utf-8");
        assert_eq!(text, r#"{"status":"ok","vault":false}"#);
        let lower = text.to_ascii_lowercase();
        assert!(!lower.contains("password"));
        assert!(!lower.contains("secret"));
    }

    #[tokio::test]
    async fn other_routes_are_not_a_vault() {
        let response = router()
            .oneshot(
                Request::builder()
                    .uri("/secrets")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[cfg(feature = "embed-ui")]
    #[tokio::test]
    async fn root_serves_the_page() {
        for uri in ["/", "/index.html"] {
            let response = router()
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("response");

            assert_eq!(response.status(), StatusCode::OK, "{uri}");
            let kind = response
                .headers()
                .get(axum::http::header::CONTENT_TYPE)
                .expect("content type");
            assert_eq!(kind, "text/html; charset=utf-8");
            assert_eq!(
                response
                    .headers()
                    .get(axum::http::header::CONTENT_SECURITY_POLICY)
                    .unwrap(),
                super::ui::html_csp()
            );
        }
    }

    #[cfg(feature = "embed-ui")]
    #[tokio::test]
    async fn non_html_keeps_baseline_csp() {
        for uri in [
            "/health",
            "/api/v1/missing",
            "/sign-in",
            "/_app/version.json",
            "/missing",
        ] {
            let response = router()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                response
                    .headers()
                    .get(axum::http::header::CONTENT_SECURITY_POLICY)
                    .unwrap(),
                super::auth::CSP_HEADER_VALUE,
                "{uri}"
            );
        }
    }
}
mod remote_kdbx;
pub mod remote_registry;

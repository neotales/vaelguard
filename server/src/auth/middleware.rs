//! Host/origin allowlist, security headers, cookie parsing, and session resolution.

#![allow(unused_imports)]

use std::fmt;
use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::to_bytes;
use axum::extract::{ConnectInfo, Path as AxumPath, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use laravel::container::Inject;
use laravel::routing::Router as LaravelRouter;
use neotales_dbapi::{
    DbError, DbType, ErrorKind, ImmediateTransaction, Parameter, Pool as DbPool, QueryOptions, Row,
    SqlitePool, Transaction as DbTransaction, TxOptions, Value,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use vaelguard_core::api::VaultHealthDto;
use vaelguard_core::{KeyBytes, format_rfc3339_micros};
use vaelguard_store::SqlDialect;
use vaelguard_store::postgres::OpenError as PostgresVaultOpenError;
use vaelguard_store::sqlite::OpenError as VaultOpenError;
use vaelx_auth::{
    FinishedSignIn, IntoFinishedSignIn, Policy, SignInOutcome, hash_password, token_digest,
    verify_password,
};
use vaelx_auth_core::{
    AuditEvent, AuthError, AuthStore, Id, MembershipStatus, SEEDED_ROLES, Timestamp,
};
use vaelx_auth_store_sqlite::OpenError;
use vaelx_laravel_auth::VaelAuth;
use vaelx_laravel_auth::models::{VaelGroupModel, VaelUserModel, id_query_value};
use vaelx_laravel_dbapi::{DbModel as _, DbapiManager};
use zeroize::Zeroizing;

use crate::config::{AlertsSettings, RateLimitSettings, ServerConfig};
use crate::models::VaelPermissionModel;
use crate::vault_state::VaultServerState;

use super::{CSP_HEADER_VALUE, fail};

/// Constant-time byte slice equality check.
#[must_use]
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Normalize and validate an email address (trimmed, lowercased, single `@`, max 254 bytes).
///
/// # Errors
/// Returns [`AuthError::Invalid`] if the email is empty, over-long, contains whitespace or
/// control characters, or lacks a valid `local@domain` structure.
pub fn normalized_email(raw: &str) -> Result<String, AuthError> {
    let normalized = raw.trim().to_lowercase();
    if normalized.is_empty()
        || normalized.len() > 254
        || normalized
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(AuthError::Invalid);
    }
    let Some((local, domain)) = normalized.split_once('@') else {
        return Err(AuthError::Invalid);
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || domain.starts_with('.')
        || domain.ends_with('.')
    {
        return Err(AuthError::Invalid);
    }
    Ok(normalized)
}

const fn is_cookie_octet(byte: u8) -> bool {
    byte.is_ascii_graphic() && !matches!(byte, b'"' | b',' | b';' | b'\\')
}

/// Extract a named cookie value from a request across one or more `Cookie` headers.
///
/// Rejects malformed pairs, non-UTF-8 headers, duplicate cookie names, and invalid cookie octets.
#[must_use]
pub fn cookie<'a, B>(request: &'a axum::http::Request<B>, name: &str) -> Option<&'a str> {
    let mut found = None;
    for header_value in request.headers().get_all(header::COOKIE) {
        let text = header_value.to_str().ok()?;
        for pair in text.split(';') {
            if pair.trim().is_empty() {
                continue;
            }
            let (key, value) = pair.split_once('=')?;
            let key = key.trim();
            if key.is_empty() {
                return None;
            }
            if key == name {
                if value.is_empty() || !value.bytes().all(is_cookie_octet) || found.is_some() {
                    return None;
                }
                found = Some(value);
            }
        }
    }
    found
}

/// Extract a presented API key from `Authorization: Bearer <token>` or `x-api-key: <token>`.
///
/// Returns `None` if neither is present, both headers are present simultaneously, duplicates
/// exist, or the token contains whitespace or control characters.
#[must_use]
pub fn presented_key<B>(request: &axum::http::Request<B>) -> Option<Zeroizing<String>> {
    let mut x_api_keys = request.headers().get_all("x-api-key").iter();
    let x_api_key = match (x_api_keys.next(), x_api_keys.next()) {
        (Some(v), None) => {
            let text = v.to_str().ok()?;
            if text.is_empty()
                || text
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            {
                return None;
            }
            Some(text)
        }
        (Some(_), Some(_)) => return None,
        (None, _) => None,
    };

    let mut auth_headers = request.headers().get_all(header::AUTHORIZATION).iter();
    let bearer = match (auth_headers.next(), auth_headers.next()) {
        (Some(v), None) => {
            let text = v.to_str().ok()?;
            let token = text
                .strip_prefix("Bearer ")
                .or_else(|| text.strip_prefix("bearer "))?;
            if token.is_empty()
                || token
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            {
                return None;
            }
            Some(token)
        }
        (Some(_), Some(_)) => return None,
        (None, _) => None,
    };

    match (x_api_key, bearer) {
        (Some(_), Some(_)) | (None, None) => None,
        (Some(k), None) | (None, Some(k)) => Some(Zeroizing::new(k.to_owned())),
    }
}

fn split_origin(value: &str) -> Option<(&str, &str, Option<&str>)> {
    let (scheme, rest) = if let Some(r) = value.strip_prefix("http://") {
        ("http", r)
    } else {
        ("https", value.strip_prefix("https://")?)
    };
    let (host, port) = split_host_authority(rest)?;
    Some((scheme, host, port))
}

/// Whether an untrusted HTTP `Origin` header strictly matches `allowed` (scheme + host + port).
#[must_use]
pub fn origin_matches(allowed: &str, origin: &str) -> bool {
    let Some((allowed_scheme, allowed_host, allowed_port)) = split_origin(allowed) else {
        return false;
    };
    let Some((origin_scheme, origin_host, origin_port)) = split_origin(origin) else {
        return false;
    };
    allowed_scheme == origin_scheme
        && allowed_host.eq_ignore_ascii_case(origin_host)
        && allowed_port == origin_port
}

/// Resolve a session token read-only (without sliding renewal) and enforce the policy's
/// absolute `session_max_lifetime` hard deadline.
pub(crate) async fn resolve_session_readonly(
    store: &dyn AuthStore,
    digest_key: &[u8; 32],
    policy: &Policy,
    token: &str,
    now: Timestamp,
) -> Result<vaelx_auth_core::Session, AuthError> {
    let (raw_digest, _) = token_digest(digest_key, "session", token);
    let mut versioned_digest = Vec::with_capacity(raw_digest.len() + 1);
    versioned_digest.push(1);
    versioned_digest.extend_from_slice(&raw_digest);

    let session = store
        .find_session(&versioned_digest, now)
        .await
        .map_err(|err| match err {
            AuthError::NotFound => AuthError::Unauthorized,
            other => other,
        })?;
    if let Some(max_lifetime) = policy.session_max_lifetime
        && let Some(ts) = session.id.get_timestamp()
    {
        let (secs, nanos) = ts.to_unix();
        let issued_ns = i128::from(secs) * 1_000_000_000 + i128::from(nanos);
        if let Ok(issued_at) = Timestamp::from_unix_timestamp_nanos(issued_ns)
            && now >= issued_at + max_lifetime
        {
            return Err(AuthError::Unauthorized);
        }
    }
    Ok(session)
}

/// Extend `session` when sliding renewal is enabled and remaining TTL is under half `session_ttl`,
/// recording request `ip` and `user_agent` metadata on the `auth.session.extended` audit row.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn extend_session_if_sliding(
    store: &dyn AuthStore,
    digest_key: &[u8; 32],
    policy: &Policy,
    token: &str,
    session: &mut vaelx_auth_core::Session,
    ip: Option<&str>,
    user_agent: Option<&str>,
    now: Timestamp,
) -> Result<bool, AuthError> {
    if !policy.session_sliding
        || !policy.session_ttl.is_positive()
        || session.expires_at - now >= policy.session_ttl / 2
    {
        return Ok(false);
    }
    let proposed = now + policy.session_ttl;
    let expires_at = if let Some(max_lifetime) = policy.session_max_lifetime
        && let Some(ts) = session.id.get_timestamp()
    {
        let (secs, nanos) = ts.to_unix();
        let issued_ns = i128::from(secs) * 1_000_000_000 + i128::from(nanos);
        if let Ok(issued_at) = Timestamp::from_unix_timestamp_nanos(issued_ns) {
            proposed.min(issued_at + max_lifetime)
        } else {
            proposed
        }
    } else {
        proposed
    };
    if expires_at <= session.expires_at {
        return Ok(false);
    }
    let (raw_digest, _) = token_digest(digest_key, "session", token);
    let mut versioned_digest = Vec::with_capacity(raw_digest.len() + 1);
    versioned_digest.push(1);
    versioned_digest.extend_from_slice(&raw_digest);

    let mut fields = Vec::new();
    if let Some(ip) = ip {
        fields.push(("ip".to_owned(), ip.to_owned()));
    }
    if let Some(ua) = user_agent {
        fields.push(("user_agent".to_owned(), ua.to_owned()));
    }
    let audit = AuditEvent {
        id: Id::now_v7(),
        tenant_id: Some(session.tenant_id),
        actor_id: Some(session.user_id),
        action: "auth.session.extended".to_owned(),
        outcome: "ok".to_owned(),
        fields,
    };
    store
        .extend_session(&versioned_digest, expires_at, Some(audit), now)
        .await?;
    session.expires_at = expires_at;
    Ok(true)
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty()
        && !port.starts_with('0')
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok()
}

fn split_host_authority(value: &str) -> Option<(&str, Option<&str>)> {
    if value.is_empty()
        || value.bytes().any(|byte| {
            matches!(byte, b'/' | b'?' | b'#' | b'@' | b'\\')
                || byte.is_ascii_whitespace()
                || byte.is_ascii_control()
        })
    {
        return None;
    }
    if let Some(after_bracket) = value.strip_prefix('[') {
        let (host, rest) = after_bracket.split_once(']')?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        if rest.is_empty() {
            return Some((&value[..host.len() + 2], None));
        }
        let port = rest.strip_prefix(':')?;
        if !is_valid_port(port) {
            return None;
        }
        return Some((&value[..host.len() + 2], Some(port)));
    }
    match value.split_once(':') {
        Some((host, port)) => {
            if host.is_empty() || host.contains(':') || !is_valid_port(port) {
                None
            } else {
                Some((host, Some(port)))
            }
        }
        None => Some((value, None)),
    }
}

/// Whether an untrusted HTTP `Host` header value matches `allowed` (host case-insensitive, exact port).
#[must_use]
pub fn host_matches(allowed: &str, host: &str) -> bool {
    let Some((allowed_name, allowed_port)) = split_host_authority(allowed) else {
        return false;
    };
    let Some((host_name, host_port)) = split_host_authority(host) else {
        return false;
    };
    allowed_name.eq_ignore_ascii_case(host_name) && allowed_port == host_port
}

pub(crate) async fn host_allowlist(
    State(allowed_hosts): State<Arc<[String]>>,
    request: Request,
    next: Next,
) -> Response {
    let mut host_headers = request.headers().get_all(header::HOST).iter();
    let header_host = match (host_headers.next(), host_headers.next()) {
        (Some(value), None) => match value.to_str() {
            Ok(host) => Some(host),
            Err(_) => return fail(StatusCode::BAD_REQUEST, "host"),
        },
        (Some(_), Some(_)) => return fail(StatusCode::BAD_REQUEST, "host"),
        (None, _) => None,
    };
    let uri_authority = request
        .uri()
        .authority()
        .map(axum::http::uri::Authority::as_str);

    let presented = match (header_host, uri_authority) {
        (Some(host), Some(authority)) if !host.eq_ignore_ascii_case(authority) => {
            return fail(StatusCode::BAD_REQUEST, "host");
        }
        (Some(host), _) | (None, Some(host)) => host,
        (None, None) => return fail(StatusCode::BAD_REQUEST, "host"),
    };

    if allowed_hosts
        .iter()
        .any(|allowed| host_matches(allowed, presented))
    {
        next.run(request).await
    } else {
        fail(StatusCode::MISDIRECTED_REQUEST, "host")
    }
}

/// Apply strict HTTP security headers to every response and `Cache-Control: no-store` on
/// API, auth, and health responses.
pub(crate) async fn security_headers(request: Request, next: Next) -> Response {
    let is_static_asset = request.uri().path().starts_with("/_app/");
    let mut response = next.run(request).await;
    let csp = HeaderValue::from_static(CSP_HEADER_VALUE);
    #[cfg(feature = "embed-ui")]
    let csp = if response
        .extensions_mut()
        .remove::<crate::ui::EmbeddedHtml>()
        .is_some()
    {
        crate::ui::html_csp().clone()
    } else {
        csp
    };
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_SECURITY_POLICY, csp);
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if !is_static_asset {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

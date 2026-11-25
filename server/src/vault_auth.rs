//! Dual-channel authentication middleware for `/api/v1/**`:
//! - Channel 1: Browser session cookie + Host/Origin/rotated CSRF token
//! - Channel 2: API key (`Authorization: Bearer <key>` or `x-api-key: <key>`)
//!
//! Mixed auth (session cookie + API key header) is rejected immediately with `400 Bad Request`.

#![allow(clippy::result_large_err)]

use std::fmt;

use axum::Json;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use neotales_dbapi::{DbType, Parameter, QueryOptions, Value};
use neotales_x_auth::{ApiKeys, Auth, Policy};
use neotales_x_auth_axum::{constant_time_eq, origin_matches};
use neotales_x_auth_core::{ApiKeyOwner, AuthError, Timestamp};
use serde_json::json;
use vaelsguard_core::api::AuthChannelKind;
use vaelsguard_core::{ActorKind, Id, SecretText};

use crate::vault_state::VaultServerState;

/// API key prefix used by `vaelsguard-server`.
pub const API_KEY_PREFIX: &str = "vg";

/// Pure parsed authentication channel extracted from HTTP headers.
#[derive(PartialEq, Eq)]
pub enum AuthChannel {
    /// Browser session cookie (`neotales.session` / `__Host-neotales.session`).
    Session {
        /// Session bearer token.
        token: SecretText,
        /// Always `true` when session cookie is present.
        has_cookie_header: bool,
    },
    /// API key (`Authorization: Bearer ...` or `x-api-key`).
    ApiKey {
        /// Presented API key secret.
        token: SecretText,
        /// `true` if any `Cookie` header was present alongside the API key.
        has_cookie_header: bool,
    },
}

impl fmt::Debug for AuthChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Session {
                has_cookie_header, ..
            } => f
                .debug_struct("AuthChannel::Session")
                .field("token", &"[redacted]")
                .field("has_cookie_header", has_cookie_header)
                .finish(),
            Self::ApiKey {
                has_cookie_header, ..
            } => f
                .debug_struct("AuthChannel::ApiKey")
                .field("token", &"[redacted]")
                .field("has_cookie_header", has_cookie_header)
                .finish(),
        }
    }
}

/// Rejection reasons from [`parse_auth_channel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthChannelError {
    /// Neither a session cookie nor an API key header was presented.
    Missing,
    /// Both a session cookie AND an API key header were presented (`400 Bad Request`).
    MixedAuth,
    /// Duplicate, conflicting, non-UTF-8, or syntactically invalid auth header (`400 Bad Request`).
    MalformedHeader,
}

const fn is_cookie_octet(byte: u8) -> bool {
    byte.is_ascii_graphic() && !matches!(byte, b'"' | b',' | b';' | b'\\')
}

/// Extract a named cookie value from `HeaderMap` across split `Cookie` headers.
#[must_use]
pub fn cookie_from_headers<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut found = None;
    for header_value in headers.get_all(header::COOKIE) {
        let text = header_value.to_str().ok()?;
        for pair in text.split(';') {
            if pair.trim().is_empty() {
                continue;
            }
            let (key, value) = pair.split_once('=')?;
            if key.trim_start() == name {
                if value.is_empty() || !value.bytes().all(is_cookie_octet) || found.is_some() {
                    return None;
                }
                found = Some(value);
            }
        }
    }
    found
}

fn validate_api_key_token(token: &str) -> Result<&str, AuthChannelError> {
    if token.is_empty()
        || token.len() > 512
        || token
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(AuthChannelError::MalformedHeader);
    }
    Ok(token)
}

/// Pure dual-channel HTTP authentication parser.
///
/// Rejects mixed auth (both session cookie AND `Authorization: Bearer ...` / `x-api-key`)
/// with [`AuthChannelError::MixedAuth`], duplicate/malformed headers with
/// [`AuthChannelError::MalformedHeader`], and absent credentials with
/// [`AuthChannelError::Missing`].
///
/// # Errors
/// Returns [`AuthChannelError`] when headers are missing, mixed, or malformed.
pub fn parse_auth_channel(
    headers: &HeaderMap,
    session_cookie_name: &str,
) -> Result<AuthChannel, AuthChannelError> {
    let has_cookie_header = headers.get_all(header::COOKIE).iter().next().is_some();
    let session_cookie = cookie_from_headers(headers, session_cookie_name);

    let mut x_api_keys = headers.get_all("x-api-key").iter();
    let x_api_key = match (x_api_keys.next(), x_api_keys.next()) {
        (Some(v), None) => Some(
            v.to_str()
                .map_err(|_| AuthChannelError::MalformedHeader)
                .and_then(validate_api_key_token)?,
        ),
        (Some(_), Some(_)) => return Err(AuthChannelError::MalformedHeader),
        (None, _) => None,
    };

    let mut auth_headers = headers.get_all(header::AUTHORIZATION).iter();
    let bearer_key = match (auth_headers.next(), auth_headers.next()) {
        (Some(v), None) => {
            let text = v.to_str().map_err(|_| AuthChannelError::MalformedHeader)?;
            let token = text
                .strip_prefix("Bearer ")
                .or_else(|| text.strip_prefix("bearer "))
                .ok_or(AuthChannelError::MalformedHeader)?;
            Some(validate_api_key_token(token)?)
        }
        (Some(_), Some(_)) => return Err(AuthChannelError::MalformedHeader),
        (None, _) => None,
    };

    let api_key = match (x_api_key, bearer_key) {
        (Some(_), Some(_)) => return Err(AuthChannelError::MalformedHeader),
        (Some(k), None) | (None, Some(k)) => Some(k),
        (None, None) => None,
    };

    match (session_cookie, api_key) {
        (Some(_), Some(_)) => Err(AuthChannelError::MixedAuth),
        (None, Some(k)) => Ok(AuthChannel::ApiKey {
            token: SecretText::new(k),
            has_cookie_header,
        }),
        (Some(s), None) => Ok(AuthChannel::Session {
            token: SecretText::new(s),
            has_cookie_header: true,
        }),
        (None, None) => Err(AuthChannelError::Missing),
    }
}

/// Authenticated caller context injected into `/api/v1/**` request extensions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerContext {
    /// Tenant UUID.
    pub tenant_id: Id,
    /// User or service-account UUID.
    pub user_id: Id,
    /// Principal kind (`User` or `ServiceAccount`).
    pub principal_kind: ActorKind,
    /// Tenant role names (`owner`, `admin`, `member`, ...).
    pub roles: Vec<String>,
    /// Active group UUIDs.
    pub group_ids: Vec<Id>,
    /// API key ID when authenticated via API key.
    pub token_id: Option<Id>,
    /// `true` when `roles` contains `"owner"` or `"admin"`.
    pub is_admin: bool,
    /// Channel used to authenticate this request.
    pub channel: AuthChannelKind,
}

fn is_unsafe_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

fn fail_json(status: StatusCode, code: &'static str) -> Response {
    (status, Json(json!({ "error": code }))).into_response()
}

fn verify_origin_and_csrf(state: &VaultServerState, headers: &HeaderMap) -> Result<(), Response> {
    let mut origin_headers = headers.get_all(header::ORIGIN).iter();
    let origin = match (origin_headers.next(), origin_headers.next()) {
        (Some(v), None) => v
            .to_str()
            .map_err(|_| fail_json(StatusCode::FORBIDDEN, "origin"))?,
        _ => return Err(fail_json(StatusCode::FORBIDDEN, "origin")),
    };
    if !state
        .allowed_origins
        .iter()
        .any(|allowed| origin_matches(allowed, origin))
    {
        return Err(fail_json(StatusCode::FORBIDDEN, "origin"));
    }

    let cookie_csrf = cookie_from_headers(headers, state.csrf_cookie_name())
        .ok_or_else(|| fail_json(StatusCode::FORBIDDEN, "csrf"))?;
    let mut csrf_headers = headers.get_all("x-csrf-token").iter();
    let header_csrf = match (csrf_headers.next(), csrf_headers.next()) {
        (Some(v), None) => v
            .to_str()
            .map_err(|_| fail_json(StatusCode::FORBIDDEN, "csrf"))?,
        _ => return Err(fail_json(StatusCode::FORBIDDEN, "csrf")),
    };
    if cookie_csrf.is_empty() || !constant_time_eq(cookie_csrf.as_bytes(), header_csrf.as_bytes()) {
        return Err(fail_json(StatusCode::FORBIDDEN, "csrf"));
    }
    Ok(())
}

fn rotated_csrf_cookie_header(state: &VaultServerState) -> Option<HeaderValue> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).ok()?;
    let mut hex = String::with_capacity(32);
    for b in raw {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    let secure_attr = if state.cookie_secure { "; Secure" } else { "" };
    let val = format!(
        "{}={hex}; Path=/; SameSite=Lax{secure_attr}",
        state.csrf_cookie_name()
    );
    HeaderValue::from_str(&val).ok()
}

/// Dual-channel auth middleware protecting all `/api/v1/**` routes.
#[allow(clippy::too_many_lines)]
pub async fn vault_auth_middleware(
    State(state): State<VaultServerState>,
    mut request: Request,
    next: Next,
) -> Response {
    let channel = match parse_auth_channel(request.headers(), state.session_cookie_name()) {
        Ok(c) => c,
        Err(AuthChannelError::MixedAuth) => {
            return fail_json(StatusCode::BAD_REQUEST, "mixed_auth");
        }
        Err(AuthChannelError::MalformedHeader) => {
            return fail_json(StatusCode::BAD_REQUEST, "invalid_auth_header");
        }
        Err(AuthChannelError::Missing) => {
            return fail_json(StatusCode::UNAUTHORIZED, "unauthorized");
        }
    };

    let unsafe_method = is_unsafe_method(request.method());
    let now = Timestamp::now_utc();
    let auth = Auth::new(
        &*state.auth_store,
        *state.digest_key.as_bytes(),
        Policy::default(),
    )
    .auditing(true);

    let (caller, should_rotate_csrf) = match channel {
        AuthChannel::Session { token, .. } => {
            if unsafe_method && let Err(resp) = verify_origin_and_csrf(&state, request.headers()) {
                return resp;
            }
            let mut session = match auth.resolve_session_readonly(token.as_str(), now).await {
                Ok(s) => s,
                Err(AuthError::Unauthorized) => {
                    return fail_json(StatusCode::UNAUTHORIZED, "unauthorized");
                }
                Err(_) => return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
            };
            if session.tenant_id != state.tenant_id {
                return fail_json(StatusCode::FORBIDDEN, "forbidden");
            }
            if auth
                .require_active_membership(state.tenant_id, session.user_id)
                .await
                .is_err()
            {
                return fail_json(StatusCode::FORBIDDEN, "forbidden");
            }
            let Ok(roles) = auth.user_roles(state.tenant_id, session.user_id).await else {
                return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
            };
            let Ok(group_ids) = query_user_group_ids(&state, session.user_id).await else {
                return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
            };
            let _ = auth
                .call()
                .extend_session_if_sliding(token.as_str(), &mut session, now)
                .await;
            let is_admin = roles.iter().any(|r| r == "owner" || r == "admin");
            (
                CallerContext {
                    tenant_id: state.tenant_id,
                    user_id: session.user_id,
                    principal_kind: ActorKind::User,
                    roles,
                    group_ids,
                    token_id: None,
                    is_admin,
                    channel: AuthChannelKind::Session,
                },
                unsafe_method,
            )
        }
        AuthChannel::ApiKey {
            token,
            has_cookie_header,
        } => {
            // API keys are exempt from Origin/CSRF ONLY when Cookie header is absent!
            if has_cookie_header
                && unsafe_method
                && let Err(resp) = verify_origin_and_csrf(&state, request.headers())
            {
                return resp;
            }
            let Ok(keys) = ApiKeys::new(
                &*state.auth_store,
                *state.digest_key.as_bytes(),
                Some(API_KEY_PREFIX),
            ) else {
                return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
            };
            let api_key = match keys
                .auditing(true)
                .lookup_in_tenant(state.tenant_id, token.as_str(), now)
                .await
            {
                Ok(k) => k,
                Err(AuthError::Unauthorized) => {
                    return fail_json(StatusCode::UNAUTHORIZED, "unauthorized");
                }
                Err(_) => return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
            };
            let caller = match api_key.owner {
                ApiKeyOwner::User(user_id) => {
                    if auth
                        .require_active_membership(state.tenant_id, user_id)
                        .await
                        .is_err()
                    {
                        return fail_json(StatusCode::FORBIDDEN, "forbidden");
                    }
                    let Ok(roles) = auth.user_roles(state.tenant_id, user_id).await else {
                        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                    };
                    let Ok(group_ids) = query_user_group_ids(&state, user_id).await else {
                        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                    };
                    let is_admin = roles.iter().any(|r| r == "owner" || r == "admin");
                    CallerContext {
                        tenant_id: state.tenant_id,
                        user_id,
                        principal_kind: ActorKind::User,
                        roles,
                        group_ids,
                        token_id: Some(api_key.id),
                        is_admin,
                        channel: AuthChannelKind::ApiKey,
                    }
                }
                ApiKeyOwner::ServiceAccount(sa_id) => {
                    let Ok(roles) = query_service_account_roles(&state, sa_id).await else {
                        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                    };
                    let Ok(group_ids) = query_service_account_group_ids(&state, sa_id).await else {
                        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                    };
                    let is_admin = roles.iter().any(|r| r == "owner" || r == "admin");
                    CallerContext {
                        tenant_id: state.tenant_id,
                        user_id: sa_id,
                        principal_kind: ActorKind::ServiceAccount,
                        roles,
                        group_ids,
                        token_id: Some(api_key.id),
                        is_admin,
                        channel: AuthChannelKind::ApiKey,
                    }
                }
            };
            (caller, false)
        }
    };

    request.extensions_mut().insert(caller);
    let mut response = next.run(request).await;
    if should_rotate_csrf && let Some(hdr) = rotated_csrf_cookie_header(&state) {
        response.headers_mut().append(header::SET_COOKIE, hdr);
    }
    response
}

fn id_param(id: Id) -> Parameter {
    Parameter::new(DbType::Bytes, Value::Bytes(id.as_bytes().to_vec())).expect("uuid param")
}

async fn query_user_group_ids(state: &VaultServerState, user_id: Id) -> Result<Vec<Id>, ()> {
    use neotales_dbapi::Pool as _;
    let rows = state
        .auth_store
        .provider()
        .fetch_all_async(
            "SELECT gm.group_id FROM auth_group_member gm \
             JOIN auth_membership m ON m.id = gm.membership_id AND m.tenant_id = gm.tenant_id \
             WHERE gm.tenant_id = ? AND m.user_id = ? AND m.status = 'active'",
            QueryOptions::new()
                .bind(id_param(state.tenant_id))
                .bind(id_param(user_id)),
        )
        .await
        .map_err(|_| ())?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let raw: Vec<u8> = row.read("group_id").map_err(|_| ())?;
        out.push(Id::from_slice(&raw).map_err(|_| ())?);
    }
    Ok(out)
}

async fn query_service_account_group_ids(
    state: &VaultServerState,
    sa_id: Id,
) -> Result<Vec<Id>, ()> {
    use neotales_dbapi::Pool as _;
    let rows = state
        .auth_store
        .provider()
        .fetch_all_async(
            "SELECT group_id FROM auth_group_service_account WHERE tenant_id = ? AND service_account_id = ?",
            QueryOptions::new()
                .bind(id_param(state.tenant_id))
                .bind(id_param(sa_id)),
        )
        .await
        .map_err(|_| ())?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let raw: Vec<u8> = row.read("group_id").map_err(|_| ())?;
        out.push(Id::from_slice(&raw).map_err(|_| ())?);
    }
    Ok(out)
}

async fn query_service_account_roles(
    state: &VaultServerState,
    sa_id: Id,
) -> Result<Vec<String>, ()> {
    use neotales_dbapi::Pool as _;
    let rows = state
        .auth_store
        .provider()
        .fetch_all_async(
            "SELECT DISTINCT r.name FROM auth_role r \
             WHERE r.tenant_id = ? AND ( \
                 EXISTS (SELECT 1 FROM auth_service_account_role sr WHERE sr.tenant_id = r.tenant_id AND sr.service_account_id = ? AND sr.role_id = r.id) \
                 OR EXISTS (SELECT 1 FROM auth_group_role gr JOIN auth_group_service_account gsa ON gsa.tenant_id = gr.tenant_id AND gsa.group_id = gr.group_id WHERE gr.tenant_id = r.tenant_id AND gsa.service_account_id = ? AND gr.role_id = r.id) \
             ) ORDER BY r.name",
            QueryOptions::new()
                .bind(id_param(state.tenant_id))
                .bind(id_param(sa_id))
                .bind(id_param(sa_id)),
        )
        .await
        .map_err(|_| ())?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row.read("name").map_err(|_| ())?);
    }
    Ok(out)
}

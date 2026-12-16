//! Dual-channel authentication middleware for `/api/v1/**`:
//! - Channel 1: Browser session cookie + Host/Origin/rotated CSRF token
//! - Channel 2: API key (`Authorization: Bearer <key>` or `x-api-key: <key>`)
//!
//! Mixed auth (session cookie + API key header) is rejected immediately with `400 Bad Request`.

#![allow(clippy::result_large_err)]

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Json;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use neotales_dbapi::{DbType, Parameter, QueryOptions, Value};
use serde_json::json;
use vaelguard_access::{CoreScopeResolver, ScopeResolver, ScopeSelection, VerifiedPrincipal};
use vaelguard_core::api::AuthChannelKind;
use vaelguard_core::{
    ActorKind, AuditOutcome, Id, MemberRole, MemberState, SecretText, StoreError, VaultAuditInput,
    floor_micros,
};
use vaelx_audit_core::{AuditOutcome as VaelxAuditOutcome, AuditRecord, OtelContext};
use vaelx_auth::{ApiKeys, Auth, Policy};
use vaelx_auth_core::{AuthError, MembershipStatus, Timestamp};

use crate::audit::VaelxAuditHook;
use crate::auth::{
    constant_time_eq, extend_session_if_sliding, origin_matches, resolve_session_readonly,
};
use crate::vault_api::ALLOWED_API_KEY_SCOPES;
use crate::vault_state::VaultServerState;

/// API key prefix used by `vaelguard-server`.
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

pub(crate) fn cookie_from_headers_strict<'a>(
    headers: &'a HeaderMap,
    name: &str,
) -> Result<Option<&'a str>, AuthChannelError> {
    let mut found = None;
    for header_value in headers.get_all(header::COOKIE) {
        let text = header_value
            .to_str()
            .map_err(|_| AuthChannelError::MalformedHeader)?;
        for pair in text.split(';') {
            if pair.trim().is_empty() {
                continue;
            }
            let (key, value) = pair
                .split_once('=')
                .ok_or(AuthChannelError::MalformedHeader)?;
            let key = key.trim();
            if key.is_empty() {
                return Err(AuthChannelError::MalformedHeader);
            }
            if key == name {
                if value.is_empty() || !value.bytes().all(is_cookie_octet) || found.is_some() {
                    return Err(AuthChannelError::MalformedHeader);
                }
                found = Some(value);
            }
        }
    }
    Ok(found)
}

/// Resolve browser cookies and header-auth presence with one strict parser.
/// Unlike API middleware channel selection, unrelated cookies (notably the
/// CSRF double-submit cookie) do not count as a browser credential here.
pub(crate) fn browser_auth_cookies<'a>(
    headers: &'a HeaderMap,
    standalone_name: &str,
    external_name: &str,
) -> Result<(Option<&'a str>, Option<&'a str>, bool), AuthChannelError> {
    let standalone = cookie_from_headers_strict(headers, standalone_name)?;
    let external = cookie_from_headers_strict(headers, external_name)?;
    let mut bearer = headers.get_all(header::AUTHORIZATION).iter();
    let bearer_present = match (bearer.next(), bearer.next()) {
        (Some(value), None) => {
            let text = value
                .to_str()
                .map_err(|_| AuthChannelError::MalformedHeader)?;
            let (scheme, token) = text
                .split_once(' ')
                .ok_or(AuthChannelError::MalformedHeader)?;
            if !scheme.eq_ignore_ascii_case("bearer") {
                return Err(AuthChannelError::MalformedHeader);
            }
            validate_api_key_token(token, 16 * 1024)?;
            true
        }
        (Some(_), Some(_)) => return Err(AuthChannelError::MalformedHeader),
        (None, _) => false,
    };
    let mut api_keys = headers.get_all("x-api-key").iter();
    let api_key_present = match (api_keys.next(), api_keys.next()) {
        (Some(value), None) => {
            validate_api_key_token(
                value
                    .to_str()
                    .map_err(|_| AuthChannelError::MalformedHeader)?,
                16 * 1024,
            )?;
            true
        }
        (Some(_), Some(_)) => return Err(AuthChannelError::MalformedHeader),
        (None, _) => false,
    };
    if bearer_present && api_key_present {
        return Err(AuthChannelError::MalformedHeader);
    }
    let header_auth = bearer_present || api_key_present;
    if usize::from(standalone.is_some())
        + usize::from(external.is_some())
        + usize::from(header_auth)
        > 1
    {
        return Err(AuthChannelError::MixedAuth);
    }
    Ok((standalone, external, header_auth))
}

/// Extract a named cookie value from `HeaderMap` across split `Cookie` headers.
#[must_use]
pub fn cookie_from_headers<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    cookie_from_headers_strict(headers, name).ok().flatten()
}

fn validate_api_key_token(token: &str, max_bytes: usize) -> Result<&str, AuthChannelError> {
    if token.is_empty()
        || token.len() > max_bytes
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
    parse_auth_channel_with_limit(headers, session_cookie_name, 512)
}

fn parse_auth_channel_with_limit(
    headers: &HeaderMap,
    session_cookie_name: &str,
    bearer_limit: usize,
) -> Result<AuthChannel, AuthChannelError> {
    let has_cookie_header = headers.get_all(header::COOKIE).iter().next().is_some();

    let mut x_api_keys = headers.get_all("x-api-key").iter();
    let x_api_key = match (x_api_keys.next(), x_api_keys.next()) {
        (Some(v), None) => Some(
            v.to_str()
                .map_err(|_| AuthChannelError::MalformedHeader)
                .and_then(|s| validate_api_key_token(s, 512))?,
        ),
        (Some(_), Some(_)) => return Err(AuthChannelError::MalformedHeader),
        (None, _) => None,
    };

    let mut auth_headers = headers.get_all(header::AUTHORIZATION).iter();
    let bearer_key = match (auth_headers.next(), auth_headers.next()) {
        (Some(v), None) => {
            let text = v.to_str().map_err(|_| AuthChannelError::MalformedHeader)?;
            let (scheme, token) = text
                .split_once(' ')
                .ok_or(AuthChannelError::MalformedHeader)?;
            if !scheme.eq_ignore_ascii_case("bearer") {
                return Err(AuthChannelError::MalformedHeader);
            }
            Some(validate_api_key_token(token, bearer_limit)?)
        }
        (Some(_), Some(_)) => return Err(AuthChannelError::MalformedHeader),
        (None, _) => None,
    };

    let api_key = match (x_api_key, bearer_key) {
        (Some(_), Some(_)) => return Err(AuthChannelError::MalformedHeader),
        (Some(k), None) | (None, Some(k)) => Some(k),
        (None, None) => None,
    };

    if has_cookie_header && api_key.is_some() {
        return Err(AuthChannelError::MixedAuth);
    }

    if let Some(k) = api_key {
        return Ok(AuthChannel::ApiKey {
            token: SecretText::new(k),
            has_cookie_header: false,
        });
    }

    match cookie_from_headers_strict(headers, session_cookie_name)? {
        Some(s) => Ok(AuthChannel::Session {
            token: SecretText::new(s),
            has_cookie_header: true,
        }),
        None => Err(AuthChannelError::Missing),
    }
}

/// Authenticated caller context injected into `/api/v1/**` request extensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthSource {
    /// Builtin session or API key.
    Standalone,
    /// Verified external Vaelspire identity.
    Vaelspire,
}

/// Authenticated caller context injected into `/api/v1/**` request extensions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerContext {
    /// Identity provider; external identities never join builtin identity tables.
    pub auth_source: AuthSource,
    /// Current group names from the authenticating provider.
    pub groups: Vec<String>,
    /// Optional provider email (never used as a primary identity).
    pub email: Option<String>,
    /// External organization/tenant identifier.
    pub external_org: Option<String>,
    /// Verified delegation chain.
    pub actor: Option<crate::auth::vaelspire::Actor>,
    /// Tenant UUID (auth_* only).
    pub tenant_id: Id,
    /// Sole Mark 2 `vault_scope.id` resolved for this request.
    pub scope_id: Id,
    /// Scope member role, when a `vault_member` row exists.
    pub member_role: Option<MemberRole>,
    /// Scope member state, when a `vault_member` row exists.
    pub member_state: Option<MemberState>,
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
    /// API key scopes (`None` for browser session auth, `Some(scopes)` for API keys).
    pub scopes: Option<Vec<String>>,
    /// `true` when `roles` contains `"owner"` or `"admin"`.
    pub is_admin: bool,
    /// Channel used to authenticate this request.
    pub channel: AuthChannelKind,
    /// Client peer IP address when available from connection info (resolved via `trusted_proxies`).
    pub ip: Option<String>,
    /// Sanitized `User-Agent` header when present.
    pub user_agent: Option<String>,
    /// Validated W3C Trace Context (`traceparent`/`tracestate`) when present.
    pub otel: Option<OtelContext>,
}

impl CallerContext {
    /// Return `true` for browser sessions (`scopes == None`) or when the API key grants
    /// `"*"`, `"vault:admin"`, or `required`.
    #[must_use]
    pub fn has_scope(&self, required: &str) -> bool {
        let Some(scopes) = &self.scopes else {
            return true;
        };
        scopes
            .iter()
            .any(|s| s == "*" || s == "vault:admin" || s == required)
    }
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
        .any(|allowed| origin_matches(allowed, origin) && allowed == origin)
    {
        return Err(fail_json(StatusCode::FORBIDDEN, "origin"));
    }

    let cookie_csrf = cookie_from_headers_strict(headers, state.csrf_cookie_name())
        .ok()
        .flatten()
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

fn rotated_csrf_cookie_header(state: &VaultServerState) -> Result<HeaderValue, Response> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw)
        .map_err(|_| fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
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
    HeaderValue::from_str(&val)
        .map_err(|_| fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))
}

fn sanitize_audit_header(raw: &str, max_bytes: usize) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && *c != '\0')
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    if cleaned.len() <= max_bytes {
        return Some(cleaned);
    }
    let mut end = max_bytes;
    while end > 0 && !cleaned.is_char_boundary(end) {
        end -= 1;
    }
    (!cleaned[..end].is_empty()).then(|| cleaned[..end].to_owned())
}

fn extract_peer_ip(state: &VaultServerState, request: &Request) -> Option<String> {
    request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .and_then(|ConnectInfo(addr)| {
            let resolved = state
                .trusted_proxies
                .resolve_client_ip(addr.ip(), request.headers());
            sanitize_audit_header(&resolved.to_string(), 64)
        })
}

fn extract_user_agent(request: &Request) -> Option<String> {
    request
        .headers()
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| sanitize_audit_header(s, 512))
}

/// Enforce the transactional revocation barrier + `CoreScopeResolver` for one caller.
///
/// # Errors
/// Returns a `403 forbidden` response when an existing `vault_member` is not
/// active (audited), or `500` on resolver/store failure (fail closed).
async fn apply_member_barrier(
    state: &VaultServerState,
    caller: &mut CallerContext,
) -> Result<(), Response> {
    caller.scope_id = state.scope_id;
    let resolver = CoreScopeResolver::new(state.scope_id)
        .map_err(|_| fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let verified = VerifiedPrincipal {
        principal_id: caller.user_id,
        kind: match caller.principal_kind {
            ActorKind::ServiceAccount => vaelguard_access::PrincipalKind::ServiceAccount,
            _ => vaelguard_access::PrincipalKind::User,
        },
        group_ids: caller.group_ids.clone(),
        external_group_names: caller.groups.clone(),
        token_id: caller.token_id,
    };
    resolver
        .resolve_scope(&verified, ScopeSelection::new(state.scope_id))
        .map_err(|_| fail_json(StatusCode::FORBIDDEN, "forbidden"))?;
    match state
        .vault_store
        .get_member(state.scope_id, caller.user_id)
        .await
    {
        Ok(member) if member.state != MemberState::Active => {
            let now = floor_micros(Timestamp::now_utc()).unwrap_or_else(|_| Timestamp::now_utc());
            let _ = state
                .vault_store
                .append_audit(VaultAuditInput {
                    id: Id::now_v7(),
                    scope_id: Some(state.scope_id),
                    vault_id: None,
                    actor_kind: caller.principal_kind,
                    actor_id: Some(caller.user_id),
                    token_id: caller.token_id,
                    action: "member.access_denied".to_owned(),
                    subject_kind: Some("vault_member".to_owned()),
                    subject_id: Some(caller.user_id),
                    outcome: AuditOutcome::Denied,
                    ip: caller.ip.clone(),
                    user_agent: caller.user_agent.clone(),
                    detail_code: Some("member_not_active".to_owned()),
                    created_at: now,
                })
                .await;
            Err(fail_json(StatusCode::FORBIDDEN, "forbidden"))
        }
        Ok(member) => {
            caller.member_role = Some(member.role);
            caller.member_state = Some(member.state);
            if matches!(member.role, MemberRole::Owner | MemberRole::Admin) {
                caller.is_admin = true;
            }
            let groups = state
                .vault_store
                .list_member_groups(state.scope_id)
                .await
                .map_err(|_| fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
            for group in groups {
                let members = state
                    .vault_store
                    .list_member_group_members(state.scope_id, group.id)
                    .await
                    .map_err(|_| fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
                if members.contains(&caller.user_id) && !caller.group_ids.contains(&group.id) {
                    caller.group_ids.push(group.id);
                }
            }
            Ok(())
        }
        Err(StoreError::NotFound) => Ok(()),
        Err(_) => Err(fail_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
        )),
    }
}

async fn run_authenticated(
    state: &VaultServerState,
    mut request: Request,
    next: Next,
    caller: CallerContext,
    rotated_csrf: Option<HeaderValue>,
) -> Response {
    let method = request.method().as_str().to_owned();
    let path = request.uri().path().to_owned();
    let tenant_id = caller.tenant_id;
    let user_id = caller.user_id;
    let ip = caller.ip.clone();
    let user_agent = caller.user_agent.clone();
    let otel = caller.otel.clone();
    request.extensions_mut().insert(caller);
    let mut response = next.run(request).await;
    if let Some(cookie) = rotated_csrf {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
    let outcome = if response.status().is_success() {
        VaelxAuditOutcome::Ok
    } else if matches!(
        response.status(),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    ) {
        VaelxAuditOutcome::Denied
    } else {
        VaelxAuditOutcome::Error
    };
    let mut record = AuditRecord::new(format!("api.{method}.{path}"))
        .with_outcome(outcome)
        .with_tenant_id(tenant_id.to_string())
        .with_user_id(user_id.to_string());
    if let Some(ip) = ip {
        record = record.with_ip(ip);
    }
    if let Some(user_agent) = user_agent {
        record = record.with_user_agent(user_agent);
    }
    if let Some(otel) = otel {
        record = record.with_otel(otel);
    }
    let _ = state.audit_pipeline.emit(record).await;
    response
}

/// Dual-channel auth middleware protecting all `/api/v1/**` routes.
#[allow(clippy::too_many_lines)]
pub async fn vault_auth_middleware(
    State(state): State<VaultServerState>,
    request: Request,
    next: Next,
) -> Response {
    let (_standalone_cookie, vaelspire_cookie, _) = match browser_auth_cookies(
        request.headers(),
        state.session_cookie_name(),
        state.vaelspire_session_cookie_name(),
    ) {
        Ok(channels) => channels,
        Err(AuthChannelError::MixedAuth) => {
            return fail_json(StatusCode::BAD_REQUEST, "mixed_auth");
        }
        Err(AuthChannelError::MalformedHeader | AuthChannelError::Missing) => {
            return fail_json(StatusCode::BAD_REQUEST, "invalid_auth_header");
        }
    };
    if let Some(token) = vaelspire_cookie {
        if !state.auth_settings.mode.vaelspire_enabled() {
            return fail_json(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        let Some(verifier) = state.vaelspire.as_ref() else {
            return fail_json(StatusCode::UNAUTHORIZED, "unauthorized");
        };
        let digest = state.vaelspire_cookie_digest("vaelguard.vaelspire.session.v1", token);
        let mut sessions = state.vaelspire_sessions.lock().await;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        sessions.retain(|_, entry| entry.expires_at > now);
        let entry = sessions
            .get(&digest)
            .map(|entry| (entry.access_token.clone(), entry.expires_at));
        drop(sessions);
        let Some((access_token, expires_at)) =
            entry.filter(|(_, expiry)| *expiry > time::OffsetDateTime::now_utc().unix_timestamp())
        else {
            state.vaelspire_sessions.lock().await.remove(&digest);
            return fail_json(StatusCode::UNAUTHORIZED, "unauthorized");
        };
        let Ok(claims) = verifier.authenticate(&access_token).await else {
            state.vaelspire_sessions.lock().await.remove(&digest);
            return fail_json(StatusCode::UNAUTHORIZED, "unauthorized");
        };
        if claims.is_bot.unwrap_or(false)
            || claims.act.is_some()
            || claims.account_kind.as_deref() != Some("human")
        {
            state.vaelspire_sessions.lock().await.remove(&digest);
            return fail_json(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        let unsafe_method = is_unsafe_method(request.method());
        if unsafe_method && let Err(response) = verify_origin_and_csrf(&state, request.headers()) {
            return response;
        }
        let mut caller = verifier.caller(&claims, state.tenant_id);
        caller.channel = AuthChannelKind::Session;
        caller.scopes = None;
        caller.ip = extract_peer_ip(&state, &request);
        caller.user_agent = extract_user_agent(&request);
        caller.otel = crate::otel::extract_otel_context(request.headers());
        let rotated_csrf = if unsafe_method {
            match rotated_csrf_cookie_header(&state) {
                Ok(cookie) => Some(cookie),
                Err(response) => return response,
            }
        } else {
            None
        };
        if let Err(response) = apply_member_barrier(&state, &mut caller).await {
            return response;
        }
        let response = run_authenticated(&state, request, next, caller, rotated_csrf).await;
        let _ = expires_at;
        return response;
    }
    let bearer_limit = if state.auth_settings.mode.vaelspire_enabled() {
        16 * 1024
    } else {
        512
    };
    let channel = match parse_auth_channel_with_limit(
        request.headers(),
        state.session_cookie_name(),
        bearer_limit,
    ) {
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
    let peer_ip = extract_peer_ip(&state, &request);
    let user_agent = extract_user_agent(&request);
    let otel = crate::otel::extract_otel_context(request.headers());
    let now = Timestamp::now_utc();
    let policy = Policy::default();
    let audit_hook = Arc::new(VaelxAuditHook::new(Arc::clone(&state.audit_pipeline)));
    let auth = Auth::new(&state.auth_store, *state.digest_key.as_bytes(), policy)
        .auditing(true)
        .audit_hook(Arc::clone(&audit_hook) as Arc<dyn vaelx_auth_core::AuditHook>);

    let external_token = match &channel {
        AuthChannel::ApiKey { token, .. }
            if state.auth_settings.mode.vaelspire_enabled()
                && request.headers().contains_key(header::AUTHORIZATION)
                // Existing releases issue `vg_`; also reserve the documented `vgk_`
                // namespace. Neither may ever fall through to the external provider.
                && !token.as_str().starts_with("vg_")
                && !token.as_str().starts_with("vgk_") =>
        {
            Some(token)
        }
        _ => None,
    };
    let external_caller = if let Some(token) = external_token {
        let Some(verifier) = &state.vaelspire else {
            return fail_json(StatusCode::UNAUTHORIZED, "unauthorized");
        };
        let Ok(claims) = verifier.authenticate(token.as_str()).await else {
            return fail_json(StatusCode::UNAUTHORIZED, "unauthorized");
        };
        let mut caller = verifier.caller(&claims, state.tenant_id);
        caller.ip.clone_from(&peer_ip);
        caller.user_agent.clone_from(&user_agent);
        caller.otel.clone_from(&otel);
        Some(caller)
    } else {
        if !state.auth_settings.mode.standalone_enabled() {
            return fail_json(StatusCode::FORBIDDEN, "auth_mode_disabled");
        }
        None
    };

    let (caller, rotated_csrf_hdr) = if let Some(caller) = external_caller {
        (caller, None)
    } else {
        match channel {
            AuthChannel::Session { token, .. } => {
                if unsafe_method
                    && let Err(resp) = verify_origin_and_csrf(&state, request.headers())
                {
                    return resp;
                }
                let rotated_csrf = if unsafe_method {
                    match rotated_csrf_cookie_header(&state) {
                        Ok(hdr) => Some(hdr),
                        Err(resp) => return resp,
                    }
                } else {
                    None
                };
                let mut session = match resolve_session_readonly(
                    &state.auth_store,
                    state.digest_key.as_bytes(),
                    &policy,
                    token.as_str(),
                    now,
                )
                .await
                {
                    Ok(s) => s,
                    Err(AuthError::Unauthorized) => {
                        return fail_json(StatusCode::UNAUTHORIZED, "unauthorized");
                    }
                    Err(_) => {
                        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                    }
                };
                if session.tenant_id != state.tenant_id {
                    return fail_json(StatusCode::FORBIDDEN, "forbidden");
                }
                match auth.membership(state.tenant_id, session.user_id).await {
                    Ok(m) if m.status == MembershipStatus::Active => {}
                    Ok(m) if m.status == MembershipStatus::Suspended => {
                        return fail_json(StatusCode::UNAUTHORIZED, "unauthorized");
                    }
                    Ok(_) | Err(AuthError::NotFound | AuthError::Unauthorized) => {
                        return fail_json(StatusCode::FORBIDDEN, "forbidden");
                    }
                    Err(_) => {
                        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                    }
                }
                let Ok(access) = auth
                    .effective_access(state.tenant_id, session.user_id)
                    .await
                else {
                    return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                };
                let roles = access.roles;
                let Ok((group_ids, groups)) = query_user_groups(&state, session.user_id).await
                else {
                    return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                };
                let _ = extend_session_if_sliding(
                    &state.auth_store,
                    state.digest_key.as_bytes(),
                    &policy,
                    token.as_str(),
                    &mut session,
                    peer_ip.as_deref(),
                    user_agent.as_deref(),
                    now,
                )
                .await;
                let is_admin = roles.iter().any(|r| r == "owner" || r == "admin");
                (
                    CallerContext {
                        auth_source: AuthSource::Standalone,
                        groups,
                        email: None,
                        external_org: None,
                        actor: None,
                        tenant_id: state.tenant_id,
                        scope_id: state.scope_id,
                        member_role: None,
                        member_state: None,
                        user_id: session.user_id,
                        principal_kind: ActorKind::User,
                        roles,
                        group_ids,
                        token_id: None,
                        scopes: None,
                        is_admin,
                        channel: AuthChannelKind::Session,
                        ip: peer_ip,
                        user_agent,
                        otel: otel.clone(),
                    },
                    rotated_csrf,
                )
            }
            AuthChannel::ApiKey { token, .. } => {
                let Ok(keys) = ApiKeys::new(
                    &state.auth_store,
                    *state.digest_key.as_bytes(),
                    Some(API_KEY_PREFIX),
                ) else {
                    return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                };
                let api_key = match keys
                    .auditing(true)
                    .audit_hook(audit_hook as Arc<dyn vaelx_auth_core::AuditHook>)
                    .lookup(token.as_str(), now)
                    .await
                {
                    Ok(k) if k.tenant_id == state.tenant_id => k,
                    Ok(_) | Err(AuthError::Unauthorized) => {
                        return fail_json(StatusCode::UNAUTHORIZED, "unauthorized");
                    }
                    Err(_) => {
                        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                    }
                };
                // vaelx-auth 0.1.0::ApiKeys::lookup does not consult allowed_scopes.
                if api_key
                    .scopes
                    .iter()
                    .any(|scope| !ALLOWED_API_KEY_SCOPES.contains(&scope.as_str()))
                {
                    return fail_json(StatusCode::UNAUTHORIZED, "unauthorized");
                }
                let user_id = api_key.user_id;
                match auth.membership(state.tenant_id, user_id).await {
                    Ok(m) if m.status == MembershipStatus::Active => {}
                    Ok(m) if m.status == MembershipStatus::Suspended => {
                        return fail_json(StatusCode::UNAUTHORIZED, "unauthorized");
                    }
                    Ok(_) | Err(AuthError::NotFound | AuthError::Unauthorized) => {
                        return fail_json(StatusCode::FORBIDDEN, "forbidden");
                    }
                    Err(_) => {
                        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                    }
                }
                let Ok(access) = auth.effective_access(state.tenant_id, user_id).await else {
                    return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                };
                let roles = access.roles;
                let Ok((group_ids, groups)) = query_user_groups(&state, user_id).await else {
                    return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                };
                let is_admin = roles.iter().any(|r| r == "owner" || r == "admin");
                let caller = CallerContext {
                    auth_source: AuthSource::Standalone,
                    groups,
                    email: None,
                    external_org: None,
                    actor: None,
                    tenant_id: state.tenant_id,
                    scope_id: state.scope_id,
                    member_role: None,
                    member_state: None,
                    user_id,
                    principal_kind: ActorKind::User,
                    roles,
                    group_ids,
                    token_id: Some(api_key.id),
                    scopes: Some(api_key.scopes),
                    is_admin,
                    channel: AuthChannelKind::ApiKey,
                    ip: peer_ip,
                    user_agent,
                    otel: otel.clone(),
                };
                (caller, None)
            }
        }
    };

    let (mut caller, rotated_csrf_hdr) = (caller, rotated_csrf_hdr);
    if let Err(response) = apply_member_barrier(&state, &mut caller).await {
        return response;
    }
    run_authenticated(&state, request, next, caller, rotated_csrf_hdr).await
}

fn id_param(id: Id) -> Parameter {
    Parameter::new(DbType::Bytes, Value::Bytes(id.as_bytes().to_vec())).expect("uuid param")
}

async fn query_user_groups(
    state: &VaultServerState,
    user_id: Id,
) -> Result<(Vec<Id>, Vec<String>), ()> {
    let rows = state
        .auth_fetch_all(
            "SELECT gm.group_id, g.name FROM auth_group_member gm \
             JOIN auth_membership m ON m.id = gm.membership_id \
             JOIN auth_group g ON g.id = gm.group_id \
              WHERE m.tenant_id = ?1 AND g.tenant_id = ?2 AND m.user_id = ?3 AND m.status = 'active'",
            QueryOptions::new()
                .bind(id_param(state.tenant_id))
                .bind(id_param(state.tenant_id))
                .bind(id_param(user_id)),
        )
        .await
        .map_err(|_| ())?;
    let mut out = Vec::with_capacity(rows.len());
    let mut names = Vec::with_capacity(rows.len());
    for row in rows {
        let raw: Vec<u8> = row.read("group_id").map_err(|_| ())?;
        out.push(Id::from_slice(&raw).map_err(|_| ())?);
        names.push(row.read("name").map_err(|_| ())?);
    }
    names.sort();
    names.dedup();
    Ok((out, names))
}

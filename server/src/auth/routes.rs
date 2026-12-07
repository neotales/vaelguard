//! Hardened root auth, session, and admin management routes.

#![allow(unused_imports, clippy::result_large_err)]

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
use vaelguard_store_dbapi::{SqlDialect, rewrite_sql};
use vaelguard_store_postgres::OpenError as PostgresVaultOpenError;
use vaelguard_store_sqlite::OpenError as VaultOpenError;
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

use super::{
    MAX_AUTH_BODY_BYTES, auth_now_param, constant_time_eq, cookie, extend_session_if_sliding,
    id_parameter, origin_matches, resolve_session_readonly, text_parameter,
};

// ---------------------------------------------------------------------------
// Hardened Root Auth Routes (mounted on Laravel Rust Router)
// ---------------------------------------------------------------------------

/// A password from a request body, wiped when it drops and never printed.
#[derive(Deserialize)]
#[serde(from = "String")]
struct Password(Zeroizing<String>);

impl From<String> for Password {
    fn from(value: String) -> Self {
        Self(Zeroizing::new(value))
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Password([redacted])")
    }
}

impl Password {
    fn into_bytes(mut self) -> Zeroizing<Vec<u8>> {
        let value = std::mem::take(&mut *self.0);
        Zeroizing::new(value.into_bytes())
    }
}

#[derive(Deserialize)]
struct Credentials {
    email: String,
    password: Password,
}

#[derive(Deserialize)]
struct NameBody {
    name: String,
}

#[derive(Deserialize)]
struct GroupMemberBody {
    membership_id: String,
}

#[derive(Deserialize)]
struct MembershipBody {
    user_id: String,
    #[serde(default)]
    status: Option<String>,
}

#[derive(Deserialize)]
struct TokenBody {
    token: String,
}

#[derive(Deserialize)]
struct PasswordResetBody {
    token: String,
    password: Password,
}

pub(super) fn fail(status: StatusCode, message: &'static str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

pub(super) fn auth_error(error: AuthError) -> Response {
    let (status, message) = match error {
        AuthError::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
        AuthError::NotFound => (StatusCode::NOT_FOUND, "not found"),
        AuthError::Invalid => (StatusCode::BAD_REQUEST, "invalid input"),
        AuthError::Conflict => (StatusCode::CONFLICT, "conflict"),
        AuthError::Store => (StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
        AuthError::Unsupported => (StatusCode::NOT_IMPLEMENTED, "unsupported"),
    };
    fail(status, message)
}

fn random_csrf_token() -> Result<String, Response> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw)
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))?;
    let mut hex = String::with_capacity(32);
    for byte in raw {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

fn format_cookie(name: &str, value: &str, http_only: bool, secure: bool, clear: bool) -> String {
    let mut out = format!("{name}={value}; Path=/; SameSite=Lax");
    if http_only {
        out.push_str("; HttpOnly");
    }
    if secure {
        out.push_str("; Secure");
    }
    if clear {
        out.push_str("; Max-Age=0");
    }
    out
}

fn append_set_cookie(response: &mut Response, value: &str) {
    if let Ok(hdr) = HeaderValue::from_str(value) {
        response.headers_mut().append(header::SET_COOKIE, hdr);
    }
}

fn append_rotated_csrf_cookie(
    state: &VaultServerState,
    response: &mut Response,
) -> Result<(), Response> {
    let token = random_csrf_token()?;
    let hdr = format_cookie(
        state.csrf_cookie_name(),
        &token,
        false,
        state.cookie_secure,
        false,
    );
    append_set_cookie(response, &hdr);
    Ok(())
}

pub(super) fn verify_root_guard(
    state: &VaultServerState,
    request: &Request,
) -> Result<(), Response> {
    let mut origins = request.headers().get_all(header::ORIGIN).iter();
    let origin = match (origins.next(), origins.next()) {
        (Some(v), None) => v
            .to_str()
            .map_err(|_| fail(StatusCode::FORBIDDEN, "origin"))?,
        _ => return Err(fail(StatusCode::FORBIDDEN, "origin")),
    };
    if !state
        .allowed_origins
        .iter()
        .any(|allowed| origin_matches(allowed, origin) && allowed == origin)
    {
        return Err(fail(StatusCode::FORBIDDEN, "origin"));
    }

    let cookie_csrf = cookie(request, state.csrf_cookie_name())
        .ok_or_else(|| fail(StatusCode::FORBIDDEN, "csrf"))?;
    let mut csrf_headers = request.headers().get_all("x-csrf-token").iter();
    let header_csrf = match (csrf_headers.next(), csrf_headers.next()) {
        (Some(v), None) => v
            .to_str()
            .map_err(|_| fail(StatusCode::FORBIDDEN, "csrf"))?,
        _ => return Err(fail(StatusCode::FORBIDDEN, "csrf")),
    };
    if cookie_csrf.is_empty() || !constant_time_eq(cookie_csrf.as_bytes(), header_csrf.as_bytes()) {
        return Err(fail(StatusCode::FORBIDDEN, "csrf"));
    }
    Ok(())
}

pub(super) fn sanitize_header(raw: &str, max_bytes: usize) -> Option<String> {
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

pub(super) struct RequestMeta {
    ip: Option<String>,
    user_agent: Option<String>,
    traceparent: Option<String>,
    tracestate: Option<String>,
}

pub(super) fn extract_request_meta(state: &VaultServerState, request: &Request) -> RequestMeta {
    let ip = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .and_then(|ConnectInfo(addr)| {
            let resolved = state
                .trusted_proxies
                .resolve_client_ip(addr.ip(), request.headers());
            sanitize_header(&resolved.to_string(), 64)
        });
    let user_agent = request
        .headers()
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| sanitize_header(s, 512));
    let traceparent = request
        .headers()
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .filter(|raw| crate::otel::parse_traceparent(raw).is_some())
        .map(|s| s.trim().to_owned());
    let tracestate = request
        .headers()
        .get("tracestate")
        .and_then(|v| v.to_str().ok())
        .and_then(crate::otel::parse_tracestate);
    RequestMeta {
        ip,
        user_agent,
        traceparent,
        tracestate,
    }
}

fn build_call<'a>(
    engine: &'a vaelx_auth::Auth<'a, vaelx_laravel_auth::SharedAuthStore>,
    meta: &'a RequestMeta,
) -> vaelx_auth::Call<'a, vaelx_laravel_auth::SharedAuthStore> {
    let mut call = engine.call();
    if let Some(ip) = meta.ip.as_deref() {
        call = call.ip(ip);
    }
    if let Some(ua) = meta.user_agent.as_deref() {
        call = call.user_agent(ua);
    }
    if let Some(tp) = meta.traceparent.as_deref() {
        call = call.traceparent(tp);
    }
    if let Some(ts) = meta.tracestate.as_deref() {
        call = call.tracestate(ts);
    }
    call
}

fn session_token(request: &Request, name: &str) -> Option<Zeroizing<String>> {
    cookie(request, name).map(|value| Zeroizing::new(value.to_owned()))
}

async fn json_body<T: DeserializeOwned>(request: Request) -> Result<T, Response> {
    let bytes = to_bytes(request.into_body(), MAX_AUTH_BODY_BYTES)
        .await
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid request"))?;
    serde_json::from_slice(&bytes).map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid request"))
}

async fn hash_on_blocking(password: Zeroizing<Vec<u8>>) -> Result<String, Response> {
    match tokio::task::spawn_blocking(move || hash_password(&password)).await {
        Ok(Ok(hash)) => Ok(hash),
        Ok(Err(error)) => Err(auth_error(error)),
        Err(_) => Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error")),
    }
}

/// Refuse a request whose session token is absent, invalid, or expired without extending it.
pub(super) async fn require_session(
    state: &VaultServerState,
    token: Option<&str>,
) -> Result<vaelx_auth_core::Session, Response> {
    let Some(token) = token else {
        return Err(fail(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    resolve_session_readonly(
        &state.auth_store,
        state.digest_key.as_bytes(),
        &Policy::default(),
        token,
        Timestamp::now_utc(),
    )
    .await
    .map_err(auth_error)
}

/// Refuse a request unless the caller holds a live session, an active membership in the
/// tenant, and the `admin` or `owner` role. Session renewal runs only after authorization passes
/// so a `403` denial never extends session lifetime.
pub(super) async fn require_admin(
    state: &VaultServerState,
    vael_auth: &VaelAuth,
    meta: &RequestMeta,
    token: Option<Zeroizing<String>>,
) -> Result<vaelx_auth_core::Session, Response> {
    let Some(token) = token else {
        return Err(fail(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    let mut session = require_session(state, Some(&token)).await?;
    if session.tenant_id != state.tenant_id {
        return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
    }
    let engine = vael_auth.engine();
    match engine.membership(state.tenant_id, session.user_id).await {
        Ok(m) if m.status == MembershipStatus::Active => {}
        Ok(m) if m.status == MembershipStatus::Suspended => {
            return Err(fail(StatusCode::UNAUTHORIZED, "unauthorized"));
        }
        Ok(_) | Err(AuthError::NotFound | AuthError::Unauthorized) => {
            return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
        }
        Err(error) => return Err(auth_error(error)),
    }
    let access = engine
        .effective_access(state.tenant_id, session.user_id)
        .await
        .map_err(auth_error)?;
    if !access
        .roles
        .iter()
        .any(|role| role == "admin" || role == "owner")
    {
        return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
    }
    let _ = extend_session_if_sliding(
        &state.auth_store,
        state.digest_key.as_bytes(),
        &Policy::default(),
        &token,
        &mut session,
        meta.ip.as_deref(),
        meta.user_agent.as_deref(),
        Timestamp::now_utc(),
    )
    .await
    .map_err(auth_error)?;
    Ok(session)
}

/// Insert a management audit row into `auth_audit` with `actor_id`, `subject_kind`, `subject_id`,
/// `ip`, and `user_agent`, and emit a matching secondary `vaelx-audit` event.
pub(super) async fn record_management_audit(
    state: &VaultServerState,
    actor_id: Id,
    action: &str,
    subject_kind: &str,
    subject_id: Id,
    meta: &RequestMeta,
) -> Result<(), Response> {
    let now = Timestamp::now_utc();
    let created_param = auth_now_param(state.auth_dialect, now)
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))?;
    let audit_id = Id::now_v7();

    let ip_param = match meta.ip.as_deref() {
        Some(v) => text_parameter(v),
        None => Parameter::new(DbType::Text, Value::Null(DbType::Text)).expect("null ip"),
    };
    let ua_param = match meta.user_agent.as_deref() {
        Some(v) => text_parameter(v),
        None => Parameter::new(DbType::Text, Value::Null(DbType::Text)).expect("null ua"),
    };
    state
        .auth_execute(
            "INSERT INTO auth_audit(id,tenant_id,actor_id,action,subject_kind,subject_id,outcome,ip,user_agent,created_at) \
             VALUES(?,?,?,?,?,?,'ok',?,?,?)",
            QueryOptions::new()
                .bind(id_parameter(audit_id))
                .bind(id_parameter(state.tenant_id))
                .bind(id_parameter(actor_id))
                .bind(text_parameter(action))
                .bind(text_parameter(subject_kind))
                .bind(id_parameter(subject_id))
                .bind(ip_param)
                .bind(ua_param)
                .bind(created_param),
        )
        .await
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))?;

    let mut record = vaelx_audit_core::AuditRecord::new(action.to_owned())
        .with_id(audit_id)
        .with_timestamp(now)
        .with_outcome(vaelx_audit_core::AuditOutcome::Ok)
        .with_tenant_id(state.tenant_id.to_string())
        .with_user_id(actor_id.to_string());
    if let Some(ip) = meta.ip.as_deref() {
        record = record.with_ip(ip);
    }
    if let Some(ua) = meta.user_agent.as_deref() {
        record = record.with_user_agent(ua);
    }
    let _ = state.audit_pipeline.emit(record).await;
    Ok(())
}

/// `GET /session`: return the active session JSON or `401`, ensuring a CSRF cookie is present.
pub(super) async fn get_session(state: Inject<VaultServerState>, request: Request) -> Response {
    let had_csrf = cookie(&request, state.csrf_cookie_name()).is_some();
    let token = session_token(&request, state.session_cookie_name());
    let meta = extract_request_meta(&state, &request);

    let mut response = match token {
        Some(token) => match require_session(&state, Some(&token)).await {
            Ok(mut session) if session.tenant_id == state.tenant_id => {
                let _ = extend_session_if_sliding(
                    &state.auth_store,
                    state.digest_key.as_bytes(),
                    &Policy::default(),
                    &token,
                    &mut session,
                    meta.ip.as_deref(),
                    meta.user_agent.as_deref(),
                    Timestamp::now_utc(),
                )
                .await;
                (
                    StatusCode::OK,
                    Json(json!({
                        "user_id": session.user_id.to_string(),
                        "tenant_id": session.tenant_id.to_string(),
                        "expires_at": session.expires_at.unix_timestamp(),
                    })),
                )
                    .into_response()
            }
            Ok(_) => fail(StatusCode::UNAUTHORIZED, "unauthorized"),
            Err(resp) => resp,
        },
        None => fail(StatusCode::UNAUTHORIZED, "unauthorized"),
    };

    if !had_csrf && let Err(resp) = append_rotated_csrf_cookie(&state, &mut response) {
        return resp;
    }
    response
}

/// `POST /sign-in`: authenticate via `vaelx-auth`, set session cookie, and rotate CSRF cookie.
pub(super) async fn sign_in(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    request: Request,
) -> Response {
    if let Err(response) = verify_root_guard(&state, &request) {
        return response;
    }
    let meta = extract_request_meta(&state, &request);
    let body: Credentials = match json_body(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };

    let engine = vael_auth.engine();
    let call = build_call(&engine, &meta);
    let now = Timestamp::now_utc();
    let attempt = match call.begin_sign_in(state.tenant_id, &body.email, now).await {
        Ok(attempt) => attempt,
        Err(error) => return auth_error(error),
    };
    let stored = attempt.password_hash().to_owned();
    let rehash = attempt.needs_rehash();
    let password = body.password.into_bytes();
    let checked =
        tokio::task::spawn_blocking(move || -> Result<(bool, Option<String>), AuthError> {
            if !verify_password(&password, &stored).unwrap_or(false) {
                return Ok((false, None));
            }
            let replacement = if rehash {
                Some(hash_password(&password)?)
            } else {
                None
            };
            Ok((true, replacement))
        })
        .await;
    let (verified, replacement) = match checked {
        Ok(Ok(pair)) => pair,
        Ok(Err(error)) => return auth_error(error),
        Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    };
    let outcome = if verified {
        SignInOutcome::Verified {
            replacement_hash: replacement.as_deref(),
        }
    } else {
        SignInOutcome::Failed
    };
    match call
        .finish_sign_in(attempt, outcome, Timestamp::now_utc())
        .await
        .map(IntoFinishedSignIn::into_finished_sign_in)
    {
        Ok(FinishedSignIn::Session(issued)) => {
            let token = issued.token().expose();
            let mut response = match engine.resolve_session(token, Timestamp::now_utc()).await {
                Ok(session) => (
                    StatusCode::OK,
                    Json(json!({
                        "user_id": session.user_id.to_string(),
                        "tenant_id": session.tenant_id.to_string(),
                        "expires_at": session.expires_at.unix_timestamp(),
                    })),
                )
                    .into_response(),
                Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
            };
            let session_hdr = format_cookie(
                state.session_cookie_name(),
                token,
                true,
                state.cookie_secure,
                false,
            );
            append_set_cookie(&mut response, &session_hdr);
            if let Err(resp) = append_rotated_csrf_cookie(&state, &mut response) {
                return resp;
            }
            response
        }
        Ok(FinishedSignIn::PendingToken(token)) => (
            StatusCode::ACCEPTED,
            Json(json!({ "mfa_required": true, "token": token.expose() })),
        )
            .into_response(),
        Err(error) => auth_error(error),
    }
}

/// `POST /sign-out` behind a live session; clears session cookie and rotates CSRF cookie.
pub(super) async fn sign_out(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    request: Request,
) -> Response {
    if let Err(response) = verify_root_guard(&state, &request) {
        return response;
    }
    let meta = extract_request_meta(&state, &request);
    let token = session_token(&request, state.session_cookie_name());
    let Some(token) = token else {
        return fail(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    if let Err(response) = require_session(&state, Some(&token)).await {
        return response;
    }
    let engine = vael_auth.engine();
    let call = build_call(&engine, &meta);
    if let Err(error) = call.sign_out(&token, Timestamp::now_utc()).await {
        return auth_error(error);
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    let cleared = format_cookie(
        state.session_cookie_name(),
        "",
        true,
        state.cookie_secure,
        true,
    );
    append_set_cookie(&mut response, &cleared);
    if let Err(resp) = append_rotated_csrf_cookie(&state, &mut response) {
        return resp;
    }
    response
}

/// `POST /sign-up` behind an admin session.
pub(super) async fn create_user(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    request: Request,
) -> Response {
    if let Err(response) = verify_root_guard(&state, &request) {
        return response;
    }
    let meta = extract_request_meta(&state, &request);
    let token = session_token(&request, state.session_cookie_name());
    let _session = match require_admin(&state, &vael_auth, &meta, token).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let body: Credentials = match json_body(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let hash = match hash_on_blocking(body.password.into_bytes()).await {
        Ok(hash) => hash,
        Err(response) => return response,
    };
    let engine = vael_auth.engine();
    let call = build_call(&engine, &meta);
    match call
        .sign_up(state.tenant_id, &body.email, &hash, Timestamp::now_utc())
        .await
    {
        Ok(user) => (
            StatusCode::CREATED,
            Json(json!({ "user": { "id": user.id.to_string(), "email": user.email } })),
        )
            .into_response(),
        Err(error) => auth_error(error),
    }
}

/// `POST /roles` behind an admin session.
pub(super) async fn create_role(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    request: Request,
) -> Response {
    if let Err(response) = verify_root_guard(&state, &request) {
        return response;
    }
    let meta = extract_request_meta(&state, &request);
    let token = session_token(&request, state.session_cookie_name());
    let session = match require_admin(&state, &vael_auth, &meta, token).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let body: NameBody = match json_body(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    match vael_auth
        .engine()
        .create_role(state.tenant_id, &body.name)
        .await
    {
        Ok(id) => {
            if let Err(resp) = record_management_audit(
                &state,
                session.user_id,
                "auth.role.created",
                "role",
                id,
                &meta,
            )
            .await
            {
                return resp;
            }
            (StatusCode::CREATED, Json(json!({ "id": id.to_string() }))).into_response()
        }
        Err(error) => auth_error(error),
    }
}

/// `POST /permissions` behind an admin session.
pub(super) async fn create_permission(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    request: Request,
) -> Response {
    if let Err(response) = verify_root_guard(&state, &request) {
        return response;
    }
    let meta = extract_request_meta(&state, &request);
    let token = session_token(&request, state.session_cookie_name());
    let session = match require_admin(&state, &vael_auth, &meta, token).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let body: NameBody = match json_body(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    match vael_auth
        .engine()
        .create_permission(state.tenant_id, &body.name)
        .await
    {
        Ok(id) => {
            if let Err(resp) = record_management_audit(
                &state,
                session.user_id,
                "auth.permission.created",
                "permission",
                id,
                &meta,
            )
            .await
            {
                return resp;
            }
            (StatusCode::CREATED, Json(json!({ "id": id.to_string() }))).into_response()
        }
        Err(error) => auth_error(error),
    }
}

/// `POST /groups` behind an admin session.
pub(super) async fn create_group(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    request: Request,
) -> Response {
    if let Err(response) = verify_root_guard(&state, &request) {
        return response;
    }
    let meta = extract_request_meta(&state, &request);
    let token = session_token(&request, state.session_cookie_name());
    let session = match require_admin(&state, &vael_auth, &meta, token).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let body: NameBody = match json_body(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    match vael_auth
        .engine()
        .create_group(state.tenant_id, &body.name, Timestamp::now_utc())
        .await
    {
        Ok(id) => {
            if let Err(resp) = record_management_audit(
                &state,
                session.user_id,
                "auth.group.created",
                "group",
                id,
                &meta,
            )
            .await
            {
                return resp;
            }
            (StatusCode::CREATED, Json(json!({ "id": id.to_string() }))).into_response()
        }
        Err(error) => auth_error(error),
    }
}

/// `POST /groups/{id}/members` behind an admin session.
pub(super) async fn add_group_member(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    AxumPath(group_id): AxumPath<Id>,
    request: Request,
) -> Response {
    if let Err(response) = verify_root_guard(&state, &request) {
        return response;
    }
    let meta = extract_request_meta(&state, &request);
    let token = session_token(&request, state.session_cookie_name());
    let session = match require_admin(&state, &vael_auth, &meta, token).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let body: GroupMemberBody = match json_body(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let Ok(membership_id) = Id::parse_str(&body.membership_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid identifier");
    };
    match vael_auth
        .engine()
        .add_group_member(state.tenant_id, group_id, membership_id)
        .await
    {
        Ok(()) => {
            if let Err(resp) = record_management_audit(
                &state,
                session.user_id,
                "auth.group.member_added",
                "group",
                group_id,
                &meta,
            )
            .await
            {
                return resp;
            }
            StatusCode::NO_CONTENT.into_response()
        }
        Err(error) => auth_error(error),
    }
}

/// `DELETE /groups/{id}/members/{membership_id}` behind an admin session.
pub(super) async fn remove_group_member(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    AxumPath((group_id, membership_id)): AxumPath<(Id, Id)>,
    request: Request,
) -> Response {
    if let Err(response) = verify_root_guard(&state, &request) {
        return response;
    }
    let meta = extract_request_meta(&state, &request);
    let token = session_token(&request, state.session_cookie_name());
    let session = match require_admin(&state, &vael_auth, &meta, token).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    match vael_auth
        .engine()
        .remove_group_member(state.tenant_id, group_id, membership_id)
        .await
    {
        Ok(()) => {
            if let Err(resp) = record_management_audit(
                &state,
                session.user_id,
                "auth.group.member_removed",
                "group",
                group_id,
                &meta,
            )
            .await
            {
                return resp;
            }
            StatusCode::NO_CONTENT.into_response()
        }
        Err(error) => auth_error(error),
    }
}

/// `POST /memberships` behind an admin session.
pub(super) async fn create_membership(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    request: Request,
) -> Response {
    if let Err(response) = verify_root_guard(&state, &request) {
        return response;
    }
    let meta = extract_request_meta(&state, &request);
    let token = session_token(&request, state.session_cookie_name());
    let _session = match require_admin(&state, &vael_auth, &meta, token).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let body: MembershipBody = match json_body(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let Ok(user) = Id::parse_str(&body.user_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid identifier");
    };
    let status = match body.status.as_deref() {
        None => MembershipStatus::Active,
        Some(value) => match MembershipStatus::parse(value) {
            Ok(status) => status,
            Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid status"),
        },
    };
    let engine = vael_auth.engine();
    let call = build_call(&engine, &meta);
    match call
        .create_membership(state.tenant_id, user, status, Timestamp::now_utc())
        .await
    {
        Ok(membership) => (
            StatusCode::CREATED,
            Json(json!({
                "id": membership.id.to_string(),
                "user_id": membership.user_id.to_string(),
                "status": membership.status.as_str(),
            })),
        )
            .into_response(),
        Err(error) => auth_error(error),
    }
}

/// `POST /invitations/accept` behind a live session.
pub(super) async fn accept_invitation(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    request: Request,
) -> Response {
    if let Err(response) = verify_root_guard(&state, &request) {
        return response;
    }
    let meta = extract_request_meta(&state, &request);
    let token = session_token(&request, state.session_cookie_name());
    if let Err(response) = require_session(&state, token.as_deref().map(String::as_str)).await {
        return response;
    }
    let body: TokenBody = match json_body(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let engine = vael_auth.engine();
    let call = build_call(&engine, &meta);
    match call
        .accept_invitation(&body.token, Timestamp::now_utc())
        .await
    {
        Ok(membership) => (
            StatusCode::OK,
            Json(json!({
                "id": membership.id.to_string(),
                "tenant_id": membership.tenant_id.to_string(),
                "user_id": membership.user_id.to_string(),
                "status": membership.status.as_str(),
            })),
        )
            .into_response(),
        Err(error) => auth_error(error),
    }
}

/// `POST /email/verify` behind a live session.
pub(super) async fn email_verify(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    request: Request,
) -> Response {
    if let Err(response) = verify_root_guard(&state, &request) {
        return response;
    }
    let meta = extract_request_meta(&state, &request);
    let token = session_token(&request, state.session_cookie_name());
    if let Err(response) = require_session(&state, token.as_deref().map(String::as_str)).await {
        return response;
    }
    let body: TokenBody = match json_body(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let engine = vael_auth.engine();
    let call = build_call(&engine, &meta);
    match call.verify_email(&body.token, Timestamp::now_utc()).await {
        Ok(user) => (StatusCode::OK, Json(json!({ "user_id": user.to_string() }))).into_response(),
        Err(error) => auth_error(error),
    }
}

/// `POST /password/reset` behind a live session.
pub(super) async fn password_reset(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    request: Request,
) -> Response {
    if let Err(response) = verify_root_guard(&state, &request) {
        return response;
    }
    let meta = extract_request_meta(&state, &request);
    let token = session_token(&request, state.session_cookie_name());
    if let Err(response) = require_session(&state, token.as_deref().map(String::as_str)).await {
        return response;
    }
    let body: PasswordResetBody = match json_body(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let hash = match hash_on_blocking(body.password.into_bytes()).await {
        Ok(hash) => hash,
        Err(response) => return response,
    };
    let engine = vael_auth.engine();
    let call = build_call(&engine, &meta);
    match call
        .reset_password(&body.token, &hash, Timestamp::now_utc())
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => auth_error(error),
    }
}

/// `GET /users`: each active account's identifier and email via Laravel [`VaelUserModel`].
pub(super) async fn list_users(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let meta = extract_request_meta(&state, &request);
    let token = session_token(&request, state.session_cookie_name());
    if let Err(response) = require_admin(&state, &vael_auth, &meta, token).await {
        return response;
    }
    let Ok(pool) = dbapi.pool(None) else {
        return auth_error(AuthError::Store);
    };
    let Ok(models) = VaelUserModel::for_tenant(pool.as_ref(), state.tenant_id)
        .order_asc("created_at")
        .get()
        .await
    else {
        return auth_error(AuthError::Store);
    };
    let users: Vec<_> = models
        .into_iter()
        .map(|u| json!({ "id": u.id.to_string(), "email": u.email }))
        .collect();
    (StatusCode::OK, Json(json!({ "users": users }))).into_response()
}

/// `GET /groups`: each group's identifier and name via Laravel [`VaelGroupModel`].
pub(super) async fn list_groups(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let meta = extract_request_meta(&state, &request);
    let token = session_token(&request, state.session_cookie_name());
    if let Err(response) = require_admin(&state, &vael_auth, &meta, token).await {
        return response;
    }
    let Ok(pool) = dbapi.pool(None) else {
        return auth_error(AuthError::Store);
    };
    let Ok(models) = VaelGroupModel::query(pool.as_ref())
        .where_eq("tenant_id", id_query_value(pool.as_ref(), state.tenant_id))
        .order_asc("name")
        .get()
        .await
    else {
        return auth_error(AuthError::Store);
    };
    let groups: Vec<_> = models
        .into_iter()
        .map(|g| json!({ "id": g.id.to_string(), "name": g.name }))
        .collect();
    (StatusCode::OK, Json(json!({ "groups": groups }))).into_response()
}

/// `GET /permissions`: each permission's identifier and name via Laravel [`VaelPermissionModel`].
pub(super) async fn list_permissions(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let meta = extract_request_meta(&state, &request);
    let token = session_token(&request, state.session_cookie_name());
    if let Err(response) = require_admin(&state, &vael_auth, &meta, token).await {
        return response;
    }
    let Ok(pool) = dbapi.pool(None) else {
        return auth_error(AuthError::Store);
    };
    let Ok(models) = VaelPermissionModel::list_for_tenant(pool.as_ref(), state.tenant_id).await
    else {
        return auth_error(AuthError::Store);
    };
    let permissions: Vec<_> = models
        .into_iter()
        .map(|p| json!({ "id": p.id.to_string(), "name": p.name }))
        .collect();
    (StatusCode::OK, Json(json!({ "permissions": permissions }))).into_response()
}

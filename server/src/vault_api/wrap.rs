//! Vault-style single-use response wrapping (`vgw_` tokens).
//!
//! `POST /api/v1/wrap` seals a caller-supplied JSON value under the active server KEK and
//! returns a one-shot token. `POST /api/v1/unwrap` consumes that token atomically; a second
//! call, an expired token, or a token from another tenant is indistinguishable from unknown.
//! `POST /api/v1/wrap/lookup` reports non-secret lifecycle metadata without decrypting or
//! consuming anything. Every response is `Cache-Control: no-store`.
#![allow(clippy::result_large_err)]

use super::common::{fail, make_audit_input, map_store_error, now_micros, require_scope};
use crate::vault_auth::CallerContext;
use crate::vault_state::VaultServerState;
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Extension, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use http_body_util::BodyExt as _;
use serde::Serialize;
use sha2::{Digest, Sha256};
use time::Duration;
use vaelguard_core::api::WireSecretText;
use vaelguard_core::{AuditOutcome, Id, StoreError, Timestamp};
use vaelguard_seal::{
    ContextAad, HeaderExt, KeyKind, KeyMaterial, OpenLimits, SealConfig, VgEnvelope,
};
use vaelguard_store::ext::wrap::{
    DEFAULT_WRAP_TTL_SECS, MAX_WRAP_HTTP_BODY_BYTES, MAX_WRAP_PAYLOAD_BYTES, MAX_WRAP_TTL_SECS,
    MIN_WRAP_TTL_SECS, WRAP_TOKEN_PREFIX, WrappedResponse, WrappedResponseStore,
    parse_token_request_bytes, parse_wrap_request_bytes, validate_wrap_token,
};
use zeroize::Zeroizing;

type ApiResult = Result<Response, Response>;

struct SecretBody(Zeroizing<Vec<u8>>);
impl AsRef<[u8]> for SecretBody {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

fn secret_reply<T: Serialize>(status: StatusCode, value: &T, capacity: usize) -> ApiResult {
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    serde_json::to_writer(&mut *bytes, value)
        .map_err(|_| fail_no_store(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    Ok((
        status,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        axum::body::Bytes::from_owner(SecretBody(bytes)),
    )
        .into_response())
}

pub(super) fn router() -> Router<VaultServerState> {
    Router::new()
        .route("/wrap", post(create_wrap))
        .route("/unwrap", post(unwrap))
        .route("/wrap/lookup", post(lookup))
        .layer(DefaultBodyLimit::max(MAX_WRAP_HTTP_BODY_BYTES))
}

fn reply<T: Serialize>(status: StatusCode, value: T) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(value),
    )
        .into_response()
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn fail_no_store(status: StatusCode, code: &'static str) -> Response {
    no_store(fail(status, code))
}

#[derive(Debug, Serialize)]
struct WrappedCreated {
    token: WireSecretText,
    wrap_id: Id,
    expires_at: String,
    ttl_secs: u64,
}

#[derive(Serialize)]
struct WrapLookup {
    wrap_id: Id,
    created_at: String,
    expires_at: String,
    consumed: bool,
}

#[derive(Serialize)]
struct Unwrapped<'a> {
    payload: &'a serde_json::value::RawValue,
    created_at: String,
    expires_at: String,
}

fn store(state: &VaultServerState) -> WrappedResponseStore {
    WrappedResponseStore::new(std::sync::Arc::clone(&state.ext.pool), state.ext.dialect)
}

fn created_by_kind(caller: &CallerContext) -> String {
    match caller.principal_kind {
        vaelguard_core::ActorKind::User => "user",
        vaelguard_core::ActorKind::ServiceAccount => "service_account",
        _ => "system",
    }
    .to_owned()
}

fn token_digest(token: &str) -> [u8; 32] {
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&Sha256::digest(token.as_bytes()));
    digest
}

fn fmt(ts: Timestamp) -> Result<String, Response> {
    super::common::fmt_ts(ts).map_err(no_store)
}

async fn audit(
    state: &VaultServerState,
    caller: &CallerContext,
    action: &str,
    subject_id: Option<Id>,
    outcome: AuditOutcome,
    detail: Option<&str>,
) -> Result<(), Response> {
    let now = now_micros().map_err(no_store)?;
    state
        .vault_store
        .append_audit(make_audit_input(
            caller,
            None,
            action,
            Some("wrapped_response"),
            subject_id,
            outcome,
            detail,
            now,
        ))
        .await
        .map_err(map_store_error)
        .map_err(no_store)?;
    Ok(())
}

async fn collect_body(mut body: axum::body::Body) -> Result<Zeroizing<Vec<u8>>, Response> {
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_WRAP_HTTP_BODY_BYTES));
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| fail_no_store(StatusCode::BAD_REQUEST, "invalid_body"))?;
        if let Ok(chunk) = frame.into_data() {
            if buf.len() + chunk.len() > MAX_WRAP_HTTP_BODY_BYTES {
                return Err(fail_no_store(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "payload_too_large",
                ));
            }
            buf.extend_from_slice(&chunk);
        }
    }
    Ok(buf)
}

async fn create_wrap(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    body: axum::body::Body,
) -> ApiResult {
    require_scope(&caller, "vault:write").map_err(no_store)?;
    let body = collect_body(body).await?;
    let request = parse_wrap_request_bytes(&body)
        .map_err(|_| fail_no_store(StatusCode::BAD_REQUEST, "invalid_json"))?;
    let ttl_secs = request.ttl_secs.unwrap_or(DEFAULT_WRAP_TTL_SECS);
    if !(MIN_WRAP_TTL_SECS..=MAX_WRAP_TTL_SECS).contains(&ttl_secs) {
        return Err(fail_no_store(StatusCode::BAD_REQUEST, "invalid_ttl"));
    }
    let payload = request.payload.get().as_bytes();
    if payload.len() > MAX_WRAP_PAYLOAD_BYTES {
        return Err(fail_no_store(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
        ));
    }

    let now = now_micros().map_err(no_store)?;
    let expires_at = now
        .checked_add(Duration::seconds(i64::try_from(ttl_secs).map_err(
            |_| fail_no_store(StatusCode::BAD_REQUEST, "invalid_ttl"),
        )?))
        .ok_or_else(|| fail_no_store(StatusCode::BAD_REQUEST, "invalid_ttl"))?;
    let wrap_id = Id::now_v7();
    let mut random = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *random)
        .map_err(|_| fail_no_store(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let mut token_bytes = Zeroizing::new([0u8; 47]);
    token_bytes[..4].copy_from_slice(WRAP_TOKEN_PREFIX.as_bytes());
    URL_SAFE_NO_PAD
        .encode_slice(random.as_slice(), &mut token_bytes[4..])
        .map_err(|_| fail_no_store(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let token = std::str::from_utf8(&token_bytes[..])
        .map_err(|_| fail_no_store(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    debug_assert!(validate_wrap_token(token));
    let digest = token_digest(token);

    // Hold the KEK read lease across sealing and persistence so a concurrent rotation can
    // never install a new KEK between the two steps.
    let guard = state.lock_key.read().await;
    let Some(active) = guard.as_ref() else {
        return Err(fail_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            "vault_locked",
        ));
    };
    let aad = ContextAad::wrapped_response(caller.tenant_id, wrap_id, 0)
        .map_err(|_| fail_no_store(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let header_ext = HeaderExt {
        kek_id: Some(active.kek_id.clone()),
        ..HeaderExt::default()
    };
    let cipher = VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(&active.kek),
        &header_ext,
        &aad,
        payload,
    )
    .map_err(|_| fail_no_store(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let row = WrappedResponse {
        id: wrap_id,
        tenant_id: caller.tenant_id,
        token_digest: digest,
        kek_id: active.kek_id.clone(),
        payload_cipher: cipher,
        created_by_kind: created_by_kind(&caller),
        created_by_id: Some(caller.user_id),
        created_at: now,
        expires_at,
        consumed_at: None,
        row_version: 0,
    };
    let inserted = store(&state).insert_wrapped(&row).await;
    drop(guard);
    inserted.map_err(map_store_error).map_err(no_store)?;

    audit(
        &state,
        &caller,
        "wrap.create",
        Some(wrap_id),
        AuditOutcome::Ok,
        None,
    )
    .await?;
    secret_reply(
        StatusCode::CREATED,
        &WrappedCreated {
            token: WireSecretText::from_str_slice(token),
            wrap_id,
            expires_at: fmt(expires_at)?,
            ttl_secs,
        },
        512,
    )
}

async fn unwrap(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    body: axum::body::Body,
) -> ApiResult {
    require_scope(&caller, "vault:read").map_err(no_store)?;
    let body = collect_body(body).await?;
    let request = parse_token_request_bytes(&body)
        .map_err(|_| fail_no_store(StatusCode::BAD_REQUEST, "invalid_json"))?;
    if !validate_wrap_token(&request.token) {
        return Err(fail_no_store(StatusCode::BAD_REQUEST, "invalid_token"));
    }
    let digest = token_digest(&request.token);
    // The read lease keeps the row's KEK and AAD revision stable from consume through open.
    let guard = state.lock_key.read().await;
    let Some(active) = guard.as_ref() else {
        return Err(fail_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            "vault_locked",
        ));
    };
    let consumed = store(&state)
        .consume_by_digest(caller.tenant_id, &digest)
        .await;
    let row = match consumed {
        Ok(row) => row,
        Err(StoreError::NotFound) => {
            drop(guard);
            audit(
                &state,
                &caller,
                "wrap.unwrap.denied",
                None,
                AuditOutcome::Denied,
                Some("wrap_not_found_or_expired"),
            )
            .await?;
            return Err(fail_no_store(
                StatusCode::NOT_FOUND,
                "wrap_not_found_or_expired",
            ));
        }
        Err(error) => return Err(no_store(map_store_error(error))),
    };
    if row.kek_id != active.kek_id {
        drop(guard);
        return Err(fail_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
        ));
    }
    let aad = ContextAad::wrapped_response(row.tenant_id, row.id, row.row_version)
        .map_err(|_| fail_no_store(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let (_header, plaintext) = VgEnvelope::open(
        KeyMaterial::Symmetric(&active.kek),
        KeyKind::SymmetricKey,
        &OpenLimits::standard(),
        &aad,
        &row.payload_cipher,
    )
    .map_err(|_| fail_no_store(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let payload: &serde_json::value::RawValue = serde_json::from_slice(plaintext.expose())
        .map_err(|_| fail_no_store(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    drop(guard);

    audit(
        &state,
        &caller,
        "wrap.unwrap",
        Some(row.id),
        AuditOutcome::Ok,
        None,
    )
    .await?;
    secret_reply(
        StatusCode::OK,
        &Unwrapped {
            payload,
            created_at: fmt(row.created_at)?,
            expires_at: fmt(row.expires_at)?,
        },
        payload.get().len().saturating_add(256),
    )
}

async fn lookup(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    body: axum::body::Body,
) -> ApiResult {
    require_scope(&caller, "vault:read").map_err(no_store)?;
    let body = collect_body(body).await?;
    let request = parse_token_request_bytes(&body)
        .map_err(|_| fail_no_store(StatusCode::BAD_REQUEST, "invalid_json"))?;
    if !validate_wrap_token(&request.token) {
        return Err(fail_no_store(StatusCode::BAD_REQUEST, "invalid_token"));
    }
    let meta = match store(&state)
        .lookup_by_digest(caller.tenant_id, &token_digest(&request.token))
        .await
    {
        Ok(meta) => meta,
        Err(StoreError::NotFound) => {
            return Err(fail_no_store(
                StatusCode::NOT_FOUND,
                "wrap_not_found_or_expired",
            ));
        }
        Err(error) => return Err(no_store(map_store_error(error))),
    };
    Ok(reply(
        StatusCode::OK,
        WrapLookup {
            wrap_id: meta.id,
            created_at: fmt(meta.created_at)?,
            expires_at: fmt(meta.expires_at)?,
            consumed: meta.consumed,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_dto_redacts_token_in_debug() {
        let created = WrappedCreated {
            token: WireSecretText::from_str_slice("vgw_secret-token-value"),
            wrap_id: Id::now_v7(),
            expires_at: "2026-01-01T00:00:00.000000000Z".into(),
            ttl_secs: 300,
        };
        let debug = format!("{created:?}");
        assert!(!debug.contains("vgw_secret-token-value"));
    }

    #[test]
    fn token_digest_is_sha256_of_raw_token() {
        let token = format!("{WRAP_TOKEN_PREFIX}{}", "A".repeat(43));
        let expected: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        assert_eq!(token_digest(&token), expected);
    }

    #[tokio::test]
    async fn body_collection_accepts_exact_limit() {
        let accepted = collect_body(axum::body::Body::from(vec![b'x'; MAX_WRAP_HTTP_BODY_BYTES]))
            .await
            .unwrap();
        assert_eq!(accepted.len(), MAX_WRAP_HTTP_BODY_BYTES);
        let rejected = collect_body(axum::body::Body::from(vec![
            b'x';
            MAX_WRAP_HTTP_BODY_BYTES + 1
        ]))
        .await
        .unwrap_err();
        assert_eq!(rejected.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }
}

//! System status, KEK unlock/lock, rotation, and quorum handlers.

#![allow(unused_imports, clippy::result_large_err)]

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use vaelguard_core::api::{UnlockRequestDto, WireSecretText};
use vaelguard_core::{ActorKind, AuditOutcome, VaultStore};

use crate::quorum::{
    QuorumError, QuorumSubmission, derive_quorum_mac_key, parse_quorum_share_authenticated,
    split_kek_into_shares_authenticated,
};
use crate::vault_auth::CallerContext;
use crate::vault_state::{
    DEFAULT_KEK_ID, RotateKekError, UnlockError, VaultServerState, decode_key_hex,
};

use super::{
    fail, make_audit_input, map_store_error, now_micros, parse_json_bytes, record_denied_audit,
    require_scope,
};

// ---------------------------------------------------------------------------
// System Lock / Unlock Endpoints
// ---------------------------------------------------------------------------

pub(super) async fn get_system_status(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    Json(state.system_status().await).into_response()
}

pub(super) async fn post_system_unlock(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:admin") {
        return resp;
    }
    if !caller.is_admin {
        if let Err(resp) = record_denied_audit(
            &state,
            &caller,
            None,
            "system.unlock",
            Some("server_kek"),
            None,
            "admin_required",
        )
        .await
        {
            return resp;
        }
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }

    let req: UnlockRequestDto = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let kek_id = req.kek_id.unwrap_or_else(|| DEFAULT_KEK_ID.to_owned());

    let candidate = match (req.kek_hex, req.passphrase) {
        (Some(hex_key), None) => {
            let Some(k) = decode_key_hex(hex_key.as_secret().as_str()) else {
                return fail(StatusCode::BAD_REQUEST, "invalid_kek_hex");
            };
            k
        }
        (None, Some(pass)) => {
            match VaultServerState::derive_kek_from_passphrase(
                caller.scope_id,
                &kek_id,
                pass.into_inner(),
            )
            .await
            {
                Ok(k) => k,
                Err(UnlockError::InvalidInput) => {
                    return fail(StatusCode::BAD_REQUEST, "invalid_passphrase");
                }
                Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
            }
        }
        _ => return fail(StatusCode::BAD_REQUEST, "provide_kek_hex_or_passphrase"),
    };

    match state.unlock(kek_id, candidate, &caller).await {
        Ok(()) => {
            if let Err(resp) = bootstrap_unlocker(&state, &caller).await {
                return resp;
            }
            Json(state.system_status().await).into_response()
        }
        Err(UnlockError::InvalidInput) => fail(StatusCode::BAD_REQUEST, "invalid_kek_id"),
        Err(UnlockError::InvalidKey) => fail(StatusCode::FORBIDDEN, "invalid_unlock_key"),
        Err(UnlockError::Internal) => fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    }
}

pub(super) async fn post_system_lock(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:admin") {
        return resp;
    }
    if !caller.is_admin {
        if let Err(resp) = record_denied_audit(
            &state,
            &caller,
            None,
            "system.lock",
            Some("server_kek"),
            None,
            "admin_required",
        )
        .await
        {
            return resp;
        }
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }
    if let Err(err) = state.lock(&caller).await {
        return map_store_error(err);
    }
    Json(state.system_status().await).into_response()
}

#[derive(Deserialize)]
struct RotateKekRequest {
    current_kek_hex: Option<WireSecretText>,
    current_passphrase: Option<WireSecretText>,
    new_kek_hex: Option<WireSecretText>,
    new_passphrase: Option<WireSecretText>,
    new_kek_id: Option<String>,
}

#[allow(clippy::too_many_lines)]
pub(super) async fn post_system_rotate_kek(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    body: Bytes,
) -> Response {
    let req: RotateKekRequest = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    let Some(active_kek_id) = state.system_status().await.kek_id else {
        return fail(StatusCode::SERVICE_UNAVAILABLE, "vault_locked");
    };

    let current_kek = match (req.current_kek_hex, req.current_passphrase) {
        (Some(hex_key), None) => {
            let Some(k) = decode_key_hex(hex_key.as_secret().as_str()) else {
                return fail(StatusCode::BAD_REQUEST, "invalid_current_kek_hex");
            };
            k
        }
        (None, Some(pass)) => {
            match VaultServerState::derive_kek_from_passphrase(
                caller.scope_id,
                &active_kek_id,
                pass.into_inner(),
            )
            .await
            {
                Ok(k) => k,
                Err(UnlockError::InvalidInput) => {
                    return fail(StatusCode::BAD_REQUEST, "invalid_current_passphrase");
                }
                Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
            }
        }
        _ => {
            return fail(
                StatusCode::BAD_REQUEST,
                "provide_current_kek_hex_or_passphrase",
            );
        }
    };

    let new_kek_id = req.new_kek_id.unwrap_or_else(|| {
        if let Some(num_str) = active_kek_id.strip_prefix("kek-v")
            && let Ok(n) = num_str.parse::<u32>()
        {
            format!("kek-v{}", n.saturating_add(1))
        } else {
            "kek-v2".to_owned()
        }
    });

    let new_kek = match (req.new_kek_hex, req.new_passphrase) {
        (Some(hex_key), None) => {
            let Some(k) = decode_key_hex(hex_key.as_secret().as_str()) else {
                return fail(StatusCode::BAD_REQUEST, "invalid_new_kek_hex");
            };
            k
        }
        (None, Some(pass)) => {
            match VaultServerState::derive_kek_from_passphrase(
                caller.scope_id,
                &new_kek_id,
                pass.into_inner(),
            )
            .await
            {
                Ok(k) => k,
                Err(UnlockError::InvalidInput) => {
                    return fail(StatusCode::BAD_REQUEST, "invalid_new_passphrase");
                }
                Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
            }
        }
        _ => return fail(StatusCode::BAD_REQUEST, "provide_new_kek_hex_or_passphrase"),
    };

    match state
        .rotate_kek(&current_kek, new_kek_id.clone(), new_kek, &caller)
        .await
    {
        Ok(rotated_slots) => Json(json!({
            "locked": false,
            "kek_id": new_kek_id,
            "rotated_slots": rotated_slots,
        }))
        .into_response(),
        Err(RotateKekError::Locked) => fail(StatusCode::SERVICE_UNAVAILABLE, "vault_locked"),
        Err(RotateKekError::InvalidInput) => fail(StatusCode::BAD_REQUEST, "invalid_kek_id"),
        Err(RotateKekError::InvalidCurrentKey) => {
            let _ = record_denied_audit(
                &state,
                &caller,
                None,
                "system.rotate_kek",
                Some("server_kek"),
                None,
                "invalid_current_kek",
            )
            .await;
            fail(StatusCode::FORBIDDEN, "invalid_current_kek")
        }
        Err(RotateKekError::Conflict) => fail(StatusCode::CONFLICT, "rotation_conflict"),
        Err(RotateKekError::Internal | RotateKekError::PkiKeysPresent) => {
            fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        }
    }
}

#[derive(Deserialize)]
struct QuorumInitRequest {
    threshold: u8,
    total_shares: u8,
    kek_hex: Option<WireSecretText>,
}

pub(super) async fn post_system_quorum_init(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    body: Bytes,
) -> Response {
    let req: QuorumInitRequest = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    let kek = if let Some(hex_key) = req.kek_hex {
        let Some(k) = decode_key_hex(hex_key.as_secret().as_str()) else {
            return fail(StatusCode::BAD_REQUEST, "invalid_kek_hex");
        };
        if state.verify_kek_against_existing_slots(&k).await.is_err() {
            return fail(StatusCode::FORBIDDEN, "invalid_unlock_key");
        }
        k
    } else {
        match state.require_unlocked_kek().await {
            Ok((_, k)) => k,
            Err(resp) => return resp,
        }
    };

    let mac_key = derive_quorum_mac_key(state.digest_key.as_bytes());
    let (epoch, shares) = match split_kek_into_shares_authenticated(
        &kek,
        req.threshold,
        req.total_shares,
        Some(&mac_key),
    ) {
        Ok(pair) => pair,
        Err(QuorumError::InvalidParams) => {
            return fail(StatusCode::BAD_REQUEST, "invalid_quorum_params");
        }
        Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    };

    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    if let Err(err) = state
        .vault_store
        .append_audit(make_audit_input(
            &caller,
            None,
            "system.quorum.init",
            Some("server_kek"),
            Some(epoch),
            AuditOutcome::Ok,
            Some(&format!("m={}_n={}", req.threshold, req.total_shares)),
            now,
        ))
        .await
    {
        return map_store_error(err);
    }

    let wire_shares: Vec<&str> = shares.iter().map(|s| s.as_str()).collect();
    Json(json!({
        "quorum_epoch_id": epoch,
        "threshold": req.threshold,
        "total_shares": req.total_shares,
        "shares": wire_shares,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct QuorumShareRequest {
    share: WireSecretText,
    kek_id: Option<String>,
}

pub(super) async fn post_system_quorum_share(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    body: Bytes,
) -> Response {
    if state.is_shutting_down() {
        return fail(StatusCode::SERVICE_UNAVAILABLE, "server_shutting_down");
    }
    let req: QuorumShareRequest = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mac_key = derive_quorum_mac_key(state.digest_key.as_bytes());
    let Ok(parsed) =
        parse_quorum_share_authenticated(req.share.as_secret().as_str(), Some(&mac_key))
    else {
        return fail(StatusCode::BAD_REQUEST, "invalid_quorum_share");
    };

    let submission = {
        let mut guard = state.quorum.lock().await;
        match guard.submit(parsed) {
            Ok(sub) => sub,
            Err(QuorumError::DuplicateShare) => {
                return fail(StatusCode::CONFLICT, "duplicate_quorum_share");
            }
            Err(QuorumError::CeremonyMismatch) => {
                return fail(StatusCode::CONFLICT, "quorum_ceremony_mismatch");
            }
            Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_quorum_share"),
        }
    };

    match submission {
        QuorumSubmission::Pending {
            quorum_epoch_id,
            received,
            threshold,
        } => Json(json!({
            "unlocked": false,
            "quorum_epoch_id": quorum_epoch_id,
            "received": received,
            "threshold": threshold,
        }))
        .into_response(),
        QuorumSubmission::Ready {
            quorum_epoch_id,
            threshold,
            kek,
        } => {
            let kek_id = req.kek_id.unwrap_or_else(|| DEFAULT_KEK_ID.to_owned());
            match state.unlock(kek_id.clone(), kek, &caller).await {
                Ok(()) => {
                    if let Err(resp) = bootstrap_unlocker(&state, &caller).await {
                        return resp;
                    }
                    Json(json!({
                        "unlocked": true,
                        "quorum_epoch_id": quorum_epoch_id,
                        "received": threshold,
                        "threshold": threshold,
                        "kek_id": kek_id,
                    }))
                    .into_response()
                }
                Err(UnlockError::InvalidInput) => fail(StatusCode::BAD_REQUEST, "invalid_kek_id"),
                Err(UnlockError::InvalidKey) => fail(StatusCode::FORBIDDEN, "invalid_unlock_key"),
                Err(UnlockError::Internal) => {
                    fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
                }
            }
        }
    }
}

async fn bootstrap_unlocker(
    state: &VaultServerState,
    caller: &CallerContext,
) -> Result<(), Response> {
    if caller.principal_kind != ActorKind::User {
        return Ok(());
    }
    crate::vault_api::ensure_default_personal_vault(state, caller.user_id)
        .await
        .map_err(map_store_error)
}

pub(super) async fn post_system_quorum_reset(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
) -> Response {
    let cleared = state.quorum.lock().await.reset();
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    if let Err(err) = state
        .vault_store
        .append_audit(make_audit_input(
            &caller,
            None,
            "system.quorum.reset",
            Some("server_kek"),
            None,
            AuditOutcome::Ok,
            None,
            now,
        ))
        .await
    {
        return map_store_error(err);
    }
    Json(json!({ "cleared": cleared })).into_response()
}

//! Vault change-log sync, audit log query, and cryptographic hash-chain verification handlers.

#![allow(unused_imports, clippy::result_large_err)]

use axum::Json;
use axum::extract::{Extension, Path, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use vaelguard_core::api::{
    AuditEntryDto, ChangeLogEntryDto, ListAuditResponseDto, ListChangesResponseDto,
};
use vaelguard_core::{Id, VaultAudit, VaultCapability, VaultStore};

use crate::vault_auth::CallerContext;
use crate::vault_query::{parse_audit_query, parse_changes_query};
use crate::vault_state::VaultServerState;

use super::{authorize_vault, fail, fmt_ts, map_store_error, record_denied_audit, require_scope};

pub(super) async fn list_changes(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    if let Err(resp) = state.require_unlocked_kek().await {
        return resp;
    }
    let Ok(filter) = parse_changes_query(raw_query.as_deref().unwrap_or("")) else {
        return fail(StatusCode::BAD_REQUEST, "invalid_query");
    };
    let vault = match state.vault_store.get_vault(caller.scope_id, vault_id).await {
        Ok(v) if v.deleted_at.is_none() => v,
        Ok(_) => return fail(StatusCode::NOT_FOUND, "not_found"),
        Err(err) => return map_store_error(err),
    };
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        None,
        None,
        VaultCapability::ReadMetadata,
        "vault.changes",
    )
    .await
    {
        return resp;
    }

    let raw = match state
        .vault_store
        .list_changes(caller.scope_id, vault_id, filter.since_seq, filter.limit)
        .await
    {
        Ok(c) => c,
        Err(err) => return map_store_error(err),
    };
    let mut changes = Vec::with_capacity(raw.len());
    for c in raw {
        let Ok(created_at) = fmt_ts(c.created_at) else {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
        };
        changes.push(ChangeLogEntryDto {
            sync_seq: c.sync_seq,
            scope_id: c.scope_id,
            group_id: c.group_id,
            entity_kind: c.entity_kind,
            entity_id: c.entity_id,
            op: c.op,
            created_at,
        });
    }
    Json(ListChangesResponseDto {
        vault_id,
        sync_seq: vault.sync_seq,
        changes,
    })
    .into_response()
}

fn audit_to_dto(a: &VaultAudit) -> Result<AuditEntryDto, Response> {
    Ok(AuditEntryDto {
        id: a.id,
        chain_seq: a.chain_seq,
        scope_id: a.scope_id,
        vault_id: a.vault_id,
        actor_kind: a.actor_kind,
        actor_id: a.actor_id,
        token_id: a.token_id,
        action: a.action.clone(),
        subject_kind: a.subject_kind.clone(),
        subject_id: a.subject_id,
        outcome: a.outcome,
        detail_code: a.detail_code.clone(),
        created_at: fmt_ts(a.created_at)?,
    })
}

pub(super) async fn list_audit(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    if let Err(resp) = require_scope(&caller, "audit:read") {
        return resp;
    }
    if let Err(resp) = state.require_unlocked_kek().await {
        return resp;
    }
    let Ok(filter) = parse_audit_query(raw_query.as_deref().unwrap_or("")) else {
        return fail(StatusCode::BAD_REQUEST, "invalid_query");
    };
    if let Some(vault_id) = filter.vault_id {
        let vault = match state.vault_store.get_vault(caller.scope_id, vault_id).await {
            Ok(v) if v.deleted_at.is_none() => v,
            Ok(_) => return fail(StatusCode::NOT_FOUND, "not_found"),
            Err(err) => return map_store_error(err),
        };
        if let Err(resp) = authorize_vault(
            &state,
            &caller,
            &vault,
            None,
            None,
            VaultCapability::ReadMetadata,
            "audit.list",
        )
        .await
        {
            return resp;
        }
    } else if !caller.is_admin {
        if let Err(resp) = record_denied_audit(
            &state,
            &caller,
            None,
            "audit.list",
            None,
            None,
            "admin_required",
        )
        .await
        {
            return resp;
        }
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }

    let rows = match state
        .vault_store
        .list_audit(
            caller.scope_id,
            filter.vault_id,
            filter.after_seq,
            filter.limit,
        )
        .await
    {
        Ok(r) => r,
        Err(err) => return map_store_error(err),
    };
    let mut audit = Vec::with_capacity(rows.len());
    for entry in rows {
        match audit_to_dto(&entry) {
            Ok(d) => audit.push(d),
            Err(r) => return r,
        }
    }
    Json(ListAuditResponseDto { audit }).into_response()
}

pub(super) async fn verify_audit_chain(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "audit:read") {
        return resp;
    }
    if !caller.is_admin {
        if let Err(resp) = record_denied_audit(
            &state,
            &caller,
            None,
            "audit.verify",
            None,
            None,
            "admin_required",
        )
        .await
        {
            return resp;
        }
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }
    match crate::audit::verify_scope_audit_chain(&*state.vault_store, caller.scope_id).await {
        Ok(report) => Json(report).into_response(),
        Err(err) => map_store_error(err),
    }
}

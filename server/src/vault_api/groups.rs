//! Vault group handlers (Mark 2): tree groups with O(subgroups) rename/move.

use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use serde::Deserialize;
use vaelguard_core::api::{
    CreateGroupDto, GroupDto, ListGroupsResponseDto, ParentIdPatch, ReorderRequest, UpdateGroupDto,
};
use vaelguard_core::{
    AuditOutcome, GroupPrefix, Id, PathSegment, VaultCapability, VaultGroup, VaultStore,
    slot_for_optional,
};

use crate::vault_auth::CallerContext;
use crate::vault_state::VaultServerState;

use super::{
    authorize_vault, fail, fmt_ts, make_audit_input, map_store_error, now_micros, parse_json_bytes,
    require_scope, resolve_if_match_row_version,
};

pub(super) fn router() -> Router<VaultServerState> {
    Router::new()
        .route(
            "/vaults/{vault_id}/groups",
            get(list_groups).post(create_group),
        )
        .route("/vaults/{vault_id}/groups/reorder", post(reorder_groups))
        .route(
            "/vaults/{vault_id}/groups/{group_id}",
            patch(update_group).delete(delete_group),
        )
}

fn group_to_dto(group: &VaultGroup) -> Result<GroupDto, Response> {
    Ok(GroupDto {
        id: group.id,
        vault_id: group.vault_id,
        parent_id: group.parent_id,
        name: group.name.clone(),
        slug: group.slug.as_str().to_owned(),
        icon_id: group.icon_id.clone(),
        sort_order: group.sort_order,
        full_prefix: group.full_prefix.as_str().to_owned(),
        created_at: fmt_ts(group.created_at)?,
        updated_at: fmt_ts(group.updated_at)?,
        row_version: group.row_version,
    })
}

async fn load_vault(
    state: &VaultServerState,
    caller: &CallerContext,
    vault_id: Id,
) -> Result<vaelguard_core::Vault, Response> {
    match state.vault_store.get_vault(caller.scope_id, vault_id).await {
        Ok(v) if v.deleted_at.is_none() => Ok(v),
        Ok(_) => Err(fail(StatusCode::NOT_FOUND, "not_found")),
        Err(err) => Err(map_store_error(err)),
    }
}

fn prefix_for(parent: Option<&VaultGroup>, slug: &PathSegment) -> Result<GroupPrefix, Response> {
    let mut segments: Vec<PathSegment> =
        parent.map_or_default(|p| p.full_prefix.segments().to_vec());
    segments.push(slug.clone());
    GroupPrefix::from_segments(&segments).map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_slug"))
}

pub(super) async fn list_groups(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    if let Err(resp) = state.require_unlocked_kek().await {
        return resp;
    }
    let vault = match load_vault(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        None,
        None,
        VaultCapability::ReadMetadata,
        "group.list",
    )
    .await
    {
        return resp;
    }
    let groups = match state
        .vault_store
        .list_groups(caller.scope_id, vault_id)
        .await
    {
        Ok(g) => g,
        Err(err) => return map_store_error(err),
    };
    let mut out = Vec::with_capacity(groups.len());
    for group in &groups {
        match group_to_dto(group) {
            Ok(dto) => out.push(dto),
            Err(resp) => return resp,
        }
    }
    Json(ListGroupsResponseDto { groups: out }).into_response()
}

pub(super) async fn create_group(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:write") {
        return resp;
    }
    if let Err(resp) = state.require_unlocked_kek().await {
        return resp;
    }
    let req: CreateGroupDto = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let vault = match load_vault(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        req.parent_id,
        None,
        VaultCapability::Write,
        "group.create",
    )
    .await
    {
        return resp;
    }
    let parent = match req.parent_id {
        Some(parent_id) => match state
            .vault_store
            .get_group(caller.scope_id, vault_id, parent_id)
            .await
        {
            Ok(g) => Some(g),
            Err(err) => return map_store_error(err),
        },
        None => None,
    };
    let slug_raw = req.slug.as_deref().unwrap_or(req.name.as_str());
    let Ok(slug) = PathSegment::parse(slug_raw) else {
        return fail(StatusCode::BAD_REQUEST, "invalid_slug");
    };
    let full_prefix = match prefix_for(parent.as_ref(), &slug) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let group = VaultGroup {
        id: req.id.unwrap_or_else(Id::now_v7),
        vault_id,
        parent_id: req.parent_id,
        parent_slot: slot_for_optional(req.parent_id),
        name: req.name.clone(),
        slug,
        icon_id: req.icon_id.clone(),
        sort_order: req.sort_order,
        full_prefix,
        created_at: now,
        updated_at: now,
        row_version: 0,
    };
    if group.validate().is_err() {
        return fail(StatusCode::BAD_REQUEST, "invalid_input");
    }
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "group.create",
        Some("group"),
        Some(group.id),
        AuditOutcome::Ok,
        None,
        now,
    );
    if let Err(err) = state
        .vault_store
        .create_group(caller.scope_id, &group, Some(audit))
        .await
    {
        return map_store_error(err);
    }
    match group_to_dto(&group) {
        Ok(dto) => (StatusCode::CREATED, Json(dto)).into_response(),
        Err(resp) => resp,
    }
}

#[allow(clippy::too_many_lines)]
pub(super) async fn update_group(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    headers: HeaderMap,
    Path((vault_id, group_id)): Path<(Id, Id)>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:write") {
        return resp;
    }
    if let Err(resp) = state.require_unlocked_kek().await {
        return resp;
    }
    let req: UpdateGroupDto = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let vault = match load_vault(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let current = match state
        .vault_store
        .get_group(caller.scope_id, vault_id, group_id)
        .await
    {
        Ok(g) => g,
        Err(err) => return map_store_error(err),
    };
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        current.parent_id,
        None,
        VaultCapability::Write,
        "group.update",
    )
    .await
    {
        return resp;
    }
    let expected = match resolve_if_match_row_version(
        &headers,
        Some(req.expected_row_version),
        current.row_version,
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };

    let mut current_at = current.clone();
    let mut expected_at = expected;

    // Parent move via the store's O(subgroups) move (zero secret reseals).
    if let ParentIdPatch::Set(new_parent) = req.parent_id {
        let audit = make_audit_input(
            &caller,
            Some(vault_id),
            "group.move",
            Some("group"),
            Some(group_id),
            AuditOutcome::Ok,
            None,
            now,
        );
        if let Err(err) = state
            .vault_store
            .move_group(
                caller.scope_id,
                vault_id,
                group_id,
                new_parent,
                expected_at,
                now,
                Some(audit),
            )
            .await
        {
            return map_store_error(err);
        }
        current_at = match state
            .vault_store
            .get_group(caller.scope_id, vault_id, group_id)
            .await
        {
            Ok(g) => g,
            Err(err) => return map_store_error(err),
        };
        expected_at = current_at.row_version;
    }

    let has_field_changes = req.name.is_some()
        || req.slug.is_some()
        || req.icon_id.is_some()
        || req.sort_order.is_some();
    if !has_field_changes && matches!(req.parent_id, ParentIdPatch::Set(_)) {
        return match group_to_dto(&current_at) {
            Ok(dto) => Json(dto).into_response(),
            Err(resp) => resp,
        };
    }
    if !has_field_changes {
        return match group_to_dto(&current_at) {
            Ok(dto) => Json(dto).into_response(),
            Err(resp) => resp,
        };
    }

    let mut updated = current_at.clone();
    if let Some(name) = &req.name {
        updated.name = name.clone();
    }
    if let Some(slug_raw) = &req.slug {
        let Ok(slug) = PathSegment::parse(slug_raw) else {
            return fail(StatusCode::BAD_REQUEST, "invalid_slug");
        };
        let parent = match updated.parent_id {
            Some(parent_id) => match state
                .vault_store
                .get_group(caller.scope_id, vault_id, parent_id)
                .await
            {
                Ok(g) => Some(g),
                Err(err) => return map_store_error(err),
            },
            None => None,
        };
        updated.full_prefix = match prefix_for(parent.as_ref(), &slug) {
            Ok(p) => p,
            Err(resp) => return resp,
        };
        updated.slug = slug;
    }
    if req.icon_id.is_some() {
        updated.icon_id = req.icon_id.clone();
    }
    if let Some(sort_order) = req.sort_order {
        updated.sort_order = sort_order;
    }
    updated.updated_at = now;
    if updated.validate().is_err() {
        return fail(StatusCode::BAD_REQUEST, "invalid_input");
    }
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "group.update",
        Some("group"),
        Some(group_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    if let Err(err) = state
        .vault_store
        .update_group(caller.scope_id, &updated, expected_at, Some(audit))
        .await
    {
        return map_store_error(err);
    }
    match state
        .vault_store
        .get_group(caller.scope_id, vault_id, group_id)
        .await
    {
        Ok(g) => match group_to_dto(&g) {
            Ok(dto) => Json(dto).into_response(),
            Err(resp) => resp,
        },
        Err(err) => map_store_error(err),
    }
}

pub(super) async fn delete_group(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    headers: HeaderMap,
    Path((vault_id, group_id)): Path<(Id, Id)>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:delete") {
        return resp;
    }
    if let Err(resp) = state.require_unlocked_kek().await {
        return resp;
    }
    let vault = match load_vault(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let current = match state
        .vault_store
        .get_group(caller.scope_id, vault_id, group_id)
        .await
    {
        Ok(g) => g,
        Err(err) => return map_store_error(err),
    };
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        current.parent_id,
        None,
        VaultCapability::Write,
        "group.delete",
    )
    .await
    {
        return resp;
    }
    let body_expected = match super::common::parse_optional_row_version(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let expected = match resolve_if_match_row_version(&headers, body_expected, current.row_version)
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "group.delete",
        Some("group"),
        Some(group_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    match state
        .vault_store
        .delete_group(
            caller.scope_id,
            vault_id,
            group_id,
            expected,
            now,
            Some(audit),
        )
        .await
    {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => map_store_error(err),
    }
}

#[derive(Deserialize)]
pub(super) struct ReorderQuery {
    #[serde(default)]
    parent_id: Option<Id>,
}

pub(super) async fn reorder_groups(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
    Query(query): Query<ReorderQuery>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:write") {
        return resp;
    }
    if let Err(resp) = state.require_unlocked_kek().await {
        return resp;
    }
    let req: ReorderRequest = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let vault = match load_vault(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        query.parent_id,
        None,
        VaultCapability::Write,
        "group.reorder",
    )
    .await
    {
        return resp;
    }
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "group.reorder",
        Some("vault"),
        Some(vault_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    if let Err(err) = state
        .vault_store
        .reorder_groups(
            caller.scope_id,
            vault_id,
            query.parent_id,
            &req.ordered_ids,
            now,
            Some(audit),
        )
        .await
    {
        return map_store_error(err);
    }
    let groups = match state
        .vault_store
        .list_groups(caller.scope_id, vault_id)
        .await
    {
        Ok(g) => g,
        Err(err) => return map_store_error(err),
    };
    let mut out = Vec::with_capacity(groups.len());
    for group in &groups {
        match group_to_dto(group) {
            Ok(dto) => out.push(dto),
            Err(resp) => return resp,
        }
    }
    Json(ListGroupsResponseDto { groups: out }).into_response()
}

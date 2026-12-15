//! Data-driven secret template administration (Mark 2).
//!
//! Built-ins (`owner_scope_id = None`) are read-only; scope templates are published
//! and retired only by admins of the owning scope.
#![allow(clippy::manual_let_else)]

use axum::body::Bytes;
use axum::extract::{Extension, Path, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use vaelguard_core::api::{ListTemplatesResponseDto, TemplateDto};
use vaelguard_core::{
    AuditOutcome, BUILTIN_SECRET_TYPES, MemberRole, StoreError, TemplateState, VaultStore,
    validate_template_manifest,
};

use crate::vault_auth::CallerContext;
use crate::vault_query::iter_pairs;
use crate::vault_state::VaultServerState;

use super::common::{
    fail, make_audit_input, map_store_error, not_found, now_micros, parse_json_bytes,
    record_denied_audit, require_scope,
};

pub(super) fn router() -> Router<VaultServerState> {
    Router::new()
        .route(
            "/templates",
            get(list_templates_handler).post(create_template_handler),
        )
        .route(
            "/templates/{secret_type}/{revision}",
            get(get_template_handler),
        )
        .route(
            "/templates/{secret_type}/retire",
            post(retire_template_handler),
        )
}

fn is_admin_like(caller: &CallerContext) -> bool {
    caller.is_admin
        || matches!(
            caller.member_role,
            Some(MemberRole::Owner | MemberRole::Admin)
        )
}

async fn require_template_admin(
    state: &VaultServerState,
    caller: &CallerContext,
    action: &str,
) -> Result<(), Response> {
    require_scope(caller, "vault:admin")?;
    if is_admin_like(caller) {
        return Ok(());
    }
    let _ = record_denied_audit(
        state,
        caller,
        None,
        action,
        Some("template"),
        None,
        "admin_required",
    )
    .await;
    Err(fail(StatusCode::FORBIDDEN, "forbidden"))
}

fn parse_include_retired(raw: Option<&str>) -> Result<bool, Response> {
    let raw = raw.unwrap_or("");
    if raw.is_empty() {
        return Ok(false);
    }
    let mut include = false;
    for (key, value) in
        iter_pairs(raw).map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_query"))?
    {
        if key == "include_retired" {
            include = match value.as_str() {
                "true" | "1" => true,
                "false" | "0" | "" => false,
                _ => return Err(fail(StatusCode::BAD_REQUEST, "invalid_query")),
            };
        } else {
            return Err(fail(StatusCode::BAD_REQUEST, "invalid_query"));
        }
    }
    Ok(include)
}

pub(super) async fn list_templates_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    let include_retired = match parse_include_retired(raw_query.as_deref()) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let builtins = match state
        .vault_store
        .list_templates(None, include_retired)
        .await
    {
        Ok(t) => t,
        Err(StoreError::Unsupported) => vaelguard_core::builtin_templates()
            .into_iter()
            .filter(|t| include_retired || t.state == TemplateState::Published)
            .collect(),
        Err(err) => return map_store_error(err),
    };
    let scoped = match state
        .vault_store
        .list_templates(Some(caller.scope_id), include_retired)
        .await
    {
        Ok(t) => t,
        Err(StoreError::Unsupported) => Vec::new(),
        Err(err) => return map_store_error(err),
    };
    let mut all: Vec<TemplateDto> = builtins
        .iter()
        .chain(scoped.iter())
        .map(TemplateDto::from_manifest)
        .collect();
    all.sort_by(|a, b| {
        a.secret_type
            .cmp(&b.secret_type)
            .then_with(|| a.revision.cmp(&b.revision))
    });
    Json(ListTemplatesResponseDto { templates: all }).into_response()
}

pub(super) async fn get_template_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((secret_type, revision)): Path<(String, i64)>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    let manifest = match state.vault_store.get_template(&secret_type, revision).await {
        Ok(m) => m,
        Err(StoreError::NotFound) => {
            match vaelguard_core::builtin_templates()
                .into_iter()
                .find(|t| t.secret_type == secret_type && t.revision == revision)
            {
                Some(m) => m,
                None => return not_found(),
            }
        }
        Err(err) => return map_store_error(err),
    };
    if let Some(owner) = manifest.owner_scope_id
        && owner != caller.scope_id
    {
        return not_found();
    }
    Json(TemplateDto::from_manifest(&manifest)).into_response()
}

pub(super) async fn create_template_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_template_admin(&state, &caller, "template.publish").await {
        return resp;
    }
    let mut dto: TemplateDto = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if BUILTIN_SECRET_TYPES.contains(&dto.secret_type.as_str()) {
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }
    let hex_part = dto.secret_type.strip_prefix("custom_");
    let valid_custom = hex_part.is_some_and(|hex| {
        hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    });
    if !valid_custom {
        return fail(StatusCode::BAD_REQUEST, "invalid_input");
    }
    dto.owner_scope_id = Some(caller.scope_id);
    dto.state = TemplateState::Published;
    let manifest = match dto.to_manifest() {
        Ok(m) => m,
        Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_template"),
    };
    if validate_template_manifest(&manifest).is_err() {
        return fail(StatusCode::BAD_REQUEST, "invalid_template");
    }
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let audit = make_audit_input(
        &caller,
        None,
        "template.publish",
        Some("template"),
        None,
        AuditOutcome::Ok,
        None,
        now,
    );
    if let Err(err) = state
        .vault_store
        .publish_template(&manifest, Some(audit))
        .await
    {
        return map_store_error(err);
    }
    (
        StatusCode::CREATED,
        Json(TemplateDto::from_manifest(&manifest)),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub(super) struct RetireTemplateRequest {
    pub(super) revision: i64,
}

#[derive(Serialize)]
struct RetiredTemplateResponse {
    secret_type: String,
    revision: i64,
    state: String,
}

pub(super) async fn retire_template_handler(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(secret_type): Path<String>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_template_admin(&state, &caller, "template.retire").await {
        return resp;
    }
    let req: RetireTemplateRequest = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let manifest = match state
        .vault_store
        .get_template(&secret_type, req.revision)
        .await
    {
        Ok(m) => m,
        Err(StoreError::NotFound) => {
            match vaelguard_core::builtin_templates()
                .into_iter()
                .find(|t| t.secret_type == secret_type && t.revision == req.revision)
            {
                Some(m) => m,
                None => return not_found(),
            }
        }
        Err(err) => return map_store_error(err),
    };
    match manifest.owner_scope_id {
        None => return fail(StatusCode::FORBIDDEN, "forbidden"),
        Some(owner) if owner != caller.scope_id => return not_found(),
        Some(_) => {}
    }
    let now = match now_micros() {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let audit = make_audit_input(
        &caller,
        None,
        "template.retire",
        Some("template"),
        None,
        AuditOutcome::Ok,
        None,
        now,
    );
    if let Err(err) = state
        .vault_store
        .retire_template(&secret_type, req.revision, now, Some(audit))
        .await
    {
        return map_store_error(err);
    }
    Json(RetiredTemplateResponse {
        secret_type,
        revision: req.revision,
        state: "retired".to_owned(),
    })
    .into_response()
}

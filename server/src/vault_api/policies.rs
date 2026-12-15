//! Named-policy administration and backend-independent dry-run evaluation.
#![allow(clippy::result_large_err)]

use super::authz::{self, principal_context};
use super::common::{
    fail, fmt_ts, make_audit_input, map_store_error, now_micros, parse_json_bytes, require_scope,
};
use crate::{vault_auth::CallerContext, vault_state::VaultServerState};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{Extension, Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use vaelguard_access::{
    AccessCapability, AccessDecisionDto, AccessKind, AccessPolicyBindingRecord, AccessPolicyRecord,
    AccessRequest, Binding, CreatePolicyBindingRequestDto, CreatePolicyRequestDto, Effect,
    EmptyPolicy, EvaluatePolicyRequestDto, Policy, PolicyBindingDto, PolicyDocument, PolicyDto,
    PolicyStatus, UpdatePolicyRequestDto, evaluate,
};
use vaelguard_core::{AuditOutcome, Id, StoreError};

pub(super) fn router() -> Router<VaultServerState> {
    Router::new()
        .route("/policies", get(list).post(create))
        .route("/policies/evaluate", post(simulate))
        .route("/policies/{id}", get(show).put(update).delete(revoke))
        .route("/policies/{id}/bindings", get(bindings).post(bind))
        .route("/policies/{id}/bindings/{binding_id}", delete(unbind))
}

fn admin_request() -> AccessRequest {
    AccessRequest {
        targets: vec!["*".into()],
        kind: AccessKind::Secret,
        capability: AccessCapability::Admin,
        ..AccessRequest::default()
    }
}

fn map_policy_write_error(error: StoreError) -> Response {
    if error == StoreError::PolicyViolation {
        fail(StatusCode::CONFLICT, "admin_lockout")
    } else {
        map_store_error(error)
    }
}

async fn require_admin(state: &VaultServerState, caller: &CallerContext) -> Result<(), Response> {
    require_scope(caller, "vault:admin")?;
    if !caller.is_admin {
        return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
    }
    if authz::has_live_policies(state, caller.scope_id).await? {
        authz::require_access(state, caller, &admin_request(), EmptyPolicy::Deny).await?;
    }
    Ok(())
}

fn policy_dto(p: AccessPolicyRecord) -> Result<PolicyDto, Response> {
    Ok(PolicyDto {
        id: p.id,
        scope_id: p.scope_id,
        name: p.name,
        description: p.description,
        priority: p.priority,
        status: p.status,
        document: PolicyDocument::parse_canonical(p.document.as_bytes())
            .map_err(|_| map_store_error(StoreError::Corrupt))?,
        created_at: fmt_ts(p.created_at)?,
        updated_at: fmt_ts(p.updated_at)?,
        revoked_at: p.revoked_at.map(fmt_ts).transpose()?,
        row_version: p.row_version,
    })
}

fn binding_dto(b: AccessPolicyBindingRecord) -> Result<PolicyBindingDto, Response> {
    Ok(PolicyBindingDto {
        id: b.id,
        scope_id: b.scope_id,
        policy_id: b.policy_id,
        principal_kind: b.principal_kind,
        principal_id: b.principal_id,
        external_name: b.external_name,
        created_at: fmt_ts(b.created_at)?,
        revoked_at: b.revoked_at.map(fmt_ts).transpose()?,
        row_version: b.row_version,
    })
}

async fn audit(
    state: &VaultServerState,
    caller: &CallerContext,
    action: &str,
    id: Option<Id>,
) -> Result<(), Response> {
    state
        .vault_store
        .append_audit(make_audit_input(
            caller,
            None,
            action,
            Some("access_policy"),
            id,
            AuditOutcome::Ok,
            None,
            now_micros()?,
        ))
        .await
        .map_err(map_store_error)?;
    Ok(())
}

async fn list(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
) -> Result<Response, Response> {
    require_admin(&state, &caller).await?;
    let (policies, _) = state
        .ext
        .access()
        .list_scope_policies_and_bindings(caller.scope_id)
        .await
        .map_err(map_store_error)?;
    let policies = policies
        .into_iter()
        .map(policy_dto)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(serde_json::json!({"policies": policies})).into_response())
}

async fn show(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(id): Path<Id>,
) -> Result<Response, Response> {
    require_admin(&state, &caller).await?;
    Ok(Json(policy_dto(
        state
            .ext
            .access()
            .get_policy(caller.scope_id, id)
            .await
            .map_err(map_store_error)?,
    )?)
    .into_response())
}

async fn create(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    body: Bytes,
) -> Result<Response, Response> {
    require_admin(&state, &caller).await?;
    let req: CreatePolicyRequestDto = parse_json_bytes(&body)?;
    let now = now_micros()?;
    let document = req
        .document
        .canonical_json()
        .map_err(|_| map_store_error(StoreError::Invalid))?;
    let p = AccessPolicyRecord {
        id: Id::now_v7(),
        scope_id: caller.scope_id,
        name: req.name,
        description: req.description,
        document,
        priority: req.priority,
        status: "active".into(),
        created_by_kind: caller.principal_kind,
        created_by_id: Some(caller.user_id),
        created_at: now,
        updated_at: now,
        revoked_at: None,
        row_version: 0,
    };
    let principal = principal_context(&caller);
    let binding = req.bind_caller.then(|| AccessPolicyBindingRecord {
        id: Id::now_v7(),
        scope_id: caller.scope_id,
        policy_id: p.id,
        principal_kind: principal.kind,
        principal_id: Some(caller.user_id),
        external_name: None,
        created_at: now,
        revoked_at: None,
        row_version: 0,
    });
    // Test the complete proposed document: matching deny always beats an admin allow.
    let candidate = Policy {
        id: p.id,
        scope_id: p.scope_id,
        priority: p.priority,
        status: PolicyStatus::Active,
        document: p.document.clone(),
    };
    let caller_binding = Binding {
        scope_id: p.scope_id,
        policy_id: p.id,
        kind: principal.kind,
        principal_id: Some(principal.id),
        external_name: None,
        revoked: false,
    };
    let grants_admin = evaluate(
        &[candidate],
        &[caller_binding],
        &principal,
        &admin_request(),
        EmptyPolicy::Deny,
    )
    .effect
        == Effect::Allow;
    let live = authz::has_live_policies(&state, caller.scope_id).await?;
    if !live && (binding.is_none() || !grants_admin) {
        return Err(fail(
            StatusCode::FORBIDDEN,
            "first_policy_requires_admin_binding",
        ));
    }
    // If the last policy is concurrently revoked, only a safe new root may become first.
    state
        .ext
        .access()
        .create_policy(&p, binding.as_ref(), &principal)
        .await
        .map_err(map_policy_write_error)?;
    audit(&state, &caller, "policy.create", Some(p.id)).await?;
    if binding.is_some() {
        audit(&state, &caller, "policy.bind", Some(p.id)).await?;
    }
    Ok((StatusCode::CREATED, Json(policy_dto(p)?)).into_response())
}

async fn update(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(id): Path<Id>,
    body: Bytes,
) -> Result<Response, Response> {
    require_admin(&state, &caller).await?;
    let req: UpdatePolicyRequestDto = parse_json_bytes(&body)?;
    let mut p = state
        .ext
        .access()
        .get_policy(caller.scope_id, id)
        .await
        .map_err(map_store_error)?;
    p.name = req.name;
    p.description = req.description;
    p.priority = req.priority;
    p.document = req
        .document
        .canonical_json()
        .map_err(|_| map_store_error(StoreError::Invalid))?;
    p.updated_at = now_micros()?;
    state
        .ext
        .access()
        .update_policy(&p, req.row_version, &principal_context(&caller))
        .await
        .map_err(map_policy_write_error)?;
    audit(&state, &caller, "policy.update", Some(id)).await?;
    p.row_version = req.row_version + 1;
    Ok(Json(policy_dto(p)?).into_response())
}

async fn revoke(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(id): Path<Id>,
    body: Bytes,
) -> Result<Response, Response> {
    require_admin(&state, &caller).await?;
    let p = state
        .ext
        .access()
        .get_policy(caller.scope_id, id)
        .await
        .map_err(map_store_error)?;
    let expected = expected_version(&body, p.row_version)?;
    state
        .ext
        .access()
        .revoke_policy(
            caller.scope_id,
            id,
            expected,
            now_micros()?,
            &principal_context(&caller),
        )
        .await
        .map_err(map_policy_write_error)?;
    audit(&state, &caller, "policy.revoke", Some(id)).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

fn expected_version(body: &[u8], default: u64) -> Result<u64, Response> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Version {
        row_version: u64,
    }
    if body.is_empty() {
        Ok(default)
    } else {
        Ok(parse_json_bytes::<Version>(body)?.row_version)
    }
}

async fn bindings(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(id): Path<Id>,
) -> Result<Response, Response> {
    require_admin(&state, &caller).await?;
    state
        .ext
        .access()
        .get_policy(caller.scope_id, id)
        .await
        .map_err(map_store_error)?;
    let (_, bs) = state
        .ext
        .access()
        .list_scope_policies_and_bindings(caller.scope_id)
        .await
        .map_err(map_store_error)?;
    let bs = bs
        .into_iter()
        .filter(|b| b.policy_id == id)
        .map(binding_dto)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(serde_json::json!({"bindings": bs})).into_response())
}

async fn bind(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(id): Path<Id>,
    body: Bytes,
) -> Result<Response, Response> {
    require_admin(&state, &caller).await?;
    let req: CreatePolicyBindingRequestDto = parse_json_bytes(&body)?;
    let b = AccessPolicyBindingRecord {
        id: Id::now_v7(),
        scope_id: caller.scope_id,
        policy_id: id,
        principal_kind: req.principal_kind,
        principal_id: req.principal_id,
        external_name: req.external_name,
        created_at: now_micros()?,
        revoked_at: None,
        row_version: 0,
    };
    state
        .ext
        .access()
        .create_binding(&b, &principal_context(&caller))
        .await
        .map_err(map_policy_write_error)?;
    audit(&state, &caller, "policy.bind", Some(id)).await?;
    Ok((StatusCode::CREATED, Json(binding_dto(b)?)).into_response())
}

async fn unbind(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((id, binding_id)): Path<(Id, Id)>,
    body: Bytes,
) -> Result<Response, Response> {
    require_admin(&state, &caller).await?;
    state
        .ext
        .access()
        .get_policy(caller.scope_id, id)
        .await
        .map_err(map_store_error)?;
    let (_, bs) = state
        .ext
        .access()
        .list_scope_policies_and_bindings(caller.scope_id)
        .await
        .map_err(map_store_error)?;
    let b = bs
        .into_iter()
        .find(|b| b.policy_id == id && b.id == binding_id)
        .ok_or_else(|| map_store_error(StoreError::NotFound))?;
    state
        .ext
        .access()
        .revoke_binding(
            caller.scope_id,
            id,
            binding_id,
            expected_version(&body, b.row_version)?,
            now_micros()?,
            &principal_context(&caller),
        )
        .await
        .map_err(map_policy_write_error)?;
    audit(&state, &caller, "policy.unbind", Some(id)).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn simulate(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    body: Bytes,
) -> Result<Response, Response> {
    require_admin(&state, &caller).await?;
    let req: EvaluatePolicyRequestDto = parse_json_bytes(&body)?;
    let principal = req.principal.unwrap_or_else(|| principal_context(&caller));
    if principal.scope_id != caller.scope_id {
        return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
    }
    let native = if let Some(raw_id) = req.target.strip_prefix("vault:") {
        match raw_id.parse::<Id>() {
            Ok(id) => state.vault_store.get_vault(caller.scope_id, id).await.ok(),
            Err(_) => None,
        }
    } else if let Some(raw_slug) = req.target.strip_prefix("slug:") {
        match vaelguard_core::VaultSlug::parse(raw_slug) {
            Ok(slug) => state
                .vault_store
                .get_vault_by_slug(caller.scope_id, &slug)
                .await
                .ok(),
            Err(_) => None,
        }
    } else {
        None
    };
    let mut targets = vec![req.target];
    if let Some(vault) = native.filter(|v| v.deleted_at.is_none()) {
        for alias in [
            format!("vault:{}", vault.id),
            format!("slug:{}", vault.slug.as_str()),
        ] {
            if !targets.contains(&alias) {
                targets.push(alias);
            }
        }
    }
    let mut tags = Vec::with_capacity(req.tags.len());
    for raw in &req.tags {
        match vaelguard_core::VaultSecretTag::parse_pair(raw) {
            Ok(tag) => tags.push(tag),
            Err(_) => return Err(fail(StatusCode::BAD_REQUEST, "invalid_tag")),
        }
    }
    let request = AccessRequest {
        targets,
        entry_id: req.entry_id,
        path: req.path.clone(),
        kind: req.kind,
        capability: req.capability,
        scope_id: Some(caller.scope_id),
        secret_id: req.secret_id,
        secret_key: req
            .path
            .as_deref()
            .and_then(|p| vaelguard_core::SecretKey::parse(p).ok()),
        secret_type: req.secret_type,
        tags,
        field_key: req
            .field_key
            .as_deref()
            .and_then(|k| vaelguard_core::FieldKey::parse(k).ok()),
        field_id: req.field_id,
        ..AccessRequest::default()
    };
    let decision =
        authz::evaluate_for_principal(&state, &principal, &request, EmptyPolicy::Deny).await?;
    audit(
        &state,
        &caller,
        "policy.evaluate",
        decision.matched_policy_id,
    )
    .await?;
    Ok(Json(AccessDecisionDto::from(decision)).into_response())
}

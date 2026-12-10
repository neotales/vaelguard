//! Policy-gated remote metadata, reveal, mutation, and sealed KDBX upload.
#![allow(clippy::result_large_err)]
use super::{
    authz::{evaluate_access_for_caller, require_access},
    common::{fail, make_audit_input, map_store_error, now_micros, require_scope},
};
use crate::{
    remote_kdbx::DatabaseKdbxStorage, vault_auth::CallerContext, vault_state::VaultServerState,
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Extension, Path, Query, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use vaelguard_access::{
    AccessCapability, AccessKind, AccessRequest, Effect, EmptyPolicy, PolicyDocument,
};
use vaelguard_core::{AuditOutcome, api::WireSecretText};
use vaelguard_remote::{
    KdbxCredentialsInput, KdbxRemoteStore, MAX_OBJECT_BYTES, RemoteError, RemoteKind, RemoteStore,
    validate_path,
};
use zeroize::Zeroizing;

// Keep the shared router integration to a single merge line.
#[path = "search.rs"]
mod search;
pub(super) use search::router as search_router;

pub(super) fn router() -> Router<VaultServerState> {
    Router::new()
        .route("/backends/{name}/items",get(list))
        // Axum catch-alls must be terminal. POST strips the /reveal suffix
        // before validation and authorization; other methods use the whole path.
        .route("/backends/{name}/items/{*path}",get(meta).post(reveal).put(write).delete(remove))
        .merge(Router::new().route("/backends/{name}/kdbx",post(upload))
            .layer(DefaultBodyLimit::max(MAX_OBJECT_BYTES)))
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemQuery {
    kind: Option<RemoteKind>,
    prefix: Option<String>,
    limit: Option<usize>,
}

pub(super) fn request(
    name: &str,
    kind: RemoteKind,
    path: Option<&str>,
    capability: AccessCapability,
) -> AccessRequest {
    AccessRequest {
        targets: vec![format!("backend:{name}")],
        entry_id: path.map(str::to_owned),
        path: path.map(str::to_owned),
        kind: match kind {
            RemoteKind::Secret => AccessKind::Secret,
            RemoteKind::Cert => AccessKind::Cert,
            RemoteKind::Key => AccessKind::Key,
        },
        capability,
    }
}

pub(super) fn remote_error(e: RemoteError) -> Response {
    match e {
        RemoteError::NotFound => fail(StatusCode::NOT_FOUND, "not_found"),
        RemoteError::Invalid => fail(StatusCode::BAD_REQUEST, "invalid_input"),
        RemoteError::Unavailable => fail(StatusCode::BAD_GATEWAY, "backend_unavailable"),
        RemoteError::Conflict => fail(StatusCode::CONFLICT, "conflict"),
        RemoteError::Locked => fail(StatusCode::SERVICE_UNAVAILABLE, "vault_locked"),
    }
}

pub(super) async fn audit(
    state: &VaultServerState,
    caller: &CallerContext,
    action: &str,
) -> Result<(), Response> {
    state
        .vault_store
        .append_audit(make_audit_input(
            caller,
            None,
            action,
            Some("external_backend"),
            None,
            AuditOutcome::Ok,
            None,
            now_micros()?,
        ))
        .await
        .map_err(map_store_error)?;
    Ok(())
}

pub(super) async fn store(
    state: &VaultServerState,
    caller: &CallerContext,
    name: &str,
) -> Result<Arc<dyn RemoteStore>, Response> {
    let mount = state
        .ext
        .remotes
        .get(name)
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, "not_found"))?;
    if let Some(store) = &mount.store {
        return Ok(store.clone());
    }
    state.require_unlocked_kek().await?;
    Ok(Arc::new(KdbxRemoteStore::new(Arc::new(
        DatabaseKdbxStorage {
            state: state.clone(),
            tenant: caller.tenant_id,
            backend: name.into(),
        },
    ))))
}

async fn gate(
    state: &VaultServerState,
    caller: &CallerContext,
    name: &str,
    kind: RemoteKind,
    path: &str,
    cap: AccessCapability,
) -> Result<(), Response> {
    validate_path(path).map_err(remote_error)?;
    let scope = match cap {
        AccessCapability::Read => "vault:read",
        AccessCapability::Reveal => "vault:reveal",
        AccessCapability::Write => "vault:write",
        AccessCapability::Delete => "vault:delete",
        _ => "vault:admin",
    };
    require_scope(caller, scope)?;
    require_access(
        state,
        caller,
        &request(name, kind, Some(path), cap),
        EmptyPolicy::Deny,
    )
    .await?;
    let mount = state
        .ext
        .remotes
        .get(name)
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, "not_found"))?;
    if matches!(cap, AccessCapability::Write | AccessCapability::Delete)
        && !mount.settings.allow_writes
    {
        return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
    }
    Ok(())
}

// An entry-only grant must be able to list its permitted entries. Establish
// an actual allowed witness from the policy document BEFORE invoking list,
// then independently evaluate every returned item. No provider metadata is
// used to manufacture an authorization decision.
pub(super) async fn list_gate(
    state: &VaultServerState,
    caller: &CallerContext,
    name: &str,
    kind: RemoteKind,
    prefix: &str,
) -> Result<(), Response> {
    let base = request(
        name,
        kind,
        Some(if prefix.is_empty() { "probe" } else { prefix }),
        AccessCapability::Read,
    );
    if evaluate_access_for_caller(state, caller, &base, EmptyPolicy::Deny)
        .await?
        .effect
        == Effect::Allow
    {
        require_access(state, caller, &base, EmptyPolicy::Deny).await?;
        return Ok(());
    }
    let (policies, bindings) = state
        .ext
        .access()
        .list_tenant_policies_and_bindings(caller.tenant_id)
        .await
        .map_err(map_store_error)?;
    let evaluated_policies = policies
        .iter()
        .map(vaelguard_access::AccessPolicyRecord::evaluation_policy)
        .collect::<Vec<_>>();
    let evaluated_bindings = bindings
        .iter()
        .map(vaelguard_access::AccessPolicyBindingRecord::evaluation_binding)
        .collect::<Vec<_>>();
    let principal = super::authz::principal_context(caller);
    for p in &policies {
        let Ok(document) = PolicyDocument::parse_canonical(p.document.as_bytes()) else {
            continue;
        };
        for rule in document.rules {
            let mut paths = rule
                .path_patterns
                .iter()
                .map(|p| p.replace("**", "probe").replace('*', "probe"))
                .collect::<Vec<_>>();
            paths.extend(rule.entry_ids);
            for path in paths {
                if validate_path(&path).is_err() || !path.starts_with(prefix) {
                    continue;
                }
                let candidate = request(name, kind, Some(&path), AccessCapability::Read);
                if vaelguard_access::evaluate(
                    &evaluated_policies,
                    &evaluated_bindings,
                    &principal,
                    &candidate,
                    EmptyPolicy::Deny,
                )
                .effect
                    == Effect::Allow
                {
                    require_access(state, caller, &candidate, EmptyPolicy::Deny).await?;
                    return Ok(());
                }
            }
        }
    }
    require_access(state, caller, &base, EmptyPolicy::Deny).await?;
    Ok(())
}

/// Search admission uses exactly the same policy snapshot as per-item filtering.
pub(super) async fn list_gate_with_snapshot(
    state: &VaultServerState,
    caller: &CallerContext,
    snapshot: &super::authz::PolicySnapshot,
    name: &str,
    kind: RemoteKind,
    prefix: &str,
) -> Result<(), Response> {
    let base = request(
        name,
        kind,
        Some(if prefix.is_empty() { "probe" } else { prefix }),
        AccessCapability::Read,
    );
    let mut decision = snapshot.evaluate(&base, EmptyPolicy::Deny);
    if decision.effect != Effect::Allow {
        'policies: for policy in &snapshot.policies {
            let Ok(document) = PolicyDocument::parse_canonical(policy.document.as_bytes()) else {
                continue;
            };
            for rule in document.rules {
                let mut paths = rule
                    .path_patterns
                    .iter()
                    .map(|p| p.replace("**", "probe").replace('*', "probe"))
                    .collect::<Vec<_>>();
                paths.extend(rule.entry_ids);
                for path in paths {
                    if validate_path(&path).is_err() || !path.starts_with(prefix) {
                        continue;
                    }
                    let candidate = request(name, kind, Some(&path), AccessCapability::Read);
                    let candidate_decision = snapshot.evaluate(&candidate, EmptyPolicy::Deny);
                    if candidate_decision.effect == Effect::Allow {
                        decision = candidate_decision;
                        break 'policies;
                    }
                }
            }
        }
    }
    super::authz::require_decision(state, caller, decision).await?;
    Ok(())
}

async fn list(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(name): Path<String>,
    Query(q): Query<ItemQuery>,
) -> Response {
    let result = async {
        require_scope(&caller, "vault:read")?;
        let kind = q.kind.unwrap_or(RemoteKind::Secret);
        let prefix = q.prefix.unwrap_or_default();
        if !prefix.is_empty() {
            validate_path(&prefix).map_err(remote_error)?;
        }
        let limit = q.limit.unwrap_or(100);
        if !(1..=500).contains(&limit) {
            return Err(fail(StatusCode::BAD_REQUEST, "invalid_input"));
        }
        list_gate(&state, &caller, &name, kind, &prefix).await?;
        let driver = store(&state, &caller, &name).await?;
        let rows = driver
            .list_items(kind, &prefix, 500)
            .await
            .map_err(remote_error)?;
        let mut items = Vec::new();
        for item in rows {
            if item.kind != kind || validate_path(&item.path).is_err() {
                continue;
            }
            let mut req = request(&name, kind, Some(&item.path), AccessCapability::Read);
            req.entry_id = Some(item.id.clone());
            if evaluate_access_for_caller(&state, &caller, &req, EmptyPolicy::Deny)
                .await?
                .effect
                == Effect::Allow
            {
                items.push(item);
                if items.len() == limit {
                    break;
                }
            }
        }
        audit(&state, &caller, "backend.list").await?;
        Ok(Json(serde_json::json!({ "items": items })).into_response())
    }
    .await;
    result.unwrap_or_else(|r| r)
}

async fn meta(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((name, path)): Path<(String, String)>,
    Query(q): Query<ItemQuery>,
) -> Response {
    let result = async {
        let kind = q.kind.unwrap_or(RemoteKind::Secret);
        gate(&state, &caller, &name, kind, &path, AccessCapability::Read).await?;
        let item = store(&state, &caller, &name)
            .await?
            .get_meta(kind, &path)
            .await
            .map_err(remote_error)?;
        audit(&state, &caller, "backend.get").await?;
        Ok(Json(item).into_response())
    }
    .await;
    result.unwrap_or_else(|r| r)
}

#[derive(Serialize)]
struct RevealResponse {
    value: WireSecretText,
}

async fn reveal(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((name, path)): Path<(String, String)>,
    Query(q): Query<ItemQuery>,
) -> Response {
    let result = async {
        let path = path
            .strip_suffix("/reveal")
            .ok_or_else(|| fail(StatusCode::NOT_FOUND, "not_found"))?;
        let kind = q.kind.unwrap_or(RemoteKind::Secret);
        gate(&state, &caller, &name, kind, path, AccessCapability::Reveal).await?;
        let value = store(&state, &caller, &name)
            .await?
            .reveal(kind, path)
            .await
            .map_err(remote_error)?;
        audit(&state, &caller, "backend.reveal").await?;
        Ok((
            [(header::CACHE_CONTROL, "no-store")],
            Json(RevealResponse {
                value: WireSecretText::from_str_slice(&value),
            }),
        )
            .into_response())
    }
    .await;
    result.unwrap_or_else(|r| r)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WriteRequest {
    value: WireSecretText,
}

async fn write(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((name, path)): Path<(String, String)>,
    Query(q): Query<ItemQuery>,
    Json(body): Json<WriteRequest>,
) -> Response {
    let result = async {
        let kind = q.kind.unwrap_or(RemoteKind::Secret);
        gate(&state, &caller, &name, kind, &path, AccessCapability::Write).await?;
        store(&state, &caller, &name)
            .await?
            .write(
                kind,
                &path,
                Zeroizing::new(body.value.as_secret().as_str().to_owned()),
            )
            .await
            .map_err(remote_error)?;
        audit(&state, &caller, "backend.write").await?;
        Ok(StatusCode::NO_CONTENT.into_response())
    }
    .await;
    result.unwrap_or_else(|r| r)
}
async fn remove(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path((name, path)): Path<(String, String)>,
    Query(q): Query<ItemQuery>,
) -> Response {
    let result = async {
        let kind = q.kind.unwrap_or(RemoteKind::Secret);
        gate(
            &state,
            &caller,
            &name,
            kind,
            &path,
            AccessCapability::Delete,
        )
        .await?;
        store(&state, &caller, &name)
            .await?
            .delete(kind, &path)
            .await
            .map_err(remote_error)?;
        audit(&state, &caller, "backend.delete").await?;
        Ok(StatusCode::NO_CONTENT.into_response())
    }
    .await;
    result.unwrap_or_else(|r| r)
}

/// Upload envelope: `bytes` is base64 KDBX, password is always a secret wire type.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KdbxUpload {
    /// Base64 ciphertext, carried in a zeroizing wire wrapper as well.
    pub bytes: WireSecretText,
    /// Master password.
    pub password: WireSecretText,
    /// Optional base64 key file.
    pub keyfile: Option<WireSecretText>,
}

/// Validate a bounded JSON upload envelope without opening KDBX. Exposed for fuzzing.
#[must_use]
pub fn validate_upload_json(bytes: &[u8]) -> bool {
    if bytes.len() > MAX_OBJECT_BYTES {
        return false;
    }
    serde_json::from_slice::<KdbxUpload>(bytes).is_ok_and(|body| decode_upload(body).is_ok())
}

pub(crate) fn decode_upload(
    body: KdbxUpload,
) -> Result<(Zeroizing<Vec<u8>>, KdbxCredentialsInput), Response> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let bytes = Zeroizing::new(
        STANDARD
            .decode(body.bytes.as_secret().as_str())
            .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_input"))?,
    );
    if bytes.len() > MAX_OBJECT_BYTES {
        return Err(fail(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large"));
    }
    let keyfile = body
        .keyfile
        .map(|k| {
            STANDARD
                .decode(k.as_secret().as_str())
                .map(Zeroizing::new)
                .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_input"))
        })
        .transpose()?;
    let credentials = KdbxCredentialsInput::new(
        Some(Zeroizing::new(
            body.password.as_secret().as_str().as_bytes().to_vec(),
        )),
        keyfile,
    );
    Ok((bytes, credentials))
}

async fn upload(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(name): Path<String>,
    Json(body): Json<KdbxUpload>,
) -> Response {
    let result = async {
        require_scope(&caller, "vault:admin")?;
        require_access(
            &state,
            &caller,
            &request(&name, RemoteKind::Secret, None, AccessCapability::Admin),
            EmptyPolicy::Deny,
        )
        .await?;
        let mount = state
            .ext
            .remotes
            .get(&name)
            .ok_or_else(|| fail(StatusCode::NOT_FOUND, "not_found"))?;
        if mount.settings.kind != "kdbx_db" {
            return Err(fail(StatusCode::BAD_REQUEST, "invalid_input"));
        }
        if !mount.settings.allow_writes {
            return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
        }
        state.require_unlocked_kek().await?;
        let (bytes, credentials) = decode_upload(body)?;
        let (bytes, credentials) = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            tokio::task::spawn_blocking(move || {
                vaelguard_remote::import_bytes(
                    &bytes,
                    &credentials,
                    &vaelguard_remote::server_limits(),
                )
                .map_err(|_| RemoteError::Invalid)?;
                Ok::<_, RemoteError>((bytes, credentials))
            }),
        )
        .await
        .map_err(|_| remote_error(RemoteError::Unavailable))?
        .map_err(|_| remote_error(RemoteError::Unavailable))?
        .map_err(remote_error)?;
        DatabaseKdbxStorage {
            state: state.clone(),
            tenant: caller.tenant_id,
            backend: name,
        }
        .upload(bytes, credentials)
        .await
        .map_err(remote_error)?;
        audit(&state, &caller, "kdbx.upload").await?;
        Ok(StatusCode::CREATED.into_response())
    }
    .await;
    result.unwrap_or_else(|r| r)
}

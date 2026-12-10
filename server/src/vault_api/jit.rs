//! Unlocked, fail-closed policy-gated ephemeral access endpoints.
#![allow(clippy::result_large_err)]
use super::{
    authz::{evaluate_access_for_caller, require_access},
    common::{fail, make_audit_input, map_store_error, now_micros, require_scope},
};
use crate::{jit_service::IssueOptions, vault_auth::CallerContext, vault_state::VaultServerState};
use axum::{
    Json, Router,
    extract::{Extension, Path, Query, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use vaelguard_access::{AccessCapability as Cap, AccessKind, AccessRequest, Effect, EmptyPolicy};
use vaelguard_core::{ActorKind, AuditOutcome, Id, StoreError, api::WireSecretText};
use vaelguard_jit::{JitCredential, TargetConfig};
use vaelguard_store::ext::jit::{JitLease, JitRequest, JitTarget};
use zeroize::Zeroizing;

type ApiResult = Result<Response, Response>;
pub(super) fn router() -> Router<VaultServerState> {
    Router::new()
        .route("/jit/targets", post(create_target).get(list_targets))
        .route("/jit/targets/{id}", delete(revoke_target))
        .route("/jit/targets/{id}/requests", post(create_request))
        .route("/jit/targets/{id}/issue", post(issue))
        .route("/jit/requests", get(list_requests))
        .route("/jit/requests/{id}/approve", post(approve))
        .route("/jit/requests/{id}/deny", post(deny))
        .route("/jit/leases", get(list_leases))
        .route("/jit/leases/{id}", delete(revoke_lease))
}
fn request(target: Option<&JitTarget>, cap: Cap) -> AccessRequest {
    let mut targets = vec!["backend:jit".into()];
    if let Some(t) = target {
        targets.push(format!("backend:{}", t.name));
    }
    AccessRequest {
        targets,
        entry_id: target.map(|t| t.id.to_string()),
        path: None,
        kind: AccessKind::Jit,
        capability: cap,
    }
}
async fn gate(
    s: &VaultServerState,
    c: &CallerContext,
    t: Option<&JitTarget>,
    cap: Cap,
) -> Result<(), Response> {
    require_scope(
        c,
        match cap {
            Cap::Read => "vault:read",
            Cap::Admin => "vault:admin",
            Cap::JitRequest | Cap::JitApprove => "vault:write",
            Cap::JitRevoke => "vault:delete",
            _ => return Err(fail(StatusCode::FORBIDDEN, "forbidden")),
        },
    )?;
    require_access(s, c, &request(t, cap), EmptyPolicy::Deny).await?;
    Ok(())
}
async fn visible(s: &VaultServerState, c: &CallerContext, t: &JitTarget) -> Result<bool, Response> {
    Ok(
        evaluate_access_for_caller(s, c, &request(Some(t), Cap::Read), EmptyPolicy::Deny)
            .await?
            .effect
            == Effect::Allow,
    )
}
fn bad() -> Response {
    fail(StatusCode::BAD_REQUEST, "invalid_input")
}
fn reply<T: Serialize>(status: StatusCode, v: T) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")], Json(v)).into_response()
}
fn kind(c: &CallerContext) -> String {
    if c.principal_kind == ActorKind::ServiceAccount {
        "service_account"
    } else {
        "user"
    }
    .into()
}
async fn target(
    s: &VaultServerState,
    c: &CallerContext,
    id: Id,
    cap: Cap,
) -> Result<JitTarget, Response> {
    let t = s
        .ext
        .jit_store()
        .get(c.tenant_id, id)
        .await
        .map_err(map_store_error)?;
    gate(s, c, Some(&t), cap).await?;
    Ok(t)
}
fn active(t: &JitTarget) -> Result<(), Response> {
    if t.status != "active" || t.revoked_at.is_some() {
        return Err(fail(StatusCode::FORBIDDEN, "target_inactive"));
    }
    Ok(())
}
async fn audit(
    s: &VaultServerState,
    c: &CallerContext,
    action: &str,
    id: Id,
) -> Result<(), Response> {
    s.vault_store
        .append_audit(make_audit_input(
            c,
            None,
            action,
            Some("jit"),
            Some(id),
            AuditOutcome::Ok,
            None,
            now_micros()?,
        ))
        .await
        .map_err(map_store_error)?;
    Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateTarget {
    name: String,
    config: Value,
    credential_env: Option<String>,
    #[serde(default = "approval_default")]
    approval_required: bool,
}
fn approval_default() -> bool {
    true
}
impl CreateTarget {
    fn row(self, tenant: Id) -> Result<JitTarget, Response> {
        let bytes = serde_json::to_vec(&self.config).map_err(|_| bad())?;
        let config = TargetConfig::parse(&bytes).map_err(|_| bad())?;
        let max_ttl_secs = self.config["max_ttl_secs"].as_u64().ok_or_else(bad)?;
        let target_kind = serde_json::to_value(config.kind())
            .map_err(|_| bad())?
            .as_str()
            .ok_or_else(bad)?
            .to_owned();
        let now = now_micros()?;
        Ok(JitTarget {
            id: Id::now_v7(),
            tenant_id: tenant,
            name: self.name,
            target_kind,
            config_json: serde_json::to_string(&config).map_err(|_| bad())?,
            credential_env: self.credential_env,
            approval_required: self.approval_required,
            max_ttl_secs,
            status: "active".into(),
            created_at: now,
            updated_at: now,
            revoked_at: None,
            row_version: 0,
        })
    }
}
async fn create_target(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Json(body): Json<CreateTarget>,
) -> ApiResult {
    let row = body.row(c.tenant_id)?;
    gate(&s, &c, Some(&row), Cap::Admin).await?;
    s.ext
        .jit_store()
        .create_target(&row)
        .await
        .map_err(map_store_error)?;
    audit(&s, &c, "jit.target.create", row.id).await?;
    Ok(reply(StatusCode::CREATED, row))
}
async fn revoke_target(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Path(id): Path<Id>,
) -> ApiResult {
    let t = target(&s, &c, id, Cap::Admin).await?;
    s.ext
        .jit_store()
        .revoke_target(c.tenant_id, t.id, now_micros()?)
        .await
        .map_err(map_store_error)?;
    audit(&s, &c, "jit.target.revoke", id).await?;
    Ok(reply(
        StatusCode::OK,
        serde_json::json!({"status":"revoked"}),
    ))
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListQuery {
    after: Option<Id>,
    limit: Option<u64>,
}
impl ListQuery {
    fn limit(&self) -> Result<u64, Response> {
        let n = self.limit.unwrap_or(100);
        if !(1..=500).contains(&n) {
            return Err(bad());
        }
        Ok(n)
    }
}
async fn list_targets(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Query(q): Query<ListQuery>,
) -> ApiResult {
    gate(&s, &c, None, Cap::Read).await?;
    let rows = s
        .ext
        .jit_store()
        .list::<JitTarget>(c.tenant_id, q.after, q.limit()?)
        .await
        .map_err(map_store_error)?;
    let mut result = Vec::new();
    for t in rows {
        if visible(&s, &c, &t).await? {
            result.push(t);
        }
    }
    Ok(reply(StatusCode::OK, result))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRequest {
    reason: String,
    requested_ttl_secs: u64,
}
async fn create_request(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Path(id): Path<Id>,
    Json(body): Json<CreateRequest>,
) -> ApiResult {
    let t = target(&s, &c, id, Cap::JitRequest).await?;
    active(&t)?;
    let ttl = t
        .config()
        .map_err(map_store_error)?
        .clamp_ttl(body.requested_ttl_secs)
        .map_err(|_| bad())?;
    let now = now_micros()?;
    let row = JitRequest {
        id: Id::now_v7(),
        tenant_id: c.tenant_id,
        target_id: id,
        requester_kind: kind(&c),
        requester_id: c.user_id,
        reason: body.reason,
        requested_ttl_secs: ttl,
        status: "pending".into(),
        approver_id: None,
        decided_at: None,
        created_at: now,
        updated_at: now,
        row_version: 0,
    };
    s.ext
        .jit_store()
        .create_request(&row)
        .await
        .map_err(map_store_error)?;
    audit(&s, &c, "jit.request", row.id).await?;
    Ok(reply(StatusCode::CREATED, row))
}
async fn list_requests(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Query(q): Query<ListQuery>,
) -> ApiResult {
    gate(&s, &c, None, Cap::Read).await?;
    let store = s.ext.jit_store();
    let rows = store
        .list::<JitRequest>(c.tenant_id, q.after, q.limit()?)
        .await
        .map_err(map_store_error)?;
    let mut result = Vec::new();
    for r in rows {
        let t = store
            .get(c.tenant_id, r.target_id)
            .await
            .map_err(map_store_error)?;
        if visible(&s, &c, &t).await? {
            result.push(r);
        }
    }
    Ok(reply(StatusCode::OK, result))
}
async fn decide(s: VaultServerState, c: CallerContext, id: Id, approve: bool) -> ApiResult {
    let store = s.ext.jit_store();
    let r: JitRequest = store.get(c.tenant_id, id).await.map_err(map_store_error)?;
    target(&s, &c, r.target_id, Cap::JitApprove).await?;
    store
        .decide(c.tenant_id, id, c.user_id, approve, now_micros()?)
        .await
        .map_err(map_store_error)?;
    audit(&s, &c, if approve { "jit.approve" } else { "jit.deny" }, id).await?;
    Ok(reply(
        StatusCode::OK,
        store
            .get::<JitRequest>(c.tenant_id, id)
            .await
            .map_err(map_store_error)?,
    ))
}
async fn approve(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Path(id): Path<Id>,
) -> ApiResult {
    decide(s, c, id, true).await
}
async fn deny(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Path(id): Path<Id>,
) -> ApiResult {
    decide(s, c, id, false).await
}

#[derive(Serialize)]
struct Issued {
    lease: JitLease,
    secret: Option<WireSecretText>,
    access_key_id: Option<WireSecretText>,
    secret_access_key: Option<WireSecretText>,
    session_token: Option<WireSecretText>,
    certificate: Option<WireSecretText>,
}
fn issued(lease: JitLease, credential: &JitCredential) -> Issued {
    fn wire(v: Option<&vaelguard_jit::SecretText>) -> Option<WireSecretText> {
        v.map(|s| WireSecretText::from_str_slice(s.expose()))
    }
    let certificate = credential.certificate.as_ref().map(|blob| {
        let mut encoded = Zeroizing::new(String::new());
        STANDARD.encode_string(blob, &mut encoded);
        WireSecretText::from_str_slice(&encoded)
    });
    Issued {
        lease,
        secret: wire(credential.secret.as_ref()),
        access_key_id: wire(credential.access_key_id.as_ref()),
        secret_access_key: wire(credential.secret_access_key.as_ref()),
        session_token: wire(credential.session_token.as_ref()),
        certificate,
    }
}
async fn issue(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Path(id): Path<Id>,
    Json(body): Json<IssueOptions>,
) -> ApiResult {
    let t = target(&s, &c, id, Cap::JitRequest).await?;
    active(&t)?;
    let (lease, credential) = s
        .ext
        .jit
        .issue(s.clone(), t, kind(&c), c.user_id, body)
        .await
        .map_err(map_store_error)?;
    Ok(reply(StatusCode::CREATED, issued(lease, &credential)))
}
async fn list_leases(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Query(q): Query<ListQuery>,
) -> ApiResult {
    gate(&s, &c, None, Cap::Read).await?;
    let store = s.ext.jit_store();
    let rows = store
        .list::<JitLease>(c.tenant_id, q.after, q.limit()?)
        .await
        .map_err(map_store_error)?;
    let mut result = Vec::new();
    for row in rows {
        let t = store
            .get(c.tenant_id, row.target_id)
            .await
            .map_err(map_store_error)?;
        if visible(&s, &c, &t).await? {
            result.push(row);
        }
    }
    Ok(reply(StatusCode::OK, result))
}
async fn revoke_lease(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Path(id): Path<Id>,
) -> ApiResult {
    let row: JitLease = s
        .ext
        .jit_store()
        .get(c.tenant_id, id)
        .await
        .map_err(map_store_error)?;
    target(&s, &c, row.target_id, Cap::JitRevoke).await?;
    s.ext
        .jit
        .revoke(s.clone(), row)
        .await
        .map_err(map_store_error)?;
    Ok(reply(
        StatusCode::OK,
        serde_json::json!({"status":"revoked"}),
    ))
}
/// Fuzz entry point for the same request DTOs used by the HTTP boundary.
#[must_use]
pub fn validate_jit_http_json(bytes: &[u8]) -> bool {
    if bytes.len() > super::MAX_API_BODY_BYTES {
        return false;
    }
    serde_json::from_slice::<CreateTarget>(bytes).is_ok_and(|v| v.row(Id::now_v7()).is_ok())
        || serde_json::from_slice::<CreateRequest>(bytes).is_ok()
        || serde_json::from_slice::<IssueOptions>(bytes).is_ok()
}

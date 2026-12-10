//! Reusable named-policy authorization for native and future backend resources.
#![allow(clippy::result_large_err)]

use super::common::{fail, map_store_error, record_denied_audit};
use crate::{vault_auth::CallerContext, vault_state::VaultServerState};
use axum::{http::StatusCode, response::Response};
use vaelguard_access::{
    AccessCapability, AccessDecision, AccessKind, AccessRequest, Binding, Effect, EmptyPolicy,
    Policy, PolicyStatus, PrincipalContext, PrincipalKind, evaluate,
};
use vaelguard_core::{ActorKind, Id, Vault, VaultCapability, VaultSecretKind};

pub(super) struct PolicySnapshot {
    pub policies: Vec<Policy>,
    pub bindings: Vec<Binding>,
    pub principal: PrincipalContext,
}

impl PolicySnapshot {
    pub fn evaluate(&self, request: &AccessRequest, empty: EmptyPolicy) -> AccessDecision {
        evaluate(
            &self.policies,
            &self.bindings,
            &self.principal,
            request,
            empty,
        )
    }
}

pub(super) async fn load_snapshot(
    state: &VaultServerState,
    caller: &CallerContext,
) -> Result<PolicySnapshot, Response> {
    let (policies, bindings) = state
        .ext
        .access()
        .list_tenant_policies_and_bindings(caller.tenant_id)
        .await
        .map_err(map_store_error)?;
    Ok(PolicySnapshot {
        policies: policies
            .iter()
            .map(vaelguard_access::AccessPolicyRecord::evaluation_policy)
            .collect(),
        bindings: bindings
            .iter()
            .map(vaelguard_access::AccessPolicyBindingRecord::evaluation_binding)
            .collect(),
        principal: principal_context(caller),
    })
}

/// Apply legacy explicit denies to a decision from the caller's fixed snapshot.
#[allow(clippy::too_many_arguments)]
pub(super) async fn snapshot_entry_allowed(
    state: &VaultServerState,
    caller: &CallerContext,
    snapshot: &PolicySnapshot,
    vault: &Vault,
    entry: Option<(Id, &str, VaultSecretKind)>,
    folder_id: Option<Id>,
) -> Result<(bool, bool), Response> {
    let decision = snapshot.evaluate(
        &native_request(vault, entry, AccessCapability::Read),
        EmptyPolicy::DeferToLegacyGrant,
    );
    let (allowed, denied) = state
        .vault_store
        .evaluate_effective_grants(&vaelguard_core::EvalGrantRequest {
            tenant_id: caller.tenant_id,
            vault_id: vault.id,
            folder_id,
            secret_id: entry.map(|e| e.0),
            principal_kind: caller.principal_kind,
            principal_id: caller.user_id,
            group_ids: caller.group_ids.clone(),
            now: super::common::now_micros()?,
        })
        .await
        .map_err(map_store_error)?;
    let explicit_deny = denied.contains(&VaultCapability::ReadMeta);
    Ok((
        !explicit_deny
            && if decision.defer_legacy {
                caller.is_admin
                    || super::common::is_vault_owner(vault, caller)
                    || allowed.contains(&VaultCapability::ReadMeta)
            } else {
                decision.effect == Effect::Allow
            },
        explicit_deny,
    ))
}

/// Translate only authenticated identity attributes into the policy context.
#[must_use]
pub fn principal_context(caller: &CallerContext) -> PrincipalContext {
    PrincipalContext {
        tenant_id: caller.tenant_id,
        id: caller.user_id,
        kind: if caller.principal_kind == ActorKind::ServiceAccount {
            PrincipalKind::ServiceAccount
        } else {
            PrincipalKind::User
        },
        group_ids: caller.group_ids.clone(),
        external_group_names: caller.groups.clone(),
        token_id: caller.token_id,
    }
}

/// Evaluate for an already-authenticated principal without decrypting any resource.
///
/// # Errors
/// Fails closed when persistence cannot be read.
pub async fn evaluate_access_for_caller(
    state: &VaultServerState,
    caller: &CallerContext,
    request: &AccessRequest,
    empty: EmptyPolicy,
) -> Result<AccessDecision, Response> {
    evaluate_for_principal(state, &principal_context(caller), request, empty).await
}

pub(super) async fn evaluate_for_principal(
    state: &VaultServerState,
    principal: &PrincipalContext,
    request: &AccessRequest,
    empty: EmptyPolicy,
) -> Result<AccessDecision, Response> {
    let (records, binding_records) = state
        .ext
        .access()
        .list_tenant_policies_and_bindings(principal.tenant_id)
        .await
        .map_err(map_store_error)?;
    let policies = records
        .into_iter()
        .map(|p| Policy {
            id: p.id,
            tenant_id: p.tenant_id,
            priority: p.priority,
            document: p.document,
            status: if p.revoked_at.is_some() {
                PolicyStatus::Revoked
            } else {
                match p.status.as_str() {
                    "active" => PolicyStatus::Active,
                    "disabled" => PolicyStatus::Disabled,
                    _ => PolicyStatus::Revoked,
                }
            },
        })
        .collect::<Vec<_>>();
    let bindings = binding_records
        .into_iter()
        .map(|b| Binding {
            tenant_id: b.tenant_id,
            policy_id: b.policy_id,
            kind: b.principal_kind,
            principal_id: b.principal_id,
            external_name: b.external_name,
            revoked: b.revoked_at.is_some(),
        })
        .collect::<Vec<_>>();
    Ok(evaluate(&policies, &bindings, principal, request, empty))
}

/// Require a named-policy decision. A deferred native decision still requires legacy ACLs.
///
/// # Errors
/// Returns an audited generic 403 on deny, never matched-rule internals.
pub async fn require_access(
    state: &VaultServerState,
    caller: &CallerContext,
    request: &AccessRequest,
    empty: EmptyPolicy,
) -> Result<AccessDecision, Response> {
    let decision = evaluate_access_for_caller(state, caller, request, empty).await?;
    require_decision(state, caller, decision).await
}

pub(super) async fn require_decision(
    state: &VaultServerState,
    caller: &CallerContext,
    decision: AccessDecision,
) -> Result<AccessDecision, Response> {
    if decision.effect == Effect::Allow || decision.defer_legacy {
        return Ok(decision);
    }
    record_denied_audit(
        state,
        caller,
        None,
        "access.denied",
        Some("access_policy"),
        None,
        decision.reason,
    )
    .await?;
    Err(fail(StatusCode::FORBIDDEN, "forbidden"))
}

pub(super) async fn has_live_policies(
    state: &VaultServerState,
    tenant: Id,
) -> Result<bool, Response> {
    let (policies, _) = state
        .ext
        .access()
        .list_tenant_policies_and_bindings(tenant)
        .await
        .map_err(map_store_error)?;
    Ok(policies
        .iter()
        .any(|p| p.revoked_at.is_none() && p.status != "revoked"))
}

pub(super) fn native_capability(capability: VaultCapability) -> Option<AccessCapability> {
    match capability {
        VaultCapability::ReadMeta => Some(AccessCapability::Read),
        VaultCapability::ReadSecret => Some(AccessCapability::Reveal),
        VaultCapability::Write => Some(AccessCapability::Write),
        VaultCapability::Delete | VaultCapability::Purge => Some(AccessCapability::Delete),
        VaultCapability::SshSign => Some(AccessCapability::Sign),
        _ => None,
    }
}

pub(super) fn native_request(
    vault: &Vault,
    entry: Option<(Id, &str, VaultSecretKind)>,
    capability: AccessCapability,
) -> AccessRequest {
    let mut targets = vec![
        format!("vault:{}", vault.id),
        format!("slug:{}", vault.slug.as_str()),
    ];
    if let Some((_, path, kind)) = entry {
        let segment = match kind {
            VaultSecretKind::Secret => "secrets",
            VaultSecretKind::Certificate => "certificates",
            VaultSecretKind::Key => "keys",
            VaultSecretKind::Login => "logins",
            VaultSecretKind::Note => "notes",
            VaultSecretKind::Passkey => "passkeys",
        };
        targets.push(format!("vg://{}/{segment}/{path}", vault.slug.as_str()));
    }
    AccessRequest {
        targets,
        entry_id: entry.map(|(id, _, _)| id.to_string()),
        path: entry.map(|(_, path, _)| path.to_owned()),
        kind: entry.map_or(AccessKind::Secret, |(_, _, kind)| match kind {
            VaultSecretKind::Secret => AccessKind::Secret,
            VaultSecretKind::Certificate => AccessKind::Cert,
            VaultSecretKind::Key => AccessKind::Key,
            VaultSecretKind::Login => AccessKind::Login,
            VaultSecretKind::Note => AccessKind::Note,
            VaultSecretKind::Passkey => AccessKind::Passkey,
        }),
        capability,
    }
}

/// Check the actual entry snapshot (or proposed destination), never reloaded attributes.
pub(super) async fn entry_allowed(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    entry: (Id, &str, VaultSecretKind),
    folder_id: Option<Id>,
    cap: VaultCapability,
) -> Result<(bool, &'static str), Response> {
    entry_allowed_inner(state, caller, vault, entry, folder_id, cap, Some(entry.0)).await
}

#[allow(clippy::too_many_arguments)]
async fn entry_allowed_inner(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    entry: (Id, &str, VaultSecretKind),
    folder_id: Option<Id>,
    cap: VaultCapability,
    legacy_secret_id: Option<Id>,
) -> Result<(bool, &'static str), Response> {
    let capability =
        native_capability(cap).ok_or_else(|| fail(StatusCode::FORBIDDEN, "forbidden"))?;
    let decision = evaluate_access_for_caller(
        state,
        caller,
        &native_request(vault, Some(entry), capability),
        EmptyPolicy::DeferToLegacyGrant,
    )
    .await?;
    let (allowed, denied) = state
        .vault_store
        .evaluate_effective_grants(&vaelguard_core::EvalGrantRequest {
            tenant_id: caller.tenant_id,
            vault_id: vault.id,
            folder_id,
            secret_id: legacy_secret_id,
            principal_kind: caller.principal_kind,
            principal_id: caller.user_id,
            group_ids: caller.group_ids.clone(),
            now: super::common::now_micros()?,
        })
        .await
        .map_err(map_store_error)?;
    if denied.contains(&cap) {
        return Ok((false, "explicit_deny"));
    }
    if !decision.defer_legacy {
        return Ok((decision.effect == Effect::Allow, decision.reason));
    }
    Ok((
        caller.is_admin || super::common::is_vault_owner(vault, caller) || allowed.contains(&cap),
        "missing_capability",
    ))
}

pub(super) async fn require_entry_destination(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    entry: (Id, &str, VaultSecretKind),
    folder_id: Option<Id>,
    action: &str,
) -> Result<(), Response> {
    let (allowed, reason) = entry_allowed_inner(
        state,
        caller,
        vault,
        entry,
        folder_id,
        VaultCapability::Write,
        None,
    )
    .await?;
    if allowed {
        return Ok(());
    }
    record_denied_audit(
        state,
        caller,
        Some(vault.id),
        action,
        Some("item"),
        Some(entry.0),
        reason,
    )
    .await?;
    Err(fail(StatusCode::FORBIDDEN, "forbidden"))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn require_entry(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    entry: (Id, &str, VaultSecretKind),
    folder_id: Option<Id>,
    cap: VaultCapability,
    action: &str,
) -> Result<(), Response> {
    let (allowed, reason) = entry_allowed(state, caller, vault, entry, folder_id, cap).await?;
    if allowed {
        return Ok(());
    }
    record_denied_audit(
        state,
        caller,
        Some(vault.id),
        action,
        Some("item"),
        Some(entry.0),
        reason,
    )
    .await?;
    Err(fail(StatusCode::FORBIDDEN, "forbidden"))
}

pub(super) async fn native_decision(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    secret_id: Option<Id>,
    cap: VaultCapability,
) -> Result<Option<AccessDecision>, Response> {
    let Some(capability) = native_capability(cap) else {
        return Ok(None);
    };
    let secret = if let Some(id) = secret_id {
        Some(
            state
                .vault_store
                .get_secret(caller.tenant_id, vault.id, id)
                .await
                .map_err(map_store_error)?,
        )
    } else {
        None
    };
    let request = native_request(
        vault,
        secret
            .as_ref()
            .map(|s| (s.id, s.path.as_str(), s.secret_kind)),
        capability,
    );
    Ok(Some(
        evaluate_access_for_caller(state, caller, &request, EmptyPolicy::DeferToLegacyGrant)
            .await?,
    ))
}

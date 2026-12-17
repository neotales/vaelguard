//! Reusable named-policy authorization for native and backend resources (Mark 2).
#![allow(dead_code)]

use super::common::{
    eval_grant_request, fail, is_vault_owner, map_store_error, record_denied_audit,
};
use crate::{vault_auth::CallerContext, vault_state::VaultServerState};
use axum::{http::StatusCode, response::Response};
use vaelguard_access::{
    AccessCapability, AccessDecision, AccessKind, AccessRequest, Binding, Effect, EmptyPolicy,
    Policy, Principal, PrincipalKind, evaluate, evaluate_with_template,
};
use vaelguard_core::{
    ActorKind, FieldKey, Id, SecretKey, SecretTemplateManifest, Vault, VaultCapability,
    VaultSecret, VaultSecretTag, VaultStore, VgAuthority, VgSelector, VgUri,
};

pub(super) struct PolicySnapshot {
    pub policies: Vec<Policy>,
    pub bindings: Vec<Binding>,
    pub principal: Principal,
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
        .list_scope_policies_and_bindings(caller.scope_id)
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

/// Translate only authenticated identity attributes into the (scope-bound) policy context.
#[must_use]
pub fn principal_context(caller: &CallerContext) -> Principal {
    Principal {
        scope_id: caller.scope_id,
        kind: if caller.principal_kind == ActorKind::ServiceAccount {
            PrincipalKind::ServiceAccount
        } else {
            PrincipalKind::User
        },
        id: caller.user_id,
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
    principal: &Principal,
    request: &AccessRequest,
    empty: EmptyPolicy,
) -> Result<AccessDecision, Response> {
    let (records, binding_records) = state
        .ext
        .access()
        .list_scope_policies_and_bindings(principal.scope_id)
        .await
        .map_err(map_store_error)?;
    let policies: Vec<Policy> = records
        .iter()
        .map(vaelguard_access::AccessPolicyRecord::evaluation_policy)
        .collect();
    let bindings: Vec<Binding> = binding_records
        .iter()
        .map(vaelguard_access::AccessPolicyBindingRecord::evaluation_binding)
        .collect();
    Ok(evaluate(&policies, &bindings, principal, request, empty))
}

/// Evaluate after canonicalizing `selector` against the secret's pinned template.
///
/// # Errors
/// Fails closed when persistence cannot be read.
#[allow(clippy::too_many_arguments)]
pub async fn evaluate_secret_with_template(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    secret: &VaultSecret,
    mut request: AccessRequest,
    template: &SecretTemplateManifest,
    selector: Option<&VgSelector>,
    custom_field_keys: &[FieldKey],
    field_id: Option<Id>,
    empty: EmptyPolicy,
) -> Result<AccessDecision, Response> {
    let snapshot = load_snapshot(state, caller).await?;
    request.scope_id = Some(caller.scope_id);
    request.vault_id = Some(vault.id);
    request.secret_id = Some(secret.id);
    request.secret_type = Some(secret.secret_type.clone());
    if request.secret_key.is_none() {
        request.secret_key = secret_key_for(state, secret).await;
    }
    Ok(evaluate_with_template(
        &snapshot.policies,
        &snapshot.bindings,
        &snapshot.principal,
        request,
        template,
        selector,
        custom_field_keys,
        field_id,
        empty,
    ))
}

/// Require a named-policy decision. A deferred decision still requires legacy ACLs.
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
    scope_id: Id,
) -> Result<bool, Response> {
    let (policies, _) = state
        .ext
        .access()
        .list_scope_policies_and_bindings(scope_id)
        .await
        .map_err(map_store_error)?;
    Ok(policies
        .iter()
        .any(|p| p.revoked_at.is_none() && p.status != "revoked"))
}

/// 1:1 `VaultCapability` -> Mark 2 `AccessCapability` mapping.
#[must_use]
pub const fn native_capability(capability: VaultCapability) -> AccessCapability {
    match capability {
        VaultCapability::ReadMetadata => AccessCapability::ReadMetadata,
        VaultCapability::RevealField => AccessCapability::RevealField,
        VaultCapability::DownloadAttachment => AccessCapability::DownloadAttachment,
        VaultCapability::Write => AccessCapability::Write,
        VaultCapability::ReadHistory => AccessCapability::ReadHistory,
        VaultCapability::SshSign => AccessCapability::SshSign,
        VaultCapability::ManageAccessTags => AccessCapability::ManageAccessTags,
        VaultCapability::Share => AccessCapability::Share,
        VaultCapability::ManageVault
        | VaultCapability::ManageMembers
        | VaultCapability::ManagePolicies
        | VaultCapability::ManageTemplates
        | VaultCapability::ManageCerts
        | VaultCapability::ManageKeys
        | VaultCapability::ManagePki
        | VaultCapability::ManageJit
        | VaultCapability::Admin => AccessCapability::Admin,
    }
}

pub(super) async fn secret_key_for(
    state: &VaultServerState,
    secret: &VaultSecret,
) -> Option<SecretKey> {
    let prefix = match secret.group_id {
        Some(group_id) => state
            .vault_store
            .get_group(state.scope_id, secret.vault_id, group_id)
            .await
            .ok()
            .map(|g| g.full_prefix),
        None => None,
    };
    secret.key(prefix.as_ref()).ok()
}

pub(super) fn native_request(
    vault: &Vault,
    secret: Option<&VaultSecret>,
    secret_key: Option<SecretKey>,
    capability: AccessCapability,
) -> AccessRequest {
    let mut targets = vec![
        format!("vault:{}", vault.id),
        format!("slug:{}", vault.slug.as_str()),
    ];
    if let Some(key) = &secret_key {
        // Canonical percent-encoding: raw spaces fail `VgUri::parse` and fail closed.
        let uri = VgUri::new(VgAuthority::Vault(vault.slug.clone()), key.clone(), None);
        targets.push(uri.to_string());
    }
    AccessRequest {
        targets,
        entry_id: secret.map(|s| s.id.to_string()),
        path: secret_key.as_ref().map(|k| k.as_str().to_owned()),
        kind: AccessKind::Secret,
        capability,
        scope_id: Some(vault.scope_id),
        vault_id: Some(vault.id),
        secret_id: secret.map(|s| s.id),
        secret_key,
        secret_type: secret.map(|s| s.secret_type.clone()),
        tags: Vec::new(),
        selector: None,
        field_key: None,
        field_id: None,
    }
}

#[allow(clippy::too_many_arguments)]
async fn entry_allowed_inner(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    entry: (Id, &str, AccessKind),
    group_id: Option<Id>,
    cap: VaultCapability,
    legacy_secret_id: Option<Id>,
) -> Result<(bool, &'static str), Response> {
    let capability = native_capability(cap);
    let secret = state
        .vault_store
        .get_secret(caller.scope_id, vault.id, entry.0)
        .await
        .ok();
    let secret_key = match &secret {
        Some(s) => secret_key_for(state, s).await,
        None => SecretKey::parse(entry.1).ok(),
    };
    let mut request = native_request(vault, secret.as_ref(), secret_key, capability);
    request.kind = entry.2;
    let decision =
        evaluate_access_for_caller(state, caller, &request, EmptyPolicy::DeferToLegacyGrant)
            .await?;
    let now = super::common::now_micros()?;
    let (allowed, denied) = state
        .vault_store
        .evaluate_effective_grants(&eval_grant_request(
            caller,
            vault.id,
            group_id,
            legacy_secret_id,
            now,
        ))
        .await
        .map_err(map_store_error)?;
    if denied.contains(&cap) {
        return Ok((false, "explicit_deny"));
    }
    if !decision.defer_legacy {
        return Ok((decision.effect == Effect::Allow, decision.reason));
    }
    Ok((
        is_vault_owner(vault, caller) || allowed.contains(&cap),
        "missing_capability",
    ))
}

/// Check the actual entry snapshot (or proposed destination), never reloaded attributes.
pub(super) async fn entry_allowed(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    entry: (Id, &str, AccessKind),
    group_id: Option<Id>,
    cap: VaultCapability,
) -> Result<(bool, &'static str), Response> {
    entry_allowed_inner(state, caller, vault, entry, group_id, cap, Some(entry.0)).await
}

pub(super) async fn require_entry_destination(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    entry: (Id, &str, AccessKind),
    group_id: Option<Id>,
    action: &str,
) -> Result<(), Response> {
    let (allowed, reason) = entry_allowed_inner(
        state,
        caller,
        vault,
        entry,
        group_id,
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
    entry: (Id, &str, AccessKind),
    group_id: Option<Id>,
    cap: VaultCapability,
    action: &str,
) -> Result<(), Response> {
    let (allowed, reason) = entry_allowed(state, caller, vault, entry, group_id, cap).await?;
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
    let capability = native_capability(cap);
    let secret = if let Some(id) = secret_id {
        Some(
            state
                .vault_store
                .get_secret(caller.scope_id, vault.id, id)
                .await
                .map_err(map_store_error)?,
        )
    } else {
        None
    };
    let secret_key = match &secret {
        Some(s) => secret_key_for(state, s).await,
        None => None,
    };
    let request = native_request(vault, secret.as_ref(), secret_key, capability);
    Ok(Some(
        evaluate_access_for_caller(state, caller, &request, EmptyPolicy::DeferToLegacyGrant)
            .await?,
    ))
}

/// Enforce `ManageAccessTags` across BOTH old and proposed tag sets under one policy
/// snapshot whenever any policy-governed tag key changes.
///
/// When no tag key's value-set changes, this is a no-op. Otherwise the capability is
/// evaluated against the old tag set and the proposed tag set with the same snapshot;
/// an explicit deny on either side fails closed, and a deferred decision falls back
/// to legacy grants / admin fallback on each side independently.
///
/// # Errors
/// Returns an audited generic 403 on denial.
pub(super) async fn require_tag_mutation_access(
    state: &VaultServerState,
    caller: &CallerContext,
    vault: &Vault,
    secret: Option<&VaultSecret>,
    old_tags: &[VaultSecretTag],
    proposed_tags: &[VaultSecretTag],
) -> Result<(), Response> {
    fn keys(tags: &[VaultSecretTag]) -> std::collections::BTreeSet<&str> {
        tags.iter().map(|t| t.tag_key.as_str()).collect()
    }
    fn values<'a>(tags: &'a [VaultSecretTag], key: &str) -> Vec<&'a str> {
        let mut v: Vec<&str> = tags
            .iter()
            .filter(|t| t.tag_key == key)
            .map(|t| t.tag_value.as_str())
            .collect();
        v.sort_unstable();
        v
    }
    let all_keys: std::collections::BTreeSet<&str> = keys(old_tags)
        .union(&keys(proposed_tags))
        .copied()
        .collect();
    let changed = all_keys
        .iter()
        .any(|key| values(old_tags, key) != values(proposed_tags, key));
    if !changed {
        return Ok(());
    }
    let secret_key = match secret {
        Some(s) => secret_key_for(state, s).await,
        None => None,
    };
    let snapshot = load_snapshot(state, caller).await?;
    let now = super::common::now_micros()?;
    for tag_set in [old_tags, proposed_tags] {
        let mut request = native_request(
            vault,
            secret,
            secret_key.clone(),
            AccessCapability::ManageAccessTags,
        );
        request.tags = tag_set.to_vec();
        let decision = snapshot.evaluate(&request, EmptyPolicy::DeferToLegacyGrant);
        if !decision.defer_legacy {
            if decision.effect != Effect::Allow {
                record_denied_audit(
                    state,
                    caller,
                    Some(vault.id),
                    "secret.tags_update",
                    Some("item"),
                    secret.map(|s| s.id),
                    decision.reason,
                )
                .await?;
                return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
            }
            continue;
        }
        let (allowed, denied) = state
            .vault_store
            .evaluate_effective_grants(&eval_grant_request(
                caller,
                vault.id,
                secret.and_then(|s| s.group_id),
                secret.map(|s| s.id),
                now,
            ))
            .await
            .map_err(map_store_error)?;
        if denied.contains(&VaultCapability::ManageAccessTags)
            || (!is_vault_owner(vault, caller)
                && !allowed.contains(&VaultCapability::ManageAccessTags))
        {
            record_denied_audit(
                state,
                caller,
                Some(vault.id),
                "secret.tags_update",
                Some("item"),
                secret.map(|s| s.id),
                "missing_capability",
            )
            .await?;
            return Err(fail(StatusCode::FORBIDDEN, "forbidden"));
        }
    }
    Ok(())
}

//! Pure policy evaluation shared by native and backend authorization.

use serde::{Deserialize, Serialize};
use vaelguard_core::{AgentPolicyMatcher, Id, VaultPath, VgUri};

use crate::{AccessCapability, AccessKind, Effect, PolicyDocument};

/// Policy lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyStatus {
    /// The policy is evaluated normally.
    Active,
    /// Allows are skipped, and matching denies fail closed.
    Disabled,
    /// A bound revoked policy fails closed.
    Revoked,
}

/// Persisted policy, including its canonical document.
#[derive(Debug, Clone)]
pub struct Policy {
    /// Policy UUID.
    pub id: Id,
    /// Tenant UUID.
    pub tenant_id: Id,
    /// Higher priority wins among matching allows only.
    pub priority: i64,
    /// Lifecycle status.
    pub status: PolicyStatus,
    /// Canonical JSON.
    pub document: String,
}

/// Kinds of principals that can be bound to policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    /// Individual user.
    User,
    /// Service account.
    ServiceAccount,
    /// Group UUID or external group name.
    Group,
    /// Agent token UUID.
    AgentToken,
}

/// An identity and its group membership in a tenant.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Principal {
    /// Tenant UUID.
    pub tenant_id: Id,
    /// User or service-account kind.
    pub kind: PrincipalKind,
    /// User or service-account UUID.
    pub id: Id,
    /// Active group UUIDs.
    pub group_ids: Vec<Id>,
    /// Case-sensitive group names from the authentication provider.
    pub external_group_names: Vec<String>,
    /// Optional agent token UUID.
    pub token_id: Option<Id>,
}

/// A policy-to-principal binding.
#[derive(Debug, Clone)]
pub struct Binding {
    /// Tenant UUID.
    pub tenant_id: Id,
    /// Bound policy UUID.
    pub policy_id: Id,
    /// Principal type.
    pub kind: PrincipalKind,
    /// Principal UUID, if used.
    pub principal_id: Option<Id>,
    /// External group name, if used.
    pub external_name: Option<String>,
    /// Whether this binding has been revoked.
    pub revoked: bool,
}

/// Resource attributes supplied by a trusted integration.
#[derive(Debug, Clone)]
pub struct AccessRequest {
    /// Equivalent resource targets (for example, both vault UUID and slug).
    pub targets: Vec<String>,
    /// Exact item identifier.
    pub entry_id: Option<String>,
    /// Item path.
    pub path: Option<String>,
    /// Resource kind.
    pub kind: AccessKind,
    /// Requested capability.
    pub capability: AccessCapability,
}

/// Behavior when the tenant has no live policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmptyPolicy {
    /// Deny by default.
    Deny,
    /// Signal that the caller must apply the legacy grant decision.
    DeferToLegacyGrant,
}

/// An evaluation result. `defer_legacy` is not itself an authorization grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessDecision {
    /// Policy decision.
    pub effect: Effect,
    /// Matched policy, when applicable.
    pub matched_policy_id: Option<Id>,
    /// Zero-based matched rule index.
    pub matched_rule: Option<u16>,
    /// Stable diagnostic category.
    pub reason: &'static str,
    /// Whether an independent legacy grant must be checked.
    pub defer_legacy: bool,
}

fn decision(effect: Effect, reason: &'static str, matched: Option<(Id, u16)>) -> AccessDecision {
    AccessDecision {
        effect,
        matched_policy_id: matched.map(|(id, _)| id),
        matched_rule: matched.map(|(_, rule)| rule),
        reason,
        defer_legacy: false,
    }
}

fn matches_principal(binding: &Binding, principal: &Principal) -> bool {
    if binding.revoked || binding.tenant_id != principal.tenant_id {
        return false;
    }
    match (
        binding.kind,
        binding.principal_id,
        binding.external_name.as_deref(),
    ) {
        (PrincipalKind::User | PrincipalKind::ServiceAccount, Some(id), None) => {
            principal.kind == binding.kind && principal.id == id
        }
        (PrincipalKind::Group, Some(id), None) => principal.group_ids.contains(&id),
        (PrincipalKind::Group, None, Some(name)) => principal
            .external_group_names
            .iter()
            .any(|group| group == name),
        (PrincipalKind::AgentToken, Some(id), None) => principal.token_id == Some(id),
        _ => false,
    }
}

fn target_matches(policy_target: &str, request_target: &str) -> bool {
    if policy_target == "*" || policy_target == request_target {
        return true;
    }
    if let (Ok(left), Ok(right)) = (VgUri::parse(policy_target), VgUri::parse(request_target)) {
        return left.vault_slug == right.vault_slug
            && left.kind == right.kind
            && left.path == right.path;
    }
    false
}

fn rule_matches(
    rule: &crate::PolicyRule,
    request: &AccessRequest,
    path: Option<&VaultPath>,
) -> bool {
    rule.targets.iter().any(|target| {
        request
            .targets
            .iter()
            .any(|actual| target_matches(target, actual))
    }) && (rule.kinds.contains(&AccessKind::Any) || rule.kinds.contains(&request.kind))
        && rule.capabilities.contains(&request.capability)
        && (rule.entry_ids.is_empty()
            || request
                .entry_id
                .as_ref()
                .is_some_and(|id| rule.entry_ids.contains(id)))
        && (rule.path_patterns.is_empty()
            || path.is_some_and(|path| {
                rule.path_patterns
                    .iter()
                    .any(|pattern| AgentPolicyMatcher::matches_path(pattern, path))
            }))
}

/// Evaluate policies bound to a principal without I/O.
///
/// A deferred decision is never an allow: callers must separately apply legacy authorization.
#[must_use]
pub fn evaluate(
    policies: &[Policy],
    bindings: &[Binding],
    principal: &Principal,
    request: &AccessRequest,
    empty: EmptyPolicy,
) -> AccessDecision {
    if !matches!(
        principal.kind,
        PrincipalKind::User | PrincipalKind::ServiceAccount
    ) || principal.id.is_nil()
        || principal.tenant_id.is_nil()
        || request.targets.is_empty()
        || request.targets.iter().any(|target| {
            !crate::valid_target(target)
                || (target == "*" && request.capability != AccessCapability::Admin)
        })
        || request.kind == AccessKind::Any
        || request
            .entry_id
            .as_ref()
            .is_some_and(|id| id.is_empty() || id.len() > 1024 || id.chars().any(char::is_control))
    {
        return decision(Effect::Deny, "invalid", None);
    }
    let path = match &request.path {
        Some(raw) => match VaultPath::parse(raw) {
            Ok(path) => Some(path),
            Err(_) => return decision(Effect::Deny, "invalid", None),
        },
        None => None,
    };
    let mut bound = Vec::new();
    for binding in bindings
        .iter()
        .filter(|binding| matches_principal(binding, principal))
    {
        let mut matching = policies.iter().filter(|policy| {
            policy.tenant_id == principal.tenant_id && policy.id == binding.policy_id
        });
        let Some(policy) = matching.next() else {
            return decision(Effect::Deny, "corrupt", None);
        };
        if matching.next().is_some() {
            return decision(Effect::Deny, "corrupt", None);
        }
        if policy.status == PolicyStatus::Revoked {
            return decision(Effect::Deny, "corrupt", Some((policy.id, 0)));
        }
        let Ok(document) = PolicyDocument::parse_canonical(policy.document.as_bytes()) else {
            return decision(Effect::Deny, "corrupt", None);
        };
        bound.push((policy, document));
    }
    let mut allow: Option<(i64, Id, u16)> = None;
    for (policy, document) in bound {
        for (index, rule) in document.rules.iter().enumerate() {
            if !rule_matches(rule, request, path.as_ref()) {
                continue;
            }
            let Ok(index) = u16::try_from(index) else {
                return decision(Effect::Deny, "corrupt", None);
            };
            if rule.effect == Effect::Deny {
                return decision(
                    Effect::Deny,
                    if policy.status == PolicyStatus::Disabled {
                        "disabled_deny"
                    } else {
                        "deny"
                    },
                    Some((policy.id, index)),
                );
            }
            if policy.status == PolicyStatus::Active
                && allow.is_none_or(|(priority, _, prior)| {
                    policy.priority > priority || (policy.priority == priority && index < prior)
                })
            {
                allow = Some((policy.priority, policy.id, index));
            }
        }
    }
    if let Some((_, id, index)) = allow {
        return decision(Effect::Allow, "allow", Some((id, index)));
    }
    if empty == EmptyPolicy::DeferToLegacyGrant
        && !policies.iter().any(|policy| {
            policy.tenant_id == principal.tenant_id && policy.status != PolicyStatus::Revoked
        })
    {
        let mut result = decision(Effect::Deny, "legacy", None);
        result.defer_legacy = true;
        return result;
    }
    decision(Effect::Deny, "no_match", None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PolicyRule;

    fn fixture() -> (Policy, Binding, Principal, AccessRequest) {
        let tenant = Id::from_u128(1);
        let user = Id::from_u128(2);
        let document = PolicyDocument {
            version: 1,
            rules: vec![PolicyRule {
                effect: Effect::Allow,
                targets: vec!["backend:example".into()],
                entry_ids: vec!["a".into()],
                path_patterns: vec![],
                kinds: vec![AccessKind::Secret],
                capabilities: vec![AccessCapability::Read],
            }],
        };
        (
            Policy {
                id: Id::from_u128(3),
                tenant_id: tenant,
                priority: 100,
                status: PolicyStatus::Active,
                document: document.canonical_json().unwrap(),
            },
            Binding {
                tenant_id: tenant,
                policy_id: Id::from_u128(3),
                kind: PrincipalKind::User,
                principal_id: Some(user),
                external_name: None,
                revoked: false,
            },
            Principal {
                tenant_id: tenant,
                kind: PrincipalKind::User,
                id: user,
                group_ids: vec![],
                external_group_names: vec![],
                token_id: None,
            },
            AccessRequest {
                targets: vec!["backend:example".into()],
                entry_id: Some("a".into()),
                path: None,
                kind: AccessKind::Secret,
                capability: AccessCapability::Read,
            },
        )
    }

    #[test]
    fn deny_overrides_higher_priority_allow_and_disabled_denies_fail_closed() {
        let (allow, allow_binding, principal, request) = fixture();
        let mut deny = allow.clone();
        deny.id = Id::from_u128(4);
        deny.priority = -100;
        let mut doc = PolicyDocument::parse_canonical(deny.document.as_bytes()).unwrap();
        doc.rules[0].effect = Effect::Deny;
        deny.document = doc.canonical_json().unwrap();
        let mut deny_binding = allow_binding.clone();
        deny_binding.policy_id = deny.id;
        let result = evaluate(
            &[allow.clone(), deny.clone()],
            &[allow_binding.clone(), deny_binding.clone()],
            &principal,
            &request,
            EmptyPolicy::Deny,
        );
        assert_eq!(result.effect, Effect::Deny);
        deny.status = PolicyStatus::Disabled;
        let result = evaluate(
            &[allow, deny],
            &[allow_binding, deny_binding],
            &principal,
            &request,
            EmptyPolicy::Deny,
        );
        assert_eq!(result.reason, "disabled_deny");
    }

    #[test]
    fn corrupt_and_revoked_bound_policy_deny() {
        let (mut policy, binding, principal, request) = fixture();
        let mut duplicate = policy.clone();
        duplicate.status = PolicyStatus::Revoked;
        assert_eq!(
            evaluate(
                &[policy.clone(), duplicate],
                std::slice::from_ref(&binding),
                &principal,
                &request,
                EmptyPolicy::Deny,
            )
            .reason,
            "corrupt"
        );
        policy.document = "{}".into();
        assert_eq!(
            evaluate(
                &[policy.clone()],
                std::slice::from_ref(&binding),
                &principal,
                &request,
                EmptyPolicy::Deny
            )
            .reason,
            "corrupt"
        );
        policy.status = PolicyStatus::Revoked;
        assert_eq!(
            evaluate(
                &[policy],
                &[binding],
                &principal,
                &request,
                EmptyPolicy::Deny
            )
            .reason,
            "corrupt"
        );
    }

    #[test]
    fn group_names_are_case_sensitive_and_no_implicit_grant() {
        let (policy, mut binding, mut principal, mut request) = fixture();
        binding.kind = PrincipalKind::Group;
        binding.principal_id = None;
        binding.external_name = Some("Operators".into());
        principal.external_group_names.push("operators".into());
        assert_eq!(
            evaluate(
                std::slice::from_ref(&policy),
                &[binding.clone()],
                &principal,
                &request,
                EmptyPolicy::Deny
            )
            .reason,
            "no_match"
        );
        principal.external_group_names.push("Operators".into());
        assert_eq!(
            evaluate(
                std::slice::from_ref(&policy),
                &[binding.clone()],
                &principal,
                &request,
                EmptyPolicy::Deny
            )
            .effect,
            Effect::Allow
        );
        request.capability = AccessCapability::Write;
        assert_eq!(
            evaluate(
                &[policy],
                &[binding],
                &principal,
                &request,
                EmptyPolicy::Deny
            )
            .effect,
            Effect::Deny
        );
    }
}

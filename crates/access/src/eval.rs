//! Pure policy evaluation shared by native and backend authorization.
//!
//! Mark 2 evaluation snapshots the verified `scope_id`, `vault_id`, immutable
//! `secret_id`, current `SecretKey` path, `secret_type`, normalized tag pairs, the
//! requested capability, and the canonical target / `field_id`. Template aliases
//! must be canonicalized first ([`evaluate_with_selector`]) so `#password` cannot
//! bypass a denial on `value`. Explicit `Deny` always wins, `ReadMetadata` or
//! `Write` never implies `RevealField`, and `SshSign` is distinct from
//! `RevealField`.

use serde::{Deserialize, Serialize};
use vaelguard_core::{
    AgentPolicyMatcher, CanonicalSelector, FieldKey, Id, SecretKey, SecretTemplateManifest,
    TemplateError, VaultSecretTag, VgSelector, VgUri, parse_tag_pair, resolve_selector,
};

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
    /// Owning scope UUID (the sole instance scope in Core).
    pub scope_id: Id,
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

/// An identity and its group membership in a scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Principal {
    /// Owning scope UUID (the sole instance scope in Core).
    pub scope_id: Id,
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
    /// Owning scope UUID (the sole instance scope in Core).
    pub scope_id: Id,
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
///
/// The Mark 2 fields (`scope_id`, `vault_id`, `secret_id`, `secret_key`,
/// `secret_type`, `tags`, `selector`, `field_key`, `field_id`) are the verified
/// evaluation snapshot for native secrets. Operational integrations (`pki`,
/// `ssh_ca`, `jit`, `remote`/`backend`) may leave them unset and rely on
/// `targets` / `entry_id` / `path` / `kind` / `capability` alone; any Mark 2
/// constraint a rule carries then simply does not match.
#[derive(Debug, Clone, Default)]
pub struct AccessRequest {
    /// Equivalent resource targets (for example, both vault UUID and slug).
    pub targets: Vec<String>,
    /// Exact item identifier.
    pub entry_id: Option<String>,
    /// Item path (legacy string form of `secret_key`).
    pub path: Option<String>,
    /// Resource kind.
    pub kind: AccessKind,
    /// Requested capability.
    pub capability: AccessCapability,
    /// Verified owning scope UUID, when this is a native secret request.
    pub scope_id: Option<Id>,
    /// Owning vault UUID, when known.
    pub vault_id: Option<Id>,
    /// Immutable secret UUID binding, when known.
    pub secret_id: Option<Id>,
    /// Canonical secret key (`SecretKey` path), when known.
    pub secret_key: Option<SecretKey>,
    /// Exact `secret_type` token (for example `login` or `ssh`), when known.
    pub secret_type: Option<String>,
    /// Normalized `key=value` tag pairs carried by the secret.
    pub tags: Vec<VaultSecretTag>,
    /// Canonical target after alias resolution, when a field/attachment is addressed.
    pub selector: Option<CanonicalSelector>,
    /// Canonical custom `field_key`, when a specific field is addressed directly.
    pub field_key: Option<FieldKey>,
    /// Immutable custom field UUID, when a specific stored field is addressed.
    pub field_id: Option<Id>,
}

impl AccessRequest {
    /// Canonical selector name this request addresses: the `CanonicalSelector`
    /// rendering (`value`, `username`, `url`, `notes`, a canonical custom
    /// `field_key`, or `attachment:<name>`), falling back to a directly supplied
    /// `field_key`.
    #[must_use]
    pub fn canonical_field_name(&self) -> Option<String> {
        if let Some(selector) = &self.selector {
            return Some(selector.to_string());
        }
        self.field_key.as_ref().map(|key| key.as_str().to_owned())
    }
}

/// Behavior when the scope has no live policies.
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
    if binding.revoked || binding.scope_id != principal.scope_id {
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
        return left.authority() == right.authority() && left.key() == right.key();
    }
    false
}

/// Normalized `key=value` rendering of one request tag.
fn normalized_tag(tag: &VaultSecretTag) -> String {
    match parse_tag_pair(&tag.as_pair()) {
        Ok((key, value)) => format!("{key}={value}"),
        Err(_) => tag.as_pair(),
    }
}

fn rule_matches(
    rule: &crate::PolicyRule,
    request: &AccessRequest,
    key: Option<&SecretKey>,
) -> bool {
    let entry_matches = rule.entry_ids.is_empty()
        || request
            .entry_id
            .as_ref()
            .is_some_and(|id| rule.entry_ids.contains(id))
        || request
            .secret_id
            .is_some_and(|id| rule.entry_ids.iter().any(|entry| entry == &id.to_string()));
    let secret_id_matches = rule.secret_ids.is_empty()
        || request
            .secret_id
            .is_some_and(|id| rule.secret_ids.contains(&id));
    let secret_type_matches = rule.secret_types.is_empty()
        || request
            .secret_type
            .as_deref()
            .is_some_and(|secret_type| rule.secret_types.iter().any(|t| t == secret_type));
    let tags_match = rule
        .all_tags
        .iter()
        .all(|want| request.tags.iter().any(|tag| &normalized_tag(tag) == want));
    let field_key_matches = rule.field_keys.is_empty()
        || request
            .canonical_field_name()
            .is_some_and(|name| rule.field_keys.iter().any(|k| k == &name));
    let field_id_matches = rule.field_ids.is_empty()
        || request
            .field_id
            .is_some_and(|id| rule.field_ids.contains(&id));
    rule.targets.iter().any(|target| {
        request
            .targets
            .iter()
            .any(|actual| target_matches(target, actual))
    }) && (rule.kinds.contains(&AccessKind::Any) || rule.kinds.contains(&request.kind))
        && rule.capabilities.contains(&request.capability)
        && entry_matches
        && secret_id_matches
        && secret_type_matches
        && tags_match
        && field_key_matches
        && field_id_matches
        && (rule.path_patterns.is_empty()
            || key.is_some_and(|key| {
                rule.path_patterns
                    .iter()
                    .any(|pattern| AgentPolicyMatcher::matches_path(pattern, key))
            }))
}

/// Resolve a `vg://` selector to its canonical target via the pinned template.
///
/// This is the canonicalization step that must run **before** policy evaluation:
/// aliases such as `#password` on `login` or `#csv` on `credit_card` resolve to
/// `value` / `cvv`, so a rule denying the canonical target cannot be bypassed by
/// naming an alias.
///
/// # Errors
/// Returns the [`TemplateError`] from [`resolve_selector`] for an invalid template
/// manifest or an unresolvable selector.
pub fn canonicalize_selector(
    template: &SecretTemplateManifest,
    selector: Option<&VgSelector>,
    custom_field_keys: &[FieldKey],
) -> Result<CanonicalSelector, TemplateError> {
    resolve_selector(template, selector, custom_field_keys)
}

/// Evaluate policies after canonicalizing `selector` against `template`.
///
/// Calls [`canonicalize_selector`] first (failing closed with an `invalid_selector`
/// deny when the selector does not resolve), stamps the canonical target and
/// optional immutable `field_id` onto the request, then delegates to [`evaluate`].
/// `#password` therefore cannot bypass a denial on `value`, and `#csv` cannot
/// bypass a denial on `cvv`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn evaluate_with_selector(
    policies: &[Policy],
    bindings: &[Binding],
    principal: &Principal,
    mut request: AccessRequest,
    template: &SecretTemplateManifest,
    selector: Option<&VgSelector>,
    custom_field_keys: &[FieldKey],
    field_id: Option<Id>,
    empty: EmptyPolicy,
) -> AccessDecision {
    let Ok(canonical) = canonicalize_selector(template, selector, custom_field_keys) else {
        return decision(Effect::Deny, "invalid_selector", None);
    };
    request.field_key = match &canonical {
        CanonicalSelector::CustomField(key) => Some(key.clone()),
        CanonicalSelector::Attachment(_) => None,
        CanonicalSelector::Value => FieldKey::parse("value").ok(),
        CanonicalSelector::Username => FieldKey::parse("username").ok(),
        CanonicalSelector::Url => FieldKey::parse("url").ok(),
        CanonicalSelector::Notes => FieldKey::parse("notes").ok(),
    };
    request.selector = Some(canonical);
    request.field_id = field_id;
    evaluate(policies, bindings, principal, &request, empty)
}

/// Alias for [`evaluate_with_selector`] naming the pinned template explicitly.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn evaluate_with_template(
    policies: &[Policy],
    bindings: &[Binding],
    principal: &Principal,
    request: AccessRequest,
    template: &SecretTemplateManifest,
    selector: Option<&VgSelector>,
    custom_field_keys: &[FieldKey],
    field_id: Option<Id>,
    empty: EmptyPolicy,
) -> AccessDecision {
    evaluate_with_selector(
        policies,
        bindings,
        principal,
        request,
        template,
        selector,
        custom_field_keys,
        field_id,
        empty,
    )
}

fn request_is_valid(principal: &Principal, request: &AccessRequest) -> bool {
    matches!(
        principal.kind,
        PrincipalKind::User | PrincipalKind::ServiceAccount
    ) && !principal.id.is_nil()
        && !principal.scope_id.is_nil()
        && !request.targets.is_empty()
        && !request.targets.iter().any(|target| {
            !crate::valid_target(target)
                || (target == "*" && request.capability != AccessCapability::Admin)
        })
        && request.kind != AccessKind::Any
        && !request
            .entry_id
            .as_ref()
            .is_some_and(|id| id.is_empty() || id.len() > 1024 || id.chars().any(char::is_control))
        && request
            .scope_id
            .is_none_or(|scope_id| scope_id == principal.scope_id)
        && !request.vault_id.is_some_and(|vault_id| vault_id.is_nil())
        && !request
            .secret_id
            .is_some_and(|secret_id| secret_id.is_nil())
        && !request.field_id.is_some_and(|field_id| field_id.is_nil())
        && request
            .secret_type
            .as_deref()
            .is_none_or(crate::valid_secret_type)
        && !request.tags.iter().any(|tag| tag.validate().is_err())
        && !(request.capability == AccessCapability::RevealField
            && matches!(request.selector, Some(CanonicalSelector::Attachment(_))))
        && !(request.capability == AccessCapability::DownloadAttachment
            && request
                .selector
                .as_ref()
                .is_some_and(|s| !matches!(s, CanonicalSelector::Attachment(_))))
        && !(request.capability == AccessCapability::SshSign
            && matches!(request.selector, Some(CanonicalSelector::Attachment(_))))
}

/// Effective `SecretKey` for a request: the typed `secret_key`, the parsed legacy
/// `path`, or `None`. `Err` when both are present and disagree or the path is invalid.
fn effective_key(request: &AccessRequest) -> Result<Option<SecretKey>, ()> {
    match (&request.secret_key, &request.path) {
        (Some(secret_key), Some(raw)) => match SecretKey::parse(raw) {
            Ok(parsed) if parsed.as_str() == secret_key.as_str() => Ok(Some(secret_key.clone())),
            _ => Err(()),
        },
        (Some(secret_key), None) => Ok(Some(secret_key.clone())),
        (None, Some(raw)) => SecretKey::parse(raw).map(Some).map_err(|_| ()),
        (None, None) => Ok(None),
    }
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
    if !request_is_valid(principal, request) {
        return decision(Effect::Deny, "invalid", None);
    }
    let Ok(key) = effective_key(request) else {
        return decision(Effect::Deny, "invalid", None);
    };
    let mut bound = Vec::new();
    for binding in bindings
        .iter()
        .filter(|binding| matches_principal(binding, principal))
    {
        let mut matching = policies.iter().filter(|policy| {
            policy.scope_id == principal.scope_id && policy.id == binding.policy_id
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
            if !rule_matches(rule, request, key.as_ref()) {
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
            policy.scope_id == principal.scope_id && policy.status != PolicyStatus::Revoked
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
    use vaelguard_core::builtin_templates;

    fn scope_id() -> Id {
        Id::from_u128(1)
    }

    fn user_id() -> Id {
        Id::from_u128(2)
    }

    fn secret_id() -> Id {
        Id::from_u128(202)
    }

    fn field_uuid() -> Id {
        Id::from_u128(303)
    }

    fn rule(effect: Effect, capability: AccessCapability) -> PolicyRule {
        PolicyRule {
            effect,
            targets: vec!["*".into()],
            kinds: vec![AccessKind::Secret],
            capabilities: vec![capability],
            ..PolicyRule::default()
        }
    }

    fn policy(id: Id, rule: PolicyRule) -> Policy {
        let document = PolicyDocument {
            version: 1,
            rules: vec![rule],
        };
        Policy {
            id,
            scope_id: scope_id(),
            priority: 100,
            status: PolicyStatus::Active,
            document: document.canonical_json().unwrap(),
        }
    }

    fn binding(policy_id: Id) -> Binding {
        Binding {
            scope_id: scope_id(),
            policy_id,
            kind: PrincipalKind::User,
            principal_id: Some(user_id()),
            external_name: None,
            revoked: false,
        }
    }

    fn principal() -> Principal {
        Principal {
            scope_id: scope_id(),
            kind: PrincipalKind::User,
            id: user_id(),
            group_ids: vec![],
            external_group_names: vec![],
            token_id: None,
        }
    }

    fn secret_request(capability: AccessCapability) -> AccessRequest {
        AccessRequest {
            targets: vec!["vg://prod/prod/login".into()],
            kind: AccessKind::Secret,
            capability,
            scope_id: Some(scope_id()),
            secret_id: Some(secret_id()),
            secret_key: SecretKey::parse("prod/login").ok(),
            secret_type: Some("login".into()),
            ..AccessRequest::default()
        }
    }

    fn builtin(secret_type: &str) -> SecretTemplateManifest {
        builtin_templates()
            .into_iter()
            .find(|manifest| manifest.secret_type == secret_type)
            .expect("built-in template")
    }

    fn selector(raw: &str) -> VgSelector {
        VgSelector::parse(raw).expect("selector")
    }

    fn eval_with(
        policies: &[Policy],
        bindings: &[Binding],
        request: AccessRequest,
        template: &SecretTemplateManifest,
        raw_selector: Option<&str>,
        custom: &[FieldKey],
        field_id: Option<Id>,
    ) -> AccessDecision {
        let parsed = raw_selector.map(|raw| VgSelector::parse(raw).expect("selector"));
        evaluate_with_selector(
            policies,
            bindings,
            &principal(),
            request,
            template,
            parsed.as_ref(),
            custom,
            field_id,
            EmptyPolicy::Deny,
        )
    }

    fn fixture() -> (Policy, Binding, Principal, AccessRequest) {
        let tenant = scope_id();
        let user = user_id();
        let document = PolicyDocument {
            version: 1,
            rules: vec![PolicyRule {
                effect: Effect::Allow,
                targets: vec!["backend:example".into()],
                entry_ids: vec!["a".into()],
                kinds: vec![AccessKind::Secret],
                capabilities: vec![AccessCapability::ReadMetadata],
                ..PolicyRule::default()
            }],
        };
        (
            Policy {
                id: Id::from_u128(3),
                scope_id: tenant,
                priority: 100,
                status: PolicyStatus::Active,
                document: document.canonical_json().unwrap(),
            },
            Binding {
                scope_id: tenant,
                policy_id: Id::from_u128(3),
                kind: PrincipalKind::User,
                principal_id: Some(user),
                external_name: None,
                revoked: false,
            },
            Principal {
                scope_id: tenant,
                kind: PrincipalKind::User,
                id: user,
                group_ids: vec![],
                external_group_names: vec![],
                token_id: None,
            },
            AccessRequest {
                targets: vec!["backend:example".into()],
                entry_id: Some("a".into()),
                kind: AccessKind::Secret,
                capability: AccessCapability::ReadMetadata,
                ..AccessRequest::default()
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
        assert_eq!(result.reason, "deny");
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

    #[test]
    fn denying_value_blocks_password_alias_on_login() {
        let login = builtin("login");
        let allow = policy(
            Id::from_u128(10),
            rule(Effect::Allow, AccessCapability::RevealField),
        );
        let mut deny_rule = rule(Effect::Deny, AccessCapability::RevealField);
        deny_rule.field_keys = vec!["value".into()];
        let deny = policy(Id::from_u128(11), deny_rule);
        let bindings = vec![binding(allow.id), binding(deny.id)];

        let allowed = eval_with(
            std::slice::from_ref(&allow),
            std::slice::from_ref(&bindings[0]),
            secret_request(AccessCapability::RevealField),
            &login,
            Some("password"),
            &[],
            None,
        );
        assert_eq!(allowed.effect, Effect::Allow, "#password alone is allowed");
        let blocked = eval_with(
            &[allow, deny],
            &bindings,
            secret_request(AccessCapability::RevealField),
            &login,
            Some("password"),
            &[],
            None,
        );
        assert_eq!(
            blocked.effect,
            Effect::Deny,
            "deny on value blocks #password"
        );
        assert_eq!(blocked.reason, "deny");
    }

    #[test]
    fn denying_value_blocks_private_key_alias_on_ssh_and_passphrase_deny_blocks_password() {
        let ssh = builtin("ssh");
        let allow = policy(
            Id::from_u128(10),
            rule(Effect::Allow, AccessCapability::RevealField),
        );
        let mut deny_rule = rule(Effect::Deny, AccessCapability::RevealField);
        deny_rule.field_keys = vec!["value".into()];
        let deny = policy(Id::from_u128(11), deny_rule);
        let mut request = secret_request(AccessCapability::RevealField);
        request.secret_type = Some("ssh".into());
        let blocked = eval_with(
            &[allow.clone(), deny],
            &[binding(allow.id), binding(Id::from_u128(11))],
            request.clone(),
            &ssh,
            Some("private_key"),
            &[],
            None,
        );
        assert_eq!(
            blocked.effect,
            Effect::Deny,
            "deny on value blocks #private_key"
        );

        let mut passphrase_rule = rule(Effect::Deny, AccessCapability::RevealField);
        passphrase_rule.field_keys = vec!["passphrase".into()];
        let passphrase_deny = policy(Id::from_u128(12), passphrase_rule);
        let blocked = eval_with(
            &[allow.clone(), passphrase_deny],
            &[binding(allow.id), binding(Id::from_u128(12))],
            request,
            &ssh,
            Some("password"),
            &[],
            None,
        );
        assert_eq!(
            blocked.effect,
            Effect::Deny,
            "#password on ssh canonicalizes to passphrase and is denied"
        );
        let narrowed = eval_with(
            std::slice::from_ref(&allow),
            std::slice::from_ref(&binding(allow.id)),
            {
                let mut req = secret_request(AccessCapability::RevealField);
                req.secret_type = Some("ssh".into());
                req
            },
            &ssh,
            Some("password"),
            &[],
            None,
        );
        assert_eq!(narrowed.effect, Effect::Allow);
    }

    #[test]
    fn denying_cvv_blocks_csv_alias_on_credit_card() {
        let card = builtin("credit_card");
        let allow = policy(
            Id::from_u128(10),
            rule(Effect::Allow, AccessCapability::RevealField),
        );
        let mut deny_rule = rule(Effect::Deny, AccessCapability::RevealField);
        deny_rule.field_keys = vec!["cvv".into()];
        let deny = policy(Id::from_u128(11), deny_rule);
        let mut request = secret_request(AccessCapability::RevealField);
        request.secret_type = Some("credit_card".into());
        let allowed = eval_with(
            std::slice::from_ref(&allow),
            std::slice::from_ref(&binding(allow.id)),
            request.clone(),
            &card,
            Some("csv"),
            &[],
            None,
        );
        assert_eq!(allowed.effect, Effect::Allow, "#csv alone is allowed");
        let blocked = eval_with(
            &[allow, deny],
            &[binding(Id::from_u128(10)), binding(Id::from_u128(11))],
            request,
            &card,
            Some("csv"),
            &[],
            None,
        );
        assert_eq!(blocked.effect, Effect::Deny, "deny on cvv blocks #csv");
    }

    #[test]
    fn all_tags_is_a_conjunction_against_normalized_pairs() {
        let login = builtin("login");
        let mut allow_rule = rule(Effect::Allow, AccessCapability::ReadMetadata);
        allow_rule.all_tags = vec!["env=prod".into(), "team=core".into()];
        let allow = policy(Id::from_u128(10), allow_rule);
        let bindings = [binding(allow.id)];
        let tagged = |raws: &[&str]| -> AccessRequest {
            let mut request = secret_request(AccessCapability::ReadMetadata);
            request.tags = raws
                .iter()
                .map(|raw| VaultSecretTag::parse_pair(raw).expect("tag"))
                .collect();
            request
        };
        for raws in [
            &["env=prod", "team=core"][..],
            &["team=core", "env=prod", "owner=pay"][..],
        ] {
            let result = eval_with(
                std::slice::from_ref(&allow),
                &bindings,
                tagged(raws),
                &login,
                None,
                &[],
                None,
            );
            assert_eq!(result.effect, Effect::Allow, "{raws:?} carries all tags");
        }
        for raws in [
            &["env=prod"][..],
            &["team=core"][..],
            &["env=prod", "team=edge"][..],
            &["env=dev", "team=core"][..],
            &[][..],
        ] {
            let result = eval_with(
                std::slice::from_ref(&allow),
                &bindings,
                tagged(raws),
                &login,
                None,
                &[],
                None,
            );
            assert_eq!(result.effect, Effect::Deny, "{raws:?} lacks a required tag");
            assert_eq!(result.reason, "no_match");
        }
    }

    #[test]
    fn field_key_and_field_id_selectors_target_stored_fields() {
        let login = builtin("login");
        let mut allow_rule = rule(Effect::Allow, AccessCapability::RevealField);
        allow_rule.field_keys = vec!["totp".into()];
        allow_rule.field_ids = vec![field_uuid()];
        let allow = policy(Id::from_u128(10), allow_rule);
        let bindings = [binding(allow.id)];

        let exact = eval_with(
            std::slice::from_ref(&allow),
            &bindings,
            secret_request(AccessCapability::RevealField),
            &login,
            Some("totp"),
            &[],
            Some(field_uuid()),
        );
        assert_eq!(exact.effect, Effect::Allow);

        let wrong_id = eval_with(
            std::slice::from_ref(&allow),
            &bindings,
            secret_request(AccessCapability::RevealField),
            &login,
            Some("totp"),
            &[],
            Some(Id::from_u128(404)),
        );
        assert_eq!(
            wrong_id.effect,
            Effect::Deny,
            "wrong field_id must not match"
        );

        let missing_id = eval_with(
            std::slice::from_ref(&allow),
            &bindings,
            secret_request(AccessCapability::RevealField),
            &login,
            Some("totp"),
            &[],
            None,
        );
        assert_eq!(
            missing_id.effect,
            Effect::Deny,
            "absent field_id must not match"
        );

        let wrong_field = eval_with(
            std::slice::from_ref(&allow),
            &bindings,
            secret_request(AccessCapability::RevealField),
            &login,
            Some("username"),
            &[],
            Some(field_uuid()),
        );
        assert_eq!(
            wrong_field.effect,
            Effect::Deny,
            "wrong field_key must not match"
        );

        // field_id-only rule (no field_keys constraint) via plain evaluate.
        let mut id_only = rule(Effect::Allow, AccessCapability::RevealField);
        id_only.field_ids = vec![field_uuid()];
        let id_policy = policy(Id::from_u128(13), id_only);
        let mut direct = secret_request(AccessCapability::RevealField);
        direct.selector = Some(CanonicalSelector::CustomField(
            FieldKey::parse("totp").unwrap(),
        ));
        direct.field_id = Some(field_uuid());
        let result = evaluate(
            std::slice::from_ref(&id_policy),
            std::slice::from_ref(&binding(id_policy.id)),
            &principal(),
            &direct,
            EmptyPolicy::Deny,
        );
        assert_eq!(result.effect, Effect::Allow);
    }

    #[test]
    fn custom_field_keys_resolve_through_helper() {
        let login = builtin("login");
        let mut allow_rule = rule(Effect::Allow, AccessCapability::RevealField);
        allow_rule.field_keys = vec!["recovery_pin".into()];
        let allow = policy(Id::from_u128(10), allow_rule);
        let custom = [FieldKey::parse("recovery_pin").unwrap()];
        let result = eval_with(
            std::slice::from_ref(&allow),
            std::slice::from_ref(&binding(allow.id)),
            secret_request(AccessCapability::RevealField),
            &login,
            Some("recovery_pin"),
            &custom,
            None,
        );
        assert_eq!(result.effect, Effect::Allow);
    }

    #[test]
    fn unknown_selector_fails_closed_before_policy_evaluation() {
        let login = builtin("login");
        let allow = policy(
            Id::from_u128(10),
            rule(Effect::Allow, AccessCapability::RevealField),
        );
        let result = eval_with(
            std::slice::from_ref(&allow),
            std::slice::from_ref(&binding(allow.id)),
            secret_request(AccessCapability::RevealField),
            &login,
            Some("no_such_field"),
            &[],
            None,
        );
        assert_eq!(result.effect, Effect::Deny);
        assert_eq!(result.reason, "invalid_selector");
    }

    #[test]
    fn read_metadata_and_write_never_grant_reveal_field() {
        let login = builtin("login");
        for granted in [AccessCapability::ReadMetadata, AccessCapability::Write] {
            let allow = policy(Id::from_u128(10), rule(Effect::Allow, granted));
            let bindings = [binding(allow.id)];
            let reveal = eval_with(
                std::slice::from_ref(&allow),
                &bindings,
                secret_request(AccessCapability::RevealField),
                &login,
                Some("password"),
                &[],
                None,
            );
            assert_eq!(
                reveal.effect,
                Effect::Deny,
                "{granted:?} must never imply reveal_field"
            );
            let own = eval_with(
                std::slice::from_ref(&allow),
                &bindings,
                secret_request(granted),
                &login,
                None,
                &[],
                None,
            );
            assert_eq!(own.effect, Effect::Allow, "{granted:?} itself still works");
        }
    }

    #[test]
    fn ssh_sign_is_distinct_from_reveal_field() {
        let ssh = builtin("ssh");
        let mut request = secret_request(AccessCapability::SshSign);
        request.secret_type = Some("ssh".into());

        let reveal_only = policy(
            Id::from_u128(10),
            rule(Effect::Allow, AccessCapability::RevealField),
        );
        let denied = eval_with(
            std::slice::from_ref(&reveal_only),
            std::slice::from_ref(&binding(reveal_only.id)),
            request.clone(),
            &ssh,
            Some("private_key"),
            &[],
            None,
        );
        assert_eq!(
            denied.effect,
            Effect::Deny,
            "reveal_field must not grant ssh_sign"
        );

        let sign_only = policy(
            Id::from_u128(11),
            rule(Effect::Allow, AccessCapability::SshSign),
        );
        let allowed = eval_with(
            std::slice::from_ref(&sign_only),
            std::slice::from_ref(&binding(sign_only.id)),
            request.clone(),
            &ssh,
            Some("private_key"),
            &[],
            None,
        );
        assert_eq!(allowed.effect, Effect::Allow);
        let mut reveal_request = secret_request(AccessCapability::RevealField);
        reveal_request.secret_type = Some("ssh".into());
        let denied = eval_with(
            std::slice::from_ref(&sign_only),
            std::slice::from_ref(&binding(sign_only.id)),
            reveal_request,
            &ssh,
            Some("private_key"),
            &[],
            None,
        );
        assert_eq!(
            denied.effect,
            Effect::Deny,
            "ssh_sign must not grant reveal_field"
        );
    }

    #[test]
    fn download_attachment_uses_attachment_canonical_target() {
        let login = builtin("login");
        let mut allow_rule = rule(Effect::Allow, AccessCapability::DownloadAttachment);
        allow_rule.field_keys = vec!["attachment:crt.pem".into()];
        let allow = policy(Id::from_u128(10), allow_rule);
        let bindings = [binding(allow.id)];
        let downloaded = eval_with(
            std::slice::from_ref(&allow),
            &bindings,
            secret_request(AccessCapability::DownloadAttachment),
            &login,
            Some("attachment:crt.pem"),
            &[],
            None,
        );
        assert_eq!(downloaded.effect, Effect::Allow);
        let wrong_name = eval_with(
            std::slice::from_ref(&allow),
            &bindings,
            secret_request(AccessCapability::DownloadAttachment),
            &login,
            Some("attachment:other.pem"),
            &[],
            None,
        );
        assert_eq!(wrong_name.effect, Effect::Deny);
        let reveal = eval_with(
            std::slice::from_ref(&allow),
            &bindings,
            secret_request(AccessCapability::RevealField),
            &login,
            Some("attachment:crt.pem"),
            &[],
            None,
        );
        assert_eq!(
            reveal.effect,
            Effect::Deny,
            "attachment is never a reveal target"
        );
        assert_eq!(reveal.reason, "invalid");
    }

    #[test]
    fn secret_id_secret_type_and_path_prefix_bind_together() {
        let login = builtin("login");
        let mut allow_rule = rule(Effect::Allow, AccessCapability::RevealField);
        allow_rule.secret_ids = vec![secret_id()];
        allow_rule.secret_types = vec!["login".into()];
        allow_rule.path_patterns = vec!["prod/**".into()];
        let allow = policy(Id::from_u128(10), allow_rule);
        let bindings = [binding(allow.id)];

        let exact = eval_with(
            std::slice::from_ref(&allow),
            &bindings,
            secret_request(AccessCapability::RevealField),
            &login,
            Some("password"),
            &[],
            None,
        );
        assert_eq!(exact.effect, Effect::Allow);

        let mut wrong_id = secret_request(AccessCapability::RevealField);
        wrong_id.secret_id = Some(Id::from_u128(999));
        let result = eval_with(
            std::slice::from_ref(&allow),
            &bindings,
            wrong_id,
            &login,
            Some("password"),
            &[],
            None,
        );
        assert_eq!(result.effect, Effect::Deny, "wrong immutable secret_id");

        let mut wrong_type = secret_request(AccessCapability::RevealField);
        wrong_type.secret_type = Some("ssh".into());
        let result = eval_with(
            std::slice::from_ref(&allow),
            &bindings,
            wrong_type,
            &login,
            Some("password"),
            &[],
            None,
        );
        assert_eq!(result.effect, Effect::Deny, "wrong secret_type");

        let mut wrong_path = secret_request(AccessCapability::RevealField);
        wrong_path.secret_key = SecretKey::parse("dev/login").ok();
        let result = eval_with(
            std::slice::from_ref(&allow),
            &bindings,
            wrong_path,
            &login,
            Some("password"),
            &[],
            None,
        );
        assert_eq!(result.effect, Effect::Deny, "path outside prod/**");
    }

    #[test]
    fn operational_pki_ssh_ca_jit_and_backend_requests_still_match() {
        let cases: [(AccessKind, AccessCapability, &str); 5] = [
            (AccessKind::Pki, AccessCapability::IssueCert, "backend:pki"),
            (AccessKind::SshCa, AccessCapability::Sign, "backend:ssh-ca"),
            (AccessKind::Pki, AccessCapability::RevokeCert, "backend:pki"),
            (AccessKind::Jit, AccessCapability::JitRequest, "backend:jit"),
            (
                AccessKind::Backend,
                AccessCapability::ReadMetadata,
                "backend:example",
            ),
        ];
        for (kind, capability, target) in cases {
            let mut allow_rule = rule(Effect::Allow, capability);
            allow_rule.targets = vec![target.into()];
            allow_rule.kinds = vec![kind];
            let allow = policy(Id::from_u128(10), allow_rule);
            let request = AccessRequest {
                targets: vec![target.into()],
                entry_id: Some("entry-1".into()),
                kind,
                capability,
                ..AccessRequest::default()
            };
            let result = evaluate(
                std::slice::from_ref(&allow),
                std::slice::from_ref(&binding(allow.id)),
                &principal(),
                &request,
                EmptyPolicy::Deny,
            );
            assert_eq!(
                result.effect,
                Effect::Allow,
                "{kind:?}/{capability:?} on {target}"
            );
            assert_eq!(result.reason, "allow");
        }
    }

    #[test]
    fn canonicalize_helper_resolves_aliases_to_canonical_targets() {
        let login = builtin("login");
        let ssh = builtin("ssh");
        let card = builtin("credit_card");
        let password = selector("password");
        let csv = selector("csv");
        let notes = selector("notes");
        let bogus = selector("bogus");
        assert_eq!(
            canonicalize_selector(&login, Some(&password), &[]).unwrap(),
            CanonicalSelector::Value
        );
        assert_eq!(
            canonicalize_selector(&ssh, Some(&password), &[]).unwrap(),
            CanonicalSelector::CustomField(FieldKey::parse("passphrase").unwrap())
        );
        assert_eq!(
            canonicalize_selector(&card, Some(&csv), &[]).unwrap(),
            CanonicalSelector::CustomField(FieldKey::parse("cvv").unwrap())
        );
        assert_eq!(
            canonicalize_selector(&login, None, &[]).unwrap(),
            CanonicalSelector::Value
        );
        assert_eq!(
            canonicalize_selector(&login, Some(&notes), &[]).unwrap(),
            CanonicalSelector::Notes
        );
        assert!(canonicalize_selector(&login, Some(&bogus), &[]).is_err());
    }
}

//! Named Mark 2 access policy documents.
//!
//! Shared by the native server authorization gates and additive backend integrations.
//! Policy rules are evaluated against canonical selectors: template aliases are resolved
//! to canonical targets (`value`, `username`, `url`, `notes`, a canonical custom
//! `field_key`, or `attachment:<name>`) before evaluation, so `#password` cannot bypass
//! a denial on `value`. Evaluation is pure and performs no I/O.
#![forbid(unsafe_code)]

pub mod dto;
pub mod eval;
pub mod scope;
pub use dto::*;
/// Authenticated evaluation context.
pub type PrincipalContext = Principal;
pub use eval::{
    AccessDecision, AccessRequest, Binding, EmptyPolicy, Policy, PolicyStatus, Principal,
    PrincipalKind, canonicalize_selector, evaluate, evaluate_with_selector, evaluate_with_template,
};
pub use scope::{
    CoreScopeResolver, ScopeError, ScopeResolver, ScopeSelection, ScopedActor, VerifiedPrincipal,
};
pub use vaelguard_core::{
    AttachmentKey, CanonicalSelector, FieldKey, SecretKey, VaultSecretTag, VgSelector,
    resolve_selector,
};

use std::collections::HashSet;
use std::hash::Hash;

use serde::{Deserialize, Serialize};
use vaelguard_core::{
    AgentPolicyMatcher, FieldKey as CoreFieldKey, Id, VaultSlug, VgUri, parse_tag_pair,
    validate_uuid_v7,
};

/// Maximum encoded document size.
pub const MAX_DOCUMENT_BYTES: usize = 16 * 1024;

/// Maximum number of `all_tags` pairs in one rule (`32`).
pub const MAX_ALL_TAGS_PER_RULE: usize = 32;
/// Maximum number of `secret_types` in one rule (`16`).
pub const MAX_SECRET_TYPES_PER_RULE: usize = 16;
/// Maximum number of `secret_ids` in one rule (`64`).
pub const MAX_SECRET_IDS_PER_RULE: usize = 64;
/// Maximum number of `field_keys` in one rule (`32`).
pub const MAX_FIELD_KEYS_PER_RULE: usize = 32;
/// Maximum number of `field_ids` in one rule (`64`).
pub const MAX_FIELD_IDS_PER_RULE: usize = 64;

/// An access policy's outcome.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// Permit a matching request.
    #[default]
    Allow,
    /// Deny a matching request.
    Deny,
}

/// Resource kind selected by a rule.
///
/// `Secret` is the Mark 2 native secret resource; `secret_type` matching on a rule
/// narrows it further (for example to `login` or `ssh`). `Pki`, `SshCa`, `Jit`, and
/// `Backend` are the operational resource kinds used by the PKI, SSH CA, JIT, and
/// remote-backend integrations. `Login`, `Note`, and `Passkey` are retained as the
/// search-surface kind names for the corresponding secret types.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessKind {
    /// Mark 2 native secret (any `secret_type` unless narrowed by a rule).
    #[default]
    Secret,
    /// Certificate.
    #[serde(alias = "certificate")]
    Cert,
    /// Key.
    Key,
    /// Login secret.
    Login,
    /// Note secret.
    Note,
    /// Passkey-holding secret.
    Passkey,
    /// PKI resource (TLS issuing CA).
    Pki,
    /// SSH certificate authority resource.
    SshCa,
    /// Just-in-time resource.
    Jit,
    /// Remote backend resource.
    Backend,
    /// Any kind.
    #[serde(rename = "*")]
    Any,
}

/// Closed set of policy capabilities.
///
/// The Mark 2 data-plane capabilities are `ReadMetadata`, `RevealField`,
/// `DownloadAttachment`, `Write`, `ReadHistory`, `SshSign`, `ManageAccessTags`, and
/// `Share`. A capability never implies another: `ReadMetadata` or `Write` never
/// implies `RevealField`, and `SshSign` is distinct from `RevealField` (signing with
/// an `ssh` secret never exports its private key) and from the operational `Sign`
/// capability used by the PKI/SSH-CA integrations. `Delete`, `Use`, `Sign`,
/// `IssueCert`, `RevokeCert`, the JIT capabilities, and `Admin` are the operational
/// capabilities required by the `pki`, `ssh_ca`, `jit`, and `remote`/`backend`
/// integrations.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessCapability {
    /// Read metadata and non-secret fields. Never implies `RevealField`.
    #[serde(alias = "read")]
    #[default]
    ReadMetadata,
    /// Reveal a decrypted field value (canonical target only).
    #[serde(alias = "reveal")]
    RevealField,
    /// Download an attachment blob.
    DownloadAttachment,
    /// Create or update.
    Write,
    /// Read version history.
    ReadHistory,
    /// Request SSH signing with an `ssh` secret without revealing it.
    SshSign,
    /// Modify policy-governed tag keys.
    ManageAccessTags,
    /// Issue expiring member-share links.
    Share,
    /// Delete (operational; remote/backend and vault item trash/delete paths).
    Delete,
    /// Use without revealing (operational agent path).
    Use,
    /// Sign (operational PKI/SSH-CA path; distinct from native `SshSign`).
    Sign,
    /// Issue a certificate (operational PKI path).
    IssueCert,
    /// Revoke a certificate (operational PKI/SSH-CA path).
    RevokeCert,
    /// Request just-in-time access.
    JitRequest,
    /// Approve just-in-time access.
    JitApprove,
    /// Revoke just-in-time access.
    JitRevoke,
    /// Administer policies.
    Admin,
}

impl AccessCapability {
    /// Legacy alias for [`Self::ReadMetadata`] (pre-Mark-2 wire/variant name).
    #[allow(non_upper_case_globals)]
    pub const Read: Self = Self::ReadMetadata;
    /// Legacy alias for [`Self::RevealField`] (pre-Mark-2 wire/variant name).
    #[allow(non_upper_case_globals)]
    pub const Reveal: Self = Self::RevealField;

    /// Every capability, in canonical order.
    pub const ALL: [Self; 17] = [
        Self::ReadMetadata,
        Self::RevealField,
        Self::DownloadAttachment,
        Self::Write,
        Self::ReadHistory,
        Self::SshSign,
        Self::ManageAccessTags,
        Self::Share,
        Self::Delete,
        Self::Use,
        Self::Sign,
        Self::IssueCert,
        Self::RevokeCert,
        Self::JitRequest,
        Self::JitApprove,
        Self::JitRevoke,
        Self::Admin,
    ];

    /// Stable canonical capability string (Mark 2 wire name).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadMetadata => "read_metadata",
            Self::RevealField => "reveal_field",
            Self::DownloadAttachment => "download_attachment",
            Self::Write => "write",
            Self::ReadHistory => "read_history",
            Self::SshSign => "ssh_sign",
            Self::ManageAccessTags => "manage_access_tags",
            Self::Share => "share",
            Self::Delete => "delete",
            Self::Use => "use",
            Self::Sign => "sign",
            Self::IssueCert => "issue_cert",
            Self::RevokeCert => "revoke_cert",
            Self::JitRequest => "jit_request",
            Self::JitApprove => "jit_approve",
            Self::JitRevoke => "jit_revoke",
            Self::Admin => "admin",
        }
    }

    /// Parse a single capability string from the closed set.
    ///
    /// Accepts the canonical Mark 2 names plus the legacy `read` and `reveal` aliases.
    ///
    /// # Errors
    /// Returns [`InvalidDocument`] for any unknown capability string.
    pub fn parse(raw: &str) -> Result<Self, InvalidDocument> {
        match raw {
            "read_metadata" | "read" => Ok(Self::ReadMetadata),
            "reveal_field" | "reveal" => Ok(Self::RevealField),
            "download_attachment" => Ok(Self::DownloadAttachment),
            "write" => Ok(Self::Write),
            "read_history" => Ok(Self::ReadHistory),
            "ssh_sign" => Ok(Self::SshSign),
            "manage_access_tags" => Ok(Self::ManageAccessTags),
            "share" => Ok(Self::Share),
            "delete" => Ok(Self::Delete),
            "use" => Ok(Self::Use),
            "sign" => Ok(Self::Sign),
            "issue_cert" => Ok(Self::IssueCert),
            "revoke_cert" => Ok(Self::RevokeCert),
            "jit_request" => Ok(Self::JitRequest),
            "jit_approve" => Ok(Self::JitApprove),
            "jit_revoke" => Ok(Self::JitRevoke),
            "admin" => Ok(Self::Admin),
            _ => Err(InvalidDocument),
        }
    }
}

/// A conjunction of resource constraints and a set of capabilities.
///
/// Every non-empty constraint must hold for the rule to match. `all_tags` is a
/// conjunction: the secret must carry **all** listed normalized `key=value` pairs.
/// `field_keys` holds canonical selector names only (`value`, `username`, `url`,
/// `notes`, a canonical custom `field_key`, or `attachment:<name>`); callers must
/// canonicalize template aliases before evaluation (see
/// [`evaluate_with_selector`]) so a raw alias such as
/// `csv` never stands in for the canonical `cvv`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    /// Rule outcome.
    pub effect: Effect,
    /// Resource targets; an empty list matches nothing.
    pub targets: Vec<String>,
    /// Exact entry identifiers; an empty list imposes no constraint.
    pub entry_ids: Vec<String>,
    /// Path patterns; an empty list imposes no constraint.
    pub path_patterns: Vec<String>,
    /// Resource kinds; an empty list matches nothing.
    pub kinds: Vec<AccessKind>,
    /// Permitted or denied capabilities.
    pub capabilities: Vec<AccessCapability>,
    /// Immutable secret identifiers; an empty list imposes no constraint.
    pub secret_ids: Vec<Id>,
    /// Exact `secret_type` tokens; an empty list imposes no constraint.
    pub secret_types: Vec<String>,
    /// Normalized `key=value` tag pairs that must **all** be present on the secret;
    /// an empty list imposes no constraint.
    pub all_tags: Vec<String>,
    /// Canonical field selector names; an empty list imposes no constraint.
    pub field_keys: Vec<String>,
    /// Immutable custom field identifiers; an empty list imposes no constraint.
    pub field_ids: Vec<Id>,
}

/// Versioned policy document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDocument {
    /// Document format version, currently 1.
    pub version: u8,
    /// Rules, in evaluation order.
    pub rules: Vec<PolicyRule>,
}

/// A malformed or noncanonical document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidDocument;

impl std::fmt::Display for InvalidDocument {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid access policy document")
    }
}

impl std::error::Error for InvalidDocument {}

fn unique_bounded<T: Eq + Hash>(values: &[T], max: usize) -> bool {
    values.len() <= max && values.iter().collect::<HashSet<_>>().len() == values.len()
}

/// Return whether `raw` is a valid `secret_type` token: `[a-z][a-z0-9_]{0,63}`.
pub(crate) fn valid_secret_type(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

/// Return whether `raw` is a valid canonical field selector name: a reserved target
/// or custom `field_key` (`[a-z][a-z0-9_]{0,63}`), or `attachment:<attachment_key>`.
pub(crate) fn valid_field_selector(raw: &str) -> bool {
    if let Some(attachment) = raw.strip_prefix("attachment:") {
        return vaelguard_core::AttachmentKey::parse(attachment).is_ok();
    }
    CoreFieldKey::parse(raw).is_ok()
}

/// Return whether `raw` is a canonical normalized `key=value` tag pair.
fn valid_all_tag(raw: &str) -> bool {
    match parse_tag_pair(raw) {
        Ok((key, value)) => raw == format!("{key}={value}"),
        Err(_) => false,
    }
}

fn valid_target(target: &str) -> bool {
    if target == "*" {
        return true;
    }
    if let Some(id) = target.strip_prefix("vault:") {
        return id
            .parse::<Id>()
            .is_ok_and(|id| validate_uuid_v7(id) && target == format!("vault:{id}"));
    }
    for prefix in ["slug:", "backend:", "pki:", "jit:", "ssh-ca:", "ssh_ca:"] {
        if let Some(slug) = target.strip_prefix(prefix) {
            return VaultSlug::parse(slug).is_ok();
        }
    }
    VgUri::parse(target).is_ok()
}

impl PolicyDocument {
    /// Validate a constructed document and its encoded size.
    ///
    /// # Errors
    /// Returns [`InvalidDocument`] if any constraint is violated.
    pub fn validate(&self) -> Result<(), InvalidDocument> {
        if self.version != 1 || !(1..=32).contains(&self.rules.len()) {
            return Err(InvalidDocument);
        }
        for rule in &self.rules {
            if !unique_bounded(&rule.targets, 32)
                || !unique_bounded(&rule.entry_ids, 64)
                || !unique_bounded(&rule.path_patterns, 16)
                || !unique_bounded(&rule.kinds, 32)
                || !unique_bounded(&rule.capabilities, 32)
                || !unique_bounded(&rule.secret_ids, MAX_SECRET_IDS_PER_RULE)
                || !unique_bounded(&rule.secret_types, MAX_SECRET_TYPES_PER_RULE)
                || !unique_bounded(&rule.all_tags, MAX_ALL_TAGS_PER_RULE)
                || !unique_bounded(&rule.field_keys, MAX_FIELD_KEYS_PER_RULE)
                || !unique_bounded(&rule.field_ids, MAX_FIELD_IDS_PER_RULE)
                || !rule.targets.iter().all(|target| valid_target(target))
                || !rule.entry_ids.iter().all(|id| {
                    !id.is_empty() && id.len() <= 1024 && !id.chars().any(char::is_control)
                })
                || !rule.secret_ids.iter().all(|id| !id.is_nil())
                || !rule.field_ids.iter().all(|id| !id.is_nil())
                || !rule.secret_types.iter().all(|t| valid_secret_type(t))
                || !rule.all_tags.iter().all(|tag| valid_all_tag(tag))
                || !rule.field_keys.iter().all(|key| valid_field_selector(key))
                || !rule
                    .path_patterns
                    .iter()
                    .all(|pattern| AgentPolicyMatcher::validate_path_pattern(pattern).is_ok())
            {
                return Err(InvalidDocument);
            }
        }
        let encoded = serde_json::to_vec(self).map_err(|_| InvalidDocument)?;
        if encoded.len() > MAX_DOCUMENT_BYTES {
            return Err(InvalidDocument);
        }
        Ok(())
    }

    /// Parse a stored document, requiring its exact canonical JSON representation.
    ///
    /// # Errors
    /// Returns [`InvalidDocument`] for invalid, oversized, or noncanonical JSON.
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self, InvalidDocument> {
        if bytes.len() > MAX_DOCUMENT_BYTES {
            return Err(InvalidDocument);
        }
        let document: Self = serde_json::from_slice(bytes).map_err(|_| InvalidDocument)?;
        document.validate()?;
        if serde_json::to_vec(&document).map_err(|_| InvalidDocument)? != bytes {
            return Err(InvalidDocument);
        }
        Ok(document)
    }

    /// Serialize a validated document in canonical form.
    ///
    /// # Errors
    /// Returns [`InvalidDocument`] if validation or serialization fails.
    pub fn canonical_json(&self) -> Result<String, InvalidDocument> {
        self.validate()?;
        serde_json::to_string(self).map_err(|_| InvalidDocument)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document() -> PolicyDocument {
        PolicyDocument {
            version: 1,
            rules: vec![PolicyRule {
                effect: Effect::Allow,
                targets: vec!["backend:example".into()],
                entry_ids: vec!["external-id".into()],
                path_patterns: vec!["db/**".into()],
                kinds: vec![AccessKind::Cert],
                capabilities: vec![AccessCapability::ReadMetadata],
                ..PolicyRule::default()
            }],
        }
    }

    #[test]
    fn canonical_round_trip_and_unknown_fields() {
        let json = document().canonical_json().unwrap();
        assert_eq!(
            PolicyDocument::parse_canonical(json.as_bytes()),
            Ok(document())
        );
        assert!(PolicyDocument::parse_canonical(format!(" {json}").as_bytes()).is_err());
        assert!(
            PolicyDocument::parse_canonical(
                json.replace("\"version\":1", "\"version\":1,\"extra\":1")
                    .as_bytes()
            )
            .is_err()
        );
    }

    #[test]
    fn duplicate_invalid_and_wildcard_capability_rejected() {
        let mut policy = document();
        policy.rules[0].targets.push("backend:example".into());
        assert!(policy.validate().is_err());
        policy.rules[0].targets = vec!["backend:INVALID".into()];
        assert!(policy.validate().is_err());
        let json = document()
            .canonical_json()
            .unwrap()
            .replace("\"read_metadata\"", "\"*\"");
        assert!(PolicyDocument::parse_canonical(json.as_bytes()).is_err());
    }

    #[test]
    fn certificate_alias_serializes_to_cert() {
        let json = document().canonical_json().unwrap();
        let alias = json.replace("\"cert\"", "\"certificate\"");
        let decoded: PolicyDocument = serde_json::from_str(&alias).unwrap();
        assert_eq!(decoded.canonical_json().unwrap(), json);
        assert!(PolicyDocument::parse_canonical(alias.as_bytes()).is_err());
    }

    #[test]
    fn legacy_read_and_reveal_aliases_canonicalize_to_mark2_names() {
        let json = document().canonical_json().unwrap();
        let alias = json.replace("\"read_metadata\"", "\"read\"");
        let decoded: PolicyDocument = serde_json::from_str(&alias).unwrap();
        assert_eq!(
            decoded.rules[0].capabilities,
            vec![AccessCapability::ReadMetadata]
        );
        assert_eq!(decoded.canonical_json().unwrap(), json);
        assert!(PolicyDocument::parse_canonical(alias.as_bytes()).is_err());
        assert_eq!(
            AccessCapability::parse("reveal"),
            Ok(AccessCapability::RevealField)
        );
        assert_eq!(
            AccessCapability::parse("ssh_sign"),
            Ok(AccessCapability::SshSign)
        );
        assert_eq!(AccessCapability::parse("bogus"), Err(InvalidDocument));
    }

    #[test]
    fn mark2_rule_fields_validate_canonically() {
        let mut policy = document();
        policy.rules[0].all_tags = vec!["env=prod".into(), "team=core".into()];
        policy.rules[0].secret_types = vec!["login".into()];
        policy.rules[0].secret_ids = vec![Id::from_u128(77)];
        policy.rules[0].field_keys =
            vec!["value".into(), "cvv".into(), "attachment:crt.pem".into()];
        policy.rules[0].field_ids = vec![Id::from_u128(78)];
        assert!(policy.validate().is_ok());
        let json = policy.canonical_json().unwrap();
        assert!(json.contains("\"all_tags\":[\"env=prod\",\"team=core\"]"));

        policy.rules[0].all_tags = vec!["prod".into()];
        assert!(policy.validate().is_err(), "bare tag without '=' rejected");
        policy.rules[0].all_tags = vec!["env = prod".into()];
        assert!(policy.validate().is_err(), "non-canonical spacing rejected");
        policy.rules[0].all_tags = vec!["env=prod".into()];
        policy.rules[0].secret_types = vec!["Login".into()];
        assert!(policy.validate().is_err(), "uppercase secret_type rejected");
        policy.rules[0].secret_types = vec!["login".into()];
        policy.rules[0].field_keys = vec!["attachment:..".into()];
        assert!(policy.validate().is_err(), "traversal attachment rejected");
        policy.rules[0].field_keys = vec!["Password".into()];
        assert!(policy.validate().is_err(), "uppercase field_key rejected");
        policy.rules[0].field_keys = vec!["value".into()];
        policy.rules[0].secret_ids = vec![Id::nil()];
        assert!(policy.validate().is_err(), "ROOT secret_id rejected");
    }

    #[test]
    fn operational_kinds_and_targets_are_valid() {
        for kind in [
            AccessKind::Pki,
            AccessKind::SshCa,
            AccessKind::Jit,
            AccessKind::Backend,
        ] {
            let mut policy = document();
            policy.rules[0].kinds = vec![kind];
            assert!(policy.validate().is_ok(), "{kind:?}");
        }
        for target in [
            "backend:pki",
            "backend:ssh-ca",
            "backend:jit",
            "pki:ca-1",
            "jit:pool-1",
        ] {
            let mut policy = document();
            policy.rules[0].targets = vec![target.into()];
            assert!(policy.validate().is_ok(), "{target}");
        }
    }
}

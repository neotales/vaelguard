//! Named access policy documents.
//!
//! Shared by the native server authorization gates and additive backend integrations.
#![forbid(unsafe_code)]

pub mod dto;
pub mod eval;
pub use dto::*;
/// Authenticated evaluation context.
pub type PrincipalContext = Principal;
pub use eval::{
    AccessDecision, AccessRequest, Binding, EmptyPolicy, Policy, PolicyStatus, Principal,
    PrincipalKind, evaluate,
};

use std::collections::HashSet;
use std::hash::Hash;

use serde::{Deserialize, Serialize};
use vaelguard_core::{AgentPolicyMatcher, Id, VaultSlug, VgUri, validate_uuid_v7};

/// Maximum encoded document size.
pub const MAX_DOCUMENT_BYTES: usize = 16 * 1024;

/// An access policy's outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// Permit a matching request.
    Allow,
    /// Deny a matching request.
    Deny,
}

/// Resource kind selected by a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessKind {
    /// Opaque secret.
    Secret,
    /// Certificate.
    #[serde(alias = "certificate")]
    Cert,
    /// Key.
    Key,
    /// Login.
    Login,
    /// Note.
    Note,
    /// Passkey.
    Passkey,
    /// PKI resource.
    Pki,
    /// Just-in-time resource.
    Jit,
    /// Any kind.
    #[serde(rename = "*")]
    Any,
}

/// Closed set of policy capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessCapability {
    /// Read metadata.
    Read,
    /// Reveal secret material.
    Reveal,
    /// Create or update.
    Write,
    /// Delete.
    Delete,
    /// Use without revealing.
    Use,
    /// Sign.
    Sign,
    /// Issue a certificate.
    IssueCert,
    /// Revoke a certificate.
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

/// A conjunction of resource constraints and a set of capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

fn valid_target(target: &str) -> bool {
    if target == "*" {
        return true;
    }
    if let Some(id) = target.strip_prefix("vault:") {
        return id
            .parse::<Id>()
            .is_ok_and(|id| validate_uuid_v7(id) && target == format!("vault:{id}"));
    }
    if let Some(slug) = target
        .strip_prefix("slug:")
        .or_else(|| target.strip_prefix("backend:"))
    {
        return VaultSlug::parse(slug).is_ok();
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
                || !rule.targets.iter().all(|target| valid_target(target))
                || !rule.entry_ids.iter().all(|id| {
                    !id.is_empty() && id.len() <= 1024 && !id.chars().any(char::is_control)
                })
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
                capabilities: vec![AccessCapability::Read],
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
            .replace("\"read\"", "\"*\"");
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
}

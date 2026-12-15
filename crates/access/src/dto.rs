//! Policy wire types and persistence records. These contain metadata, never secret values.
#![allow(missing_docs)]

use serde::{Deserialize, Serialize};
use vaelguard_core::{ActorKind, Id, Timestamp};

use crate::{
    AccessCapability, AccessDecision, AccessKind, Effect, PolicyDocument, Principal, PrincipalKind,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchTagDto {
    pub key: String,
    pub value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHitDto {
    pub source: String,
    pub source_id: Option<String>,
    pub source_name: String,
    pub kind: AccessKind,
    pub id: String,
    pub path: String,
    pub title: Option<String>,
    pub tags: Vec<SearchTagDto>,
    pub expires_at: Option<String>,
    pub status: String,
    pub matched: Vec<String>,
    pub uri: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResponseDto {
    pub hits: Vec<SearchHitDto>,
    /// Remote providers expose bounded listings, not stable cursors. True when
    /// such a source was searched; it never depends on denied candidate counts.
    pub incomplete: bool,
}

impl AccessPolicyRecord {
    #[must_use]
    pub fn evaluation_policy(&self) -> crate::Policy {
        crate::Policy {
            id: self.id,
            scope_id: self.scope_id,
            priority: self.priority,
            document: self.document.clone(),
            status: if self.revoked_at.is_some() {
                crate::PolicyStatus::Revoked
            } else {
                match self.status.as_str() {
                    "active" => crate::PolicyStatus::Active,
                    "disabled" => crate::PolicyStatus::Disabled,
                    _ => crate::PolicyStatus::Revoked,
                }
            },
        }
    }
}

impl AccessPolicyBindingRecord {
    #[must_use]
    pub fn evaluation_binding(&self) -> crate::Binding {
        crate::Binding {
            scope_id: self.scope_id,
            policy_id: self.policy_id,
            kind: self.principal_kind,
            principal_id: self.principal_id,
            external_name: self.external_name.clone(),
            revoked: self.revoked_at.is_some(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatePolicyRequestDto {
    pub name: String,
    pub description: Option<String>,
    #[serde(default)]
    pub priority: i64,
    pub document: PolicyDocument,
    #[serde(default)]
    pub bind_caller: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdatePolicyRequestDto {
    pub name: String,
    pub description: Option<String>,
    #[serde(default)]
    pub priority: i64,
    pub document: PolicyDocument,
    pub row_version: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PolicyDto {
    pub id: Id,
    pub scope_id: Id,
    pub name: String,
    pub description: Option<String>,
    pub priority: i64,
    pub status: String,
    pub document: PolicyDocument,
    pub created_at: String,
    pub updated_at: String,
    pub revoked_at: Option<String>,
    pub row_version: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatePolicyBindingRequestDto {
    pub principal_kind: PrincipalKind,
    pub principal_id: Option<Id>,
    pub external_name: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PolicyBindingDto {
    pub id: Id,
    pub policy_id: Id,
    pub scope_id: Id,
    pub principal_kind: PrincipalKind,
    pub principal_id: Option<Id>,
    pub external_name: Option<String>,
    pub created_at: String,
    pub revoked_at: Option<String>,
    pub row_version: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluatePolicyRequestDto {
    pub target: String,
    pub entry_id: Option<String>,
    pub path: Option<String>,
    pub kind: AccessKind,
    pub capability: AccessCapability,
    pub principal: Option<Principal>,
    #[serde(default)]
    pub scope_id: Option<Id>,
    #[serde(default)]
    pub secret_id: Option<Id>,
    #[serde(default)]
    pub secret_type: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub field_key: Option<String>,
    #[serde(default)]
    pub field_id: Option<Id>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AccessDecisionDto {
    pub effect: Effect,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_policy_id: Option<Id>,
}

impl From<AccessDecision> for AccessDecisionDto {
    fn from(value: AccessDecision) -> Self {
        Self {
            effect: value.effect,
            reason: value.reason.into(),
            matched_policy_id: value.matched_policy_id,
        }
    }
}

#[derive(Clone)]
pub struct AccessPolicyRecord {
    pub id: Id,
    pub scope_id: Id,
    pub name: String,
    pub description: Option<String>,
    pub document: String,
    pub priority: i64,
    pub status: String,
    pub created_by_kind: ActorKind,
    pub created_by_id: Option<Id>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub revoked_at: Option<Timestamp>,
    pub row_version: u64,
}

#[derive(Clone)]
pub struct AccessPolicyBindingRecord {
    pub id: Id,
    pub scope_id: Id,
    pub policy_id: Id,
    pub principal_kind: PrincipalKind,
    pub principal_id: Option<Id>,
    pub external_name: Option<String>,
    pub created_at: Timestamp,
    pub revoked_at: Option<Timestamp>,
    pub row_version: u64,
}

macro_rules! redacted_debug {
    ($($ty:ty),+ $(,)?) => {$(
        impl std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($ty), "([redacted])"))
            }
        }
    )+};
}
redacted_debug!(
    PolicyDto,
    CreatePolicyRequestDto,
    UpdatePolicyRequestDto,
    PolicyBindingDto,
    CreatePolicyBindingRequestDto,
    EvaluatePolicyRequestDto,
    AccessDecisionDto,
    AccessPolicyRecord,
    AccessPolicyBindingRecord
);

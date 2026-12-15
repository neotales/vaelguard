//! Core custody & key-slot extension seams (Mark 2 §6).
//!
//! [`CustodyPolicy`] validates a requested key-slot intent after authorization passes.
//! The Core default, [`CoreCustodyPolicy`], permits the standard Core slots
//! (`ServerKek`, `UserPassphrase`, `UserPrincipal`, `LocalUnlock`) and strictly refuses
//! `OrgEscrowQuorum` — Locked Decision 4: zero org key escrow in Core.
//!
//! [`KeySlotProvider`] is the Enterprise composition seam: an EE binary supplies validated
//! slot metadata through it without ever creating a server unwrap path for client-only
//! (`client_e2ee_double`) inner keys. Core never depends on EE; a missing or failing EE
//! hook fails closed.

use std::fmt;

use vaelguard_core::{Id, ROOT_UUID};

/// Intended custody kind for a new, rekeyed, or changed key slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SlotIntent {
    /// Server KEK slot (`server_sealed` at-rest key).
    ServerKek,
    /// User passphrase-derived slot (Argon2id / PBKDF2 KDF).
    UserPassphrase,
    /// User principal X25519 slot.
    UserPrincipal,
    /// Composite local unlock slot (`vault_local_unlock_slot` / `VGDB1` slot).
    LocalUnlock,
    /// Opt-in 2-of-3 organization quorum escrow slot (Enterprise only; absent from Core).
    OrgEscrowQuorum,
}

impl SlotIntent {
    /// Stable lowercase wire/SQL label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ServerKek => "server_kek",
            Self::UserPassphrase => "user_passphrase",
            Self::UserPrincipal => "user_principal",
            Self::LocalUnlock => "local_unlock",
            Self::OrgEscrowQuorum => "org_escrow_quorum",
        }
    }

    /// Whether Core permits this intent (every intent except `OrgEscrowQuorum`).
    #[must_use]
    pub const fn is_core_permitted(self) -> bool {
        !matches!(self, Self::OrgEscrowQuorum)
    }
}

impl fmt::Display for SlotIntent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Outcome of a custody decision for one slot intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustodyDecision {
    /// The slot intent is permitted.
    Allowed,
    /// The slot intent is refused for a sanitized static reason.
    Refused(CustodyError),
}

impl CustodyDecision {
    /// Returns `true` when the decision allows the slot intent.
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allowed)
    }
}

/// Sanitized custody refusal categories. Variants carry no identifiers, key material,
/// or policy internals, so messages are safe to surface to callers and audit logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CustodyError {
    /// Organization quorum escrow slots do not exist in Core (Locked Decision 4).
    OrgEscrowQuorumNotSupported,
    /// The supplied `scope_id` is the reserved all-zero root identifier.
    InvalidScopeId,
    /// The supplied `vault_id` is the reserved all-zero root identifier.
    InvalidVaultId,
}

impl CustodyError {
    /// Stable static category code for logs and wire error mapping.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::OrgEscrowQuorumNotSupported => "org_escrow_quorum_not_supported_in_core",
            Self::InvalidScopeId => "invalid_scope_id",
            Self::InvalidVaultId => "invalid_vault_id",
        }
    }
}

impl fmt::Display for CustodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::OrgEscrowQuorumNotSupported => {
                "organization quorum escrow slots are not available in Core"
            }
            Self::InvalidScopeId => "invalid scope identifier",
            Self::InvalidVaultId => "invalid vault identifier",
        };
        f.write_str(message)
    }
}

impl std::error::Error for CustodyError {}

/// Validates key-slot intent on create, rekey, or slot change after authorization passes.
///
/// Implementations must fail closed: an intent they do not explicitly recognize and
/// permit must be refused.
pub trait CustodyPolicy {
    /// Validate `intent` for `(scope_id, vault_id)`.
    ///
    /// # Errors
    /// Returns a sanitized [`CustodyError`] when the intent is refused for this scope/vault.
    fn validate_slot_intent(
        &self,
        scope_id: Id,
        vault_id: Id,
        intent: SlotIntent,
    ) -> Result<(), CustodyError>;

    /// Decide `intent` for `(scope_id, vault_id)` as a [`CustodyDecision`].
    #[must_use]
    fn decide_slot_intent(
        &self,
        scope_id: Id,
        vault_id: Id,
        intent: SlotIntent,
    ) -> CustodyDecision {
        match self.validate_slot_intent(scope_id, vault_id, intent) {
            Ok(()) => CustodyDecision::Allowed,
            Err(err) => CustodyDecision::Refused(err),
        }
    }
}

/// Validated slot metadata supplied by a [`KeySlotProvider`].
///
/// `server_unwrap_path` records whether a server-side unwrap path may exist for this
/// slot at all. Providers for client-only `client_e2ee_double` inner keys must supply
/// metadata with `server_unwrap_path = false`; the server must never be given a path to
/// unwrap an inner key it cannot legitimately hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeySlotMetadata {
    /// Single-instance `vault_scope.id` this slot belongs to.
    pub scope_id: Id,
    /// Vault the slot wraps a DEK for.
    pub vault_id: Id,
    /// Key-slot row identifier.
    pub slot_id: Id,
    /// DEK epoch key identifier this slot wraps.
    pub key_id: Id,
    /// DEK epoch this slot wraps.
    pub epoch: u32,
    /// Custody intent this metadata was validated for.
    pub intent: SlotIntent,
    /// Whether a server-side unwrap path may exist for this slot.
    pub server_unwrap_path: bool,
}

/// Supplies validated key-slot metadata for Enterprise composition.
///
/// A provider validates the [`SlotIntent`] through its [`CustodyPolicy`] before
/// returning metadata, and must never return a server-unwrap path for a client-only
/// E2EE inner key.
pub trait KeySlotProvider {
    /// Return validated slot metadata for `(scope_id, vault_id, intent)`.
    ///
    /// # Errors
    /// Returns a sanitized [`CustodyError`] when the intent is refused or no validated
    /// slot metadata exists for it.
    fn validated_slot_metadata(
        &self,
        scope_id: Id,
        vault_id: Id,
        intent: SlotIntent,
    ) -> Result<KeySlotMetadata, CustodyError>;
}

/// Default Core custody policy: permits the standard Core slots and strictly refuses
/// `OrgEscrowQuorum` (Locked Decision 4 — zero org key escrow in Core).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct CoreCustodyPolicy;

impl CustodyPolicy for CoreCustodyPolicy {
    fn validate_slot_intent(
        &self,
        scope_id: Id,
        vault_id: Id,
        intent: SlotIntent,
    ) -> Result<(), CustodyError> {
        if scope_id == ROOT_UUID {
            return Err(CustodyError::InvalidScopeId);
        }
        if vault_id == ROOT_UUID {
            return Err(CustodyError::InvalidVaultId);
        }
        match intent {
            SlotIntent::ServerKek
            | SlotIntent::UserPassphrase
            | SlotIntent::UserPrincipal
            | SlotIntent::LocalUnlock => Ok(()),
            SlotIntent::OrgEscrowQuorum => Err(CustodyError::OrgEscrowQuorumNotSupported),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_policy_rejects_org_escrow_quorum() {
        let policy = CoreCustodyPolicy;
        let (scope, vault) = (Id::now_v7(), Id::now_v7());
        assert_eq!(
            policy.validate_slot_intent(scope, vault, SlotIntent::OrgEscrowQuorum),
            Err(CustodyError::OrgEscrowQuorumNotSupported)
        );
        assert_eq!(
            policy.decide_slot_intent(scope, vault, SlotIntent::OrgEscrowQuorum),
            CustodyDecision::Refused(CustodyError::OrgEscrowQuorumNotSupported)
        );
        assert!(!SlotIntent::OrgEscrowQuorum.is_core_permitted());
    }

    #[test]
    fn core_policy_accepts_core_slot_intents() {
        let policy = CoreCustodyPolicy;
        let (scope, vault) = (Id::now_v7(), Id::now_v7());
        for intent in [
            SlotIntent::ServerKek,
            SlotIntent::UserPassphrase,
            SlotIntent::UserPrincipal,
            SlotIntent::LocalUnlock,
        ] {
            assert_eq!(policy.validate_slot_intent(scope, vault, intent), Ok(()));
            assert_eq!(
                policy.decide_slot_intent(scope, vault, intent),
                CustodyDecision::Allowed
            );
            assert!(intent.is_core_permitted());
        }
    }

    #[test]
    fn core_policy_rejects_root_scope_and_vault() {
        let policy = CoreCustodyPolicy;
        assert_eq!(
            policy.validate_slot_intent(ROOT_UUID, Id::now_v7(), SlotIntent::ServerKek),
            Err(CustodyError::InvalidScopeId)
        );
        assert_eq!(
            policy.validate_slot_intent(Id::now_v7(), ROOT_UUID, SlotIntent::LocalUnlock),
            Err(CustodyError::InvalidVaultId)
        );
    }

    #[test]
    fn custody_error_messages_are_static_and_sanitized() {
        for err in [
            CustodyError::OrgEscrowQuorumNotSupported,
            CustodyError::InvalidScopeId,
            CustodyError::InvalidVaultId,
        ] {
            let message = err.to_string();
            assert_ne!(message, "");
            assert_ne!(err.code(), "");
            assert!(!message.contains("quorum") || err.code().contains("org_escrow"));
        }
        assert_eq!(
            CustodyError::OrgEscrowQuorumNotSupported.to_string(),
            "organization quorum escrow slots are not available in Core"
        );
    }

    /// Minimal in-test provider proving the EE seam shape: custody-validated metadata
    /// with no server unwrap path for client-only inner slots.
    struct ClientOnlyProvider;

    impl KeySlotProvider for ClientOnlyProvider {
        fn validated_slot_metadata(
            &self,
            scope_id: Id,
            vault_id: Id,
            intent: SlotIntent,
        ) -> Result<KeySlotMetadata, CustodyError> {
            CoreCustodyPolicy.validate_slot_intent(scope_id, vault_id, intent)?;
            Ok(KeySlotMetadata {
                scope_id,
                vault_id,
                slot_id: Id::now_v7(),
                key_id: Id::now_v7(),
                epoch: 1,
                intent,
                server_unwrap_path: false,
            })
        }
    }

    #[test]
    fn key_slot_provider_seam_validates_through_custody_policy() {
        let provider = ClientOnlyProvider;
        let (scope, vault) = (Id::now_v7(), Id::now_v7());
        let metadata = provider
            .validated_slot_metadata(scope, vault, SlotIntent::UserPrincipal)
            .expect("core intent metadata");
        assert_eq!(metadata.scope_id, scope);
        assert_eq!(metadata.vault_id, vault);
        assert!(!metadata.server_unwrap_path);
        assert_eq!(
            provider.validated_slot_metadata(scope, vault, SlotIntent::OrgEscrowQuorum),
            Err(CustodyError::OrgEscrowQuorumNotSupported)
        );
    }
}

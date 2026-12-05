//! Purely in-memory entry filter chips, group scoping, KV tag filters, and search.
//!
//! Filtering never triggers SQLite queries or secret re-decryption (`INV-UI-01`).

use vaelguard_core::api::SecretSummaryDto;
use vaelguard_core::{Id, KeyUsage, VaultSecretKind};

/// Horizontal filter chips shown above the entry list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EntryFilterChip {
    /// All entry kinds.
    #[default]
    All,
    /// `Secret` items.
    Secrets,
    /// `Login` items.
    Logins,
    /// `Certificate` items.
    Certificates,
    /// `Key` items with `KeyUsage::Ssh`.
    SshKeys,
    /// `Key` items with `KeyUsage::Age`.
    AgeKeys,
    /// `Key` items with `Tls`, `Signing`, `Symmetric`, `Pgp`, or unknown/legacy usage.
    OtherKeys,
    /// `Note` items.
    Notes,
    /// `Passkey` items.
    Passkeys,
    /// All `Key` items regardless of `KeyUsage` (for `set_kind_filter(Some(Key))` compatibility).
    AllKeys,
}

impl EntryFilterChip {
    /// All 9 user-facing filter chips rendered in the list header bar.
    pub const USER_CHIPS: [Self; 9] = [
        Self::All,
        Self::Secrets,
        Self::Logins,
        Self::Certificates,
        Self::SshKeys,
        Self::AgeKeys,
        Self::OtherKeys,
        Self::Notes,
        Self::Passkeys,
    ];

    /// Display label for the chip.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Secrets => "Secrets",
            Self::Logins => "Logins",
            Self::Certificates => "Certificates",
            Self::SshKeys => "SSH Keys",
            Self::AgeKeys => "age Keys",
            Self::OtherKeys => "Other Keys",
            Self::Notes => "Notes",
            Self::Passkeys => "Passkeys",
            Self::AllKeys => "Keys",
        }
    }

    /// Stable AccessKit key for automated UI tests.
    #[must_use]
    pub const fn a11y_key(self) -> &'static str {
        match self {
            Self::All => "kind-all",
            Self::Secrets => "kind-secret",
            Self::Logins => "kind-login",
            Self::Certificates => "kind-certificate",
            Self::SshKeys => "filter-ssh-keys",
            Self::AgeKeys => "filter-age-keys",
            Self::OtherKeys => "filter-other-keys",
            Self::Notes => "kind-note",
            Self::Passkeys => "kind-passkey",
            Self::AllKeys => "kind-key",
        }
    }

    /// Map an optional [`VaultSecretKind`] to a matching [`EntryFilterChip`].
    #[must_use]
    pub const fn from_kind(kind: Option<VaultSecretKind>) -> Self {
        match kind {
            None => Self::All,
            Some(VaultSecretKind::Secret) => Self::Secrets,
            Some(VaultSecretKind::Login) => Self::Logins,
            Some(VaultSecretKind::Certificate) => Self::Certificates,
            Some(VaultSecretKind::Key) => Self::AllKeys,
            Some(VaultSecretKind::Note) => Self::Notes,
            Some(VaultSecretKind::Passkey) => Self::Passkeys,
        }
    }

    /// Map back to an optional [`VaultSecretKind`] if the chip corresponds to a single kind.
    #[must_use]
    pub const fn as_kind(self) -> Option<VaultSecretKind> {
        match self {
            Self::All => None,
            Self::Secrets => Some(VaultSecretKind::Secret),
            Self::Logins => Some(VaultSecretKind::Login),
            Self::Certificates => Some(VaultSecretKind::Certificate),
            Self::SshKeys | Self::AgeKeys | Self::OtherKeys | Self::AllKeys => {
                Some(VaultSecretKind::Key)
            }
            Self::Notes => Some(VaultSecretKind::Note),
            Self::Passkeys => Some(VaultSecretKind::Passkey),
        }
    }

    /// Return `true` if `item` matches this filter chip.
    #[must_use]
    pub fn matches(self, item: &SecretSummaryDto) -> bool {
        match self {
            Self::All => true,
            Self::Secrets => item.secret_kind == VaultSecretKind::Secret,
            Self::Logins => item.secret_kind == VaultSecretKind::Login,
            Self::Certificates => item.secret_kind == VaultSecretKind::Certificate,
            Self::SshKeys => {
                item.secret_kind == VaultSecretKind::Key && item.key_usage == Some(KeyUsage::Ssh)
            }
            Self::AgeKeys => {
                item.secret_kind == VaultSecretKind::Key && item.key_usage == Some(KeyUsage::Age)
            }
            Self::OtherKeys => {
                item.secret_kind == VaultSecretKind::Key
                    && !matches!(item.key_usage, Some(KeyUsage::Ssh | KeyUsage::Age))
            }
            Self::Notes => item.secret_kind == VaultSecretKind::Note,
            Self::Passkeys => item.secret_kind == VaultSecretKind::Passkey,
            Self::AllKeys => item.secret_kind == VaultSecretKind::Key,
        }
    }
}

/// Group scoping filter for the sidebar tree (`All Items`, `Root (No Group)`, or specific Group).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FolderScope {
    /// Show items across all groups and root.
    #[default]
    All,
    /// Show only ungrouped root items (`folder_id == None`).
    RootOnly,
    /// Show items inside a specific group ID.
    Folder(Id),
}

impl FolderScope {
    /// Return the selected folder ID if [`Self::Folder`].
    #[must_use]
    pub const fn folder_id(self) -> Option<Id> {
        match self {
            Self::Folder(id) => Some(id),
            Self::All | Self::RootOnly => None,
        }
    }
}

//! Purely in-memory entry filter chips, group scoping, KV tag filters, and search.
//!
//! Filtering never triggers SQLite queries or secret re-decryption (`INV-UI-01`).
//! Chips match Mark 2 `secret_type` template identifiers (`login`, `api_key`,
//! `ssh`, ...); certs and keys live in disjoint top-level domains and are
//! filtered by [`DomainView`](crate::state::DomainView), not by these chips.

use vaelguard_core::Id;
use vaelguard_core::api::SecretSummaryDto;

/// Horizontal filter chips shown above the entry list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EntryFilterChip {
    /// All secret templates.
    #[default]
    All,
    /// `login` template secrets.
    Logins,
    /// `api_key` template secrets.
    ApiKeys,
    /// `ssh` template secrets.
    SshKeys,
    /// `device` template secrets.
    Devices,
    /// `wifi` template secrets.
    Wifi,
    /// `database` template secrets.
    Databases,
    /// `credit_card` template secrets.
    CreditCards,
    /// `bank_account` template secrets.
    BankAccounts,
    /// `ssn` template secrets.
    Ssn,
    /// Secrets carrying a sealed `passkey` field name is not a template; this
    /// chip matches `login` secrets whose tags/fields are inspected by the
    /// caller via search metadata. Kept for UI parity with the pre-Mark-2
    /// passkey chip; prefer [`Self::Logins`] plus a `passkey` field search.
    Passkeys,
    /// User-defined `custom_<uuid32hex>` template secrets.
    Custom,
}

impl EntryFilterChip {
    /// User-facing chips (the nine built-in templates plus custom).
    pub const USER_CHIPS: [Self; 11] = [
        Self::All,
        Self::Logins,
        Self::ApiKeys,
        Self::SshKeys,
        Self::Devices,
        Self::Wifi,
        Self::Databases,
        Self::CreditCards,
        Self::BankAccounts,
        Self::Ssn,
        Self::Custom,
    ];

    /// All chips in declaration order.
    pub const ALL: [Self; 12] = [
        Self::All,
        Self::Logins,
        Self::ApiKeys,
        Self::SshKeys,
        Self::Devices,
        Self::Wifi,
        Self::Databases,
        Self::CreditCards,
        Self::BankAccounts,
        Self::Ssn,
        Self::Passkeys,
        Self::Custom,
    ];

    /// Display label for the chip.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Logins => "Logins",
            Self::ApiKeys => "API Keys",
            Self::SshKeys => "SSH",
            Self::Devices => "Devices",
            Self::Wifi => "Wi-Fi",
            Self::Databases => "Databases",
            Self::CreditCards => "Cards",
            Self::BankAccounts => "Bank",
            Self::Ssn => "SSN",
            Self::Passkeys => "Passkeys",
            Self::Custom => "Custom",
        }
    }

    /// Stable AccessKit key for automated UI tests.
    #[must_use]
    pub const fn a11y_key(self) -> &'static str {
        match self {
            Self::All => "kind-all",
            Self::Logins => "kind-login",
            Self::ApiKeys => "kind-api_key",
            Self::SshKeys => "kind-ssh",
            Self::Devices => "kind-device",
            Self::Wifi => "kind-wifi",
            Self::Databases => "kind-database",
            Self::CreditCards => "kind-credit_card",
            Self::BankAccounts => "kind-bank_account",
            Self::Ssn => "kind-ssn",
            Self::Passkeys => "kind-passkey",
            Self::Custom => "kind-custom",
        }
    }

    /// Map an optional Mark 2 `secret_type` to a matching [`EntryFilterChip`].
    #[must_use]
    pub fn from_secret_type(secret_type: Option<&str>) -> Self {
        match secret_type {
            None => Self::All,
            Some("login") => Self::Logins,
            Some("api_key") => Self::ApiKeys,
            Some("ssh") => Self::SshKeys,
            Some("device") => Self::Devices,
            Some("wifi") => Self::Wifi,
            Some("database") => Self::Databases,
            Some("credit_card") => Self::CreditCards,
            Some("bank_account") => Self::BankAccounts,
            Some("ssn") => Self::Ssn,
            Some(other) if other.starts_with("custom_") => Self::Custom,
            Some(_) => Self::Custom,
        }
    }

    /// Map back to the Mark 2 `secret_type` this chip selects, if any.
    /// [`Self::Passkeys`] and [`Self::Custom`] have no single built-in type.
    #[must_use]
    pub const fn as_secret_type(self) -> Option<&'static str> {
        match self {
            Self::All | Self::Passkeys | Self::Custom => None,
            Self::Logins => Some("login"),
            Self::ApiKeys => Some("api_key"),
            Self::SshKeys => Some("ssh"),
            Self::Devices => Some("device"),
            Self::Wifi => Some("wifi"),
            Self::Databases => Some("database"),
            Self::CreditCards => Some("credit_card"),
            Self::BankAccounts => Some("bank_account"),
            Self::Ssn => Some("ssn"),
        }
    }

    /// Return `true` if `item` matches this filter chip.
    #[must_use]
    pub fn matches(self, item: &SecretSummaryDto) -> bool {
        match self {
            Self::All => true,
            Self::Custom => {
                item.secret_type.starts_with("custom_")
                    || !matches!(
                        item.secret_type.as_str(),
                        "login"
                            | "api_key"
                            | "ssh"
                            | "device"
                            | "wifi"
                            | "database"
                            | "credit_card"
                            | "bank_account"
                            | "ssn"
                    )
            }
            Self::Passkeys => item.secret_type == "login",
            _ => self.as_secret_type().is_some_and(|t| item.secret_type == t),
        }
    }
}

/// Independent health facet, combined with type, group, tag, and text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HealthFilter {
    /// No health filtering.
    #[default]
    All,
    /// Expiring within 30 days.
    ExpiringSoon,
    /// Already expired.
    Expired,
    /// Revoked (search-metadata driven; secrets have no revocation column).
    Revoked,
}

impl HealthFilter {
    /// All health filters in declaration order.
    pub const ALL: [Self; 4] = [Self::All, Self::ExpiringSoon, Self::Expired, Self::Revoked];
    /// Display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::ExpiringSoon => "Expiring soon",
            Self::Expired => "Expired",
            Self::Revoked => "Revoked",
        }
    }
}

/// Stable sort; expiry places undated entries last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EntrySort {
    /// By leaf key / full key.
    #[default]
    Name,
    /// Newest updated first.
    Updated,
    /// Soonest expiry first (undated last).
    Expiry,
    /// By `secret_type`.
    Kind,
}

impl EntrySort {
    /// All sorts in declaration order.
    pub const ALL: [Self; 4] = [Self::Name, Self::Updated, Self::Expiry, Self::Kind];
    /// Display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Name => "Name",
            Self::Updated => "Updated",
            Self::Expiry => "Expiry",
            Self::Kind => "Kind",
        }
    }
}

/// Public auxiliary metadata only. Never populated from a decrypted payload.
#[derive(Debug, Default)]
pub(crate) struct SearchMetadata {
    /// Lower-cased searchable metadata text.
    pub text: String,
    /// Whether the item is revoked (keys domain only).
    pub revoked: bool,
}

/// Directory scope for the file-explorer tree.
///
/// The vault root ([`Self::RootOnly`]) is the default. [`Self::All`] remains
/// for an explicit whole-vault match (Flat K/V, search, or
/// [`Self::effective`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GroupScope {
    /// Show items across all groups and the vault root.
    All,
    /// Show only direct root entries (`group_id == None`).
    #[default]
    RootOnly,
    /// Show items inside a specific group ID.
    Group(Id),
}

impl GroupScope {
    /// Scope actually applied to the entry list.
    ///
    /// Tree view with an empty search keeps the selected directory
    /// ([`Self::RootOnly`] is direct root entries, [`Self::Group`] is that
    /// group's entries). Flat K/V and any non-empty search match the whole
    /// vault.
    #[must_use]
    pub const fn effective(self, flat_kv: bool, search_active: bool) -> Self {
        if flat_kv || search_active {
            Self::All
        } else {
            self
        }
    }

    /// Return the selected group ID if [`Self::Group`].
    #[must_use]
    pub const fn group_id(self) -> Option<Id> {
        match self {
            Self::Group(id) => Some(id),
            Self::All | Self::RootOnly => None,
        }
    }

    /// Legacy alias for [`Self::group_id`].
    #[must_use]
    pub const fn folder_id(self) -> Option<Id> {
        self.group_id()
    }
}

/// Pre-Mark-2 name retained as a type alias so Step-5 UI porting compiles
/// incrementally; new code should use [`GroupScope`].
pub type FolderScope = GroupScope;

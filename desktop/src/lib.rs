//! Native Rust themeable desktop client (`vaelguard-desktop`) powered by Rune (`anomalyco/rune`).
//!
//! Provides:
//! - [`theme`]: OKLCH-driven theme engine with **Vaelguard Dark**, **Vaelguard Light**,
//!   **High Contrast**, and validated custom JSON theme loading.
//! - [`backend`]: Unified async-backed [`DesktopBackend`] bridging the Mark 2
//!   single-vault `LocalVaultClient`, `RemoteClient`, daemon IPC, and `sync_vault`
//!   with strict zeroization.
//! - [`ui`]: Native Rune 3-pane desktop UI hierarchy, masked secret reveal/copy, and
//!   secure passphrase/key entry forms.

#![forbid(unsafe_code)]

pub mod backend;
pub mod state;
pub mod theme;
pub mod ui;

pub use backend::{
    AgentPolicySummary, AgentTokenSummary, AuditSummary, BackendMode, ContainerProbe,
    CreatedApiKey, DesktopBackend, DesktopSshIdentity, EntryFilterChip, ExpiryState, GroupScope,
    ImportFilePreview, IssuedAgentToken, MemberShareToken, PasskeyAlg, PasskeyBody,
    RevealedCustomField, RevealedSecret, RevealedSecretField, VaultSummary, classify_expiry,
    format_public_key_bytes, generate_passkey_body, generate_ssh_key_body,
};
pub use state::{
    ActiveModal, CustomFieldDraft, DesktopApp, DomainView, EntryEditorMode, EntryEditorState,
    GroupModalState, ImportModalKind, KeyGenModalState, MemberShareModalState, OpenDropdown,
    PasskeyModalState, PwGenTarget, RightPaneView, SecretViewMode, TagRowDraft,
    compatible_key_kinds, default_key_kind_for_usage, key_kind_label, parse_key_kind_label,
};
pub use theme::{
    DesktopTheme, MAX_THEME_JSON_BYTES, OklchSpec, ThemeLoadError, ThemePreset, ThemeState,
    load_theme_json, preset_theme_json,
};
pub use ui::{app_spec, view};

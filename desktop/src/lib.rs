//! Native Rust themeable desktop client (`vaelsguard-desktop`) powered by Rune (`anomalyco/rune`).
//!
//! Provides:
//! - [`theme`]: OKLCH-driven theme engine with **Vaelsguard Dark**, **Vaelsguard Light**,
//!   **High Contrast**, and validated custom JSON theme loading.
//! - [`backend`]: Unified async-backed [`DesktopBackend`] bridging `LocalVaultClient`,
//!   `RemoteClient`, and `sync_vault` with strict zeroization.
//! - [`ui`]: Native Rune 3-pane desktop UI hierarchy, masked secret reveal/copy, and
//!   secure passphrase/key entry forms.

#![forbid(unsafe_code)]

pub mod backend;
pub mod theme;
pub mod ui;

pub use backend::{
    AgentPolicySummary, AgentTokenSummary, AuditSummary, BackendMode, ContainerProbe,
    CreatedApiKey, DesktopBackend, ExpiryState, IssuedAgentToken, RevealedCustomField,
    RevealedPayload, RevealedSecret, RevealedSecretField, VaultSummary, classify_expiry,
    generate_passkey_body, generate_ssh_key_body,
};
pub use theme::{
    DesktopTheme, MAX_THEME_JSON_BYTES, OklchSpec, ThemeLoadError, ThemePreset, ThemeState,
    load_theme_json, preset_theme_json,
};
pub use ui::{DesktopApp, RightPaneView, app_spec, view};

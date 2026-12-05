//! Native Rune UI hierarchy for `vaelguard-desktop`.
//!
//! Renders a 3-pane desktop layout (`.vgdb` switcher + vaults + nested groups + KV tags + 6
//! resource kind tabs, searchable entry list, and rich inspector/action pane) under a unified top
//! header bar using [`rune`] and [`rune_kit`].
//!
//! Security & Rune hygiene:
//! - All secret inputs use [`TextInput::secure`].
//! - All revealed secrets, TOTP/HOTP codes, generated passwords, attachment filenames, and
//!   show-once `vgc_*` / API tokens render via `secure_revealed_text` (`text(val).secure().revealed(true)`).
//! - Zero per-frame `String` allocations on secret values in `view()`.
//! - Timed clipboard writes use [`Tx::copy_secret`] with [`SecretCopy`].
//! - `lock()`, pane switch, filter change, mode switch, and `Drop` wipe all transient secret state.

use std::collections::HashMap;
use std::fmt;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rune::{
    AppSpec, Cx, El, Icon, Key, KeyEvent, Pixels, ScrollSpec, SecretCopy, SecretState, TextEdit,
    TextStyle, Tx, col, el, icon, row, text,
};
use rune_kit::{
    Badge, BadgeVariant, Button, ButtonVariant, Card, Checkbox, ControlSize, Divider, Field, Kit,
    SegmentedControl, Select, SelectAppearance, TextInput, glyphs, root,
};
use vaelguard_client::{
    AgeExportTarget, AgeImportIdentity, ClientError, MergeStrategy, VgdbContainerMode,
};
use vaelguard_core::api::{
    Base64Bytes, CertMetaInputDto, FolderDto, KeyFormatDto, KeyMetaInputDto, KeyPayloadDto,
    LoginPayloadDto, NotePayloadDto, SecretPayloadDto, VaultPayloadDto, WireSecretBytes,
    WireSecretText,
};
use vaelguard_core::{
    BUILTIN_ICONS, CertEncoding, CustomField, CustomFieldKind, GrantEffect, HotpConfig, Id,
    KeyBytes, KeyUsage, KeyVisibility, PasskeyAlg, Payload, SecretBytes, SecretText, SshKeyAlg,
    TotpConfig, VaultIconKind, VaultKind, VaultSecretKind,
};
use vaelguard_seal::{
    LocalPasswordParams, OtpAuthUri, OtpKind, PassphraseGenConfig, PasswordGenConfig,
};

use crate::backend::{
    BackendMode, DesktopBackend, ExpiryState, classify_expiry, generate_passkey_body,
    generate_ssh_key_body, validate_litestream_replica_url,
};
use crate::theme::{ThemePreset, ThemeState};

const DEFAULT_SECRET_CLIPBOARD_TTL: Duration = Duration::from_secs(30);

// 16 curated built-in SVG icons matching `vaelguard_core::BUILTIN_ICONS`.
static ICON_DRAGON: Icon = Icon {
    name: "vg-dragon",
    view: 16.0,
    body: r#"<path d="M3 12c1-4 4-7 8-8l2 2-3 2c2 1 3 3 2 5-2-1-4-1-6 0l-3-1Z" stroke="currentColor" stroke-linejoin="round"/>"#,
};
static ICON_SHIELD: Icon = Icon {
    name: "vg-shield",
    view: 16.0,
    body: r#"<path d="M8 1.5 13.5 3.5V7.5C13.5 11 11 13.3 8 14.5 5 13.3 2.5 11 2.5 7.5V3.5L8 1.5Z" stroke="currentColor" stroke-linejoin="round"/>"#,
};
static ICON_KEY: Icon = Icon {
    name: "vg-key",
    view: 16.0,
    body: r#"<circle cx="5.5" cy="8" r="3" stroke="currentColor"/><path d="M8.5 8H14M12 8V10.5M14 8V10" stroke="currentColor" stroke-linecap="round"/>"#,
};
static ICON_SSH: Icon = Icon {
    name: "vg-ssh",
    view: 16.0,
    body: r#"<rect x="1.5" y="2.5" width="13" height="11" rx="1.5" stroke="currentColor"/><path d="M4.5 6.5 7 8 4.5 9.5M8.5 10H11.5" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"/>"#,
};
static ICON_CERT: Icon = Icon {
    name: "vg-cert",
    view: 16.0,
    body: r#"<rect x="2.5" y="2" width="11" height="9" rx="1" stroke="currentColor"/><circle cx="8" cy="12" r="2" stroke="currentColor"/><path d="M5 5.5H11M5 8H9" stroke="currentColor" stroke-linecap="round"/>"#,
};
static ICON_PASSKEY: Icon = Icon {
    name: "vg-passkey",
    view: 16.0,
    body: r#"<circle cx="6" cy="5.5" r="2.5" stroke="currentColor"/><path d="M2 13.5c.5-2.5 2.5-3.5 4-3.5s3.5 1 4 3.5M11.5 6.5a2 2 0 1 0 0 4M11.5 10.5V14M11.5 12.5H13.5" stroke="currentColor" stroke-linecap="round"/>"#,
};
static ICON_SERVER: Icon = Icon {
    name: "vg-server",
    view: 16.0,
    body: r#"<rect x="2" y="2.5" width="12" height="4.5" rx="1" stroke="currentColor"/><rect x="2" y="9" width="12" height="4.5" rx="1" stroke="currentColor"/><path d="M4.5 4.75H5.5M4.5 11.25H5.5" stroke="currentColor" stroke-linecap="round"/>"#,
};
static ICON_DB: Icon = Icon {
    name: "vg-db",
    view: 16.0,
    body: r#"<ellipse cx="8" cy="4" rx="5" ry="2" stroke="currentColor"/><path d="M3 4v8c0 1.1 2.2 2 5 2s5-.9 5-2V4M3 8c0 1.1 2.2 2 5 2s5-.9 5-2" stroke="currentColor"/>"#,
};
static ICON_CLOUD: Icon = Icon {
    name: "vg-cloud",
    view: 16.0,
    body: r#"<path d="M4.5 12.5h7a2.5 2.5 0 0 0 .3-5A3.5 3.5 0 0 0 5 6.5a3 3 0 0 0-.5 6Z" stroke="currentColor" stroke-linejoin="round"/>"#,
};
static ICON_GLOBE: Icon = Icon {
    name: "vg-globe",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="5.5" stroke="currentColor"/><path d="M2.5 8h11M8 2.5c1.8 1.8 1.8 9.2 0 11M8 2.5c-1.8 1.8-1.8 9.2 0 11" stroke="currentColor"/>"#,
};
static ICON_TERMINAL: Icon = Icon {
    name: "vg-terminal",
    view: 16.0,
    body: r#"<path d="M3 4.5 6.5 8 3 11.5M8 11.5H13" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"/>"#,
};
static ICON_CARD: Icon = Icon {
    name: "vg-card",
    view: 16.0,
    body: r#"<rect x="2" y="3.5" width="12" height="9" rx="1.5" stroke="currentColor"/><path d="M2 6.5h12M4.5 9.5H7.5" stroke="currentColor" stroke-linecap="round"/>"#,
};
static ICON_TAG: Icon = Icon {
    name: "vg-tag",
    view: 16.0,
    body: r#"<path d="M2.5 3.5h5l6 6-4.5 4.5-6-6v-4.5Z" stroke="currentColor" stroke-linejoin="round"/><circle cx="5.5" cy="6.5" r="0.8" fill="currentColor"/>"#,
};

fn builtin_svg_icon(slug: &str) -> &'static Icon {
    match slug {
        "dragon" => &ICON_DRAGON,
        "shield" => &ICON_SHIELD,
        "key" => &ICON_KEY,
        "lock" => &glyphs::LOCK,
        "ssh" => &ICON_SSH,
        "cert" => &ICON_CERT,
        "passkey" => &ICON_PASSKEY,
        "server" => &ICON_SERVER,
        "db" => &ICON_DB,
        "cloud" => &ICON_CLOUD,
        "globe" => &ICON_GLOBE,
        "terminal" => &ICON_TERMINAL,
        "folder" => &glyphs::FOLDER,
        "note" => &glyphs::FILE_TEXT,
        "card" => &ICON_CARD,
        "tag" => &ICON_TAG,
        _ => &glyphs::LOCK,
    }
}

/// Active view shown in the right-hand detail/action pane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RightPaneView {
    /// Selected entry metadata + masked secret viewer + custom fields + attachments + OTP.
    #[default]
    Detail,
    /// Multi-`.vgdb` switcher, shared daemon connect, and multi-factor unlock/init.
    LocalUnlock,
    /// Create a new vault.
    NewVault,
    /// Create a new typed entry (all 6 kinds including Passkey).
    NewEntry,
    /// Append a new encrypted version to the selected entry.
    NewVersion,
    /// Nested Groups tree & custom PNG/JPEG icon manager.
    GroupsAndIcons,
    /// CSPRNG Password & Diceware Passphrase Generator + Offline Breach Check.
    Generator,
    /// `age` Export / Import and `.vgdb` Merge panel.
    ImportExportMerge,
    /// Scoped Agent Policies & show-once `vgc_*` tokens panel.
    AgentPolicies,
    /// Local `VACUUM INTO` backup, Litestream YAML, and Cloud Sync panel.
    BackupAndSync,
    /// Remote server connection, Lock/Unlock, API keys, Roles/Members, and Audit panel.
    RemoteAdmin,
    /// Custom OKLCH/JSON theme editor and loader.
    CustomTheme,
}

const MAX_CACHED_ICON_PIXELS: usize = 128;
const PNG_DECODE_LIMIT_BYTES: usize = 256 * 256 * 8;

/// Complete Rune application state for `vaelguard-desktop`.
pub struct DesktopApp {
    /// Dedicated Tokio runtime for executing async `DesktopBackend` operations.
    tokio_rt: Arc<tokio::runtime::Runtime>,
    /// Unified backend controller (Local `.vgdb` + Shared Daemon + Remote HTTP + Sync).
    pub backend: DesktopBackend,
    /// OKLCH / JSON theme manager.
    pub theme: ThemeState,
    /// Active right-hand pane.
    pub pane: RightPaneView,
    /// Status banner `(is_error, message)` (never contains secrets).
    pub status_banner: Option<(bool, String)>,
    /// Active timed clipboard copy handle.
    pub active_copy: Option<SecretCopy>,
    /// Decoded custom PNG icons keyed by `VaultIcon.id` (`<= 128` entries, zero `view()` decoding).
    custom_icon_pixels: HashMap<String, Pixels>,
    /// Decoded custom PNG pixel handles deduplicated by `sha256` (`<= 128` entries).
    custom_icon_pixels_by_sha: HashMap<[u8; 32], Pixels>,
    /// Tracked `sha256` digest per cached `VaultIcon.id`.
    custom_icon_shas: HashMap<String, [u8; 32]>,

    // Dropdown open flags
    pub theme_select_open: bool,
    pub entry_kind_select_open: bool,
    pub entry_group_select_open: bool,
    pub sync_remote_select_open: bool,
    pub merge_strategy_select_open: bool,

    // Search & filter inputs
    pub search_edit: TextEdit,

    // Multi-.vgdb profile & daemon inputs
    pub db_alias_edit: TextEdit,
    pub daemon_runtime_dir_edit: TextEdit,

    // Local unlock / init multi-factor inputs
    pub local_db_path_edit: TextEdit,
    pub local_slot_label_edit: TextEdit,
    pub local_passphrase_edit: TextEdit,
    pub local_keyfile_path_edit: TextEdit,
    pub local_recovery_hex_edit: TextEdit,
    pub local_use_os_keyring: bool,
    pub local_cache_pw_keyring: bool,
    pub local_use_yubikey: bool,
    pub local_yubikey_slot: u8,
    pub local_use_fido2: bool,
    pub local_fido2_cred_hex_edit: TextEdit,
    pub local_litestream_managed: bool,
    pub local_fips_mode: bool,
    pub local_require_fips_unlock: bool,
    pub upgrade_to_fips: bool,

    // New vault inputs
    pub vault_slug_edit: TextEdit,
    pub vault_name_edit: TextEdit,
    pub vault_desc_edit: TextEdit,
    pub vault_kind_index: usize,

    // Groups & Icons management inputs
    pub group_name_edit: TextEdit,
    pub group_rename_edit: TextEdit,
    pub group_notes_edit: TextEdit,
    pub group_selected_icon: String,
    pub custom_icon_path_edit: TextEdit,
    pub custom_icon_slug_edit: TextEdit,

    // Entry create / new version inputs
    pub entry_kind: VaultSecretKind,
    pub entry_path_edit: TextEdit,
    pub entry_title_edit: TextEdit,
    pub entry_tags_edit: TextEdit,
    pub entry_expires_edit: TextEdit,
    pub entry_folder_id: Option<Id>,
    pub entry_icon_id: Option<String>,
    pub entry_secret_edit: TextEdit,
    pub entry_username_edit: TextEdit,
    pub entry_url_edit: TextEdit,
    pub entry_totp_uri_edit: TextEdit,
    pub cert_subject_edit: TextEdit,
    pub cert_issuer_edit: TextEdit,
    pub cert_serial_edit: TextEdit,
    pub cert_not_before_edit: TextEdit,
    pub cert_not_after_edit: TextEdit,
    pub key_usage: KeyUsage,
    pub key_algorithm_edit: TextEdit,
    pub ssh_key_alg_is_ed25519: bool,
    pub passkey_rp_id_edit: TextEdit,
    pub passkey_rp_name_edit: TextEdit,
    pub passkey_user_name_edit: TextEdit,
    pub passkey_alg_is_ed25519: bool,

    // Detail inspector edits: KV tag, custom field, attachment
    pub detail_tag_key_edit: TextEdit,
    pub detail_tag_value_edit: TextEdit,
    pub custom_field_name_edit: TextEdit,
    pub custom_field_value_edit: TextEdit,
    pub custom_field_hidden: bool,
    pub attachment_src_path_edit: TextEdit,
    pub attachment_content_type_edit: TextEdit,
    pub attachment_export_path_edit: TextEdit,

    // Password & Diceware Generator + Offline Breach Check
    pub gen_is_passphrase: bool,
    pub gen_pw_length: usize,
    pub gen_pw_upper: bool,
    pub gen_pw_lower: bool,
    pub gen_pw_digits: bool,
    pub gen_pw_symbols: bool,
    pub gen_pw_exclude_ambiguous: bool,
    pub gen_phrase_words: usize,
    pub gen_phrase_sep_idx: usize,
    pub gen_phrase_capitalize: bool,
    pub gen_phrase_include_number: bool,
    pub breach_hashlist_path_edit: TextEdit,

    // age Export / Import & .vgdb Merge
    pub age_export_path_edit: TextEdit,
    pub age_export_mode_idx: usize,
    pub age_export_recipient_edit: TextEdit,
    pub age_export_passphrase_edit: TextEdit,
    pub age_export_armored: bool,
    pub age_import_path_edit: TextEdit,
    pub age_import_vault_slug_edit: TextEdit,
    pub age_import_mode_idx: usize,
    pub age_import_secret_edit: TextEdit,
    pub age_import_ssh_path_edit: TextEdit,
    pub merge_vgdb_path_edit: TextEdit,
    pub merge_vgdb_passphrase_edit: TextEdit,
    pub merge_vault_slug_edit: TextEdit,
    pub merge_strategy: MergeStrategy,

    // Agent Policies & vgc_* Tokens
    pub policy_name_edit: TextEdit,
    pub policy_effect_is_deny: bool,
    pub policy_path_pattern_edit: TextEdit,
    pub policy_tag_key_edit: TextEdit,
    pub policy_tag_value_edit: TextEdit,
    pub policy_fields_edit: TextEdit,
    pub policy_commands_edit: TextEdit,
    pub policy_can_use: bool,
    pub policy_can_read_meta: bool,
    pub policy_can_reveal: bool,
    pub policy_can_write: bool,
    pub policy_scope_selected_group: bool,
    pub policy_include_subfolders: bool,
    pub policy_scope_selected_secret: bool,
    pub selected_policy_ids: Vec<Id>,
    pub agent_token_label_edit: TextEdit,
    pub agent_token_max_uses_edit: TextEdit,

    // Backup / Litestream / Sync inputs
    pub backup_dest_edit: TextEdit,
    pub litestream_url_edit: TextEdit,
    pub selected_sync_remote_vault_id: Option<Id>,

    // Remote connect / unlock / API key inputs
    pub remote_url_edit: TextEdit,
    pub remote_email_edit: TextEdit,
    pub remote_auth_secret_edit: TextEdit,
    pub remote_auth_use_api_key: bool,
    pub remote_unlock_secret_edit: TextEdit,
    pub remote_unlock_is_hex: bool,
    pub api_key_name_edit: TextEdit,

    // Custom JSON theme editor
    pub custom_theme_json_edit: TextEdit,
    pub custom_theme_dark: bool,
}

impl fmt::Debug for DesktopApp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DesktopApp")
            .field("backend", &self.backend)
            .field("theme", &self.theme.active_label())
            .field("pane", &self.pane)
            .field("local_passphrase_edit", &"[redacted]")
            .field("local_recovery_hex_edit", &"[redacted]")
            .field("entry_secret_edit", &"[redacted]")
            .field("entry_username_edit", &"[redacted]")
            .field("entry_totp_uri_edit", &"[redacted]")
            .field("custom_field_value_edit", &"[redacted]")
            .field("age_export_passphrase_edit", &"[redacted]")
            .field("age_import_secret_edit", &"[redacted]")
            .field("merge_vgdb_passphrase_edit", &"[redacted]")
            .field("remote_auth_secret_edit", &"[redacted]")
            .field("remote_unlock_secret_edit", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl Drop for DesktopApp {
    fn drop(&mut self) {
        self.backend.lock();
        self.clear_secret_inputs();
        self.custom_icon_pixels.clear();
        self.custom_icon_pixels_by_sha.clear();
        self.custom_icon_shas.clear();
        if let Some(copy) = self.active_copy.take() {
            copy.clear_now();
        }
    }
}

impl Default for DesktopApp {
    fn default() -> Self {
        Self::new()
    }
}

impl DesktopApp {
    /// Construct a fresh, locked [`DesktopApp`] ready for startup.
    #[must_use]
    pub fn new() -> Self {
        let tokio_rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("tokio multi-thread runtime must initialize"),
        );
        Self::with_runtime(tokio_rt, DesktopBackend::new())
    }

    /// Construct a [`DesktopApp`] from an existing [`DesktopBackend`] and Tokio runtime.
    #[must_use]
    pub fn with_runtime(tokio_rt: Arc<tokio::runtime::Runtime>, backend: DesktopBackend) -> Self {
        let pane = if backend.is_active_ready() {
            RightPaneView::Detail
        } else {
            RightPaneView::LocalUnlock
        };
        let initial_db_path = backend.local_db_path().map_or_else(
            || "vaelguard-local.vgdb".to_owned(),
            |p| p.display().to_string(),
        );
        let mut app = Self {
            tokio_rt,
            backend,
            theme: ThemeState::default(),
            pane,
            status_banner: None,
            active_copy: None,
            custom_icon_pixels: HashMap::new(),
            custom_icon_pixels_by_sha: HashMap::new(),
            custom_icon_shas: HashMap::new(),
            theme_select_open: false,
            entry_kind_select_open: false,
            entry_group_select_open: false,
            sync_remote_select_open: false,
            merge_strategy_select_open: false,
            search_edit: TextEdit::new(""),
            db_alias_edit: TextEdit::new("default"),
            daemon_runtime_dir_edit: TextEdit::new(""),
            local_db_path_edit: TextEdit::new(initial_db_path),
            local_slot_label_edit: TextEdit::new("primary-passphrase"),
            local_passphrase_edit: TextEdit::new("").secure(),
            local_keyfile_path_edit: TextEdit::new(""),
            local_recovery_hex_edit: TextEdit::new("").secure(),
            local_use_os_keyring: false,
            local_cache_pw_keyring: false,
            local_use_yubikey: false,
            local_yubikey_slot: 1,
            local_use_fido2: false,
            local_fido2_cred_hex_edit: TextEdit::new(""),
            local_litestream_managed: false,
            local_fips_mode: false,
            local_require_fips_unlock: false,
            upgrade_to_fips: false,
            vault_slug_edit: TextEdit::new("personal"),
            vault_name_edit: TextEdit::new("Personal"),
            vault_desc_edit: TextEdit::new(""),
            vault_kind_index: 0,
            group_name_edit: TextEdit::new("Engineering"),
            group_rename_edit: TextEdit::new(""),
            group_notes_edit: TextEdit::new(""),
            group_selected_icon: "folder".to_owned(),
            custom_icon_path_edit: TextEdit::new(""),
            custom_icon_slug_edit: TextEdit::new(""),
            entry_kind: VaultSecretKind::Secret,
            entry_path_edit: TextEdit::new("app/api-token"),
            entry_title_edit: TextEdit::new("API Token"),
            entry_tags_edit: TextEdit::new(""),
            entry_expires_edit: TextEdit::new(""),
            entry_folder_id: None,
            entry_icon_id: None,
            entry_secret_edit: TextEdit::new("").secure(),
            entry_username_edit: TextEdit::new("").secure(),
            entry_url_edit: TextEdit::new(""),
            entry_totp_uri_edit: TextEdit::new("").secure(),
            cert_subject_edit: TextEdit::new("CN=service.internal"),
            cert_issuer_edit: TextEdit::new("CN=vaelguard-ca"),
            cert_serial_edit: TextEdit::new("01"),
            cert_not_before_edit: TextEdit::new("2026-01-01T00:00:00.000000Z"),
            cert_not_after_edit: TextEdit::new("2027-01-01T00:00:00.000000Z"),
            key_usage: KeyUsage::Symmetric,
            key_algorithm_edit: TextEdit::new("aes-256-gcm"),
            ssh_key_alg_is_ed25519: false,
            passkey_rp_id_edit: TextEdit::new("example.com"),
            passkey_rp_name_edit: TextEdit::new("Example"),
            passkey_user_name_edit: TextEdit::new("alice@example.com"),
            passkey_alg_is_ed25519: false,
            detail_tag_key_edit: TextEdit::new("env"),
            detail_tag_value_edit: TextEdit::new("prod"),
            custom_field_name_edit: TextEdit::new("api_region"),
            custom_field_value_edit: TextEdit::new("").secure(),
            custom_field_hidden: true,
            attachment_src_path_edit: TextEdit::new(""),
            attachment_content_type_edit: TextEdit::new("application/octet-stream"),
            attachment_export_path_edit: TextEdit::new(""),
            gen_is_passphrase: false,
            gen_pw_length: 24,
            gen_pw_upper: true,
            gen_pw_lower: true,
            gen_pw_digits: true,
            gen_pw_symbols: true,
            gen_pw_exclude_ambiguous: false,
            gen_phrase_words: 6,
            gen_phrase_sep_idx: 0,
            gen_phrase_capitalize: false,
            gen_phrase_include_number: false,
            breach_hashlist_path_edit: TextEdit::new(""),
            age_export_path_edit: TextEdit::new("vault-export.vga1.age"),
            age_export_mode_idx: 2,
            age_export_recipient_edit: TextEdit::new(""),
            age_export_passphrase_edit: TextEdit::new("").secure(),
            age_export_armored: true,
            age_import_path_edit: TextEdit::new("vault-export.vga1.age"),
            age_import_vault_slug_edit: TextEdit::new("default"),
            age_import_mode_idx: 2,
            age_import_secret_edit: TextEdit::new("").secure(),
            age_import_ssh_path_edit: TextEdit::new(""),
            merge_vgdb_path_edit: TextEdit::new(""),
            merge_vgdb_passphrase_edit: TextEdit::new("").secure(),
            merge_vault_slug_edit: TextEdit::new("default"),
            merge_strategy: MergeStrategy::KeepBoth,
            policy_name_edit: TextEdit::new("ci-deploy"),
            policy_effect_is_deny: false,
            policy_path_pattern_edit: TextEdit::new("**"),
            policy_tag_key_edit: TextEdit::new(""),
            policy_tag_value_edit: TextEdit::new(""),
            policy_fields_edit: TextEdit::new("password,username"),
            policy_commands_edit: TextEdit::new("/usr/bin/curl"),
            policy_can_use: true,
            policy_can_read_meta: true,
            policy_can_reveal: false,
            policy_can_write: false,
            policy_scope_selected_group: false,
            policy_include_subfolders: true,
            policy_scope_selected_secret: false,
            selected_policy_ids: Vec::new(),
            agent_token_label_edit: TextEdit::new("agent-ci"),
            agent_token_max_uses_edit: TextEdit::new(""),
            backup_dest_edit: TextEdit::new("vaelguard-backup.vgdb"),
            litestream_url_edit: TextEdit::new("s3://vaelguard-backups/local-vault"),
            selected_sync_remote_vault_id: None,
            remote_url_edit: TextEdit::new("http://127.0.0.1:8787"),
            remote_email_edit: TextEdit::new("owner@example.com"),
            remote_auth_secret_edit: TextEdit::new("").secure(),
            remote_auth_use_api_key: false,
            remote_unlock_secret_edit: TextEdit::new("").secure(),
            remote_unlock_is_hex: false,
            api_key_name_edit: TextEdit::new("desktop-client"),
            custom_theme_json_edit: TextEdit::new(crate::theme::preset_theme_json(
                ThemePreset::Dark,
            )),
            custom_theme_dark: true,
        };
        app.sync_custom_icon_pixels();
        app
    }

    /// Synchronize cached decoded [`Pixels`] handles from `backend.icons()`, keyed by `sha256`
    /// and capped at `<= 128` entries (zero per-frame PNG decoding).
    pub fn sync_custom_icon_pixels(&mut self) {
        self.custom_icon_pixels.retain(|id, _| {
            self.backend.icons().iter().any(|ic| {
                ic.kind == VaultIconKind::CustomPng
                    && ic.id == *id
                    && ic.sha256.is_some()
                    && self.custom_icon_shas.get(id) == ic.sha256.as_ref()
            })
        });
        self.custom_icon_shas
            .retain(|id, _| self.custom_icon_pixels.contains_key(id));

        for ic in self.backend.icons() {
            if ic.kind != VaultIconKind::CustomPng {
                continue;
            }
            if self.custom_icon_pixels.contains_key(&ic.id) {
                continue;
            }
            if self.custom_icon_pixels.len() >= MAX_CACHED_ICON_PIXELS {
                break;
            }
            let Some(sha) = ic.sha256 else {
                continue;
            };
            let px = if let Some(cached) = self.custom_icon_pixels_by_sha.get(&sha) {
                cached.clone()
            } else {
                let Some(ref png_bytes) = ic.bytes else {
                    continue;
                };
                let Some((w, h, rgba)) = decode_rgba_png(png_bytes) else {
                    continue;
                };
                if self.custom_icon_pixels_by_sha.len() >= MAX_CACHED_ICON_PIXELS {
                    let drop_key = self
                        .custom_icon_pixels_by_sha
                        .keys()
                        .find(|k| !self.custom_icon_shas.values().any(|active| active == *k))
                        .copied()
                        .or_else(|| self.custom_icon_pixels_by_sha.keys().next().copied());
                    if let Some(k) = drop_key {
                        self.custom_icon_pixels_by_sha.remove(&k);
                    }
                }
                let px = Pixels::new();
                px.set(w, h, rgba);
                self.custom_icon_pixels_by_sha.insert(sha, px.clone());
                px
            };
            self.custom_icon_shas.insert(ic.id.clone(), sha);
            self.custom_icon_pixels.insert(ic.id.clone(), px);
        }
    }

    /// Return the current number of cached custom icon [`Pixels`] entries (`<= 128`).
    #[must_use]
    pub fn cached_icon_pixel_count(&self) -> usize {
        self.custom_icon_pixels.len()
    }

    /// Return the current number of `sha256`-keyed decoded icon [`Pixels`] entries (`<= 128`).
    #[must_use]
    pub fn cached_icon_sha_count(&self) -> usize {
        self.custom_icon_pixels_by_sha.len()
    }

    /// Zeroize all sensitive [`TextEdit`] input buffers in place.
    pub fn clear_secret_inputs(&mut self) {
        self.local_passphrase_edit.replace_text("");
        self.local_recovery_hex_edit.replace_text("");
        self.local_fido2_cred_hex_edit.replace_text("");
        self.entry_secret_edit.replace_text("");
        self.entry_username_edit.replace_text("");
        self.entry_url_edit.replace_text("");
        self.entry_totp_uri_edit.replace_text("");
        self.custom_field_value_edit.replace_text("");
        self.age_export_passphrase_edit.replace_text("");
        self.age_import_secret_edit.replace_text("");
        self.age_import_ssh_path_edit.replace_text("");
        self.merge_vgdb_passphrase_edit.replace_text("");
        self.remote_auth_secret_edit.replace_text("");
        self.remote_unlock_secret_edit.replace_text("");
    }

    fn wipe_transient_and_clipboard(&mut self, tx: Option<&mut Tx>) {
        self.backend.wipe_transient_secrets();
        self.clear_secret_inputs();
        if let Some(copy) = self.active_copy.take() {
            copy.clear_now();
        }
        if let Some(tx) = tx {
            tx.clear_secret_clipboard();
        }
        let rt = Arc::clone(&self.tokio_rt);
        let _ = rt.block_on(self.backend.local_clipboard_clear());
    }

    fn enforce_fips_ui_defaults(&mut self) {
        if self.backend.is_fips_mode() {
            self.local_use_yubikey = false;
            self.local_litestream_managed = false;
            self.passkey_alg_is_ed25519 = false;
            self.ssh_key_alg_is_ed25519 = false;
            if self.key_usage == KeyUsage::Age {
                self.key_usage = KeyUsage::Symmetric;
            }
        }
    }

    fn wipe_session_and_caches(&mut self, tx: Option<&mut Tx>) {
        self.custom_icon_pixels.clear();
        self.custom_icon_pixels_by_sha.clear();
        self.custom_icon_shas.clear();
        self.selected_policy_ids.clear();
        self.selected_sync_remote_vault_id = None;
        self.wipe_transient_and_clipboard(tx);
        if self.backend.is_daemon_connected() {
            let rt = Arc::clone(&self.tokio_rt);
            let _ = rt.block_on(self.backend.daemon_clipboard_clear());
        }
    }

    /// Alias for [`Self::lock_all`]: lock vault, wipe secret inputs, and clear secret clipboard.
    pub fn on_lock(&mut self, tx: &mut Tx) {
        self.lock_all(tx);
    }

    /// Lock local/daemon/remote state, wipe secret inputs, and clear any active secret clipboard copy.
    pub fn lock_all(&mut self, tx: &mut Tx) {
        if self.backend.is_daemon_connected() {
            let rt = Arc::clone(&self.tokio_rt);
            let _ = rt.block_on(self.backend.lock_daemon_and_local());
        } else {
            self.backend.lock();
        }
        self.wipe_session_and_caches(Some(tx));
        self.pane = if self.backend.mode() == BackendMode::Local {
            RightPaneView::LocalUnlock
        } else {
            RightPaneView::RemoteAdmin
        };
        self.status_banner = Some((
            false,
            "Vault locked and decrypted buffers wiped.".to_owned(),
        ));
    }

    /// Disconnect from the shared `vaelguard-daemon` via the unified session wipe.
    pub fn disconnect_daemon(&mut self, tx: Option<&mut Tx>) {
        self.wipe_session_and_caches(tx);
        self.backend.disconnect_daemon();
        self.pane = if self.backend.mode() == BackendMode::Local {
            RightPaneView::LocalUnlock
        } else {
            RightPaneView::RemoteAdmin
        };
        self.set_info("Disconnected from shared daemon.");
    }

    /// Disconnect from the remote `vaelguard-server` via the unified session wipe.
    pub fn disconnect_remote(&mut self, tx: Option<&mut Tx>) {
        self.wipe_session_and_caches(tx);
        self.backend.disconnect_remote();
        if self.backend.mode() == BackendMode::Remote {
            self.pane = RightPaneView::RemoteAdmin;
        }
        self.set_info("Disconnected from remote server.");
    }

    /// Refresh remote server lock status/metadata, wiping all cached secrets and UI state if a
    /// remote lock is observed.
    pub fn refresh_remote_status(&mut self, tx: Option<&mut Tx>) {
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.refresh_remote_metadata()) {
            Ok(()) => {
                if self.backend.remote_status().is_some_and(|st| st.locked) {
                    self.wipe_session_and_caches(tx);
                    if self.backend.mode() == BackendMode::Remote {
                        self.pane = RightPaneView::RemoteAdmin;
                    }
                    self.set_info("Remote server is locked; decrypted buffers wiped.");
                } else {
                    self.set_info("Remote server status refreshed.");
                }
            }
            Err(e) => self.set_error(e),
        }
    }

    fn set_error(&mut self, err: impl std::fmt::Display) {
        self.status_banner = Some((true, err.to_string()));
    }

    fn set_info(&mut self, msg: impl Into<String>) {
        self.status_banner = Some((false, msg.into()));
    }

    /// Switch right-hand pane while wiping revealed secrets, OTP codes, generated secrets,
    /// issued tokens/keys, and secret inputs.
    pub fn switch_pane(&mut self, pane: RightPaneView) {
        self.wipe_transient_and_clipboard(None);
        self.pane = pane;
    }

    fn switch_mode(&mut self, mode: BackendMode) {
        self.wipe_session_and_caches(None);
        self.backend.set_mode(mode);
        self.pane = match mode {
            BackendMode::Local => {
                if self.backend.is_local_unlocked() {
                    let rt = Arc::clone(&self.tokio_rt);
                    if let Err(e) = rt.block_on(self.backend.refresh_active()) {
                        self.set_error(e);
                    }
                    self.enforce_fips_ui_defaults();
                    self.sync_custom_icon_pixels();
                    RightPaneView::Detail
                } else {
                    self.enforce_fips_ui_defaults();
                    RightPaneView::LocalUnlock
                }
            }
            BackendMode::Remote => {
                if self.backend.is_remote_connected() {
                    let rt = Arc::clone(&self.tokio_rt);
                    if let Err(e) = rt.block_on(self.backend.refresh_active()) {
                        self.set_error(e);
                    }
                    if self.backend.remote_status().is_some_and(|st| st.locked) {
                        self.wipe_session_and_caches(None);
                        RightPaneView::RemoteAdmin
                    } else {
                        RightPaneView::Detail
                    }
                } else {
                    RightPaneView::RemoteAdmin
                }
            }
        };
    }

    /// Apply `search_edit` to the cached secret list purely in memory and wipe transient secrets.
    pub fn refresh_secrets_from_search(&mut self) {
        self.wipe_transient_and_clipboard(None);
        self.backend.set_search_query(self.search_edit.text.clone());
    }

    fn select_kind_filter(&mut self, kind: Option<VaultSecretKind>) {
        self.wipe_transient_and_clipboard(None);
        self.backend.set_kind_filter(kind);
    }

    fn select_group_filter(&mut self, folder_id: Option<Id>) {
        self.wipe_transient_and_clipboard(None);
        self.backend.set_folder_filter(folder_id);
    }

    fn select_tag_filter(&mut self, tag: Option<(String, Option<String>)>) {
        self.wipe_transient_and_clipboard(None);
        self.backend.set_tag_filter(tag);
    }

    fn select_vault(&mut self, vault_id: Id) {
        self.wipe_transient_and_clipboard(None);
        self.custom_icon_pixels.clear();
        self.custom_icon_pixels_by_sha.clear();
        self.custom_icon_shas.clear();
        self.selected_policy_ids.clear();
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.select_vault(vault_id)) {
            Ok(()) => {
                self.sync_custom_icon_pixels();
                self.pane = RightPaneView::Detail;
            }
            Err(e) => self.set_error(e),
        }
    }

    fn select_secret(&mut self, vault_id: Id, secret_id: Id) {
        self.wipe_transient_and_clipboard(None);
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.select_secret(vault_id, secret_id)) {
            Ok(_) => self.pane = RightPaneView::Detail,
            Err(e) => self.set_error(e),
        }
    }

    fn copy_secret_with_ttl(&mut self, tx: &mut Tx, secret: &SecretText, msg: &str) {
        let copy = tx.copy_secret(secret.as_str(), DEFAULT_SECRET_CLIPBOARD_TTL);
        self.active_copy = Some(copy);
        let rt = Arc::clone(&self.tokio_rt);
        let _ = rt.block_on(
            self.backend
                .local_clipboard_set(secret, DEFAULT_SECRET_CLIPBOARD_TTL),
        );
        if self.backend.is_daemon_connected() {
            let _ = rt.block_on(
                self.backend
                    .daemon_clipboard_set(secret, Some(DEFAULT_SECRET_CLIPBOARD_TTL.as_secs())),
            );
        }
        self.set_info(msg);
    }

    fn toggle_reveal(&mut self) {
        if self.backend.revealed().is_some() {
            self.backend.hide_revealed();
            self.set_info("Secret hidden and wiped from memory.");
            return;
        }
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let (vault_id, secret_id) = (detail.secret.vault_id, detail.secret.id);
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.reveal_secret(vault_id, secret_id, None)) {
            Ok(_) => self.set_info("Secret decrypted into zeroizing buffer."),
            Err(e) => self.set_error(e),
        }
    }

    fn copy_revealed_secret(&mut self, tx: &mut Tx) {
        let secret = if let Some(revealed) = self.backend.revealed() {
            revealed.primary_secret_text()
        } else {
            let Some(detail) = self.backend.selected_detail() else {
                return;
            };
            let (vault_id, secret_id) = (detail.secret.vault_id, detail.secret.id);
            let rt = Arc::clone(&self.tokio_rt);
            match rt.block_on(self.backend.reveal_secret(vault_id, secret_id, None)) {
                Ok(r) => {
                    let s = r.primary_secret_text();
                    self.backend.hide_revealed();
                    s
                }
                Err(e) => {
                    self.set_error(e);
                    return;
                }
            }
        };
        if let Some(sec) = secret {
            self.copy_secret_with_ttl(tx, &sec, "Secret copied to clipboard (auto-clears in 30s).");
        } else {
            self.set_info("No copyable secret text in this entry.");
        }
    }

    fn attach_db_profile(&mut self) {
        let alias = self.db_alias_edit.text.trim().to_owned();
        let path = PathBuf::from(self.local_db_path_edit.text.trim());
        let litestream = self.local_litestream_managed;
        match self
            .backend
            .attach_vgdb(&alias, &path, Some("default"), litestream)
        {
            Ok(()) => self.set_info(format!("Attached .vgdb profile '{alias}'.")),
            Err(e) => self.set_error(e),
        }
    }

    fn switch_db_profile(&mut self, alias: &str) {
        self.wipe_session_and_caches(None);
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.switch_vgdb_profile(alias)) {
            Ok(path) => {
                self.local_db_path_edit
                    .replace_text(path.display().to_string());
                self.enforce_fips_ui_defaults();
                self.sync_custom_icon_pixels();
                if self.backend.is_local_unlocked() {
                    self.pane = RightPaneView::Detail;
                    self.set_info(format!("Switched to active daemon .vgdb '{alias}'."));
                } else {
                    self.pane = RightPaneView::LocalUnlock;
                    self.set_info(format!(
                        "Selected .vgdb '{alias}'; enter factors to unlock."
                    ));
                }
            }
            Err(e) => self.set_error(e),
        }
    }

    fn connect_daemon(&mut self) {
        let dir_str = self.daemon_runtime_dir_edit.text.trim().to_owned();
        let dir = (!dir_str.is_empty()).then(|| PathBuf::from(&dir_str));
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.connect_daemon(dir.as_deref())) {
            Ok(ping) => {
                self.enforce_fips_ui_defaults();
                self.sync_custom_icon_pixels();
                if self.backend.is_local_unlocked() {
                    self.pane = RightPaneView::Detail;
                }
                self.set_info(format!(
                    "Connected to vaelguard-daemon ({} unlocked DB(s)).",
                    ping.unlocked_dbs.len()
                ));
            }
            Err(e) => self.set_error(e),
        }
    }

    fn init_or_unlock_local(&mut self, create_new: bool) {
        let db_path = PathBuf::from(self.local_db_path_edit.text.trim());
        if db_path.as_os_str().is_empty() {
            self.set_error("SQLite/.vgdb database path is required.");
            return;
        }
        let alias = self.db_alias_edit.text.trim().to_owned();
        let slot_label = self.local_slot_label_edit.text.trim().to_owned();
        let passphrase = (!self.local_passphrase_edit.text.is_empty())
            .then(|| SecretBytes::from_slice(self.local_passphrase_edit.text.as_bytes()));
        let keyfile_trimmed = self.local_keyfile_path_edit.text.trim().to_owned();
        let keyfile_path = (!keyfile_trimmed.is_empty()).then(|| PathBuf::from(&keyfile_trimmed));
        let recovery_key = parse_hex_32(self.local_recovery_hex_edit.text.trim());
        if !self.local_recovery_hex_edit.text.trim().is_empty() && recovery_key.is_none() {
            self.set_error("Recovery key must be 64 hex characters (32 bytes).");
            return;
        }
        let use_os_keyring = self.local_use_os_keyring;
        let cache_pw_keyring = self.local_cache_pw_keyring;
        let use_yubikey = self.local_use_yubikey;
        let yubikey_slot = self.local_yubikey_slot;
        let use_fido2 = self.local_use_fido2;
        let fido2_cred_trimmed = self.local_fido2_cred_hex_edit.text.trim().to_owned();
        let fido2_cred_id = if fido2_cred_trimmed.is_empty() {
            None
        } else {
            let Some(bytes) = vaelguard_client::providers::decode_hex_bytes(&fido2_cred_trimmed)
            else {
                self.set_error("FIDO2 credential ID must be valid even-length hex.");
                return;
            };
            Some(bytes)
        };
        let litestream = self.local_litestream_managed;
        let create_fips = self.local_fips_mode;
        let require_fips_unlock = self.local_require_fips_unlock || self.local_fips_mode;
        self.clear_secret_inputs();

        if create_new && create_fips && use_yubikey {
            self.set_error(ClientError::FipsDisallowed(
                "YubiKey HMAC-SHA1 factor is disallowed in FIPS mode",
            ));
            return;
        }
        if !create_new && require_fips_unlock && use_yubikey {
            self.set_error(ClientError::FipsDisallowed(
                "YubiKey HMAC-SHA1 factor is disallowed in FIPS mode",
            ));
            return;
        }

        let container = if create_fips {
            VgdbContainerMode::Vgdb1Fips
        } else if litestream {
            VgdbContainerMode::PlainSqlite
        } else {
            VgdbContainerMode::Vgdb1Default
        };

        let rt = Arc::clone(&self.tokio_rt);
        let res = rt.block_on(async {
            if create_new {
                self.backend
                    .init_vgdb_with_factors_and_options(
                        (!alias.is_empty()).then_some(alias.as_str()),
                        &db_path,
                        &slot_label,
                        passphrase.as_ref(),
                        keyfile_path.as_deref(),
                        recovery_key.as_ref(),
                        use_os_keyring,
                        cache_pw_keyring,
                        None,
                        LocalPasswordParams::default(),
                        litestream,
                        use_yubikey,
                        yubikey_slot,
                        use_fido2,
                        fido2_cred_id.as_deref(),
                        container,
                    )
                    .await
            } else {
                self.backend
                    .unlock_with_factors_and_options(
                        &db_path,
                        None,
                        passphrase.as_ref(),
                        keyfile_path.as_deref(),
                        recovery_key.as_ref(),
                        use_os_keyring,
                        use_yubikey,
                        yubikey_slot,
                        use_fido2,
                        fido2_cred_id.as_deref(),
                        litestream,
                        require_fips_unlock,
                    )
                    .await
            }
        });
        match res {
            Ok(()) => {
                self.enforce_fips_ui_defaults();
                self.sync_custom_icon_pixels();
                self.pane = RightPaneView::Detail;
                self.set_info(if create_new {
                    if self.backend.is_fips_mode() {
                        "FIPS VGDB1 vault initialized with 'default' vault and unlocked."
                    } else {
                        "Local .vgdb initialized with 'default' vault and unlocked."
                    }
                } else if self.backend.is_fips_mode() {
                    "FIPS VGDB1 vault unlocked."
                } else {
                    "Local .vgdb vault unlocked."
                });
            }
            Err(e) => self.set_error(e),
        }
    }

    fn seal_legacy_vgdb(&mut self) {
        let db_path = if !self.local_db_path_edit.text.trim().is_empty() {
            PathBuf::from(self.local_db_path_edit.text.trim())
        } else if let Some(p) = self.backend.local_db_path() {
            p.to_path_buf()
        } else {
            self.set_error("SQLite/.vgdb database path is required.");
            return;
        };
        let passphrase = (!self.local_passphrase_edit.text.is_empty())
            .then(|| SecretBytes::from_slice(self.local_passphrase_edit.text.as_bytes()));
        let keyfile_trimmed = self.local_keyfile_path_edit.text.trim().to_owned();
        let keyfile_path = (!keyfile_trimmed.is_empty()).then(|| PathBuf::from(&keyfile_trimmed));
        let recovery_key = parse_hex_32(self.local_recovery_hex_edit.text.trim());
        if !self.local_recovery_hex_edit.text.trim().is_empty() && recovery_key.is_none() {
            self.set_error("Recovery key must be 64 hex characters (32 bytes).");
            return;
        }
        let upgrade_fips = self.upgrade_to_fips;
        let has_hw_checked =
            self.local_use_os_keyring || self.local_use_fido2 || self.local_use_yubikey;
        let use_yubikey = self.local_use_yubikey;
        self.clear_secret_inputs();

        if upgrade_fips && use_yubikey {
            self.set_error(ClientError::FipsDisallowed(
                "YubiKey HMAC-SHA1 factor is disallowed in FIPS mode",
            ));
            return;
        }
        if has_hw_checked
            && passphrase.is_none()
            && keyfile_path.is_none()
            && recovery_key.is_none()
        {
            self.set_error(
                "Legacy DB upgrade requires passphrase, keyfile, or 64-hex recovery key (OS Keyring / FIDO2 / YubiKey are not supported in this action).",
            );
            return;
        }

        let rt = Arc::clone(&self.tokio_rt);
        let res = rt.block_on(self.backend.seal_plaintext_vgdb_with_options(
            &db_path,
            None,
            passphrase.as_ref(),
            keyfile_path.as_deref(),
            recovery_key.as_ref(),
            upgrade_fips,
            None,
        ));
        match res {
            Ok(()) => {
                self.enforce_fips_ui_defaults();
                self.sync_custom_icon_pixels();
                self.pane = RightPaneView::Detail;
                self.set_info(if self.backend.is_fips_mode() {
                    "Legacy SQLite database sealed into FIPS VGDB1 container."
                } else {
                    "Legacy SQLite database sealed into VGDB1 container."
                });
            }
            Err(e) => self.set_error(e),
        }
    }

    fn add_recovery_slot(&mut self) {
        let label = self.local_slot_label_edit.text.trim().to_owned();
        let Some(recovery_key) = parse_hex_32(self.local_recovery_hex_edit.text.trim()) else {
            self.set_error("Recovery key must be 64 hex characters (32 bytes).");
            return;
        };
        self.local_recovery_hex_edit.replace_text("");
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.add_recovery_slot(
            if label.is_empty() {
                "recovery-key"
            } else {
                &label
            },
            &recovery_key,
            LocalPasswordParams::default(),
        )) {
            Ok(_) => self.set_info("Recovery unlock slot added."),
            Err(e) => self.set_error(e),
        }
    }

    fn revoke_unlock_slot(&mut self, slot_id: Id, expected_rv: u64) {
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.revoke_unlock_slot(slot_id, expected_rv)) {
            Ok(()) => self.set_info("Unlock slot revoked."),
            Err(e) => self.set_error(e),
        }
    }

    fn submit_new_vault(&mut self) {
        let slug = self.vault_slug_edit.text.trim().to_owned();
        let name = self.vault_name_edit.text.trim().to_owned();
        let desc_raw = self.vault_desc_edit.text.trim().to_owned();
        let desc = (!desc_raw.is_empty()).then_some(desc_raw);
        let kind = match self.vault_kind_index {
            1 => VaultKind::Shared,
            2 => VaultKind::Service,
            _ => VaultKind::Personal,
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .create_vault(&slug, &name, desc.as_deref(), kind),
        ) {
            Ok(v) => {
                self.sync_custom_icon_pixels();
                self.pane = RightPaneView::Detail;
                self.set_info(format!("Vault '{}' ready.", v.name));
            }
            Err(e) => self.set_error(e),
        }
    }

    fn create_group(&mut self) {
        let Some(vault_id) = self.backend.selected_vault_id() else {
            self.set_error("Select a vault first.");
            return;
        };
        let name = self.group_name_edit.text.trim().to_owned();
        let notes = self.group_notes_edit.text.trim().to_owned();
        let parent_id = self.backend.selected_folder_id();
        let icon = self.group_selected_icon.clone();
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.create_group(
            vault_id,
            parent_id,
            &name,
            Some(&icon),
            (!notes.is_empty()).then_some(notes.as_str()),
        )) {
            Ok(f) => self.set_info(format!(
                "Group '{}' created.",
                f.name.as_deref().unwrap_or("group")
            )),
            Err(e) => self.set_error(e),
        }
    }

    fn rename_selected_group(&mut self) {
        let (Some(vault_id), Some(folder_id)) = (
            self.backend.selected_vault_id(),
            self.backend.selected_folder_id(),
        ) else {
            self.set_error("Select a group in the sidebar first.");
            return;
        };
        let Some(rv) = self
            .backend
            .folders()
            .iter()
            .find(|f| f.id == folder_id)
            .map(|f| f.row_version)
        else {
            return;
        };
        let new_name = self.group_rename_edit.text.trim().to_owned();
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .rename_group(vault_id, folder_id, &new_name, rv),
        ) {
            Ok(_) => self.set_info("Group renamed."),
            Err(e) => self.set_error(e),
        }
    }

    fn move_selected_group_to_root(&mut self) {
        let (Some(vault_id), Some(folder_id)) = (
            self.backend.selected_vault_id(),
            self.backend.selected_folder_id(),
        ) else {
            self.set_error("Select a group first.");
            return;
        };
        let Some(rv) = self
            .backend
            .folders()
            .iter()
            .find(|f| f.id == folder_id)
            .map(|f| f.row_version)
        else {
            return;
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.move_group(vault_id, folder_id, None, rv)) {
            Ok(()) => self.set_info("Group moved to root."),
            Err(e) => self.set_error(e),
        }
    }

    fn trash_selected_group(&mut self) {
        let (Some(vault_id), Some(folder_id)) = (
            self.backend.selected_vault_id(),
            self.backend.selected_folder_id(),
        ) else {
            self.set_error("Select a group first.");
            return;
        };
        let Some(rv) = self
            .backend
            .folders()
            .iter()
            .find(|f| f.id == folder_id)
            .map(|f| f.row_version)
        else {
            return;
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.trash_group(vault_id, folder_id, rv)) {
            Ok(()) => self.set_info("Group moved to trash."),
            Err(e) => self.set_error(e),
        }
    }

    fn set_selected_group_icon(&mut self, icon_id: &str) {
        let (Some(vault_id), Some(folder_id)) = (
            self.backend.selected_vault_id(),
            self.backend.selected_folder_id(),
        ) else {
            self.group_selected_icon = icon_id.to_owned();
            return;
        };
        let Some(rv) = self
            .backend
            .folders()
            .iter()
            .find(|f| f.id == folder_id)
            .map(|f| f.row_version)
        else {
            return;
        };
        self.group_selected_icon = icon_id.to_owned();
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .set_group_icon(vault_id, folder_id, Some(icon_id), rv),
        ) {
            Ok(()) => self.set_info("Group icon updated."),
            Err(e) => self.set_error(e),
        }
    }

    fn import_custom_icon(&mut self) {
        let Some(vault_id) = self.backend.selected_vault_id() else {
            self.set_error("Select a vault first.");
            return;
        };
        let path = PathBuf::from(self.custom_icon_path_edit.text.trim());
        let slug_raw = self.custom_icon_slug_edit.text.trim().to_owned();
        let slug = (!slug_raw.is_empty()).then_some(slug_raw);
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .import_custom_icon_file(vault_id, slug.as_deref(), &path),
        ) {
            Ok(ic) => {
                self.sync_custom_icon_pixels();
                self.set_info(format!("Imported custom PNG icon '{}'.", ic.id));
            }
            Err(e) => self.set_error(e),
        }
    }

    fn set_selected_secret_icon(&mut self, icon_id: Option<&str>) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let (vault_id, secret_id) = (detail.secret.vault_id, detail.secret.id);
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.set_secret_icon(vault_id, secret_id, icon_id)) {
            Ok(()) => self.set_info("Entry icon updated."),
            Err(e) => self.set_error(e),
        }
    }

    fn add_kv_tag_to_selected_secret(&mut self) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let (vault_id, secret_id) = (detail.secret.vault_id, detail.secret.id);
        let key = self.detail_tag_key_edit.text.trim().to_owned();
        let val_raw = self.detail_tag_value_edit.text.trim().to_owned();
        if key.is_empty() {
            self.set_error("Tag key is required.");
            return;
        }
        let mut combined: Vec<(String, Option<String>)> = self
            .backend
            .selected_secret_tags()
            .iter()
            .filter(|t| t.tag_key != key)
            .map(|t| (t.tag_key.clone(), t.tag_value.clone()))
            .collect();
        combined.push((key, (!val_raw.is_empty()).then_some(val_raw)));
        let borrowed: Vec<(&str, Option<&str>)> = combined
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_deref()))
            .collect();
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.set_secret_tags(vault_id, secret_id, &borrowed)) {
            Ok(()) => self.set_info("KV tags updated."),
            Err(e) => self.set_error(e),
        }
    }

    fn remove_kv_tag_from_selected_secret(&mut self, tag_key: &str) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let (vault_id, secret_id) = (detail.secret.vault_id, detail.secret.id);
        let remaining: Vec<(String, Option<String>)> = self
            .backend
            .selected_secret_tags()
            .iter()
            .filter(|t| t.tag_key != tag_key)
            .map(|t| (t.tag_key.clone(), t.tag_value.clone()))
            .collect();
        let borrowed: Vec<(&str, Option<&str>)> = remaining
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_deref()))
            .collect();
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.set_secret_tags(vault_id, secret_id, &borrowed)) {
            Ok(()) => self.set_info("KV tag removed."),
            Err(e) => self.set_error(e),
        }
    }

    fn add_custom_field_to_selected_secret(&mut self) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let (vault_id, secret_id) = (detail.secret.vault_id, detail.secret.id);
        let name = self.custom_field_name_edit.text.trim().to_owned();
        if name.is_empty() {
            self.set_error("Custom field name is required.");
            return;
        }
        let val = SecretBytes::from_slice(self.custom_field_value_edit.text.as_bytes());
        let kind = if self.custom_field_hidden {
            CustomFieldKind::Hidden
        } else {
            CustomFieldKind::Text
        };
        self.custom_field_value_edit.replace_text("");

        let rt = Arc::clone(&self.tokio_rt);
        let res = rt.block_on(async {
            let mut fields: Vec<CustomField> = if let Some(r) = self.backend.revealed()
                && r.secret_id == secret_id
            {
                r.custom_fields
                    .iter()
                    .map(|cf| CustomField {
                        name: cf.name.clone(),
                        kind: cf.kind,
                        value: SecretBytes::from_slice(cf.value.expose()),
                    })
                    .collect()
            } else {
                let r = self
                    .backend
                    .reveal_secret(vault_id, secret_id, None)
                    .await?;
                let list = r
                    .custom_fields
                    .iter()
                    .map(|cf| CustomField {
                        name: cf.name.clone(),
                        kind: cf.kind,
                        value: SecretBytes::from_slice(cf.value.expose()),
                    })
                    .collect();
                self.backend.hide_revealed();
                list
            };
            fields.retain(|f| f.name != name);
            fields.push(CustomField {
                name,
                kind,
                value: val,
            });
            self.backend
                .set_secret_custom_fields(vault_id, secret_id, fields)
                .await
        });
        match res {
            Ok(()) => self.set_info("Encrypted custom field saved."),
            Err(e) => self.set_error(e),
        }
    }

    fn remove_custom_field_from_selected_secret(&mut self, field_name: &str) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let (vault_id, secret_id) = (detail.secret.vault_id, detail.secret.id);
        let Some(r) = self.backend.revealed() else {
            return;
        };
        let fields: Vec<CustomField> = r
            .custom_fields
            .iter()
            .filter(|cf| cf.name != field_name)
            .map(|cf| CustomField {
                name: cf.name.clone(),
                kind: cf.kind,
                value: SecretBytes::from_slice(cf.value.expose()),
            })
            .collect();
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .set_secret_custom_fields(vault_id, secret_id, fields),
        ) {
            Ok(()) => self.set_info("Custom field removed."),
            Err(e) => self.set_error(e),
        }
    }

    fn attach_file_to_selected_secret(&mut self) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let (vault_id, secret_id) = (detail.secret.vault_id, detail.secret.id);
        let src_path = PathBuf::from(self.attachment_src_path_edit.text.trim());
        let content_type = if self.attachment_content_type_edit.text.trim().is_empty() {
            "application/octet-stream".to_owned()
        } else {
            self.attachment_content_type_edit.text.trim().to_owned()
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .attach_file(vault_id, secret_id, &src_path, &content_type),
        ) {
            Ok(meta) => self.set_info(format!(
                "Encrypted attachment stored ({} bytes).",
                meta.byte_len
            )),
            Err(e) => self.set_error(e),
        }
    }

    fn export_attachment_to_path(&mut self, attachment_id: Id) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let vault_id = detail.secret.vault_id;
        let dest = PathBuf::from(self.attachment_export_path_edit.text.trim());
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .export_attachment(vault_id, attachment_id, &dest),
        ) {
            Ok(meta) => self.set_info(format!(
                "Saved decrypted attachment ({} bytes) to {}.",
                meta.byte_len,
                dest.display()
            )),
            Err(e) => self.set_error(e),
        }
    }

    fn delete_attachment_by_id(&mut self, attachment_id: Id) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let (vault_id, secret_id) = (detail.secret.vault_id, detail.secret.id);
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .delete_attachment(vault_id, attachment_id, secret_id),
        ) {
            Ok(()) => self.set_info("Attachment deleted."),
            Err(e) => self.set_error(e),
        }
    }

    fn compute_selected_totp(&mut self) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let (vault_id, secret_id) = (detail.secret.vault_id, detail.secret.id);
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.compute_totp(vault_id, secret_id)) {
            Ok(_) => self.set_info("Computed live TOTP code."),
            Err(e) => self.set_error(e),
        }
    }

    fn advance_selected_hotp(&mut self) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let (vault_id, secret_id) = (detail.secret.vault_id, detail.secret.id);
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.advance_hotp(vault_id, secret_id)) {
            Ok(_) => self.set_info("Generated next HOTP code (counter persisted)."),
            Err(e) => self.set_error(e),
        }
    }

    fn generate_secret(&mut self) {
        let res = if self.gen_is_passphrase {
            let sep = match self.gen_phrase_sep_idx {
                1 => '_',
                2 => '.',
                3 => ' ',
                _ => '-',
            };
            self.backend.generate_passphrase(&PassphraseGenConfig {
                words: self.gen_phrase_words,
                separator: sep,
                capitalize: self.gen_phrase_capitalize,
                include_number: self.gen_phrase_include_number,
            })
        } else {
            self.backend.generate_password(&PasswordGenConfig {
                length: self.gen_pw_length,
                upper: self.gen_pw_upper,
                lower: self.gen_pw_lower,
                digits: self.gen_pw_digits,
                symbols: self.gen_pw_symbols,
                exclude_ambiguous: self.gen_pw_exclude_ambiguous,
            })
        };
        match res {
            Ok(_) => self.set_info("Generated CSPRNG secret."),
            Err(e) => self.set_error(e),
        }
    }

    fn check_breach_offline(&mut self) {
        if self.backend.has_active_fips_session() {
            self.set_error(ClientError::FipsDisallowed(
                "SHA-1 breach check is disallowed in FIPS mode",
            ));
            return;
        }
        let path = PathBuf::from(self.breach_hashlist_path_edit.text.trim());
        let pw_bytes = if let Some(g) = self.backend.generated_secret() {
            SecretBytes::from_slice(g.value.as_bytes())
        } else if !self.entry_secret_edit.text.is_empty() {
            SecretBytes::from_slice(self.entry_secret_edit.text.as_bytes())
        } else {
            self.set_error("Generate a password or enter one in the Entry editor first.");
            return;
        };
        match self.backend.check_password_breach_offline(&pw_bytes, &path) {
            Ok(r) if r.compromised => self.set_error(format!(
                "COMPROMISED: found {} time(s) in offline breach hashlist!",
                r.count
            )),
            Ok(_) => self.set_info("Offline breach check passed: 0 matches."),
            Err(e) => self.set_error(e),
        }
    }

    fn fill_generated_into_entry_form(&mut self) {
        let Some(generated) = self.backend.generated_secret() else {
            return;
        };
        let cloned = generated.value.clone();
        self.switch_pane(RightPaneView::NewEntry);
        self.entry_secret_edit.replace_text(cloned.as_str());
        self.set_info("Filled generated secret into masked entry field.");
    }

    fn build_local_domain_payload(
        &mut self,
    ) -> Result<(Payload, Option<KeyMetaInputDto>, Option<CertMetaInputDto>), String> {
        let secret_bytes = SecretBytes::from_slice(self.entry_secret_edit.text.as_bytes());
        let secret_text = SecretText::new(self.entry_secret_edit.text.as_str());
        let otp_uri_sec = SecretText::new(self.entry_totp_uri_edit.text.trim());
        self.entry_secret_edit.replace_text("");
        self.entry_totp_uri_edit.replace_text("");

        match self.entry_kind {
            VaultSecretKind::Secret => Ok((
                Payload::Secret(vaelguard_core::SecretBody::Opaque(secret_bytes)),
                None,
                None,
            )),
            VaultSecretKind::Login => {
                let mut totp_cfg: Option<TotpConfig> = None;
                let mut hotp_cfg: Option<HotpConfig> = None;
                if !otp_uri_sec.is_empty() {
                    let parsed = OtpAuthUri::parse_with_fips(
                        otp_uri_sec.as_str(),
                        self.backend.is_fips_mode(),
                    )
                    .map_err(|e| match e {
                        vaelguard_seal::SealError::FipsDisallowed(msg) => {
                            ClientError::FipsDisallowed(msg).to_string()
                        }
                        _ => "Invalid otpauth:// TOTP/HOTP URI.".to_owned(),
                    })?;
                    match parsed.kind {
                        OtpKind::Totp => {
                            totp_cfg = Some(TotpConfig {
                                alg: parsed.alg.into(),
                                digits: parsed.digits,
                                period_secs: parsed.period_secs.unwrap_or(30),
                                secret: parsed.secret,
                            });
                        }
                        OtpKind::Hotp => {
                            hotp_cfg = Some(HotpConfig {
                                alg: parsed.alg.into(),
                                digits: parsed.digits,
                                counter: parsed.counter.unwrap_or(0),
                                secret: parsed.secret,
                            });
                        }
                    }
                }
                let username =
                    SecretBytes::from_slice(self.entry_username_edit.text.trim().as_bytes());
                self.entry_username_edit.replace_text("");
                let url_trimmed = self.entry_url_edit.text.trim().to_owned();
                self.entry_url_edit.replace_text("");
                let login = Payload::Login(vaelguard_core::LoginBody {
                    username,
                    password: SecretBytes::from_slice(secret_text.as_bytes()),
                    totp: totp_cfg,
                    urls: if url_trimmed.is_empty() {
                        Vec::new()
                    } else {
                        vec![SecretText::new(url_trimmed)]
                    },
                    recovery_codes: Vec::new(),
                    custom_fields: Vec::new(),
                    notes: SecretBytes::new(Vec::new()),
                });
                let payload = if let Some(hotp) = hotp_cfg {
                    Payload::Extended {
                        inner: Box::new(login),
                        custom_fields: Vec::new(),
                        hotp: Some(hotp),
                        urls: Vec::new(),
                        notes: SecretBytes::new(Vec::new()),
                    }
                } else {
                    login
                };
                Ok((payload, None, None))
            }
            VaultSecretKind::Certificate => {
                if secret_bytes.is_empty() {
                    return Err("Certificate PEM, DER, or OpenSSH material is required.".to_owned());
                }
                let raw_utf8 = std::str::from_utf8(secret_bytes.expose()).ok();
                let encoding =
                    if raw_utf8.is_some_and(|s| s.contains("-----BEGIN CERTIFICATE-----")) {
                        CertEncoding::Pem
                    } else if raw_utf8.is_some_and(|s| s.contains("cert-v01@openssh.com")) {
                        CertEncoding::OpensshCert
                    } else {
                        CertEncoding::Der
                    };
                let leaf_bytes = secret_bytes.expose().to_vec();
                let cert_meta = CertMetaInputDto {
                    encoding: Some(encoding),
                    fingerprint: None,
                    subject: self.cert_subject_edit.text.trim().to_owned(),
                    issuer: self.cert_issuer_edit.text.trim().to_owned(),
                    serial: self.cert_serial_edit.text.trim().to_owned(),
                    not_before: self.cert_not_before_edit.text.trim().to_owned(),
                    not_after: self.cert_not_after_edit.text.trim().to_owned(),
                };
                Ok((
                    Payload::Certificate(vaelguard_core::CertificateBody {
                        encoding,
                        leaf: leaf_bytes,
                        chain: Vec::new(),
                    }),
                    None,
                    Some(cert_meta),
                ))
            }
            VaultSecretKind::Key => {
                let fips = self.backend.is_fips_mode();
                if fips && self.key_usage == KeyUsage::Age {
                    return Err(ClientError::FipsDisallowed(
                        "age keys are disallowed in FIPS mode",
                    )
                    .to_string());
                }
                if self.key_usage == KeyUsage::Ssh {
                    let ssh_alg = if self.ssh_key_alg_is_ed25519 {
                        SshKeyAlg::Ed25519
                    } else {
                        SshKeyAlg::EcdsaNistP256
                    };
                    if fips && ssh_alg == SshKeyAlg::Ed25519 {
                        return Err(ClientError::FipsDisallowed(
                            "Ed25519 SSH keys are disallowed in FIPS mode",
                        )
                        .to_string());
                    }
                    let comment = self.key_algorithm_edit.text.trim();
                    let body =
                        generate_ssh_key_body(ssh_alg, comment).map_err(|e| e.to_string())?;
                    return Ok((Payload::Key(body), None, None));
                }
                let alg = if self.key_algorithm_edit.text.trim().is_empty() {
                    "aes-256-gcm".to_owned()
                } else {
                    self.key_algorithm_edit.text.trim().to_owned()
                };
                let alg_lower = alg.to_ascii_lowercase();
                if fips
                    && (alg_lower.contains("ed25519")
                        || alg_lower.contains("x25519")
                        || alg_lower == "age")
                {
                    return Err(ClientError::FipsDisallowed(
                        "Ed25519/X25519/age keys are disallowed in FIPS mode",
                    )
                    .to_string());
                }
                Ok((
                    Payload::Key(vaelguard_core::KeyBody {
                        key_usage: self.key_usage,
                        visibility: KeyVisibility::Private,
                        algorithm: alg,
                        format: vaelguard_core::KeyBodyFormat::GenericRaw(secret_bytes),
                    }),
                    None,
                    None,
                ))
            }
            VaultSecretKind::Note => Ok((
                Payload::Note(vaelguard_core::NoteBody {
                    body: SecretBytes::from_slice(secret_text.as_bytes()),
                    tags: Vec::new(),
                    custom_fields: Vec::new(),
                }),
                None,
                None,
            )),
            VaultSecretKind::Passkey => {
                let alg = if self.passkey_alg_is_ed25519 {
                    PasskeyAlg::Ed25519
                } else {
                    PasskeyAlg::Es256
                };
                if self.backend.is_fips_mode() && alg == PasskeyAlg::Ed25519 {
                    return Err(ClientError::FipsDisallowed(
                        "Ed25519 passkeys are disallowed in FIPS mode",
                    )
                    .to_string());
                }
                let body = generate_passkey_body(
                    &self.passkey_rp_id_edit.text,
                    &self.passkey_rp_name_edit.text,
                    &self.passkey_user_name_edit.text,
                    alg,
                )
                .map_err(|e| e.to_string())?;
                Ok((Payload::Passkey(body), None, None))
            }
        }
    }

    fn build_remote_dto_payload(
        &mut self,
    ) -> Result<(VaultPayloadDto, Option<CertMetaInputDto>), String> {
        let secret_bytes = SecretBytes::from_slice(self.entry_secret_edit.text.as_bytes());
        let secret_text = SecretText::new(self.entry_secret_edit.text.as_str());
        self.entry_secret_edit.replace_text("");

        match self.entry_kind {
            VaultSecretKind::Secret => Ok((
                VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
                    value: WireSecretBytes::new(secret_bytes),
                    urls: Vec::new(),
                    notes: WireSecretText::default(),
                    custom_fields: Vec::new(),
                }),
                None,
            )),
            VaultSecretKind::Login => {
                let username =
                    WireSecretText::new(SecretText::new(self.entry_username_edit.text.trim()));
                self.entry_username_edit.replace_text("");
                let url_trimmed = self.entry_url_edit.text.trim().to_owned();
                self.entry_url_edit.replace_text("");
                Ok((
                    VaultPayloadDto::Login(LoginPayloadDto {
                        username,
                        password: WireSecretText::new(secret_text),
                        totp: None,
                        hotp: None,
                        urls: if url_trimmed.is_empty() {
                            Vec::new()
                        } else {
                            vec![WireSecretText::new(SecretText::new(url_trimmed))]
                        },
                        recovery_codes: Vec::new(),
                        custom_fields: Vec::new(),
                        notes: WireSecretText::new(SecretText::new("")),
                    }),
                    None,
                ))
            }
            VaultSecretKind::Certificate => {
                if secret_bytes.is_empty() {
                    return Err("Certificate material is required.".to_owned());
                }
                let raw_utf8 = std::str::from_utf8(secret_bytes.expose()).ok();
                let encoding =
                    if raw_utf8.is_some_and(|s| s.contains("-----BEGIN CERTIFICATE-----")) {
                        CertEncoding::Pem
                    } else if raw_utf8.is_some_and(|s| s.contains("cert-v01@openssh.com")) {
                        CertEncoding::OpensshCert
                    } else {
                        CertEncoding::Der
                    };
                let leaf_bytes = secret_bytes.expose().to_vec();
                let cert_meta = CertMetaInputDto {
                    encoding: Some(encoding),
                    fingerprint: None,
                    subject: self.cert_subject_edit.text.trim().to_owned(),
                    issuer: self.cert_issuer_edit.text.trim().to_owned(),
                    serial: self.cert_serial_edit.text.trim().to_owned(),
                    not_before: self.cert_not_before_edit.text.trim().to_owned(),
                    not_after: self.cert_not_after_edit.text.trim().to_owned(),
                };
                Ok((
                    VaultPayloadDto::Certificate(vaelguard_core::api::CertificatePayloadDto {
                        encoding,
                        leaf: Base64Bytes(leaf_bytes),
                        chain: Vec::new(),
                    }),
                    Some(cert_meta),
                ))
            }
            VaultSecretKind::Key => Ok((
                VaultPayloadDto::Key(KeyPayloadDto {
                    key_usage: KeyUsage::Symmetric,
                    visibility: KeyVisibility::Private,
                    algorithm: if self.key_algorithm_edit.text.trim().is_empty() {
                        "aes-256-gcm".to_owned()
                    } else {
                        self.key_algorithm_edit.text.trim().to_owned()
                    },
                    body: KeyFormatDto::GenericRaw {
                        bytes: WireSecretBytes::new(secret_bytes),
                    },
                }),
                None,
            )),
            VaultSecretKind::Note => Ok((
                VaultPayloadDto::Note(NotePayloadDto {
                    body: WireSecretText::new(secret_text),
                    tags: Vec::new(),
                    custom_fields: Vec::new(),
                }),
                None,
            )),
            VaultSecretKind::Passkey => Err("Passkeys are local-first in this release.".to_owned()),
        }
    }

    fn submit_entry(&mut self, is_new_version: bool) {
        let Some(vault_id) = self.backend.selected_vault_id() else {
            self.set_error("Select or create a vault first.");
            return;
        };
        let path = self.entry_path_edit.text.trim().to_owned();
        let title_raw = self.entry_title_edit.text.trim().to_owned();
        let title = (!title_raw.is_empty()).then_some(title_raw);
        let tags: Vec<String> = self
            .entry_tags_edit
            .text
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let exp_raw = self.entry_expires_edit.text.trim().to_owned();
        let folder_id = self.entry_folder_id;
        let icon_id = self.entry_icon_id.clone();

        let rt = Arc::clone(&self.tokio_rt);

        if self.backend.mode() == BackendMode::Local {
            let (payload, key_meta, cert_meta) = match self.build_local_domain_payload() {
                Ok(p) => p,
                Err(e) => {
                    self.set_error(e);
                    return;
                }
            };
            let expires_at = if exp_raw.is_empty() {
                None
            } else {
                match vaelguard_core::parse_rfc3339_micros(&exp_raw) {
                    Ok(t) => Some(t),
                    Err(e) => {
                        self.set_error(e);
                        return;
                    }
                }
            };
            let kv_pairs: Vec<(&str, Option<&str>)> = tags
                .iter()
                .map(|t| match t.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (t.as_str(), None),
                })
                .collect();
            if is_new_version {
                let Some(detail) = self.backend.selected_detail() else {
                    self.set_error("No entry selected.");
                    return;
                };
                let secret_id = detail.secret.id;
                let row_version = detail.secret.row_version;
                match rt.block_on(self.backend.update_secret_payload(
                    vault_id,
                    secret_id,
                    folder_id,
                    &path,
                    title.as_deref(),
                    tags.clone(),
                    payload,
                    key_meta.as_ref(),
                    cert_meta.as_ref(),
                    row_version,
                )) {
                    Ok(s) => {
                        if self.backend.has_direct_local_client()
                            && let Err(e) =
                                rt.block_on(self.backend.set_secret_tags(vault_id, s.id, &kv_pairs))
                        {
                            self.set_error(e);
                            return;
                        }
                        self.switch_pane(RightPaneView::Detail);
                        self.set_info(format!("Saved version v{}.", s.current_version_num));
                    }
                    Err(e) => self.set_error(e),
                }
            } else {
                match rt.block_on(self.backend.create_secret_payload(
                    vault_id,
                    folder_id,
                    &path,
                    title.as_deref(),
                    tags.clone(),
                    icon_id.as_deref(),
                    expires_at,
                    payload,
                    key_meta.as_ref(),
                    cert_meta.as_ref(),
                )) {
                    Ok(s) => {
                        if !kv_pairs.is_empty()
                            && self.backend.has_direct_local_client()
                            && let Err(e) =
                                rt.block_on(self.backend.set_secret_tags(vault_id, s.id, &kv_pairs))
                        {
                            self.set_error(e);
                            return;
                        }
                        self.switch_pane(RightPaneView::Detail);
                        self.set_info(format!("Created entry '{}'.", s.path));
                    }
                    Err(e) => self.set_error(e),
                }
            }
            return;
        }

        let (payload, cert_meta) = match self.build_remote_dto_payload() {
            Ok(p) => p,
            Err(e) => {
                self.set_error(e);
                return;
            }
        };
        let expires_at = (!exp_raw.is_empty()).then_some(exp_raw);
        if is_new_version {
            let Some(detail) = self.backend.selected_detail() else {
                self.set_error("No entry selected.");
                return;
            };
            let secret_id = detail.secret.id;
            let row_version = detail.secret.row_version;
            let req = vaelguard_core::api::UpdateSecretRequestDto {
                expected_row_version: row_version,
                version_id: None,
                path,
                folder_id,
                title,
                tags,
                summary: None,
                payload: Some(payload),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta,
                login_index: Vec::new(),
            };
            match rt.block_on(self.backend.update_secret(vault_id, secret_id, req)) {
                Ok(s) => {
                    self.switch_pane(RightPaneView::Detail);
                    self.set_info(format!("Saved version v{}.", s.current_version_num));
                }
                Err(e) => self.set_error(e),
            }
        } else {
            let req = vaelguard_core::api::CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: self.entry_kind,
                path,
                folder_id,
                title,
                tags,
                summary: None,
                disabled: false,
                expires_at,
                payload: Some(payload),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta,
                login_index: Vec::new(),
            };
            match rt.block_on(self.backend.create_secret(vault_id, req)) {
                Ok(s) => {
                    self.switch_pane(RightPaneView::Detail);
                    self.set_info(format!("Created entry '{}'.", s.path));
                }
                Err(e) => self.set_error(e),
            }
        }
    }

    fn revoke_selected_key(&mut self) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let Some(km) = detail.key_meta.as_ref() else {
            return;
        };
        let (vault_id, secret_id, key_rv) =
            (detail.secret.vault_id, detail.secret.id, km.row_version);
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.revoke_key(vault_id, secret_id, key_rv)) {
            Ok(()) => self.set_info("Key revoked."),
            Err(e) => self.set_error(e),
        }
    }

    fn trash_selected_entry(&mut self) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let (vault_id, secret_id, rv) = (
            detail.secret.vault_id,
            detail.secret.id,
            detail.secret.row_version,
        );
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.trash_secret(vault_id, secret_id, rv)) {
            Ok(()) => self.set_info("Entry moved to trash."),
            Err(e) => self.set_error(e),
        }
    }

    fn run_age_export(&mut self) {
        let out_path = PathBuf::from(self.age_export_path_edit.text.trim());
        let recipient = self.age_export_recipient_edit.text.trim().to_owned();
        let pw = SecretText::new(self.age_export_passphrase_edit.text.as_str());
        self.age_export_passphrase_edit.replace_text("");
        if self.backend.has_active_fips_session() {
            self.set_error(ClientError::FipsDisallowed(
                "age export is disallowed in FIPS mode",
            ));
            return;
        }
        let Some(vault_id) = self.backend.selected_vault_id() else {
            self.set_error("Select a vault first.");
            return;
        };

        let target = match self.age_export_mode_idx {
            0 => AgeExportTarget::X25519Recipients(vec![recipient]),
            1 => AgeExportTarget::SshRecipients(vec![recipient]),
            _ => AgeExportTarget::Passphrase(pw),
        };
        let armored = self.age_export_armored;
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .export_vault_age(vault_id, &out_path, &target, armored),
        ) {
            Ok(()) => self.set_info(format!("Exported vault to {}", out_path.display())),
            Err(e) => self.set_error(e),
        }
    }

    fn run_age_import(&mut self) {
        let archive_path = PathBuf::from(self.age_import_path_edit.text.trim());
        let vault_slug = self.age_import_vault_slug_edit.text.trim().to_owned();
        let secret = SecretText::new(self.age_import_secret_edit.text.as_str());
        let ssh_key_path = PathBuf::from(self.age_import_ssh_path_edit.text.trim());
        self.age_import_secret_edit.replace_text("");
        if self.backend.has_active_fips_session() {
            self.set_error(ClientError::FipsDisallowed(
                "age import is disallowed in FIPS mode",
            ));
            return;
        }

        let identity = match self.age_import_mode_idx {
            0 => AgeImportIdentity::X25519Identity(secret),
            1 => AgeImportIdentity::SshIdentityFile(ssh_key_path),
            _ => AgeImportIdentity::Passphrase(secret),
        };
        let strategy = self.merge_strategy;
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.import_vault_age(
            &vault_slug,
            &archive_path,
            &identity,
            strategy,
        )) {
            Ok(rep) => {
                self.sync_custom_icon_pixels();
                self.set_info(format!(
                    "Imported .age: created {}, updated {}, skipped {}, conflicts {}.",
                    rep.created,
                    rep.updated,
                    rep.skipped,
                    rep.conflicts.len()
                ));
            }
            Err(e) => self.set_error(e),
        }
    }

    fn run_vgdb_merge(&mut self) {
        let src_path = PathBuf::from(self.merge_vgdb_path_edit.text.trim());
        let vault_slug = self.merge_vault_slug_edit.text.trim().to_owned();
        let pw = (!self.merge_vgdb_passphrase_edit.text.is_empty())
            .then(|| SecretBytes::from_slice(self.merge_vgdb_passphrase_edit.text.as_bytes()));
        self.merge_vgdb_passphrase_edit.replace_text("");

        let strategy = self.merge_strategy;
        let litestream = self.local_litestream_managed;
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.merge_vgdb_file(
            &src_path,
            pw.as_ref(),
            None,
            None,
            &vault_slug,
            strategy,
            litestream,
        )) {
            Ok(rep) => {
                self.sync_custom_icon_pixels();
                self.set_info(format!(
                    "Merged .vgdb: created {}, updated {}, skipped {}, conflicts {}.",
                    rep.created,
                    rep.updated,
                    rep.skipped,
                    rep.conflicts.len()
                ));
            }
            Err(e) => self.set_error(e),
        }
    }

    fn submit_agent_policy(&mut self) {
        let Some(vault_id) = self.backend.selected_vault_id() else {
            self.set_error("Select a vault first.");
            return;
        };
        let name = self.policy_name_edit.text.trim().to_owned();
        let effect = if self.policy_effect_is_deny {
            GrantEffect::Deny
        } else {
            GrantEffect::Allow
        };
        let folder_id = if self.policy_scope_selected_group {
            self.backend.selected_folder_id()
        } else {
            None
        };
        let secret_id = if self.policy_scope_selected_secret {
            self.backend.selected_detail().map(|d| d.secret.id)
        } else {
            None
        };
        let path_pattern = {
            let p = self.policy_path_pattern_edit.text.trim();
            (!p.is_empty()).then(|| p.to_owned())
        };
        let tag_key = {
            let k = self.policy_tag_key_edit.text.trim();
            (!k.is_empty()).then(|| k.to_owned())
        };
        let tag_value = {
            let v = self.policy_tag_value_edit.text.trim();
            (!v.is_empty()).then(|| v.to_owned())
        };
        let allowed_fields: Vec<String> = self
            .policy_fields_edit
            .text
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let allowed_commands: Vec<String> = self
            .policy_commands_edit
            .text
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();

        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.create_or_update_agent_policy(
            vault_id,
            &name,
            None,
            effect,
            folder_id,
            self.policy_include_subfolders,
            secret_id,
            path_pattern,
            tag_key,
            tag_value,
            allowed_fields,
            self.policy_can_use,
            self.policy_can_read_meta,
            self.policy_can_reveal,
            self.policy_can_write,
            allowed_commands,
        )) {
            Ok(()) => self.set_info(format!("Agent policy '{name}' saved.")),
            Err(e) => self.set_error(e),
        }
    }

    fn revoke_agent_policy(&mut self, policy_id: Id, expected_rv: u64) {
        let Some(vault_id) = self.backend.selected_vault_id() else {
            return;
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .revoke_agent_policy(vault_id, policy_id, expected_rv),
        ) {
            Ok(()) => {
                self.selected_policy_ids.retain(|id| *id != policy_id);
                self.set_info("Agent policy revoked.");
            }
            Err(e) => self.set_error(e),
        }
    }

    fn toggle_policy_selection(&mut self, policy_id: Id) {
        if let Some(pos) = self
            .selected_policy_ids
            .iter()
            .position(|id| *id == policy_id)
        {
            self.selected_policy_ids.remove(pos);
        } else {
            self.selected_policy_ids.push(policy_id);
        }
    }

    fn mint_agent_token(&mut self) {
        let Some(vault_id) = self.backend.selected_vault_id() else {
            self.set_error("Select a vault first.");
            return;
        };
        let label = self.agent_token_label_edit.text.trim().to_owned();
        let policy_ids = if self.selected_policy_ids.is_empty() {
            self.backend
                .agent_policies()
                .iter()
                .filter(|p| p.revoked_at.is_none())
                .map(|p| p.id)
                .collect::<Vec<_>>()
        } else {
            self.selected_policy_ids.clone()
        };
        let max_uses = {
            let raw = self.agent_token_max_uses_edit.text.trim();
            if raw.is_empty() {
                None
            } else {
                match raw.parse::<u64>() {
                    Ok(v) if v >= 1 => Some(v),
                    _ => {
                        self.set_error("Max uses must be a positive integer.");
                        return;
                    }
                }
            }
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.issue_agent_token(
            vault_id,
            &label,
            &policy_ids,
            None,
            max_uses,
        )) {
            Ok(_) => self.set_info("Minted show-once vgc_* agent token."),
            Err(e) => self.set_error(e),
        }
    }

    fn revoke_agent_token(&mut self, token_id: Id, expected_rv: u64) {
        let Some(vault_id) = self.backend.selected_vault_id() else {
            return;
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .revoke_agent_token(vault_id, token_id, expected_rv),
        ) {
            Ok(()) => self.set_info("Agent token revoked."),
            Err(e) => self.set_error(e),
        }
    }

    fn run_backup(&mut self) {
        let dest = PathBuf::from(self.backup_dest_edit.text.trim());
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.backup_to(&dest)) {
            Ok(()) => self.set_info(if self.backend.has_active_vgdb1_container() {
                format!("Encrypted VGDB1 backup written to {}", dest.display())
            } else {
                format!("VACUUM INTO backup written to {}", dest.display())
            }),
            Err(e) => self.set_error(e),
        }
    }

    fn run_litestream_gen(&mut self) {
        if self.backend.has_active_fips_session() {
            self.set_error(ClientError::FipsDisallowed(
                "Litestream WAL replication is disallowed in FIPS mode",
            ));
            return;
        }
        if self.backend.has_active_vgdb1_container() {
            self.set_error(ClientError::InvalidInput(
                "litestream is incompatible with VGDB1 encrypted containers",
            ));
            return;
        }
        let url = self.litestream_url_edit.text.trim().to_owned();
        match self.backend.generate_litestream_config(&url) {
            Ok(_) => self.set_info("Litestream YAML configuration generated."),
            Err(e) => self.set_error(e),
        }
    }

    fn run_cloud_sync(&mut self) {
        if self.backend.has_active_fips_session() {
            self.set_error(ClientError::FipsDisallowed(
                "remote non-FIPS sync is disallowed in FIPS mode",
            ));
            return;
        }
        let Some(local_id) = self.backend.selected_vault_id() else {
            self.set_error("Select a local vault first.");
            return;
        };
        let Some(remote_id) = self
            .selected_sync_remote_vault_id
            .or_else(|| self.backend.remote_vaults().first().map(|v| v.id))
        else {
            self.set_error("Connect to a remote server and select a target remote vault.");
            return;
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.sync_vault_with_remote(local_id, remote_id)) {
            Ok(report) => self.set_info(format!(
                "Sync complete: pulled {}, pushed {}, conflicts {}.",
                report.pulled,
                report.pushed,
                report.conflicts.len()
            )),
            Err(e) => self.set_error(e),
        }
    }

    fn connect_remote(&mut self) {
        let url = self.remote_url_edit.text.trim().to_owned();
        let email = self.remote_email_edit.text.trim().to_owned();
        let secret = SecretText::new(self.remote_auth_secret_edit.text.as_str());
        let use_key = self.remote_auth_use_api_key;
        self.remote_auth_secret_edit.replace_text("");

        let rt = Arc::clone(&self.tokio_rt);
        let res = rt.block_on(async {
            if use_key {
                self.backend.connect_remote_api_key(&url, secret).await
            } else {
                self.backend
                    .connect_remote_password(&url, &email, &secret)
                    .await
            }
        });
        match res {
            Ok(()) => self.set_info("Connected to remote vaelguard-server."),
            Err(e) => self.set_error(e),
        }
    }

    fn unlock_remote(&mut self) {
        let secret = SecretText::new(self.remote_unlock_secret_edit.text.as_str());
        let is_hex = self.remote_unlock_is_hex;
        self.remote_unlock_secret_edit.replace_text("");

        let rt = Arc::clone(&self.tokio_rt);
        let res = rt.block_on(async {
            if is_hex {
                self.backend.unlock_remote_hex(secret, None).await
            } else {
                self.backend.unlock_remote_passphrase(secret, None).await
            }
        });
        match res {
            Ok(status) => self.set_info(format!(
                "Server status: {}",
                if status.locked { "Locked" } else { "Unlocked" }
            )),
            Err(e) => self.set_error(e),
        }
    }

    fn lock_remote(&mut self, tx: Option<&mut Tx>) {
        let rt = Arc::clone(&self.tokio_rt);
        let res = rt.block_on(self.backend.lock_remote());
        self.wipe_session_and_caches(tx);
        match res {
            Ok(_) => {
                if self.backend.mode() == BackendMode::Remote {
                    self.pane = RightPaneView::RemoteAdmin;
                }
                self.set_info("Remote server locked.");
            }
            Err(e) => self.set_error(e),
        }
    }

    fn create_api_key(&mut self) {
        let name = self.api_key_name_edit.text.trim().to_owned();
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.create_remote_api_key(
            &name,
            vec!["vault:read".to_owned(), "vault:write".to_owned()],
            None,
        )) {
            Ok(_) => self.set_info("API key created (copy it now; shown once)."),
            Err(e) => self.set_error(e),
        }
    }

    fn revoke_api_key(&mut self, key_id: Id) {
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.revoke_remote_api_key(key_id)) {
            Ok(()) => self.set_info("API key revoked."),
            Err(e) => self.set_error(e),
        }
    }

    fn copy_created_api_key(&mut self, tx: &mut Tx) {
        let Some(created) = self
            .backend
            .last_created_api_key()
            .map(|c| c.secret_key.clone())
        else {
            return;
        };
        self.copy_secret_with_ttl(
            tx,
            &created,
            "New API key copied to clipboard (auto-clears in 30s).",
        );
    }

    fn apply_custom_theme(&mut self) {
        let raw = self.custom_theme_json_edit.text.clone();
        match self.theme.apply_json(&raw, self.custom_theme_dark) {
            Ok(()) => self.set_info(format!(
                "Applied custom theme '{}'.",
                self.theme.active_label()
            )),
            Err(e) => self.set_error(e),
        }
    }
}

fn decode_rgba_png(raw: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    let mut opts = png::DecodeOptions::default();
    opts.set_ignore_text_chunk(true);
    opts.set_ignore_iccp_chunk(true);
    let mut decoder = png::Decoder::new_with_options(Cursor::new(raw), opts);
    decoder.set_limits(png::Limits {
        bytes: PNG_DECODE_LIMIT_BYTES,
    });
    decoder.set_transformations(
        png::Transformations::EXPAND | png::Transformations::STRIP_16 | png::Transformations::ALPHA,
    );
    let header = decoder.read_header_info().ok()?;
    if header.width == 0
        || header.height == 0
        || header.width > 256
        || header.height > 256
        || header.animation_control.is_some()
        || header.frame_control.is_some()
    {
        return None;
    }
    let mut reader = decoder.read_info().ok()?;
    let buf_size = reader.output_buffer_size()?;
    if buf_size > PNG_DECODE_LIMIT_BYTES {
        return None;
    }
    let mut buf = vec![0u8; buf_size];
    let info = reader.next_frame(&mut buf).ok()?;
    buf.truncate(info.buffer_size());
    Some((info.width, info.height, buf))
}

fn parse_hex_32(raw: &str) -> Option<KeyBytes> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut key = KeyBytes::zeroed();
    let (pairs, _) = trimmed.as_bytes().as_chunks::<2>();
    for (dst, chunk) in key.expose_mut().iter_mut().zip(pairs.iter()) {
        let pair = std::str::from_utf8(chunk).ok()?;
        *dst = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(key)
}

fn litestream_yaml_is_safe(yaml: &str) -> bool {
    for line in yaml.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("- url:") {
            let val = rest.trim();
            let decoded = serde_json::from_str::<String>(val)
                .unwrap_or_else(|_| val.trim_matches(|c| c == '"' || c == '\'').to_owned());
            if validate_litestream_replica_url(&decoded).is_err() {
                return false;
            }
        }
    }
    true
}

/// Build the Rune [`AppSpec`] for `vaelguard-desktop`.
#[must_use]
pub fn app_spec() -> AppSpec<DesktopApp> {
    AppSpec {
        min_size: Some((900.0, 620.0)),
        on_key: Some(handle_global_key),
        ..AppSpec::new("Vaelguard", (1280.0, 820.0), DesktopApp::new, view)
    }
}

fn heading_style() -> TextStyle {
    TextStyle::new(16.0, 600.0).lh(22.0)
}

fn handle_global_key(s: &mut DesktopApp, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if ev.mods.ctrl && matches!(ev.key, Key::Text(ref c) if c.eq_ignore_ascii_case("l")) {
        s.lock_all(tx);
        return true;
    }
    false
}

/// Root Rune view builder for `vaelguard-desktop`.
pub fn view(s: &DesktopApp, _cx: &mut Cx<DesktopApp>) -> El {
    let k = s.theme.kit();
    let mut overlays = Vec::new();

    let header = build_header(s, &k, &mut overlays);
    let body = row()
        .key("workspace-panes")
        .w_full()
        .grow(1.0)
        .shrink()
        .min_h(0.0)
        .child(build_sidebar(s, &k))
        .child(Divider::vertical().build(&k))
        .child(build_entry_list(s, &k))
        .child(Divider::vertical().build(&k))
        .child(build_detail_pane(s, &k, &mut overlays));

    let mut shell = col()
        .key("desktop-shell")
        .w_full()
        .h_full()
        .fill(k.c.page)
        .child(header)
        .child(Divider::horizontal().build(&k));

    if let Some((is_err, msg)) = &s.status_banner {
        let colors = if *is_err { &k.c.danger } else { &k.c.info };
        shell = shell.child(
            row()
                .key("status-banner")
                .role("status")
                .label(msg.clone())
                .w_full()
                .px(16.0)
                .py(6.0)
                .gap(8.0)
                .center_y()
                .fill(colors.bg)
                .border(1.0, colors.border)
                .child(
                    text(msg.clone())
                        .font(k.ty.small_medium)
                        .color(colors.fg)
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    Button::new("Dismiss")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Small)
                        .on_press(|s: &mut DesktopApp| s.status_banner = None)
                        .build(&k)
                        .key("dismiss-banner-btn"),
                ),
        );
    }

    shell = shell.child(body);
    root(shell, overlays)
}

fn build_header(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) -> El {
    let c = &k.c;
    let mode_idx = match s.backend.mode() {
        BackendMode::Local => 0,
        BackendMode::Remote => 1,
    };

    let (status_label, status_variant) = match s.backend.mode() {
        BackendMode::Local => {
            if s.backend.is_daemon_unlocked() {
                ("Daemon Unlocked", BadgeVariant::Accent)
            } else if s.backend.is_local_unlocked() {
                ("Local Unlocked", BadgeVariant::Accent)
            } else {
                ("Local Locked", BadgeVariant::Neutral)
            }
        }
        BackendMode::Remote => match s.backend.remote_status() {
            Some(st) if st.locked => ("Remote Locked", BadgeVariant::Neutral),
            Some(_) => ("Remote Unlocked", BadgeVariant::Accent),
            None => ("Disconnected", BadgeVariant::Subtle),
        },
    };

    let mode_switch = SegmentedControl::new(&["Local", "Remote"], Some(mode_idx))
        .label("Backend mode")
        .fit()
        .as_tabs()
        .on_pick(|s: &mut DesktopApp, idx, _| {
            s.switch_mode(if idx == 0 {
                BackendMode::Local
            } else {
                BackendMode::Remote
            });
        })
        .build(k)
        .key("mode-switcher");

    let theme_select = Select::new("theme-selector", &ThemePreset::LABELS)
        .label("Theme preset")
        .current(Some(s.theme.active_label()))
        .appearance(SelectAppearance::Field)
        .width(148.0)
        .open(s.theme_select_open)
        .on_toggle(|s: &mut DesktopApp| s.theme_select_open = !s.theme_select_open)
        .on_close(|s: &mut DesktopApp| s.theme_select_open = false)
        .on_choose(|s: &mut DesktopApp, val: &str, _| {
            if let Some(preset) = ThemePreset::from_label(val) {
                s.theme.set_preset(preset);
            }
            s.theme_select_open = false;
        })
        .build(k, overlays);

    let lock_btn = if s.backend.is_local_unlocked()
        || s.backend.is_remote_connected()
        || s.backend.revealed().is_some()
        || s.backend.generated_secret().is_some()
        || s.backend.totp_code().is_some()
        || s.backend.hotp_code().is_some()
        || s.backend.last_issued_agent_token().is_some()
    {
        Button::new("Lock")
            .icon(&glyphs::LOCK)
            .variant(ButtonVariant::Danger)
            .control_size(ControlSize::Regular)
            .shortcut("ctrl+l")
            .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| s.lock_all(tx))
            .build(k)
            .key("lock-toggle-btn")
    } else {
        Button::new("Unlock")
            .icon(&glyphs::LOCK)
            .variant(ButtonVariant::Contrast)
            .control_size(ControlSize::Regular)
            .on_press(|s: &mut DesktopApp| {
                let target = match s.backend.mode() {
                    BackendMode::Local => RightPaneView::LocalUnlock,
                    BackendMode::Remote => RightPaneView::RemoteAdmin,
                };
                s.switch_pane(target);
            })
            .build(k)
            .key("lock-toggle-btn")
    };

    let mut bar = row()
        .key("header-bar")
        .role("toolbar")
        .label("Vaelguard Toolbar")
        .w_full()
        .h(52.0)
        .px(12.0)
        .gap(6.0)
        .center_y()
        .fill(c.bg_base)
        .child(
            text("vaelguard")
                .key("app-title")
                .role("heading")
                .level(1)
                .font(heading_style())
                .color(c.text_base),
        )
        .child(mode_switch)
        .child(
            Badge::new(status_label)
                .variant(status_variant)
                .build(k)
                .key("status-badge"),
        );

    if s.backend.is_vgdb1_container() {
        bar = bar.child(
            Badge::new("VGDB1")
                .variant(BadgeVariant::Neutral)
                .build(k)
                .key("vgdb1-badge"),
        );
    }
    if s.backend.has_active_fips_session() {
        bar = bar.child(
            Badge::new("FIPS")
                .variant(BadgeVariant::Accent)
                .build(k)
                .key("fips-badge"),
        );
    } else if s.backend.is_legacy_plaintext_open() {
        bar = bar.child(
            Badge::new("Legacy SQLite")
                .variant(BadgeVariant::Subtle)
                .build(k)
                .key("legacy-sqlite-badge"),
        );
    }

    bar.child(el().grow(1.0).a11y_hidden())
        .child(
            Button::new("Generator")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut DesktopApp| s.switch_pane(RightPaneView::Generator))
                .build(k)
                .key("generator-btn"),
        )
        .child(
            Button::new("Import / Merge")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut DesktopApp| s.switch_pane(RightPaneView::ImportExportMerge))
                .build(k)
                .key("import-export-merge-btn"),
        )
        .child(
            Button::new("Agents")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut DesktopApp| s.switch_pane(RightPaneView::AgentPolicies))
                .build(k)
                .key("agent-policies-btn"),
        )
        .child(
            Button::new("Backup")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut DesktopApp| s.switch_pane(RightPaneView::BackupAndSync))
                .build(k)
                .key("backup-sync-btn"),
        )
        .child(
            Button::new("Remote")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut DesktopApp| s.switch_pane(RightPaneView::RemoteAdmin))
                .build(k)
                .key("remote-admin-btn"),
        )
        .child(theme_select)
        .child(
            Button::new("JSON")
                .variant(ButtonVariant::GhostMuted)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut DesktopApp| s.switch_pane(RightPaneView::CustomTheme))
                .build(k)
                .key("custom-theme-btn"),
        )
        .child(lock_btn)
}

fn render_vault_icon(
    s: &DesktopApp,
    icon_id: Option<&str>,
    fallback: &'static Icon,
    color: rune::Color,
    size: f32,
) -> El {
    if let Some(id_str) = icon_id {
        if let Some(px) = s.custom_icon_pixels.get(id_str) {
            return el().size(size, size).pixels(px);
        }
        return icon(builtin_svg_icon(id_str), size).color(color);
    }
    icon(fallback, size).color(color)
}

fn append_group_tree_rows(
    s: &DesktopApp,
    k: &Kit,
    folders: &[FolderDto],
    parent_id: Option<Id>,
    depth: usize,
    out: &mut Vec<El>,
) {
    let c = &k.c;
    let indent = (depth as f32) * 12.0;
    for f in folders.iter().filter(|f| f.parent_id == parent_id) {
        let fid = f.id;
        let active = s.backend.selected_folder_id() == Some(fid);
        let fill = if active { c.layer_03 } else { c.bg_base };
        let ink = if active { c.text_base } else { c.text_muted };
        let label_name = f.name.as_deref().unwrap_or("Group");
        let icon_ref = s
            .backend
            .folder_icon_id(fid)
            .or(f.icon.as_deref().filter(|ic| !ic.is_empty()));

        out.push(
            row()
                .key(format!("group-{fid}"))
                .role("button")
                .label(label_name)
                .checked(active)
                .focusable(true)
                .w_full()
                .h(26.0)
                .pl(8.0 + indent)
                .pr(8.0)
                .gap(6.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(fill)
                .hover(c.hover)
                .focus_ring(2.0, 1.0, c.border_focus)
                .on_press(move |s: &mut DesktopApp| s.select_group_filter(Some(fid)))
                .child(render_vault_icon(s, icon_ref, &glyphs::FOLDER, ink, 13.0).a11y_hidden())
                .child(
                    text(label_name)
                        .font(k.ty.small_medium)
                        .color(ink)
                        .grow(1.0)
                        .truncate()
                        .a11y_hidden(),
                ),
        );
        if depth < 8 {
            append_group_tree_rows(s, k, folders, Some(fid), depth + 1, out);
        }
    }
}

fn build_sidebar(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;

    // 1. Multi-.vgdb switcher
    let mut db_col = col()
        .key("db-switcher")
        .role("list")
        .label("Attached .vgdb databases")
        .w_full()
        .gap(3.0);
    if s.backend.db_profiles().is_empty() {
        db_col = db_col.child(
            text("No attached .vgdb profiles")
                .font(k.ty.small)
                .color(c.text_faint)
                .px(6.0),
        );
    } else {
        for (alias, prof) in s.backend.db_profiles() {
            let alias_owned = alias.clone();
            let active = s.backend.active_db_alias() == Some(alias.as_str());
            let fill = if active { c.layer_03 } else { c.bg_base };
            let ink = if active { c.text_base } else { c.text_muted };
            let _ = prof;
            db_col = db_col.child(
                row()
                    .key(format!("db-profile-{alias}"))
                    .role("button")
                    .label(alias.as_str())
                    .checked(active)
                    .focusable(true)
                    .w_full()
                    .h(26.0)
                    .px(8.0)
                    .gap(6.0)
                    .center_y()
                    .radius(k.radius.sm)
                    .fill(fill)
                    .hover(c.hover)
                    .focus_ring(2.0, 1.0, c.border_focus)
                    .on_press(move |s: &mut DesktopApp| s.switch_db_profile(&alias_owned))
                    .child(icon(&ICON_DB, 13.0).color(ink).a11y_hidden())
                    .child(
                        text(alias.as_str())
                            .font(k.ty.small_medium)
                            .color(ink)
                            .grow(1.0)
                            .truncate()
                            .a11y_hidden(),
                    ),
            );
        }
    }

    // 2. Vaults list
    let mut vaults_col = col()
        .key("vault-list")
        .role("list")
        .label("Vaults")
        .w_full()
        .gap(3.0);
    if s.backend.vaults().is_empty() {
        vaults_col = vaults_col.child(
            text(if s.backend.is_active_ready() {
                "No vaults yet"
            } else {
                "Unlock or connect to list vaults"
            })
            .font(k.ty.small)
            .color(c.text_faint)
            .px(6.0)
            .py(4.0),
        );
    } else {
        for v in s.backend.vaults() {
            let vid = v.id;
            let active = s.backend.selected_vault_id() == Some(vid);
            let fill = if active { c.layer_03 } else { c.bg_base };
            let ink = if active { c.text_base } else { c.text_muted };
            vaults_col = vaults_col.child(
                row()
                    .key(format!("vault-{}", v.slug))
                    .role("button")
                    .label(v.name.as_str())
                    .checked(active)
                    .focusable(true)
                    .w_full()
                    .h(28.0)
                    .px(8.0)
                    .gap(6.0)
                    .center_y()
                    .radius(k.radius.sm)
                    .fill(fill)
                    .hover(c.hover)
                    .focus_ring(2.0, 1.0, c.border_focus)
                    .on_press(move |s: &mut DesktopApp| s.select_vault(vid))
                    .child(
                        text(v.name.as_str())
                            .font(k.ty.ui_medium)
                            .color(ink)
                            .grow(1.0)
                            .truncate()
                            .a11y_hidden(),
                    )
                    .child(
                        Badge::new(v.slug.as_str())
                            .variant(BadgeVariant::Subtle)
                            .build(k)
                            .a11y_hidden(),
                    ),
            );
        }
    }

    // 3. Nested Groups tree
    let mut group_rows = Vec::new();
    let all_groups_active = s.backend.selected_folder_id().is_none();
    group_rows.push(
        row()
            .key("group-all")
            .role("button")
            .label("All Groups")
            .checked(all_groups_active)
            .focusable(true)
            .w_full()
            .h(24.0)
            .px(8.0)
            .center_y()
            .radius(k.radius.sm)
            .fill(if all_groups_active {
                c.layer_03
            } else {
                c.bg_base
            })
            .hover(c.hover)
            .focus_ring(2.0, 1.0, c.border_focus)
            .on_press(|s: &mut DesktopApp| s.select_group_filter(None))
            .child(
                text("All Groups")
                    .font(k.ty.small_medium)
                    .color(if all_groups_active {
                        c.text_base
                    } else {
                        c.text_muted
                    })
                    .a11y_hidden(),
            ),
    );
    append_group_tree_rows(s, k, s.backend.folders(), None, 0, &mut group_rows);
    let groups_col = col()
        .key("group-tree")
        .role("tree")
        .label("Nested Groups")
        .w_full()
        .gap(2.0)
        .children(group_rows);

    // 4. KV Tag filter chips
    let mut tags_col = col()
        .key("tag-chips")
        .role("list")
        .label("KV Tag filters")
        .w_full()
        .gap(4.0);
    if s.backend.vault_tags().is_empty() {
        tags_col = tags_col.child(text("No tags").font(k.ty.small).color(c.text_faint).px(6.0));
    } else {
        for (tk, tv) in s.backend.vault_tags() {
            let chip_label = match tv {
                Some(v) if !v.is_empty() => format!("{tk}={v}"),
                _ => tk.clone(),
            };
            let active = s
                .backend
                .tag_filter()
                .is_some_and(|(ak, av)| ak == tk && av == tv);
            let tk_clone = tk.clone();
            let tv_clone = tv.clone();
            tags_col = tags_col.child(
                row()
                    .key(format!("tag-chip-{chip_label}"))
                    .role("button")
                    .label(chip_label.as_str())
                    .checked(active)
                    .focusable(true)
                    .w_full()
                    .h(24.0)
                    .px(8.0)
                    .gap(6.0)
                    .center_y()
                    .radius(k.radius.sm)
                    .fill(if active { c.layer_03 } else { c.bg_base })
                    .hover(c.hover)
                    .focus_ring(2.0, 1.0, c.border_focus)
                    .on_press(move |s: &mut DesktopApp| {
                        if active {
                            s.select_tag_filter(None);
                        } else {
                            s.select_tag_filter(Some((tk_clone.clone(), tv_clone.clone())));
                        }
                    })
                    .child(icon(&ICON_TAG, 12.0).color(c.text_muted).a11y_hidden())
                    .child(
                        text(chip_label)
                            .font(k.ty.small.mono())
                            .color(if active { c.text_base } else { c.text_muted })
                            .truncate()
                            .a11y_hidden(),
                    ),
            );
        }
    }

    // 5. All 6 Resource Kind tabs + All
    let kind_items: [(&'static str, Option<VaultSecretKind>, &'static str); 7] = [
        ("kind-all", None, "All Entries"),
        ("kind-secret", Some(VaultSecretKind::Secret), "Secrets"),
        (
            "kind-certificate",
            Some(VaultSecretKind::Certificate),
            "Certs",
        ),
        ("kind-key", Some(VaultSecretKind::Key), "Keys"),
        ("kind-login", Some(VaultSecretKind::Login), "Logins"),
        ("kind-note", Some(VaultSecretKind::Note), "Notes"),
        ("kind-passkey", Some(VaultSecretKind::Passkey), "Passkeys"),
    ];

    let mut kind_col = col()
        .key("kind-tabs")
        .role("tablist")
        .label("Resource kinds")
        .w_full()
        .gap(3.0);
    for (key_id, kind_opt, title) in kind_items {
        let active = s.backend.kind_filter() == kind_opt;
        let fill = if active { c.layer_03 } else { c.bg_base };
        let ink = if active { c.text_base } else { c.text_muted };
        kind_col = kind_col.child(
            row()
                .key(key_id)
                .role("tab")
                .label(title)
                .checked(active)
                .focusable(true)
                .w_full()
                .h(26.0)
                .px(8.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(fill)
                .hover(c.hover)
                .focus_ring(2.0, 1.0, c.border_focus)
                .on_press(move |s: &mut DesktopApp| s.select_kind_filter(kind_opt))
                .child(text(title).font(k.ty.small_medium).color(ink).a11y_hidden()),
        );
    }

    col()
        .key("sidebar")
        .role("navigation")
        .label("Vault navigation")
        .w(248.0)
        .h_full()
        .padding(10.0)
        .gap(10.0)
        .fill(c.bg_deep)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(
            row()
                .w_full()
                .center_y()
                .gap(4.0)
                .child(
                    text("DATABASES (.vgdb)")
                        .font(k.ty.small_medium)
                        .color(c.text_faint)
                        .grow(1.0),
                )
                .child(
                    Button::new("Manage")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Mini)
                        .on_press(|s: &mut DesktopApp| s.switch_pane(RightPaneView::LocalUnlock))
                        .build(k)
                        .key("manage-dbs-btn"),
                ),
        )
        .child(db_col)
        .child(Divider::horizontal().build(k))
        .child(
            row()
                .w_full()
                .center_y()
                .gap(6.0)
                .child(
                    text("VAULTS")
                        .font(k.ty.small_medium)
                        .color(c.text_faint)
                        .grow(1.0),
                )
                .child(
                    Button::new("+ New")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .disabled(!s.backend.is_active_ready())
                        .on_press(|s: &mut DesktopApp| s.switch_pane(RightPaneView::NewVault))
                        .build(k)
                        .key("new-vault-btn"),
                ),
        )
        .child(vaults_col)
        .child(Divider::horizontal().build(k))
        .child(
            row()
                .w_full()
                .center_y()
                .gap(6.0)
                .child(
                    text("GROUPS")
                        .font(k.ty.small_medium)
                        .color(c.text_faint)
                        .grow(1.0),
                )
                .child(
                    Button::new("Groups / Icons")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .disabled(s.backend.selected_vault_id().is_none())
                        .on_press(|s: &mut DesktopApp| s.switch_pane(RightPaneView::GroupsAndIcons))
                        .build(k)
                        .key("manage-groups-btn"),
                ),
        )
        .child(groups_col)
        .child(Divider::horizontal().build(k))
        .child(
            row()
                .w_full()
                .center_y()
                .gap(6.0)
                .child(
                    text("KV TAGS")
                        .font(k.ty.small_medium)
                        .color(c.text_faint)
                        .grow(1.0),
                )
                .child(if s.backend.tag_filter().is_some() {
                    Button::new("Clear")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Mini)
                        .on_press(|s: &mut DesktopApp| s.select_tag_filter(None))
                        .build(k)
                } else {
                    el().a11y_hidden()
                }),
        )
        .child(tags_col)
        .child(Divider::horizontal().build(k))
        .child(
            text("RESOURCE KINDS")
                .font(k.ty.small_medium)
                .color(c.text_faint),
        )
        .child(kind_col)
        .child(el().grow(1.0).a11y_hidden())
        .child(
            Button::new("Local Auth & Slots")
                .variant(ButtonVariant::GhostMuted)
                .control_size(ControlSize::Regular)
                .on_press(|s: &mut DesktopApp| s.switch_pane(RightPaneView::LocalUnlock))
                .build(k)
                .key("local-slots-btn"),
        )
}

fn build_entry_list(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let search = TextInput::new(&s.search_edit)
        .label("Search entries")
        .placeholder("Filter by path or title…")
        .leading_icon(&glyphs::SEARCH)
        .width(None)
        .on_edit(|s: &mut DesktopApp| &mut s.search_edit)
        .on_change(|s: &mut DesktopApp, _| s.refresh_secrets_from_search())
        .build(k)
        .key("search-box");

    let mut list_col = col()
        .key("entries-list")
        .role("list")
        .label("Vault entries")
        .w_full()
        .gap(6.0);
    if s.backend.secrets().is_empty() {
        list_col = list_col.child(
            text(if s.backend.selected_vault_id().is_some() {
                "No matching entries"
            } else {
                "Select a vault to inspect entries"
            })
            .font(k.ty.body)
            .color(c.text_faint)
            .padding(12.0),
        );
    } else {
        for secret in s.backend.secrets() {
            let secret_id = secret.id;
            let vault_id = secret.vault_id;
            let selected = s
                .backend
                .selected_detail()
                .is_some_and(|d| d.secret.id == secret_id);
            let fill = if selected { c.layer_02 } else { c.layer_01 };
            let border = if selected {
                c.border_focus
            } else {
                c.border_base
            };
            let title_text = secret.title.as_deref().unwrap_or(&secret.path);
            let expiry = classify_expiry(secret.expires_at.as_deref());
            let icon_id = s.backend.secret_icon_id(secret_id);

            let mut badges = row().gap(4.0).center_y();
            badges = badges.child(
                Badge::new(kind_badge_label(secret.secret_kind))
                    .variant(BadgeVariant::Subtle)
                    .build(k)
                    .a11y_hidden(),
            );
            badges = badges.child(
                Badge::new(format!("v{}", secret.current_version_num))
                    .variant(BadgeVariant::Neutral)
                    .build(k)
                    .a11y_hidden(),
            );
            match expiry {
                ExpiryState::Expired => {
                    badges = badges.child(
                        Badge::new("Expired")
                            .variant(BadgeVariant::Accent)
                            .build(k)
                            .a11y_hidden(),
                    );
                }
                ExpiryState::ExpiringSoon => {
                    badges = badges.child(
                        Badge::new("Expiring soon")
                            .variant(BadgeVariant::Neutral)
                            .build(k)
                            .a11y_hidden(),
                    );
                }
                ExpiryState::None | ExpiryState::Active => {}
            }
            if secret.disabled {
                badges = badges.child(
                    Badge::new("Disabled")
                        .variant(BadgeVariant::Neutral)
                        .build(k)
                        .a11y_hidden(),
                );
            }

            list_col = list_col.child(
                col()
                    .key(format!("entry-{}", secret.id))
                    .role("button")
                    .label(format!("{title_text} ({})", secret.path))
                    .checked(selected)
                    .focusable(true)
                    .w_full()
                    .padding(10.0)
                    .gap(4.0)
                    .radius(k.radius.md)
                    .fill(fill)
                    .border(1.0, border)
                    .hover(c.hover)
                    .focus_ring(2.0, 1.0, c.border_focus)
                    .on_press(move |s: &mut DesktopApp| s.select_secret(vault_id, secret_id))
                    .child(
                        row()
                            .w_full()
                            .gap(6.0)
                            .center_y()
                            .child(
                                render_vault_icon(
                                    s,
                                    icon_id,
                                    kind_default_icon(secret.secret_kind),
                                    c.text_muted,
                                    14.0,
                                )
                                .a11y_hidden(),
                            )
                            .child(
                                text(title_text)
                                    .font(k.ty.ui_medium)
                                    .color(c.text_base)
                                    .grow(1.0)
                                    .truncate()
                                    .a11y_hidden(),
                            )
                            .child(badges),
                    )
                    .child(
                        text(secret.path.as_str())
                            .font(k.ty.small.mono())
                            .color(c.text_muted)
                            .truncate()
                            .a11y_hidden(),
                    ),
            );
        }
    }

    col()
        .key("entry-list-pane")
        .w(320.0)
        .h_full()
        .padding(12.0)
        .gap(10.0)
        .fill(c.bg_base)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(search.grow(1.0).shrink())
                .child(
                    Button::new("+ New Entry")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Regular)
                        .disabled(s.backend.selected_vault_id().is_none())
                        .on_press(|s: &mut DesktopApp| s.switch_pane(RightPaneView::NewEntry))
                        .build(k)
                        .key("new-entry-btn"),
                ),
        )
        .child(
            col()
                .w_full()
                .grow(1.0)
                .shrink()
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(list_col),
        )
}

fn kind_badge_label(kind: VaultSecretKind) -> &'static str {
    match kind {
        VaultSecretKind::Secret => "Secret",
        VaultSecretKind::Certificate => "Cert",
        VaultSecretKind::Key => "Key",
        VaultSecretKind::Login => "Login",
        VaultSecretKind::Note => "Note",
        VaultSecretKind::Passkey => "Passkey",
    }
}

fn kind_default_icon(kind: VaultSecretKind) -> &'static Icon {
    match kind {
        VaultSecretKind::Secret => &glyphs::LOCK,
        VaultSecretKind::Certificate => &ICON_CERT,
        VaultSecretKind::Key => &ICON_KEY,
        VaultSecretKind::Login => &ICON_GLOBE,
        VaultSecretKind::Note => &glyphs::FILE_TEXT,
        VaultSecretKind::Passkey => &ICON_PASSKEY,
    }
}

fn build_detail_pane(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) -> El {
    let inner = match s.pane {
        RightPaneView::Detail => build_detail_view(s, k),
        RightPaneView::LocalUnlock => build_local_unlock_panel(s, k),
        RightPaneView::NewVault => build_new_vault_panel(s, k),
        RightPaneView::NewEntry => build_entry_editor_panel(s, k, overlays, false),
        RightPaneView::NewVersion => build_entry_editor_panel(s, k, overlays, true),
        RightPaneView::GroupsAndIcons => build_groups_and_icons_panel(s, k),
        RightPaneView::Generator => build_generator_panel(s, k),
        RightPaneView::ImportExportMerge => build_import_export_merge_panel(s, k, overlays),
        RightPaneView::AgentPolicies => build_agent_policies_panel(s, k),
        RightPaneView::BackupAndSync => build_backup_sync_panel(s, k, overlays),
        RightPaneView::RemoteAdmin => build_remote_admin_panel(s, k),
        RightPaneView::CustomTheme => build_custom_theme_panel(s, k),
    };

    col()
        .key("detail-pane")
        .w_full()
        .grow(1.0)
        .shrink()
        .h_full()
        .padding(16.0)
        .fill(k.c.page)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(inner)
}

fn build_detail_view(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let Some(detail) = s.backend.selected_detail() else {
        return Card::new()
            .accent(c.info.icon)
            .title("No Entry Selected", Some(&glyphs::LOCK))
            .description("Choose a vault entry from the center pane, or create a new entry.")
            .build(k)
            .key("empty-detail-card");
    };

    let secret = &detail.secret;
    let title = secret.title.as_deref().unwrap_or(&secret.path).to_owned();
    let mut card = col().w_full().gap(14.0);

    // Header + actions
    let header_actions = row()
        .gap(8.0)
        .center_y()
        .child(
            Button::new("New Version")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Regular)
                .on_press(|s: &mut DesktopApp| {
                    let meta = s.backend.selected_detail().map(|d| {
                        (
                            d.secret.secret_kind,
                            d.secret.path.clone(),
                            d.secret.title.clone().unwrap_or_default(),
                            d.secret.folder_id,
                        )
                    });
                    s.switch_pane(RightPaneView::NewVersion);
                    if let Some((kind, path, title, fid)) = meta {
                        s.entry_kind = kind;
                        s.entry_path_edit.replace_text(path);
                        s.entry_title_edit.replace_text(title);
                        s.entry_folder_id = fid;
                    }
                })
                .build(k)
                .key("new-version-btn"),
        )
        .child(
            Button::new("Trash")
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Regular)
                .on_press(|s: &mut DesktopApp| s.trash_selected_entry())
                .build(k)
                .key("trash-entry-btn"),
        );

    card = card.child(
        row()
            .w_full()
            .gap(10.0)
            .center_y()
            .child(render_vault_icon(
                s,
                s.backend.selected_secret_icon_id(),
                kind_default_icon(secret.secret_kind),
                c.info.icon,
                22.0,
            ))
            .child(
                col()
                    .grow(1.0)
                    .shrink()
                    .gap(2.0)
                    .child(
                        text(title)
                            .key("detail-title")
                            .role("heading")
                            .level(2)
                            .font(heading_style())
                            .color(c.text_base),
                    )
                    .child(
                        text(format!(
                            "vg://{}/{}/{}",
                            s.backend
                                .selected_vault()
                                .map_or("vault", |v| v.slug.as_str()),
                            secret.secret_kind.uri_segment(),
                            secret.path
                        ))
                        .font(k.ty.small.mono())
                        .color(c.text_muted),
                    ),
            )
            .child(header_actions),
    );

    // Metadata inspector
    let mut meta_box = col()
        .key("metadata-inspector")
        .w_full()
        .padding(12.0)
        .gap(6.0)
        .radius(k.radius.md)
        .fill(c.layer_01)
        .border(1.0, c.border_base)
        .child(meta_row(k, "Kind", kind_badge_label(secret.secret_kind)))
        .child(meta_row(
            k,
            "Version",
            &format!(
                "v{} (row v{})",
                secret.current_version_num, secret.row_version
            ),
        ))
        .child(meta_row(k, "Updated", &secret.updated_at))
        .child(meta_row(
            k,
            "Expires",
            secret.expires_at.as_deref().unwrap_or("Never"),
        ));

    if let Some(cert) = &detail.cert_meta {
        meta_box = meta_box
            .child(Divider::horizontal().build(k))
            .child(
                text("Certificate Metadata")
                    .font(k.ty.ui_medium)
                    .color(c.text_base),
            )
            .child(meta_row(k, "Subject", &cert.subject))
            .child(meta_row(k, "Issuer", &cert.issuer))
            .child(meta_row(k, "Serial", &cert.serial))
            .child(meta_row(k, "Thumbprint", &cert.fingerprint))
            .child(meta_row(k, "Valid From", &cert.not_before))
            .child(meta_row(k, "Valid Until", &cert.not_after));
    }

    if let Some(km) = &detail.key_meta {
        let is_revoked = km.revoked_at.is_some();
        meta_box = meta_box
            .child(Divider::horizontal().build(k))
            .child(
                row()
                    .w_full()
                    .center_y()
                    .gap(8.0)
                    .child(
                        text("Key Metadata")
                            .font(k.ty.ui_medium)
                            .color(c.text_base)
                            .grow(1.0),
                    )
                    .child(if is_revoked {
                        Badge::new("Revoked").variant(BadgeVariant::Accent).build(k)
                    } else {
                        Button::new("Revoke Key")
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Small)
                            .on_press(|s: &mut DesktopApp| s.revoke_selected_key())
                            .build(k)
                            .key("revoke-key-btn")
                    }),
            )
            .child(meta_row(k, "Usage", km.key_usage.as_str()))
            .child(meta_row(k, "Visibility", km.visibility.as_str()))
            .child(meta_row(k, "Algorithm", &km.algorithm))
            .child(meta_row(k, "Fingerprint", &km.fingerprint))
            .child(meta_row(
                k,
                "Revoked At",
                km.revoked_at.as_deref().unwrap_or("Active"),
            ));
    }

    card = card.child(meta_box);

    // Icon & KV Tags strip (local direct mode)
    if s.backend.has_direct_local_client() {
        let mut icon_row = row().w_full().gap(4.0).center_y();
        for slug in BUILTIN_ICONS.iter().take(8) {
            let slug_s = *slug;
            let active = s.backend.selected_secret_icon_id() == Some(slug_s);
            icon_row = icon_row.child(
                Button::new(slug_s)
                    .icon(builtin_svg_icon(slug_s))
                    .variant(if active {
                        ButtonVariant::Contrast
                    } else {
                        ButtonVariant::GhostMuted
                    })
                    .control_size(ControlSize::Mini)
                    .on_press(move |s: &mut DesktopApp| s.set_selected_secret_icon(Some(slug_s)))
                    .build(k),
            );
        }

        let mut tags_row = row().w_full().gap(6.0).center_y();
        for t in s.backend.selected_secret_tags() {
            let label = match &t.tag_value {
                Some(v) if !v.is_empty() => format!("{}={v}", t.tag_key),
                _ => t.tag_key.clone(),
            };
            let tk = t.tag_key.clone();
            tags_row = tags_row.child(
                Button::new(format!("{label} ×"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Mini)
                    .on_press(move |s: &mut DesktopApp| s.remove_kv_tag_from_selected_secret(&tk))
                    .build(k),
            );
        }

        card = card.child(
            col()
                .w_full()
                .padding(10.0)
                .gap(8.0)
                .radius(k.radius.md)
                .fill(c.layer_01)
                .border(1.0, c.border_base)
                .child(
                    text("Icon & KV Tags")
                        .font(k.ty.ui_medium)
                        .color(c.text_base),
                )
                .child(icon_row)
                .child(tags_row)
                .child(
                    row()
                        .w_full()
                        .gap(6.0)
                        .center_y()
                        .child(
                            TextInput::new(&s.detail_tag_key_edit)
                                .label("Tag Key")
                                .placeholder("env")
                                .width(Some(120.0))
                                .on_edit(|s: &mut DesktopApp| &mut s.detail_tag_key_edit)
                                .build(k),
                        )
                        .child(
                            TextInput::new(&s.detail_tag_value_edit)
                                .label("Tag Value")
                                .placeholder("prod")
                                .width(Some(140.0))
                                .on_edit(|s: &mut DesktopApp| &mut s.detail_tag_value_edit)
                                .build(k),
                        )
                        .child(
                            Button::new("Add KV Tag")
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press(|s: &mut DesktopApp| s.add_kv_tag_to_selected_secret())
                                .build(k)
                                .key("add-kv-tag-btn"),
                        ),
                ),
        );
    }

    // Masked secret viewer + SecretCopy
    let is_revealed = s.backend.revealed().is_some();
    let mut secret_panel = col()
        .key("secret-viewer")
        .w_full()
        .padding(12.0)
        .gap(10.0)
        .radius(k.radius.md)
        .fill(c.layer_01)
        .border(1.0, c.border_base)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    text("Secret Material")
                        .font(k.ty.ui_medium)
                        .color(c.text_base)
                        .grow(1.0),
                )
                .child(
                    Button::new(if is_revealed { "Hide & Wipe" } else { "Reveal" })
                        .icon(if is_revealed {
                            &glyphs::EYE_OFF
                        } else {
                            &glyphs::EYE
                        })
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Regular)
                        .on_press(|s: &mut DesktopApp| s.toggle_reveal())
                        .build(k)
                        .key("reveal-toggle-btn"),
                )
                .child(
                    Button::new("Copy Secret")
                        .icon(&glyphs::COPY)
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Regular)
                        .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| s.copy_revealed_secret(tx))
                        .build(k)
                        .key("copy-secret-btn"),
                ),
        );

    if let Some(revealed) = s.backend.revealed() {
        secret_panel = secret_panel.child(render_revealed_payload(revealed, k));
    } else {
        secret_panel = secret_panel.child(
            text("••••••••••••  (Click Reveal to decrypt temporarily)")
                .key("masked-secret-placeholder")
                .font(k.ty.body.mono())
                .color(c.text_muted),
        );
    }

    if let Some(copy) = &s.active_copy {
        let state_str = match copy.state() {
            SecretState::Pending => "Clipboard write pending",
            SecretState::Holding => "Clipboard holds secret (auto-clear armed)",
            SecretState::Cleared => "Clipboard auto-cleared",
            SecretState::Replaced => "Clipboard overwritten",
            SecretState::Failed(_) => "Clipboard unavailable",
        };
        secret_panel = secret_panel.child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    text(state_str)
                        .font(k.ty.small)
                        .color(c.text_muted)
                        .grow(1.0),
                )
                .child(
                    Button::new("Clear Clipboard")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Small)
                        .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| {
                            if let Some(c) = s.active_copy.take() {
                                c.clear_now();
                            }
                            tx.clear_secret_clipboard();
                            let rt = Arc::clone(&s.tokio_rt);
                            let _ = rt.block_on(s.backend.local_clipboard_clear());
                            if s.backend.is_daemon_connected() {
                                let _ = rt.block_on(s.backend.daemon_clipboard_clear());
                            }
                            s.set_info("Clipboard secret cleared.");
                        })
                        .build(k)
                        .key("clear-clipboard-btn"),
                ),
        );
    }

    card = card.child(secret_panel);

    // Live TOTP / HOTP Panel on Login entries
    if secret.secret_kind == VaultSecretKind::Login {
        let mut otp_panel = col()
            .key("otp-panel")
            .w_full()
            .padding(12.0)
            .gap(8.0)
            .radius(k.radius.md)
            .fill(c.layer_01)
            .border(1.0, c.border_base)
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        text("One-Time Passwords (TOTP / HOTP)")
                            .font(k.ty.ui_medium)
                            .color(c.text_base)
                            .grow(1.0),
                    )
                    .child(
                        Button::new("Compute TOTP")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(|s: &mut DesktopApp| s.compute_selected_totp())
                            .build(k)
                            .key("compute-totp-btn"),
                    )
                    .child(
                        Button::new("Generate Next HOTP")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(|s: &mut DesktopApp| s.advance_selected_hotp())
                            .build(k)
                            .key("advance-hotp-btn"),
                    ),
            );

        if let Some(totp) = s.backend.totp_code() {
            otp_panel = otp_panel.child(
                row()
                    .key("totp-code-box")
                    .w_full()
                    .padding(8.0)
                    .gap(8.0)
                    .center_y()
                    .radius(k.radius.sm)
                    .fill(c.layer_02)
                    .border(1.0, c.border_base)
                    .child(
                        col()
                            .grow(1.0)
                            .child(secure_revealed_text(
                                totp.code.as_str(),
                                "Live TOTP Code",
                                k.ty.body.mono(),
                                c.text_base,
                            ))
                            .child(
                                text(s.backend.totp_ttl_label())
                                    .font(k.ty.small)
                                    .color(c.text_muted),
                            ),
                    )
                    .child(
                        Button::new("Copy TOTP")
                            .icon(&glyphs::COPY)
                            .variant(ButtonVariant::Contrast)
                            .control_size(ControlSize::Small)
                            .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| {
                                s.backend.expire_stale_totp();
                                if let Some(t) = s.backend.totp_code() {
                                    let code = t.code.clone();
                                    s.copy_secret_with_ttl(
                                        tx,
                                        &code,
                                        "TOTP code copied to clipboard (30s).",
                                    );
                                }
                            })
                            .build(k)
                            .key("copy-totp-btn"),
                    ),
            );
        }

        if let Some(hotp) = s.backend.hotp_code() {
            otp_panel = otp_panel.child(
                row()
                    .key("hotp-code-box")
                    .w_full()
                    .padding(8.0)
                    .gap(8.0)
                    .center_y()
                    .radius(k.radius.sm)
                    .fill(c.layer_02)
                    .border(1.0, c.border_base)
                    .child(col().grow(1.0).child(secure_revealed_text(
                        hotp.as_str(),
                        "Generated HOTP Code",
                        k.ty.body.mono(),
                        c.text_base,
                    )))
                    .child(
                        Button::new("Copy HOTP")
                            .icon(&glyphs::COPY)
                            .variant(ButtonVariant::Contrast)
                            .control_size(ControlSize::Small)
                            .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| {
                                if let Some(h) = s.backend.hotp_code() {
                                    let code = h.clone();
                                    s.copy_secret_with_ttl(
                                        tx,
                                        &code,
                                        "HOTP code copied to clipboard (30s).",
                                    );
                                }
                            })
                            .build(k)
                            .key("copy-hotp-btn"),
                    ),
            );
        }
        card = card.child(otp_panel);
    }

    // Encrypted Custom Fields section (all 6 entry kinds)
    if s.backend.has_direct_local_client() {
        let mut cf_panel = col()
            .key("custom-fields-panel")
            .w_full()
            .padding(12.0)
            .gap(8.0)
            .radius(k.radius.md)
            .fill(c.layer_01)
            .border(1.0, c.border_base)
            .child(
                text("Encrypted Custom Fields")
                    .font(k.ty.ui_medium)
                    .color(c.text_base),
            );

        if let Some(rev) = s.backend.revealed() {
            if rev.custom_fields.is_empty() {
                cf_panel = cf_panel.child(
                    text("No custom fields on this entry.")
                        .font(k.ty.small)
                        .color(c.text_faint),
                );
            } else {
                for (idx, cf) in rev.custom_fields.iter().enumerate() {
                    let fname = cf.name.clone();
                    let fname_rm = cf.name.clone();
                    let copyable = cf.is_copyable();
                    cf_panel = cf_panel.child(
                        row()
                            .key(format!("custom-field-row-{idx}"))
                            .w_full()
                            .padding(6.0)
                            .gap(8.0)
                            .center_y()
                            .radius(k.radius.sm)
                            .fill(c.layer_02)
                            .child(
                                text(cf.name.as_str())
                                    .font(k.ty.small_medium)
                                    .color(c.text_muted)
                                    .w(110.0),
                            )
                            .child(col().grow(1.0).shrink().child(secure_revealed_text(
                                cf.as_display_text(),
                                "Custom field value",
                                k.ty.small.mono(),
                                c.text_base,
                            )))
                            .child(
                                Button::new("Copy")
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Mini)
                                    .disabled(!copyable)
                                    .on_press_tx(move |s: &mut DesktopApp, tx: &mut Tx| {
                                        if let Some(sec) = s
                                            .backend
                                            .revealed()
                                            .and_then(|r| {
                                                r.custom_fields.iter().find(|f| f.name == fname)
                                            })
                                            .and_then(|f| f.copyable_text())
                                        {
                                            s.copy_secret_with_ttl(
                                                tx,
                                                &sec,
                                                "Custom field copied (30s).",
                                            );
                                        }
                                    })
                                    .build(k),
                            )
                            .child(
                                Button::new("Remove")
                                    .variant(ButtonVariant::GhostMuted)
                                    .control_size(ControlSize::Mini)
                                    .on_press(move |s: &mut DesktopApp| {
                                        s.remove_custom_field_from_selected_secret(&fname_rm)
                                    })
                                    .build(k),
                            ),
                    );
                }
            }
        } else {
            cf_panel = cf_panel.child(
                text("Click Reveal above to inspect or remove encrypted custom fields.")
                    .font(k.ty.small)
                    .color(c.text_muted),
            );
        }

        cf_panel = cf_panel.child(
            row()
                .w_full()
                .gap(6.0)
                .center_y()
                .child(
                    TextInput::new(&s.custom_field_name_edit)
                        .label("Field Name")
                        .width(Some(120.0))
                        .on_edit(|s: &mut DesktopApp| &mut s.custom_field_name_edit)
                        .build(k),
                )
                .child(
                    TextInput::new(&s.custom_field_value_edit)
                        .label("Field Value")
                        .secure()
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.custom_field_value_edit)
                        .build(k)
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    Checkbox::new(s.custom_field_hidden)
                        .label("Hidden")
                        .on_toggle(|s: &mut DesktopApp| {
                            s.custom_field_hidden = !s.custom_field_hidden
                        })
                        .build(k),
                )
                .child(
                    Button::new("Add Field")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(|s: &mut DesktopApp| s.add_custom_field_to_selected_secret())
                        .build(k)
                        .key("add-custom-field-btn"),
                ),
        );
        card = card.child(cf_panel);

        // Encrypted Attachments section (metadata-only list!)
        let mut att_panel = col()
            .key("attachments-panel")
            .w_full()
            .padding(12.0)
            .gap(8.0)
            .radius(k.radius.md)
            .fill(c.layer_01)
            .border(1.0, c.border_base)
            .child(
                text("Encrypted Attachments (<= 16 MiB)")
                    .font(k.ty.ui_medium)
                    .color(c.text_base),
            );
        if s.backend.selected_attachments().is_empty() {
            att_panel =
                att_panel.child(text("No attachments").font(k.ty.small).color(c.text_faint));
        } else {
            for att in s.backend.selected_attachments() {
                let att_id = att.id;
                att_panel = att_panel.child(
                    row()
                        .key(format!("attachment-{att_id}"))
                        .w_full()
                        .padding(6.0)
                        .gap(8.0)
                        .center_y()
                        .radius(k.radius.sm)
                        .fill(c.layer_02)
                        .child(col().grow(1.0).shrink().child(secure_revealed_text(
                            att.filename.as_str(),
                            "Attachment filename",
                            k.ty.small.mono(),
                            c.text_base,
                        )))
                        .child(
                            text(format!("{} ({} B)", att.content_type, att.byte_len))
                                .font(k.ty.small)
                                .color(c.text_muted),
                        )
                        .child(
                            Button::new("Save")
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Mini)
                                .on_press(move |s: &mut DesktopApp| {
                                    s.export_attachment_to_path(att_id)
                                })
                                .build(k),
                        )
                        .child(
                            Button::new("Delete")
                                .variant(ButtonVariant::Danger)
                                .control_size(ControlSize::Mini)
                                .on_press(move |s: &mut DesktopApp| {
                                    s.delete_attachment_by_id(att_id)
                                })
                                .build(k),
                        ),
                );
            }
        }
        att_panel = att_panel
            .child(
                row()
                    .w_full()
                    .gap(6.0)
                    .center_y()
                    .child(
                        TextInput::new(&s.attachment_src_path_edit)
                            .label("Source File Path")
                            .placeholder("/path/to/file.pem")
                            .width(None)
                            .on_edit(|s: &mut DesktopApp| &mut s.attachment_src_path_edit)
                            .build(k)
                            .grow(1.0)
                            .shrink(),
                    )
                    .child(
                        TextInput::new(&s.attachment_content_type_edit)
                            .label("MIME")
                            .width(Some(140.0))
                            .on_edit(|s: &mut DesktopApp| &mut s.attachment_content_type_edit)
                            .build(k),
                    )
                    .child(
                        Button::new("Attach File")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(|s: &mut DesktopApp| s.attach_file_to_selected_secret())
                            .build(k)
                            .key("attach-file-btn"),
                    ),
            )
            .child(
                TextInput::new(&s.attachment_export_path_edit)
                    .label("Export Destination Path")
                    .placeholder("/path/to/save-decrypted.bin")
                    .width(None)
                    .on_edit(|s: &mut DesktopApp| &mut s.attachment_export_path_edit)
                    .build(k),
            );
        card = card.child(att_panel);
    }

    if !s.backend.selected_versions().is_empty() {
        let mut ver_col = col()
            .w_full()
            .padding(12.0)
            .gap(4.0)
            .radius(k.radius.md)
            .fill(c.layer_01)
            .border(1.0, c.border_base)
            .child(
                text("Version History")
                    .font(k.ty.ui_medium)
                    .color(c.text_base),
            );
        for v in s.backend.selected_versions() {
            ver_col = ver_col.child(meta_row(
                k,
                &format!("v{}", v.version_num),
                &format!("{} (epoch {})", v.created_at, v.dek_epoch),
            ));
        }
        card = card.child(ver_col);
    }

    card
}

fn secure_revealed_text(val: &str, label: &str, font: TextStyle, color: rune::Color) -> El {
    text(val)
        .secure()
        .revealed(true)
        .label(label)
        .font(font)
        .color(color)
        .wrap()
        .w_full()
}

fn render_revealed_payload(revealed: &crate::backend::RevealedSecret, k: &Kit) -> El {
    let c = &k.c;
    let body_font = match revealed.secret_kind {
        VaultSecretKind::Note => k.ty.body,
        _ => k.ty.body.mono(),
    };
    col()
        .key("revealed-payload-box")
        .w_full()
        .padding(10.0)
        .gap(6.0)
        .radius(k.radius.sm)
        .fill(c.layer_02)
        .border(1.0, c.warning.border)
        .child(secure_revealed_text(
            revealed.as_display_text(),
            "Revealed secret payload",
            body_font,
            c.text_base,
        ))
}

fn meta_row(k: &Kit, label: &str, value: &str) -> El {
    row()
        .w_full()
        .gap(10.0)
        .center_y()
        .child(
            text(label.to_owned())
                .font(k.ty.small_medium)
                .color(k.c.text_muted)
                .w(120.0),
        )
        .child(
            text(value.to_owned())
                .font(k.ty.small.mono())
                .color(k.c.text_base)
                .grow(1.0)
                .shrink()
                .wrap(),
        )
}

fn build_local_unlock_panel(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let yk_slot_idx = usize::from(s.local_yubikey_slot == 2);
    let fips_strict = s.local_fips_mode || s.local_require_fips_unlock || s.backend.is_fips_mode();
    let container_label = s.backend.detected_container().map(|probe| {
        if probe.fips_mode {
            "Detected Container: VGDB1 (FIPS)"
        } else if probe.is_vgdb1 {
            "Detected Container: VGDB1"
        } else {
            "Detected Container: Legacy Plaintext SQLite"
        }
    });

    let mut panel = col().key("local-unlock-panel").w_full().gap(12.0).child(
        text("Local-First Multi-.vgdb & Multi-Factor Unlock")
            .role("heading")
            .level(2)
            .font(heading_style())
            .color(c.text_base),
    );

    if let Some(lbl) = container_label {
        panel = panel.child(
            Badge::new(lbl)
                .variant(
                    if s.backend.detected_container().is_some_and(|p| p.fips_mode) {
                        BadgeVariant::Accent
                    } else {
                        BadgeVariant::Neutral
                    },
                )
                .build(k)
                .key("detected-container-badge"),
        );
    }

    panel = panel
        .child(
            col()
                .w_full()
                .padding(10.0)
                .gap(8.0)
                .radius(k.radius.md)
                .fill(c.layer_01)
                .border(1.0, c.border_base)
                .child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .child(
                            text("Shared Local Daemon (vaelguard-daemon)")
                                .font(k.ty.ui_medium)
                                .color(c.text_base)
                                .grow(1.0),
                        )
                        .child(
                            Badge::new(if s.backend.is_daemon_connected() {
                                "Connected"
                            } else {
                                "Direct Mode"
                            })
                            .variant(if s.backend.is_daemon_connected() {
                                BadgeVariant::Accent
                            } else {
                                BadgeVariant::Neutral
                            })
                            .build(k),
                        ),
                )
                .child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .child(
                            Checkbox::new(s.backend.use_daemon())
                                .label("Use Shared Daemon")
                                .on_toggle(|s: &mut DesktopApp| {
                                    let next = !s.backend.use_daemon();
                                    s.backend.set_use_daemon(next);
                                })
                                .build(k)
                                .key("use-daemon-checkbox"),
                        )
                        .child(
                            TextInput::new(&s.daemon_runtime_dir_edit)
                                .label("Daemon Runtime Dir (optional)")
                                .placeholder("Default $XDG_RUNTIME_DIR/vaelguard")
                                .width(None)
                                .on_edit(|s: &mut DesktopApp| &mut s.daemon_runtime_dir_edit)
                                .build(k)
                                .grow(1.0)
                                .shrink(),
                        )
                        .child(
                            Button::new("Connect Daemon")
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press(|s: &mut DesktopApp| s.connect_daemon())
                                .build(k)
                                .key("connect-daemon-btn"),
                        )
                        .child(
                            Button::new("Disconnect")
                                .variant(ButtonVariant::GhostMuted)
                                .control_size(ControlSize::Small)
                                .disabled(!s.backend.is_daemon_connected())
                                .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| {
                                    s.disconnect_daemon(Some(tx));
                                })
                                .build(k)
                                .key("disconnect-daemon-btn"),
                        ),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    TextInput::new(&s.db_alias_edit)
                        .label("Profile Alias")
                        .placeholder("personal")
                        .width(Some(140.0))
                        .on_edit(|s: &mut DesktopApp| &mut s.db_alias_edit)
                        .build(k),
                )
                .child(
                    TextInput::new(&s.local_db_path_edit)
                        .label(".vgdb Path")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.local_db_path_edit)
                        .build(k)
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    Button::new("Attach Profile")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Regular)
                        .on_press(|s: &mut DesktopApp| s.attach_db_profile())
                        .build(k)
                        .key("attach-vgdb-btn"),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(12.0)
                .center_y()
                .child(
                    Checkbox::new(s.local_fips_mode)
                        .label("FIPS Mode (AES-256-CTR + HMAC-SHA256 / PBKDF2)")
                        .on_toggle(|s: &mut DesktopApp| {
                            s.local_fips_mode = !s.local_fips_mode;
                            if s.local_fips_mode {
                                s.local_use_yubikey = false;
                                s.local_litestream_managed = false;
                            }
                        })
                        .build(k)
                        .key("fips-mode-checkbox"),
                )
                .child(
                    Checkbox::new(s.local_require_fips_unlock)
                        .label("Require FIPS-Strict Unlock")
                        .on_toggle(|s: &mut DesktopApp| {
                            s.local_require_fips_unlock = !s.local_require_fips_unlock;
                            if s.local_require_fips_unlock {
                                s.local_use_yubikey = false;
                            }
                        })
                        .build(k)
                        .key("require-fips-unlock-checkbox"),
                ),
        )
        .child(
            Field::new()
                .label("Unlock Slot Label")
                .control(
                    TextInput::new(&s.local_slot_label_edit)
                        .label("Unlock Slot Label")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.local_slot_label_edit)
                        .build(k),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label(if s.local_fips_mode {
                    "Master Passphrase (PBKDF2-HMAC-SHA256, >= 600,000)"
                } else {
                    "Master Passphrase (Argon2id)"
                })
                .control(
                    TextInput::new(&s.local_passphrase_edit)
                        .label("Master Passphrase")
                        .placeholder("At least 12 characters for init")
                        .secure()
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.local_passphrase_edit)
                        .build(k)
                        .key("local-passphrase-input"),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label(if s.local_fips_mode {
                    "Optional Keyfile Path (SHA-256 in FIPS mode)"
                } else {
                    "Optional Keyfile Path (2FA AND-Factor)"
                })
                .control(
                    TextInput::new(&s.local_keyfile_path_edit)
                        .label("Optional Keyfile Path")
                        .placeholder("/path/to/keyfile.bin")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.local_keyfile_path_edit)
                        .build(k),
                )
                .build(k),
        )
        .child({
            let mut hw_box = col()
                .w_full()
                .padding(10.0)
                .gap(8.0)
                .radius(k.radius.md)
                .fill(c.layer_01)
                .border(1.0, c.border_base)
                .child(
                    text("Hardware & OS Keyring Factors")
                        .font(k.ty.ui_medium)
                        .color(c.text_base),
                )
                .child(
                    row()
                        .w_full()
                        .gap(12.0)
                        .center_y()
                        .child(
                            Checkbox::new(s.local_use_os_keyring)
                                .label("OS Keyring Factor")
                                .on_toggle(|s: &mut DesktopApp| {
                                    s.local_use_os_keyring = !s.local_use_os_keyring
                                })
                                .build(k)
                                .key("os-keyring-checkbox"),
                        )
                        .child(
                            Checkbox::new(s.local_cache_pw_keyring)
                                .label("Cache Password in Keyring (anti-collapse guarded)")
                                .on_toggle(|s: &mut DesktopApp| {
                                    s.local_cache_pw_keyring = !s.local_cache_pw_keyring
                                })
                                .build(k)
                                .key("cache-pw-keyring-checkbox"),
                        ),
                )
                .child(
                    row()
                        .w_full()
                        .gap(12.0)
                        .center_y()
                        .child(
                            Checkbox::new(s.local_use_yubikey && !fips_strict)
                                .label("YubiKey Challenge-Response")
                                .disabled(fips_strict)
                                .on_toggle(|s: &mut DesktopApp| {
                                    if !(s.local_fips_mode
                                        || s.local_require_fips_unlock
                                        || s.backend.is_fips_mode())
                                    {
                                        s.local_use_yubikey = !s.local_use_yubikey;
                                    }
                                })
                                .build(k)
                                .key("yubikey-checkbox"),
                        )
                        .child(
                            SegmentedControl::new(&["Slot 1", "Slot 2"], Some(yk_slot_idx))
                                .label("YubiKey slot")
                                .fit()
                                .on_pick(|s: &mut DesktopApp, idx, _| {
                                    if !(s.local_fips_mode
                                        || s.local_require_fips_unlock
                                        || s.backend.is_fips_mode())
                                    {
                                        s.local_yubikey_slot = if idx == 1 { 2 } else { 1 };
                                    }
                                })
                                .build(k)
                                .disabled(fips_strict)
                                .key("yubikey-slot-select"),
                        ),
                );
            if fips_strict {
                hw_box = hw_box.child(
                    text("YubiKey (HMAC-SHA1) disabled in FIPS mode")
                        .font(k.ty.small)
                        .color(c.text_muted)
                        .key("yubikey-fips-disabled-notice"),
                );
            }
            hw_box.child(
                row()
                    .w_full()
                    .gap(10.0)
                    .center_y()
                    .child(
                        Checkbox::new(s.local_use_fido2)
                            .label("FIDO2 PRF")
                            .on_toggle(|s: &mut DesktopApp| s.local_use_fido2 = !s.local_use_fido2)
                            .build(k)
                            .key("fido2-prf-checkbox"),
                    )
                    .child(
                        TextInput::new(&s.local_fido2_cred_hex_edit)
                            .label("FIDO2 Credential ID (optional hex)")
                            .width(None)
                            .on_edit(|s: &mut DesktopApp| &mut s.local_fido2_cred_hex_edit)
                            .build(k)
                            .grow(1.0)
                            .shrink(),
                    ),
            )
        })
        .child(
            Field::new()
                .label("Optional 32-Byte Recovery Key (64 Hex Chars)")
                .control(
                    TextInput::new(&s.local_recovery_hex_edit)
                        .label("Recovery Key Hex")
                        .placeholder("64 hex characters")
                        .secure()
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.local_recovery_hex_edit)
                        .build(k)
                        .key("local-recovery-input"),
                )
                .build(k),
        )
        .child(
            row()
                .gap(8.0)
                .child(
                    Button::new("Unlock Local Vault")
                        .variant(ButtonVariant::Contrast)
                        .on_press(|s: &mut DesktopApp| s.init_or_unlock_local(false))
                        .build(k)
                        .key("unlock-local-btn"),
                )
                .child(
                    Button::new("Initialize .vgdb (default vault)")
                        .variant(ButtonVariant::Outline)
                        .on_press(|s: &mut DesktopApp| s.init_or_unlock_local(true))
                        .build(k)
                        .key("init-local-btn"),
                )
                .child(
                    Button::new("Add Recovery Slot")
                        .variant(ButtonVariant::Outline)
                        .disabled(!s.backend.has_direct_local_client())
                        .on_press(|s: &mut DesktopApp| s.add_recovery_slot())
                        .build(k)
                        .key("add-recovery-btn"),
                ),
        );

    if s.backend.is_legacy_plaintext_open() {
        let mut upgrade_card = col()
            .key("legacy-upgrade-card")
            .w_full()
            .padding(12.0)
            .gap(8.0)
            .radius(k.radius.md)
            .fill(c.layer_01)
            .border(1.0, c.border_base)
            .child(
                text("Legacy Plaintext SQLite Database Open — Upgrade to VGDB1")
                    .font(k.ty.ui_medium)
                    .color(c.text_base),
            )
            .child(
                text("Enter your unlock factor(s) above and seal this database into a whole-file encrypted VGDB1 container.")
                    .font(k.ty.small)
                    .color(c.text_muted),
            );
        if s.local_use_os_keyring || s.local_use_fido2 || s.local_use_yubikey {
            let hw_msg = if s.upgrade_to_fips && s.local_use_yubikey {
                "YubiKey (HMAC-SHA1) cannot be used with Upgrade to FIPS; uncheck YubiKey or upgrade without FIPS."
            } else {
                "Note: Legacy DB sealing uses passphrase, keyfile, or 64-hex recovery key factors above (OS Keyring / FIDO2 / YubiKey checkboxes are not forwarded to seal)."
            };
            upgrade_card = upgrade_card.child(
                text(hw_msg)
                    .font(k.ty.small)
                    .color(c.text_muted)
                    .key("legacy-upgrade-hw-notice"),
            );
        }
        upgrade_card = upgrade_card.child(
            row()
                .gap(12.0)
                .center_y()
                .child(
                    Checkbox::new(s.upgrade_to_fips)
                        .label("Upgrade to FIPS (AES-256-CTR + HMAC-SHA256 / PBKDF2)")
                        .on_toggle(|s: &mut DesktopApp| s.upgrade_to_fips = !s.upgrade_to_fips)
                        .build(k)
                        .key("upgrade-to-fips-checkbox"),
                )
                .child(
                    Button::new("Seal / Upgrade Legacy DB to VGDB1")
                        .variant(ButtonVariant::Contrast)
                        .on_press(|s: &mut DesktopApp| s.seal_legacy_vgdb())
                        .build(k)
                        .key("seal-legacy-vgdb-btn"),
                ),
        );
        panel = panel.child(upgrade_card);
    }

    if !s.backend.unlock_slots().is_empty() {
        let mut slots_box = col()
            .w_full()
            .padding(12.0)
            .gap(6.0)
            .radius(k.radius.md)
            .fill(c.layer_01)
            .border(1.0, c.border_base)
            .child(
                text("Configured Unlock Slots")
                    .font(k.ty.ui_medium)
                    .color(c.text_base),
            );
        for slot in s.backend.unlock_slots() {
            let sid = slot.id;
            let srv = slot.row_version;
            slots_box = slots_box.child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        text(format!("{} ({})", slot.slot_label, slot.status.as_str()))
                            .font(k.ty.small.mono())
                            .color(c.text_base)
                            .grow(1.0),
                    )
                    .child(
                        Button::new("Revoke")
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Mini)
                            .on_press(move |s: &mut DesktopApp| s.revoke_unlock_slot(sid, srv))
                            .build(k),
                    ),
            );
        }
        panel = panel.child(slots_box);
    }

    panel
}

fn build_new_vault_panel(s: &DesktopApp, k: &Kit) -> El {
    let kind_labels = ["Personal", "Shared", "Service"];
    col()
        .key("new-vault-panel")
        .w_full()
        .gap(12.0)
        .child(
            text("Create Vault")
                .role("heading")
                .level(2)
                .font(heading_style())
                .color(k.c.text_base),
        )
        .child(
            Field::new()
                .label("Vault Slug")
                .control(
                    TextInput::new(&s.vault_slug_edit)
                        .label("Vault Slug")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.vault_slug_edit)
                        .build(k),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Display Name")
                .control(
                    TextInput::new(&s.vault_name_edit)
                        .label("Display Name")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.vault_name_edit)
                        .build(k),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Description")
                .control(
                    TextInput::new(&s.vault_desc_edit)
                        .label("Description")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.vault_desc_edit)
                        .build(k),
                )
                .build(k),
        )
        .child(
            SegmentedControl::new(&kind_labels, Some(s.vault_kind_index))
                .label("Vault Kind")
                .fit()
                .on_pick(|s: &mut DesktopApp, idx, _| s.vault_kind_index = idx)
                .build(k),
        )
        .child(
            row()
                .gap(8.0)
                .child(
                    Button::new("Create Vault")
                        .variant(ButtonVariant::Contrast)
                        .on_press(|s: &mut DesktopApp| s.submit_new_vault())
                        .build(k)
                        .key("create-vault-btn"),
                )
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::GhostMuted)
                        .on_press(|s: &mut DesktopApp| s.switch_pane(RightPaneView::Detail))
                        .build(k),
                ),
        )
}

fn build_groups_and_icons_panel(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let selected_group_name = s
        .backend
        .selected_folder_id()
        .and_then(|gid| s.backend.folders().iter().find(|f| f.id == gid))
        .and_then(|f| f.name.as_deref())
        .unwrap_or("None (Root)");

    let mut builtin_grid = row().w_full().gap(6.0).wrap();
    for slug_s in BUILTIN_ICONS {
        let active = s.group_selected_icon == slug_s;
        builtin_grid = builtin_grid.child(
            Button::new(slug_s)
                .icon(builtin_svg_icon(slug_s))
                .variant(if active {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut DesktopApp| s.set_selected_group_icon(slug_s))
                .build(k),
        );
    }

    let mut custom_grid = row().w_full().gap(8.0).wrap();
    for ic in s
        .backend
        .icons()
        .iter()
        .filter(|i| i.kind == VaultIconKind::CustomPng)
    {
        let id_owned = ic.id.clone();
        let label = ic
            .slug
            .as_ref()
            .map_or_else(|| ic.id[..8].to_owned(), |sl| sl.as_str().to_owned());
        custom_grid = custom_grid.child(
            row()
                .gap(6.0)
                .padding(6.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(c.layer_02)
                .border(1.0, c.border_base)
                .child(render_vault_icon(
                    s,
                    Some(&ic.id),
                    &glyphs::FOLDER,
                    c.text_base,
                    18.0,
                ))
                .child(text(label).font(k.ty.small).color(c.text_base))
                .child(
                    Button::new("Use on Group")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Mini)
                        .on_press(move |s: &mut DesktopApp| s.set_selected_group_icon(&id_owned))
                        .build(k),
                ),
        );
    }

    col()
        .key("groups-icons-panel")
        .w_full()
        .gap(12.0)
        .child(
            text("Nested Groups & Custom Icons")
                .role("heading")
                .level(2)
                .font(heading_style())
                .color(c.text_base),
        )
        .child(meta_row(k, "Selected Group", selected_group_name))
        .child(
            Field::new()
                .label("New Group Name (created under Selected Group)")
                .control(
                    TextInput::new(&s.group_name_edit)
                        .label("New Group Name")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.group_name_edit)
                        .build(k),
                )
                .build(k),
        )
        .child(
            row()
                .gap(8.0)
                .child(
                    Button::new("Create Group")
                        .variant(ButtonVariant::Contrast)
                        .on_press(|s: &mut DesktopApp| s.create_group())
                        .build(k)
                        .key("create-group-btn"),
                )
                .child(
                    Button::new("Move to Root")
                        .variant(ButtonVariant::Outline)
                        .disabled(s.backend.selected_folder_id().is_none())
                        .on_press(|s: &mut DesktopApp| s.move_selected_group_to_root())
                        .build(k),
                )
                .child(
                    Button::new("Trash Group")
                        .variant(ButtonVariant::Danger)
                        .disabled(s.backend.selected_folder_id().is_none())
                        .on_press(|s: &mut DesktopApp| s.trash_selected_group())
                        .build(k),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    TextInput::new(&s.group_rename_edit)
                        .label("Rename Selected Group")
                        .placeholder("New name")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.group_rename_edit)
                        .build(k)
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    Button::new("Rename Group")
                        .variant(ButtonVariant::Outline)
                        .disabled(s.backend.selected_folder_id().is_none())
                        .on_press(|s: &mut DesktopApp| s.rename_selected_group())
                        .build(k),
                ),
        )
        .child(Divider::horizontal().build(k))
        .child(
            text("Built-in 16 Icon Selector")
                .font(k.ty.ui_medium)
                .color(c.text_base),
        )
        .child(builtin_grid)
        .child(Divider::horizontal().build(k))
        .child(
            text("Import Custom PNG/JPEG Icon (normalized RGBA8 <= 128 KiB, <= 256x256)")
                .font(k.ty.ui_medium)
                .color(c.text_base),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    TextInput::new(&s.custom_icon_path_edit)
                        .label("PNG/JPEG Path")
                        .placeholder("/path/to/icon.png")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.custom_icon_path_edit)
                        .build(k)
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    TextInput::new(&s.custom_icon_slug_edit)
                        .label("Slug (optional)")
                        .width(Some(140.0))
                        .on_edit(|s: &mut DesktopApp| &mut s.custom_icon_slug_edit)
                        .build(k),
                )
                .child(
                    Button::new("Import Icon")
                        .variant(ButtonVariant::Contrast)
                        .on_press(|s: &mut DesktopApp| s.import_custom_icon())
                        .build(k)
                        .key("import-icon-btn"),
                ),
        )
        .child(custom_grid)
}

fn build_entry_editor_panel(
    s: &DesktopApp,
    k: &Kit,
    overlays: &mut Vec<El>,
    is_new_version: bool,
) -> El {
    let kind_names = ["Secret", "Login", "Cert", "Key", "Note", "Passkey"];
    let current_kind = kind_badge_label(s.entry_kind);

    let mut group_labels = vec!["(No Group)".to_owned()];
    for f in s.backend.folders() {
        group_labels.push(format!(
            "{} ({})",
            f.name.as_deref().unwrap_or("Group"),
            &f.id.hyphenated().to_string()[..8]
        ));
    }
    let current_group = s
        .entry_folder_id
        .and_then(|gid| s.backend.folders().iter().find(|f| f.id == gid))
        .map(|f| {
            format!(
                "{} ({})",
                f.name.as_deref().unwrap_or("Group"),
                &f.id.hyphenated().to_string()[..8]
            )
        })
        .unwrap_or_else(|| "(No Group)".to_owned());

    let mut form = col().key("entry-editor-panel").w_full().gap(12.0).child(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(
                text(if is_new_version {
                    "Save New Entry Version"
                } else {
                    "Create Typed Entry"
                })
                .role("heading")
                .level(2)
                .font(heading_style())
                .color(k.c.text_base)
                .grow(1.0),
            )
            .child(
                Button::new("Password Generator")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(|s: &mut DesktopApp| s.switch_pane(RightPaneView::Generator))
                    .build(k),
            ),
    );

    if !is_new_version {
        form = form.child(
            Field::new()
                .label("Resource Kind")
                .control(
                    Select::new("entry-kind-select", &kind_names)
                        .label("Entry Kind")
                        .current(Some(current_kind))
                        .appearance(SelectAppearance::Field)
                        .open(s.entry_kind_select_open)
                        .on_toggle(|s: &mut DesktopApp| {
                            s.entry_kind_select_open = !s.entry_kind_select_open;
                        })
                        .on_close(|s: &mut DesktopApp| s.entry_kind_select_open = false)
                        .on_choose(|s: &mut DesktopApp, val: &str, _| {
                            s.entry_kind = match val {
                                "Login" => VaultSecretKind::Login,
                                "Cert" | "Certificate" => VaultSecretKind::Certificate,
                                "Key" => VaultSecretKind::Key,
                                "Note" => VaultSecretKind::Note,
                                "Passkey" => VaultSecretKind::Passkey,
                                _ => VaultSecretKind::Secret,
                            };
                            s.entry_kind_select_open = false;
                        })
                        .build(k, overlays),
                )
                .build(k),
        );
    }

    form = form
        .child(
            Field::new()
                .label("Group (Folder)")
                .control(
                    Select::new("entry-group-select", &group_labels)
                        .label("Group")
                        .current(Some(current_group.as_str()))
                        .appearance(SelectAppearance::Field)
                        .open(s.entry_group_select_open)
                        .on_toggle(|s: &mut DesktopApp| {
                            s.entry_group_select_open = !s.entry_group_select_open;
                        })
                        .on_close(|s: &mut DesktopApp| s.entry_group_select_open = false)
                        .on_choose(|s: &mut DesktopApp, val: &str, _| {
                            if val == "(No Group)" {
                                s.entry_folder_id = None;
                            } else if let Some(found) = s.backend.folders().iter().find(|f| {
                                format!(
                                    "{} ({})",
                                    f.name.as_deref().unwrap_or("Group"),
                                    &f.id.hyphenated().to_string()[..8]
                                ) == val
                            }) {
                                s.entry_folder_id = Some(found.id);
                            }
                            s.entry_group_select_open = false;
                        })
                        .build(k, overlays),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Hierarchical Path")
                .control(
                    TextInput::new(&s.entry_path_edit)
                        .label("Path")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.entry_path_edit)
                        .build(k),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Title")
                .control(
                    TextInput::new(&s.entry_title_edit)
                        .label("Title")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.entry_title_edit)
                        .build(k),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Tags (comma-separated, e.g. env=prod,team=core)")
                .control(
                    TextInput::new(&s.entry_tags_edit)
                        .label("Tags")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.entry_tags_edit)
                        .build(k),
                )
                .build(k),
        );

    match s.entry_kind {
        VaultSecretKind::Login => {
            form = form
                .child(
                    Field::new()
                        .label("Username")
                        .control(
                            TextInput::new(&s.entry_username_edit)
                                .label("Username")
                                .secure()
                                .width(None)
                                .on_edit(|s: &mut DesktopApp| &mut s.entry_username_edit)
                                .build(k),
                        )
                        .build(k),
                )
                .child(
                    Field::new()
                        .label("URL")
                        .control(
                            TextInput::new(&s.entry_url_edit)
                                .label("URL")
                                .width(None)
                                .on_edit(|s: &mut DesktopApp| &mut s.entry_url_edit)
                                .build(k),
                        )
                        .build(k),
                )
                .child(
                    Field::new()
                        .label(if s.backend.is_fips_mode() {
                            "Optional otpauth:// URI (SHA-256 / SHA-512 only; SHA-1 disabled in FIPS mode)"
                        } else {
                            "Optional otpauth:// URI (TOTP or HOTP)"
                        })
                        .control(
                            TextInput::new(&s.entry_totp_uri_edit)
                                .label("otpauth URI")
                                .placeholder(if s.backend.is_fips_mode() {
                                    "otpauth://totp/...?algorithm=SHA256&secret=..."
                                } else {
                                    "otpauth://totp/...?secret=..."
                                })
                                .secure()
                                .width(None)
                                .on_edit(|s: &mut DesktopApp| &mut s.entry_totp_uri_edit)
                                .build(k),
                        )
                        .build(k),
                );
            if s.backend.is_fips_mode() {
                form = form.child(
                    text("Disabled in FIPS mode: SHA-1 TOTP/HOTP is disallowed (use SHA-256 or SHA-512)")
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .key("otp-fips-disabled-notice"),
                );
            }
        }
        VaultSecretKind::Certificate => {
            form = form
                .child(
                    Field::new()
                        .label("Subject")
                        .control(
                            TextInput::new(&s.cert_subject_edit)
                                .label("Subject")
                                .width(None)
                                .on_edit(|s: &mut DesktopApp| &mut s.cert_subject_edit)
                                .build(k),
                        )
                        .build(k),
                )
                .child(
                    Field::new()
                        .label("Issuer")
                        .control(
                            TextInput::new(&s.cert_issuer_edit)
                                .label("Issuer")
                                .width(None)
                                .on_edit(|s: &mut DesktopApp| &mut s.cert_issuer_edit)
                                .build(k),
                        )
                        .build(k),
                )
                .child(
                    Field::new()
                        .label("Serial")
                        .control(
                            TextInput::new(&s.cert_serial_edit)
                                .label("Serial")
                                .width(None)
                                .on_edit(|s: &mut DesktopApp| &mut s.cert_serial_edit)
                                .build(k),
                        )
                        .build(k),
                );
        }
        VaultSecretKind::Key => {
            if s.backend.mode() == BackendMode::Local {
                let fips = s.backend.has_active_fips_session();
                let usage_idx = if fips {
                    match s.key_usage {
                        KeyUsage::Ssh => 1,
                        KeyUsage::Signing => 2,
                        _ => 0,
                    }
                } else {
                    match s.key_usage {
                        KeyUsage::Ssh => 1,
                        KeyUsage::Age => 2,
                        KeyUsage::Signing => 3,
                        _ => 0,
                    }
                };
                form = form.child(if fips {
                    SegmentedControl::new(&["Symmetric", "SSH (P-256)", "Signing"], Some(usage_idx))
                        .label("Key Usage")
                        .fit()
                        .on_pick(|s: &mut DesktopApp, idx, _| {
                            s.key_usage = match idx {
                                1 => KeyUsage::Ssh,
                                2 => KeyUsage::Signing,
                                _ => KeyUsage::Symmetric,
                            };
                        })
                        .build(k)
                        .key("key-usage-select")
                } else {
                    SegmentedControl::new(&["Symmetric", "SSH", "Age", "Signing"], Some(usage_idx))
                        .label("Key Usage")
                        .fit()
                        .on_pick(|s: &mut DesktopApp, idx, _| {
                            s.key_usage = match idx {
                                1 => KeyUsage::Ssh,
                                2 => KeyUsage::Age,
                                3 => KeyUsage::Signing,
                                _ => KeyUsage::Symmetric,
                            };
                        })
                        .build(k)
                        .key("key-usage-select")
                });
                if fips {
                    form = form.child(
                        text("Disabled in FIPS mode: Age & Ed25519 keys are disallowed (SSH P-256 allowed)")
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .key("key-fips-disabled-notice"),
                    );
                }
                if s.key_usage == KeyUsage::Ssh {
                    form = form.child(if fips {
                        SegmentedControl::new(&["P-256 (ECDSA)"], Some(0))
                            .label("SSH Key Algorithm")
                            .fit()
                            .build(k)
                            .disabled(true)
                            .key("ssh-alg-select")
                    } else {
                        SegmentedControl::new(
                            &["P-256 (ECDSA)", "Ed25519"],
                            Some(usize::from(s.ssh_key_alg_is_ed25519)),
                        )
                        .label("SSH Key Algorithm")
                        .fit()
                        .on_pick(|s: &mut DesktopApp, idx, _| {
                            s.ssh_key_alg_is_ed25519 = idx == 1;
                        })
                        .build(k)
                        .key("ssh-alg-select")
                    });
                }
            }
            let ssh_local = s.backend.mode() == BackendMode::Local && s.key_usage == KeyUsage::Ssh;
            form = form.child(
                Field::new()
                    .label(if ssh_local {
                        "SSH Key Comment"
                    } else {
                        "Algorithm"
                    })
                    .control(
                        TextInput::new(&s.key_algorithm_edit)
                            .label(if ssh_local {
                                "SSH Comment"
                            } else {
                                "Algorithm"
                            })
                            .width(None)
                            .on_edit(|s: &mut DesktopApp| &mut s.key_algorithm_edit)
                            .build(k),
                    )
                    .build(k),
            );
        }
        VaultSecretKind::Passkey => {
            let fips = s.backend.has_active_fips_session();
            form = form
                .child(
                    Field::new()
                        .label("Relying Party ID (RP ID)")
                        .control(
                            TextInput::new(&s.passkey_rp_id_edit)
                                .label("RP ID")
                                .width(None)
                                .on_edit(|s: &mut DesktopApp| &mut s.passkey_rp_id_edit)
                                .build(k),
                        )
                        .build(k),
                )
                .child(
                    Field::new()
                        .label("Relying Party Name")
                        .control(
                            TextInput::new(&s.passkey_rp_name_edit)
                                .label("RP Name")
                                .width(None)
                                .on_edit(|s: &mut DesktopApp| &mut s.passkey_rp_name_edit)
                                .build(k),
                        )
                        .build(k),
                )
                .child(
                    Field::new()
                        .label("User Name")
                        .control(
                            TextInput::new(&s.passkey_user_name_edit)
                                .label("User Name")
                                .width(None)
                                .on_edit(|s: &mut DesktopApp| &mut s.passkey_user_name_edit)
                                .build(k),
                        )
                        .build(k),
                )
                .child(if fips {
                    SegmentedControl::new(&["ES256 (P-256)"], Some(0))
                        .label("Passkey Algorithm")
                        .fit()
                        .build(k)
                        .disabled(true)
                        .key("passkey-alg-select")
                } else {
                    SegmentedControl::new(
                        &["ES256 (P-256)", "Ed25519"],
                        Some(usize::from(s.passkey_alg_is_ed25519)),
                    )
                    .label("Passkey Algorithm")
                    .fit()
                    .on_pick(|s: &mut DesktopApp, idx, _| s.passkey_alg_is_ed25519 = idx == 1)
                    .build(k)
                    .key("passkey-alg-select")
                });
            if fips {
                form = form.child(
                    text(
                        "Disabled in FIPS mode: Ed25519 passkeys are disallowed (ES256 P-256 only)",
                    )
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .key("passkey-fips-disabled-notice"),
                );
            }
        }
        VaultSecretKind::Secret | VaultSecretKind::Note => {}
    }

    if s.entry_kind != VaultSecretKind::Passkey
        && !(s.backend.mode() == BackendMode::Local
            && s.entry_kind == VaultSecretKind::Key
            && s.key_usage == KeyUsage::Ssh)
    {
        form = form.child(
            Field::new()
                .label("Secret / Passphrase / Key Material")
                .control(
                    TextInput::new(&s.entry_secret_edit)
                        .label("Secret Value")
                        .placeholder("Masked input")
                        .secure()
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.entry_secret_edit)
                        .build(k)
                        .key("entry-secret-input"),
                )
                .build(k),
        );
    }

    form = form.child(
        row()
            .gap(8.0)
            .child(
                Button::new("Save Entry")
                    .variant(ButtonVariant::Contrast)
                    .on_press(move |s: &mut DesktopApp| s.submit_entry(is_new_version))
                    .build(k)
                    .key("save-entry-btn"),
            )
            .child(
                Button::new("Cancel")
                    .variant(ButtonVariant::GhostMuted)
                    .on_press(|s: &mut DesktopApp| s.switch_pane(RightPaneView::Detail))
                    .build(k),
            ),
    );

    form
}

fn build_generator_panel(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let mut panel = col()
        .key("generator-panel")
        .w_full()
        .gap(12.0)
        .child(
            text("CSPRNG Password & Diceware Generator")
                .role("heading")
                .level(2)
                .font(heading_style())
                .color(c.text_base),
        )
        .child(
            SegmentedControl::new(
                &["Password (CSPRNG)", "Diceware Passphrase"],
                Some(usize::from(s.gen_is_passphrase)),
            )
            .label("Generator mode")
            .fit()
            .on_pick(|s: &mut DesktopApp, idx, _| s.gen_is_passphrase = idx == 1)
            .build(k),
        );

    if s.gen_is_passphrase {
        panel = panel
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        text(format!("Word Count: {}", s.gen_phrase_words))
                            .font(k.ty.ui_medium)
                            .color(c.text_base),
                    )
                    .child(
                        Button::new("-")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(|s: &mut DesktopApp| {
                                s.gen_phrase_words = s.gen_phrase_words.saturating_sub(1).max(4);
                            })
                            .build(k),
                    )
                    .child(
                        Button::new("+")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(|s: &mut DesktopApp| {
                                s.gen_phrase_words = (s.gen_phrase_words + 1).min(16);
                            })
                            .build(k),
                    ),
            )
            .child(
                SegmentedControl::new(&["-", "_", ".", "space"], Some(s.gen_phrase_sep_idx))
                    .label("Separator")
                    .fit()
                    .on_pick(|s: &mut DesktopApp, idx, _| s.gen_phrase_sep_idx = idx)
                    .build(k),
            )
            .child(
                row()
                    .gap(12.0)
                    .child(
                        Checkbox::new(s.gen_phrase_capitalize)
                            .label("Capitalize")
                            .on_toggle(|s: &mut DesktopApp| {
                                s.gen_phrase_capitalize = !s.gen_phrase_capitalize
                            })
                            .build(k),
                    )
                    .child(
                        Checkbox::new(s.gen_phrase_include_number)
                            .label("Include Number")
                            .on_toggle(|s: &mut DesktopApp| {
                                s.gen_phrase_include_number = !s.gen_phrase_include_number
                            })
                            .build(k),
                    ),
            );
    } else {
        panel = panel
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        text(format!("Length: {}", s.gen_pw_length))
                            .font(k.ty.ui_medium)
                            .color(c.text_base),
                    )
                    .child(
                        Button::new("-")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(|s: &mut DesktopApp| {
                                s.gen_pw_length = s.gen_pw_length.saturating_sub(4).max(8);
                            })
                            .build(k),
                    )
                    .child(
                        Button::new("+")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(|s: &mut DesktopApp| {
                                s.gen_pw_length = (s.gen_pw_length + 4).min(256);
                            })
                            .build(k),
                    ),
            )
            .child(
                row()
                    .gap(12.0)
                    .wrap()
                    .child(
                        Checkbox::new(s.gen_pw_upper)
                            .label("Uppercase")
                            .on_toggle(|s: &mut DesktopApp| s.gen_pw_upper = !s.gen_pw_upper)
                            .build(k),
                    )
                    .child(
                        Checkbox::new(s.gen_pw_lower)
                            .label("Lowercase")
                            .on_toggle(|s: &mut DesktopApp| s.gen_pw_lower = !s.gen_pw_lower)
                            .build(k),
                    )
                    .child(
                        Checkbox::new(s.gen_pw_digits)
                            .label("Digits")
                            .on_toggle(|s: &mut DesktopApp| s.gen_pw_digits = !s.gen_pw_digits)
                            .build(k),
                    )
                    .child(
                        Checkbox::new(s.gen_pw_symbols)
                            .label("Symbols")
                            .on_toggle(|s: &mut DesktopApp| s.gen_pw_symbols = !s.gen_pw_symbols)
                            .build(k),
                    )
                    .child(
                        Checkbox::new(s.gen_pw_exclude_ambiguous)
                            .label("Exclude Ambiguous")
                            .on_toggle(|s: &mut DesktopApp| {
                                s.gen_pw_exclude_ambiguous = !s.gen_pw_exclude_ambiguous
                            })
                            .build(k),
                    ),
            );
    }

    panel = panel.child(
        row()
            .gap(8.0)
            .child(
                Button::new("Generate")
                    .variant(ButtonVariant::Contrast)
                    .on_press(|s: &mut DesktopApp| s.generate_secret())
                    .build(k)
                    .key("generate-secret-btn"),
            )
            .child(
                Button::new("Clear")
                    .variant(ButtonVariant::GhostMuted)
                    .disabled(s.backend.generated_secret().is_none())
                    .on_press(|s: &mut DesktopApp| s.backend.clear_generated_secret())
                    .build(k),
            ),
    );

    if let Some(gen_sec) = s.backend.generated_secret() {
        panel = panel.child(
            col()
                .key("generated-secret-box")
                .w_full()
                .padding(10.0)
                .gap(8.0)
                .radius(k.radius.sm)
                .fill(c.layer_02)
                .border(1.0, c.border_base)
                .child(secure_revealed_text(
                    gen_sec.value.as_str(),
                    "Generated secret",
                    k.ty.body.mono(),
                    c.text_base,
                ))
                .child(
                    text(s.backend.generated_entropy_label())
                        .font(k.ty.small)
                        .color(c.text_muted),
                )
                .child(
                    row()
                        .gap(8.0)
                        .child(
                            Button::new("Copy (30s)")
                                .icon(&glyphs::COPY)
                                .variant(ButtonVariant::Contrast)
                                .control_size(ControlSize::Small)
                                .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| {
                                    if let Some(g) = s.backend.generated_secret() {
                                        let sec = g.value.clone();
                                        s.copy_secret_with_ttl(
                                            tx,
                                            &sec,
                                            "Generated secret copied (auto-clears in 30s).",
                                        );
                                    }
                                })
                                .build(k)
                                .key("copy-generated-btn"),
                        )
                        .child(
                            Button::new("Fill into Entry Form")
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press(|s: &mut DesktopApp| s.fill_generated_into_entry_form())
                                .build(k)
                                .key("fill-generated-btn"),
                        ),
                ),
        );
    }

    let fips = s.backend.has_active_fips_session();
    panel = panel.child(Divider::horizontal().build(k)).child(
        text("Offline Breach Check (Sorted 40HEX:COUNT Hashlist)")
            .font(k.ty.ui_medium)
            .color(c.text_base),
    );
    if fips {
        panel = panel.child(
            text("Disabled in FIPS mode (SHA-1 HIBP breach check is disallowed)")
                .font(k.ty.small)
                .color(c.text_muted)
                .key("breach-fips-disabled-notice"),
        );
    }
    panel = panel.child(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(
                TextInput::new(&s.breach_hashlist_path_edit)
                    .label("Hashlist Path")
                    .placeholder("/path/to/pwned-sha1.txt")
                    .disabled(fips)
                    .width(None)
                    .on_edit(|s: &mut DesktopApp| &mut s.breach_hashlist_path_edit)
                    .build(k)
                    .grow(1.0)
                    .shrink(),
            )
            .child(
                Button::new("Check Offline")
                    .variant(ButtonVariant::Outline)
                    .disabled(fips)
                    .on_press(|s: &mut DesktopApp| s.check_breach_offline())
                    .build(k)
                    .key("check-breach-btn"),
            ),
    );

    if let Some(res) = s.backend.breach_result() {
        panel = panel.child(
            Badge::new(if res.compromised {
                format!("Compromised ({} matches)", res.count)
            } else {
                "Safe (0 matches)".to_owned()
            })
            .variant(if res.compromised {
                BadgeVariant::Accent
            } else {
                BadgeVariant::Neutral
            })
            .build(k)
            .key("breach-result-badge"),
        );
    }

    panel
}

fn merge_strategy_label(st: MergeStrategy) -> &'static str {
    match st {
        MergeStrategy::KeepBoth => "KeepBoth",
        MergeStrategy::PreferNewer => "PreferNewer",
        MergeStrategy::PreferLocal => "PreferLocal",
        MergeStrategy::PreferIncoming => "PreferIncoming",
    }
}

fn build_import_export_merge_panel(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) -> El {
    let c = &k.c;
    let fips = s.backend.has_active_fips_session();
    let strategies = ["KeepBoth", "PreferNewer", "PreferLocal", "PreferIncoming"];

    let mut panel = col()
        .key("import-export-merge-panel")
        .w_full()
        .gap(12.0)
        .child(
            text("age Export / Import & .vgdb Merge")
                .role("heading")
                .level(2)
                .font(heading_style())
                .color(c.text_base),
        );
    if fips {
        panel = panel.child(
            text("Disabled in FIPS mode (age export/import uses non-FIPS primitives)")
                .font(k.ty.small)
                .color(c.text_muted)
                .key("age-fips-disabled-notice"),
        );
    }
    panel = panel
        .child(
            text("Export Active Vault to .age")
                .font(k.ty.ui_medium)
                .color(c.text_base),
        )
        .child(
            SegmentedControl::new(
                &["X25519 (age1...)", "SSH Key", "Passphrase"],
                Some(s.age_export_mode_idx),
            )
            .label("Export encryption target")
            .fit()
            .on_pick(|s: &mut DesktopApp, idx, _| {
                if !s.backend.is_fips_mode() {
                    s.age_export_mode_idx = idx;
                }
            })
            .build(k)
            .disabled(fips),
        )
        .child(
            TextInput::new(&s.age_export_path_edit)
                .label("Output .age Path")
                .disabled(fips)
                .width(None)
                .on_edit(|s: &mut DesktopApp| &mut s.age_export_path_edit)
                .build(k),
        )
        .child(if s.age_export_mode_idx == 2 {
            TextInput::new(&s.age_export_passphrase_edit)
                .label("Export Passphrase")
                .secure()
                .disabled(fips)
                .width(None)
                .on_edit(|s: &mut DesktopApp| &mut s.age_export_passphrase_edit)
                .build(k)
        } else {
            TextInput::new(&s.age_export_recipient_edit)
                .label("Recipient (age1... or ssh-ed25519 ...)")
                .disabled(fips)
                .width(None)
                .on_edit(|s: &mut DesktopApp| &mut s.age_export_recipient_edit)
                .build(k)
        })
        .child(
            row()
                .gap(8.0)
                .center_y()
                .child(
                    Checkbox::new(s.age_export_armored)
                        .label("ASCII Armored")
                        .disabled(fips)
                        .on_toggle(|s: &mut DesktopApp| {
                            s.age_export_armored = !s.age_export_armored
                        })
                        .build(k),
                )
                .child(
                    Button::new("Export .age")
                        .variant(ButtonVariant::Contrast)
                        .disabled(fips || !s.backend.has_direct_local_client())
                        .on_press(|s: &mut DesktopApp| s.run_age_export())
                        .build(k)
                        .key("export-age-btn"),
                ),
        )
        .child(Divider::horizontal().build(k))
        .child(
            Field::new()
                .label("Merge Conflict Strategy")
                .control(
                    Select::new("merge-strategy-select", &strategies)
                        .label("Merge Strategy")
                        .current(Some(merge_strategy_label(s.merge_strategy)))
                        .appearance(SelectAppearance::Field)
                        .open(s.merge_strategy_select_open)
                        .on_toggle(|s: &mut DesktopApp| {
                            s.merge_strategy_select_open = !s.merge_strategy_select_open
                        })
                        .on_close(|s: &mut DesktopApp| s.merge_strategy_select_open = false)
                        .on_choose(|s: &mut DesktopApp, val: &str, _| {
                            s.merge_strategy = match val {
                                "PreferNewer" => MergeStrategy::PreferNewer,
                                "PreferLocal" => MergeStrategy::PreferLocal,
                                "PreferIncoming" => MergeStrategy::PreferIncoming,
                                _ => MergeStrategy::KeepBoth,
                            };
                            s.merge_strategy_select_open = false;
                        })
                        .build(k, overlays),
                )
                .build(k),
        )
        .child(
            text("Import .age Archive")
                .font(k.ty.ui_medium)
                .color(c.text_base),
        )
        .child(
            SegmentedControl::new(
                &["X25519 Key", "SSH Identity File", "Passphrase"],
                Some(s.age_import_mode_idx),
            )
            .label("Import decryption identity")
            .fit()
            .on_pick(|s: &mut DesktopApp, idx, _| {
                if !s.backend.is_fips_mode() {
                    s.age_import_mode_idx = idx;
                }
            })
            .build(k)
            .disabled(fips),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .child(
                    TextInput::new(&s.age_import_path_edit)
                        .label("Archive Path")
                        .disabled(fips)
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.age_import_path_edit)
                        .build(k)
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    TextInput::new(&s.age_import_vault_slug_edit)
                        .label("Target Vault Slug")
                        .disabled(fips)
                        .width(Some(140.0))
                        .on_edit(|s: &mut DesktopApp| &mut s.age_import_vault_slug_edit)
                        .build(k),
                ),
        )
        .child(if s.age_import_mode_idx == 1 {
            TextInput::new(&s.age_import_ssh_path_edit)
                .label("SSH Identity Private Key Path")
                .disabled(fips)
                .width(None)
                .on_edit(|s: &mut DesktopApp| &mut s.age_import_ssh_path_edit)
                .build(k)
        } else {
            TextInput::new(&s.age_import_secret_edit)
                .label("Identity Secret / Passphrase")
                .secure()
                .disabled(fips)
                .width(None)
                .on_edit(|s: &mut DesktopApp| &mut s.age_import_secret_edit)
                .build(k)
        })
        .child(
            Button::new("Import .age Archive")
                .variant(ButtonVariant::Outline)
                .disabled(fips || !s.backend.has_direct_local_client())
                .on_press(|s: &mut DesktopApp| s.run_age_import())
                .build(k)
                .key("import-age-btn"),
        )
        .child(Divider::horizontal().build(k))
        .child(
            text("Merge Another .vgdb File")
                .font(k.ty.ui_medium)
                .color(c.text_base),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .child(
                    TextInput::new(&s.merge_vgdb_path_edit)
                        .label("Source .vgdb Path")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.merge_vgdb_path_edit)
                        .build(k)
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    TextInput::new(&s.merge_vault_slug_edit)
                        .label("Vault Slug")
                        .width(Some(140.0))
                        .on_edit(|s: &mut DesktopApp| &mut s.merge_vault_slug_edit)
                        .build(k),
                ),
        )
        .child(
            TextInput::new(&s.merge_vgdb_passphrase_edit)
                .label("Source .vgdb Passphrase")
                .secure()
                .width(None)
                .on_edit(|s: &mut DesktopApp| &mut s.merge_vgdb_passphrase_edit)
                .build(k),
        )
        .child(
            Button::new("Merge .vgdb")
                .variant(ButtonVariant::Contrast)
                .disabled(!s.backend.has_direct_local_client())
                .on_press(|s: &mut DesktopApp| s.run_vgdb_merge())
                .build(k)
                .key("merge-vgdb-btn"),
        );

    if let Some(rep) = s.backend.last_merge_report() {
        panel = panel.child(
            col()
                .key("merge-report-card")
                .w_full()
                .padding(10.0)
                .gap(4.0)
                .radius(k.radius.md)
                .fill(c.layer_01)
                .border(1.0, c.border_base)
                .child(text("Merge Report").font(k.ty.ui_medium).color(c.text_base))
                .child(meta_row(k, "Created", &rep.created.to_string()))
                .child(meta_row(k, "Updated", &rep.updated.to_string()))
                .child(meta_row(k, "Skipped", &rep.skipped.to_string()))
                .child(meta_row(k, "Conflicts", &rep.conflicts.len().to_string()))
                .child(meta_row(
                    k,
                    "Groups Created",
                    &rep.folders_created.to_string(),
                ))
                .child(meta_row(
                    k,
                    "Icons Imported",
                    &rep.icons_imported.to_string(),
                ))
                .child(meta_row(
                    k,
                    "Attachments Imported",
                    &rep.attachments_imported.to_string(),
                )),
        );
    }

    panel
}

fn build_agent_policies_panel(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let mut panel = col()
        .key("agent-policies-panel")
        .w_full()
        .gap(12.0)
        .child(
            text("Agent Authorization Policies & vgc_* Tokens")
                .role("heading")
                .level(2)
                .font(heading_style())
                .color(c.text_base),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    TextInput::new(&s.policy_name_edit)
                        .label("Policy Name")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.policy_name_edit)
                        .build(k)
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    SegmentedControl::new(
                        &["Allow", "Deny"],
                        Some(usize::from(s.policy_effect_is_deny)),
                    )
                    .label("Effect")
                    .fit()
                    .on_pick(|s: &mut DesktopApp, idx, _| s.policy_effect_is_deny = idx == 1)
                    .build(k),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .child(
                    TextInput::new(&s.policy_path_pattern_edit)
                        .label("Path Pattern (*, **, prefix/**)")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.policy_path_pattern_edit)
                        .build(k)
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    TextInput::new(&s.policy_tag_key_edit)
                        .label("KV Tag Key")
                        .width(Some(110.0))
                        .on_edit(|s: &mut DesktopApp| &mut s.policy_tag_key_edit)
                        .build(k),
                )
                .child(
                    TextInput::new(&s.policy_tag_value_edit)
                        .label("KV Tag Value")
                        .width(Some(110.0))
                        .on_edit(|s: &mut DesktopApp| &mut s.policy_tag_value_edit)
                        .build(k),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .child(
                    TextInput::new(&s.policy_fields_edit)
                        .label("Allowed Fields (comma-separated)")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.policy_fields_edit)
                        .build(k)
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    TextInput::new(&s.policy_commands_edit)
                        .label("Allowed Canonical Commands")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.policy_commands_edit)
                        .build(k)
                        .grow(1.0)
                        .shrink(),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(10.0)
                .wrap()
                .child(
                    Checkbox::new(s.policy_can_use)
                        .label("UseSecret")
                        .on_toggle(|s: &mut DesktopApp| s.policy_can_use = !s.policy_can_use)
                        .build(k),
                )
                .child(
                    Checkbox::new(s.policy_can_read_meta)
                        .label("ReadMeta")
                        .on_toggle(|s: &mut DesktopApp| {
                            s.policy_can_read_meta = !s.policy_can_read_meta
                        })
                        .build(k),
                )
                .child(
                    Checkbox::new(s.policy_can_reveal)
                        .label("ReadSecret")
                        .on_toggle(|s: &mut DesktopApp| s.policy_can_reveal = !s.policy_can_reveal)
                        .build(k),
                )
                .child(
                    Checkbox::new(s.policy_can_write)
                        .label("Write")
                        .on_toggle(|s: &mut DesktopApp| s.policy_can_write = !s.policy_can_write)
                        .build(k),
                )
                .child(
                    Checkbox::new(s.policy_scope_selected_group)
                        .label("Scope to Selected Group")
                        .on_toggle(|s: &mut DesktopApp| {
                            s.policy_scope_selected_group = !s.policy_scope_selected_group
                        })
                        .build(k),
                )
                .child(
                    Checkbox::new(s.policy_scope_selected_secret)
                        .label("Scope to Selected Entry")
                        .on_toggle(|s: &mut DesktopApp| {
                            s.policy_scope_selected_secret = !s.policy_scope_selected_secret
                        })
                        .build(k),
                ),
        )
        .child(
            Button::new("Create Agent Policy")
                .variant(ButtonVariant::Contrast)
                .disabled(!s.backend.is_local_unlocked())
                .on_press(|s: &mut DesktopApp| s.submit_agent_policy())
                .build(k)
                .key("create-policy-btn"),
        );

    if !s.backend.agent_policies().is_empty() {
        let mut pol_box = col()
            .w_full()
            .padding(10.0)
            .gap(6.0)
            .radius(k.radius.md)
            .fill(c.layer_01)
            .border(1.0, c.border_base)
            .child(
                text("Vault Agent Policies")
                    .font(k.ty.ui_medium)
                    .color(c.text_base),
            );
        for p in s.backend.agent_policies() {
            let pid = p.id;
            let prv = p.row_version;
            let checked = s.selected_policy_ids.contains(&pid);
            let caps = format!(
                "{}{}{}{}",
                if p.can_use { "U" } else { "-" },
                if p.can_read_meta { "M" } else { "-" },
                if p.can_reveal { "R" } else { "-" },
                if p.can_write { "W" } else { "-" },
            );
            pol_box = pol_box.child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        Checkbox::new(checked)
                            .label(&p.name)
                            .disabled(p.revoked_at.is_some())
                            .on_toggle(move |s: &mut DesktopApp| s.toggle_policy_selection(pid))
                            .build(k),
                    )
                    .child(
                        Badge::new(if p.effect == GrantEffect::Deny {
                            "Deny"
                        } else {
                            "Allow"
                        })
                        .variant(BadgeVariant::Subtle)
                        .build(k),
                    )
                    .child(Badge::new(caps).variant(BadgeVariant::Neutral).build(k))
                    .child(el().grow(1.0).a11y_hidden())
                    .child(if p.revoked_at.is_some() {
                        Badge::new("Revoked").variant(BadgeVariant::Subtle).build(k)
                    } else {
                        Button::new("Revoke")
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Mini)
                            .on_press(move |s: &mut DesktopApp| s.revoke_agent_policy(pid, prv))
                            .build(k)
                    }),
            );
        }
        panel = panel.child(pol_box);
    }

    panel = panel
        .child(Divider::horizontal().build(k))
        .child(
            text("Mint Show-Once vgc_* Agent Token")
                .font(k.ty.ui_medium)
                .color(c.text_base),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    TextInput::new(&s.agent_token_label_edit)
                        .label("Token Label")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.agent_token_label_edit)
                        .build(k)
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    TextInput::new(&s.agent_token_max_uses_edit)
                        .label("Max Uses (opt)")
                        .width(Some(120.0))
                        .on_edit(|s: &mut DesktopApp| &mut s.agent_token_max_uses_edit)
                        .build(k),
                )
                .child(
                    Button::new("Mint vgc_* Token")
                        .variant(ButtonVariant::Contrast)
                        .disabled(!s.backend.is_local_unlocked())
                        .on_press(|s: &mut DesktopApp| s.mint_agent_token())
                        .build(k)
                        .key("mint-agent-token-btn"),
                ),
        );

    if let Some(issued) = s.backend.last_issued_agent_token() {
        panel = panel.child(
            row()
                .key("issued-agent-token-box")
                .w_full()
                .padding(8.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(c.warning.bg)
                .border(1.0, c.warning.border)
                .child(
                    col()
                        .grow(1.0)
                        .shrink()
                        .gap(2.0)
                        .child(
                            text("New vgc_* agent token (shown once):")
                                .font(k.ty.small_medium)
                                .color(c.warning.fg),
                        )
                        .child(secure_revealed_text(
                            issued.raw_token.as_str(),
                            "Newly issued vgc_* agent token",
                            k.ty.small.mono(),
                            c.warning.fg,
                        )),
                )
                .child(
                    Button::new("Copy Token")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Small)
                        .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| {
                            if let Some(tok) = s.backend.last_issued_agent_token() {
                                let sec = tok.raw_token.clone();
                                s.copy_secret_with_ttl(
                                    tx,
                                    &sec,
                                    "Agent token copied to clipboard (30s).",
                                );
                            }
                        })
                        .build(k)
                        .key("copy-agent-token-btn"),
                )
                .child(
                    Button::new("Dismiss")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Small)
                        .on_press(|s: &mut DesktopApp| s.backend.clear_issued_agent_token())
                        .build(k)
                        .key("dismiss-agent-token-btn"),
                ),
        );
    }

    for tok in s.backend.agent_tokens() {
        let tid = tok.id;
        let trv = tok.row_version;
        panel = panel.child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    text(format!(
                        "{} ({}..., uses: {})",
                        tok.label, tok.token_prefix, tok.used_count
                    ))
                    .font(k.ty.small)
                    .color(c.text_base)
                    .grow(1.0),
                )
                .child(if tok.revoked_at.is_some() {
                    Badge::new("Revoked").variant(BadgeVariant::Subtle).build(k)
                } else {
                    Button::new("Revoke")
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Mini)
                        .on_press(move |s: &mut DesktopApp| s.revoke_agent_token(tid, trv))
                        .build(k)
                }),
        );
    }

    panel
}

fn build_backup_sync_panel(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) -> El {
    let c = &k.c;
    let fips = s.backend.has_active_fips_session();
    let vgdb1_active = s.backend.has_active_vgdb1_container()
        || s.backend.detected_container().is_some_and(|p| p.is_vgdb1);
    let litestream_disabled = fips || vgdb1_active;
    let remote_labels: Vec<String> = s
        .backend
        .remote_vaults()
        .iter()
        .map(|v| format!("{} ({})", v.name, v.slug))
        .collect();
    let current_remote = s
        .selected_sync_remote_vault_id
        .and_then(|id| s.backend.remote_vaults().iter().find(|v| v.id == id))
        .or_else(|| s.backend.remote_vaults().first())
        .map(|v| format!("{} ({})", v.name, v.slug));

    let mut panel = col().key("backup-sync-panel").w_full().gap(14.0).child(
        text("Local Backup, Litestream & Cloud Sync")
            .role("heading")
            .level(2)
            .font(heading_style())
            .color(c.text_base),
    );

    if s.backend.is_legacy_plaintext_open() {
        panel = panel.child(
            row()
                .w_full()
                .padding(10.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.md)
                .fill(c.layer_01)
                .border(1.0, c.border_base)
                .child(
                    text("Legacy Plaintext SQLite open — upgrade to encrypted VGDB1")
                        .font(k.ty.small)
                        .color(c.text_base)
                        .grow(1.0),
                )
                .child(
                    Button::new("Seal / Upgrade Legacy DB to VGDB1...")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Small)
                        .on_press(|s: &mut DesktopApp| s.switch_pane(RightPaneView::LocalUnlock))
                        .build(k)
                        .key("goto-seal-legacy-btn"),
                ),
        );
    }

    panel = panel
        .child(
            Field::new()
                .label(if vgdb1_active {
                    "Encrypted VGDB1 Backup Path"
                } else {
                    "1-File VACUUM INTO Backup Path"
                })
                .control(
                    TextInput::new(&s.backup_dest_edit)
                        .label("Backup Destination")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.backup_dest_edit)
                        .build(k),
                )
                .build(k),
        )
        .child(
            Button::new(if vgdb1_active {
                "Backup (Encrypted VGDB1)"
            } else {
                "Backup (VACUUM INTO)"
            })
            .variant(ButtonVariant::Contrast)
            .disabled(!s.backend.has_direct_local_client())
            .on_press(|s: &mut DesktopApp| s.run_backup())
            .build(k)
            .key("run-backup-btn"),
        )
        .child(Divider::horizontal().build(k))
        .child(
            Field::new()
                .label("Litestream Replica URL")
                .control(
                    TextInput::new(&s.litestream_url_edit)
                        .label("Litestream Replica URL")
                        .disabled(litestream_disabled)
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.litestream_url_edit)
                        .build(k)
                        .key("litestream-url-edit"),
                )
                .build(k),
        );
    if fips {
        panel = panel.child(
            text("Disabled in FIPS mode (Litestream requires plaintext WAL)")
                .font(k.ty.small)
                .color(c.text_muted)
                .key("litestream-fips-disabled-notice"),
        );
    } else if vgdb1_active {
        panel = panel.child(
            text("Disabled for VGDB1 encrypted containers (Litestream requires plaintext SQLite WAL)")
                .font(k.ty.small)
                .color(c.text_muted)
                .key("litestream-vgdb1-disabled-notice"),
        );
    }
    panel = panel.child(
        Button::new("Generate Litestream YAML")
            .variant(ButtonVariant::Outline)
            .disabled(litestream_disabled || s.backend.local_db_path().is_none())
            .on_press(|s: &mut DesktopApp| s.run_litestream_gen())
            .build(k)
            .key("gen-litestream-btn"),
    );

    if let Some(yaml) = s
        .backend
        .last_litestream_yaml()
        .filter(|y| litestream_yaml_is_safe(y))
    {
        panel = panel.child(
            col()
                .key("litestream-yaml-preview")
                .w_full()
                .padding(10.0)
                .radius(k.radius.sm)
                .fill(c.layer_01)
                .border(1.0, c.border_base)
                .child(
                    text(yaml.to_owned())
                        .font(k.ty.small.mono())
                        .color(c.text_base)
                        .wrap(),
                ),
        );
    }

    panel = panel
        .child(Divider::horizontal().build(k))
        .child(
            text("Cloud Sync (Local <-> Remote)")
                .font(k.ty.ui_medium)
                .color(c.text_base),
        )
        .child(
            Field::new()
                .label("Target Remote Vault")
                .control(
                    Select::new("sync-remote-vault-select", &remote_labels)
                        .label("Target Remote Vault")
                        .current(current_remote.as_deref())
                        .placeholder("Connect remote server first")
                        .appearance(SelectAppearance::Field)
                        .open(s.sync_remote_select_open)
                        .on_toggle(|s: &mut DesktopApp| {
                            s.sync_remote_select_open = !s.sync_remote_select_open;
                        })
                        .on_close(|s: &mut DesktopApp| s.sync_remote_select_open = false)
                        .on_choose(|s: &mut DesktopApp, val: &str, _| {
                            if let Some(v) = s
                                .backend
                                .remote_vaults()
                                .iter()
                                .find(|v| format!("{} ({})", v.name, v.slug) == val)
                            {
                                s.selected_sync_remote_vault_id = Some(v.id);
                            }
                            s.sync_remote_select_open = false;
                        })
                        .build(k, overlays),
                )
                .build(k),
        )
        .child(
            Button::new("Sync Active Local Vault")
                .variant(ButtonVariant::Contrast)
                .disabled(
                    fips || !s.backend.has_direct_local_client()
                        || !s.backend.is_remote_connected(),
                )
                .on_press(|s: &mut DesktopApp| s.run_cloud_sync())
                .build(k)
                .key("run-sync-btn"),
        );
    if fips {
        panel = panel.child(
            text("Disabled in FIPS mode (remote non-FIPS sync is disallowed)")
                .font(k.ty.small)
                .color(c.text_muted)
                .key("sync-fips-disabled-notice"),
        );
    }

    if let Some(report) = s.backend.last_sync_report() {
        panel = panel.child(
            col()
                .w_full()
                .padding(10.0)
                .gap(4.0)
                .radius(k.radius.md)
                .fill(c.layer_01)
                .border(1.0, c.border_base)
                .child(meta_row(k, "Pulled", &report.pulled.to_string()))
                .child(meta_row(k, "Pushed", &report.pushed.to_string()))
                .child(meta_row(
                    k,
                    "Conflicts",
                    &report.conflicts.len().to_string(),
                ))
                .child(meta_row(
                    k,
                    "Pushed Seq",
                    &report.last_pushed_seq.to_string(),
                ))
                .child(meta_row(
                    k,
                    "Pulled Seq",
                    &report.last_pulled_seq.to_string(),
                )),
        );
    }

    panel
}

fn build_remote_admin_panel(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let auth_idx = usize::from(s.remote_auth_use_api_key);
    let mut panel = col()
        .key("remote-admin-panel")
        .w_full()
        .gap(12.0)
        .child(
            text("Remote vaelguard-server")
                .role("heading")
                .level(2)
                .font(heading_style())
                .color(c.text_base),
        )
        .child(
            Field::new()
                .label("Server Base URL")
                .control(
                    TextInput::new(&s.remote_url_edit)
                        .label("Server Base URL")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.remote_url_edit)
                        .build(k),
                )
                .build(k),
        )
        .child(
            SegmentedControl::new(&["Email + Password", "API Key"], Some(auth_idx))
                .label("Remote auth channel")
                .fit()
                .on_pick(|s: &mut DesktopApp, idx, _| {
                    s.remote_auth_use_api_key = idx == 1;
                    s.remote_auth_secret_edit.replace_text("");
                })
                .build(k),
        );

    if !s.remote_auth_use_api_key {
        panel = panel.child(
            Field::new()
                .label("Account Email")
                .control(
                    TextInput::new(&s.remote_email_edit)
                        .label("Email")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.remote_email_edit)
                        .build(k),
                )
                .build(k),
        );
    }

    panel = panel
        .child(
            Field::new()
                .label(if s.remote_auth_use_api_key {
                    "Bearer API Key"
                } else {
                    "Password"
                })
                .control(
                    TextInput::new(&s.remote_auth_secret_edit)
                        .label("Remote Secret")
                        .secure()
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.remote_auth_secret_edit)
                        .build(k)
                        .key("remote-secret-input"),
                )
                .build(k),
        )
        .child(
            row()
                .gap(8.0)
                .child(
                    Button::new("Connect Remote")
                        .variant(ButtonVariant::Contrast)
                        .on_press(|s: &mut DesktopApp| s.connect_remote())
                        .build(k)
                        .key("connect-remote-btn"),
                )
                .child(
                    Button::new("Disconnect")
                        .variant(ButtonVariant::GhostMuted)
                        .disabled(!s.backend.is_remote_connected())
                        .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| {
                            s.disconnect_remote(Some(tx));
                        })
                        .build(k)
                        .key("disconnect-remote-btn"),
                ),
        );

    if let Some(status) = s.backend.remote_status() {
        panel = panel
            .child(Divider::horizontal().build(k))
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        text("Server Lock Control")
                            .font(k.ty.ui_medium)
                            .color(c.text_base)
                            .grow(1.0),
                    )
                    .child(
                        Badge::new(if status.locked { "Locked" } else { "Unlocked" })
                            .variant(if status.locked {
                                BadgeVariant::Neutral
                            } else {
                                BadgeVariant::Accent
                            })
                            .build(k),
                    ),
            )
            .child(
                SegmentedControl::new(
                    &["Passphrase", "64-Hex KEK"],
                    Some(usize::from(s.remote_unlock_is_hex)),
                )
                .label("Unlock secret format")
                .fit()
                .on_pick(|s: &mut DesktopApp, idx, _| {
                    s.remote_unlock_is_hex = idx == 1;
                    s.remote_unlock_secret_edit.replace_text("");
                })
                .build(k)
                .key("unlock-mode-toggle"),
            )
            .child(
                Field::new()
                    .label(if s.remote_unlock_is_hex {
                        "64-Hex Server KEK"
                    } else {
                        "Argon2id Unlock Passphrase"
                    })
                    .control(
                        TextInput::new(&s.remote_unlock_secret_edit)
                            .label("Unlock Secret")
                            .secure()
                            .width(None)
                            .on_edit(|s: &mut DesktopApp| &mut s.remote_unlock_secret_edit)
                            .build(k),
                    )
                    .build(k),
            )
            .child(
                row()
                    .gap(8.0)
                    .child(
                        Button::new("Unlock")
                            .variant(ButtonVariant::Contrast)
                            .on_press(|s: &mut DesktopApp| s.unlock_remote())
                            .build(k)
                            .key("unlock-remote-btn"),
                    )
                    .child(
                        Button::new("Lock")
                            .variant(ButtonVariant::Danger)
                            .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| s.lock_remote(Some(tx)))
                            .build(k)
                            .key("lock-remote-btn"),
                    ),
            )
            .child(Divider::horizontal().build(k))
            .child(text("API Keys").font(k.ty.ui_medium).color(c.text_base))
            .child(
                row()
                    .gap(8.0)
                    .center_y()
                    .child(
                        TextInput::new(&s.api_key_name_edit)
                            .label("API Key Name")
                            .width(None)
                            .on_edit(|s: &mut DesktopApp| &mut s.api_key_name_edit)
                            .build(k)
                            .grow(1.0)
                            .shrink(),
                    )
                    .child(
                        Button::new("Create API Key")
                            .variant(ButtonVariant::Outline)
                            .on_press(|s: &mut DesktopApp| s.create_api_key())
                            .build(k)
                            .key("create-api-key-btn"),
                    ),
            );

        if let Some(created) = s.backend.last_created_api_key() {
            panel = panel.child(
                row()
                    .w_full()
                    .padding(8.0)
                    .gap(8.0)
                    .center_y()
                    .radius(k.radius.sm)
                    .fill(c.warning.bg)
                    .border(1.0, c.warning.border)
                    .child(
                        col()
                            .grow(1.0)
                            .shrink()
                            .gap(2.0)
                            .child(
                                text("New API key (shown once):")
                                    .font(k.ty.small_medium)
                                    .color(c.warning.fg),
                            )
                            .child(secure_revealed_text(
                                created.secret_key.as_str(),
                                "Newly issued API key",
                                k.ty.small.mono(),
                                c.warning.fg,
                            )),
                    )
                    .child(
                        Button::new("Copy Key")
                            .variant(ButtonVariant::Contrast)
                            .control_size(ControlSize::Small)
                            .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| {
                                s.copy_created_api_key(tx)
                            })
                            .build(k),
                    )
                    .child(
                        Button::new("Clear")
                            .variant(ButtonVariant::GhostMuted)
                            .control_size(ControlSize::Small)
                            .on_press(|s: &mut DesktopApp| s.backend.clear_created_api_key())
                            .build(k),
                    ),
            );
        }

        for key in s.backend.api_keys() {
            let kid = key.id;
            panel = panel.child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        text(format!("{} ({}...)", key.name, key.prefix))
                            .font(k.ty.small)
                            .color(c.text_base)
                            .grow(1.0),
                    )
                    .child(if key.revoked_at.is_some() {
                        Badge::new("Revoked").variant(BadgeVariant::Subtle).build(k)
                    } else {
                        Button::new("Revoke")
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut DesktopApp| s.revoke_api_key(kid))
                            .build(k)
                    }),
            );
        }

        panel = panel
            .child(Divider::horizontal().build(k))
            .child(meta_row(
                k,
                "Roles",
                &s.backend
                    .roles()
                    .iter()
                    .map(|r| r.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
            ))
            .child(meta_row(
                k,
                "Members",
                &s.backend
                    .members()
                    .iter()
                    .map(|m| format!("{} [{}]", m.email, m.roles.join(",")))
                    .collect::<Vec<_>>()
                    .join("; "),
            ));
    }

    if !s.backend.remote_audit().is_empty() {
        let mut audit_col = col()
            .w_full()
            .padding(10.0)
            .gap(4.0)
            .radius(k.radius.md)
            .fill(c.layer_01)
            .border(1.0, c.border_base)
            .child(text("Audit Log").font(k.ty.ui_medium).color(c.text_base));
        for entry in s.backend.remote_audit().iter().take(10) {
            audit_col = audit_col.child(meta_row(
                k,
                &format!("#{} {}", entry.chain_seq, entry.action),
                &format!("{} @ {}", entry.outcome.as_str(), entry.created_at),
            ));
        }
        panel = panel.child(audit_col);
    }

    panel
}

fn build_custom_theme_panel(s: &DesktopApp, k: &Kit) -> El {
    let appearance_idx = usize::from(s.custom_theme_dark);
    col()
        .key("custom-theme-panel")
        .w_full()
        .gap(12.0)
        .child(
            text("Custom JSON Theme Loader")
                .role("heading")
                .level(2)
                .font(heading_style())
                .color(k.c.text_base),
        )
        .child(
            SegmentedControl::new(
                &["Light Appearance", "Dark Appearance"],
                Some(appearance_idx),
            )
            .label("Custom theme appearance")
            .fit()
            .on_pick(|s: &mut DesktopApp, idx, _| s.custom_theme_dark = idx == 1)
            .build(k),
        )
        .child(
            Field::new()
                .label("Theme JSON (bg, text, accent required)")
                .control(
                    TextInput::new(&s.custom_theme_json_edit)
                        .label("Theme JSON")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.custom_theme_json_edit)
                        .build(k)
                        .key("custom-theme-json-input"),
                )
                .build(k),
        )
        .child(
            row()
                .gap(8.0)
                .child(
                    Button::new("Apply Custom Theme")
                        .variant(ButtonVariant::Contrast)
                        .on_press(|s: &mut DesktopApp| s.apply_custom_theme())
                        .build(k)
                        .key("apply-custom-theme-btn"),
                )
                .child(
                    Button::new("Reset to Dark")
                        .variant(ButtonVariant::Outline)
                        .on_press(|s: &mut DesktopApp| s.theme.set_preset(ThemePreset::Dark))
                        .build(k),
                ),
        )
}

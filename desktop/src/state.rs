//! Centralized, zeroizing UI state for `vaelguard-desktop` (Mark 2).
//!
//! Enforces `INV-UI-01`:
//! - Data-driven [`EntryEditorState`] for Create vs Edit/NewVersion rendered
//!   from [`TemplateDto`] descriptors (9 built-ins + custom), with Tree
//!   (`group_id` + `leaf_key`) and Flat K/V (`key`) addressing unified fields.
//! - Single [`ActiveModal`] overlay stack that never wipes in-progress editor drafts.
//! - Single [`OpenDropdown`] enum replacing scattered dropdown open booleans.
//! - Unconditional zeroization on `lock()`, `Drop`, mode/domain/vault/selection
//!   switch, and confirmed Save/Cancel (modal cancel wipes modal secret drafts).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rune::{Pixels, SecretCopy, TextEdit, Tx, Waker};
use vaelguard_client::{ClientError, LocalVaultClient, MergeStrategy};
use vaelguard_core::api::{
    CapabilitiesDto, CertSummaryDto, CreateSecretDto, KeySummaryDto, SecretDetailDto,
    SecretFieldDto, SecretFieldUpdateDto, SecretTagDto, TemplateDto, UpdateSecretDto,
    WireSecretBytes, WireSecretText,
};
use vaelguard_core::{
    FieldStorage, FieldTypeHint, Id, KeyBody, KeyKind as CoreKeyKind, KeyUsage, PatchField,
    SecretBytes, SecretText, ShareDomain, TemplateFieldTarget, VaultIconKind, parse_rfc3339_micros,
};
use vaelguard_daemon::SshAgentStatus;
use zeroize::Zeroizing;

use crate::backend::{
    BackendMode, DesktopBackend, EntryFilterChip, GroupScope, ImportFilePreview, RevealedSecret,
};
use crate::theme::{ThemePreset, ThemeState};

pub(crate) const DEFAULT_SECRET_CLIPBOARD_TTL: Duration = Duration::from_secs(30);
const MAX_CACHED_ICON_PIXELS: usize = 128;
const PNG_DECODE_LIMIT_BYTES: usize = 256 * 256 * 8;

/// The top-level vault collection currently displayed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DomainView {
    /// Typed secrets.
    #[default]
    Secrets,
    /// Certificates.
    Certs,
    /// Keys.
    Keys,
}

impl DomainView {
    /// Whether this domain requires the Certs & Keys visibility opt-in.
    #[must_use]
    pub const fn requires_cert_key_ui(self) -> bool {
        matches!(self, Self::Certs | Self::Keys)
    }
}

/// Addressing presentation for secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SecretViewMode {
    /// Navigate groups and leaf keys.
    #[default]
    Tree,
    /// Show full key paths.
    FlatKv,
}

/// Active view shown in the right-hand detail/action pane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RightPaneView {
    /// Selected entry metadata + masked secret viewer + custom fields + attachments + OTP + version history.
    #[default]
    Detail,
    /// Multi-`.vgdb` switcher, shared daemon connect, and multi-factor unlock/init.
    LocalUnlock,
    /// Create a new vault (Remote only; Local is single-vault).
    NewVault,
    /// Create a new typed entry from a template.
    NewEntry,
    /// Save a new encrypted version of the selected entry (pre-populated from revealed/metadata).
    NewVersion,
    /// Mark 2 Groups tree & custom PNG icon manager.
    GroupsAndIcons,
    /// Standalone CSPRNG Password & Diceware Passphrase Generator + Offline Breach Check.
    Generator,
    /// `age` VGA2 Export / Import and `.vgdb` Merge panel.
    ImportExportMerge,
    /// Scoped Agent Policies & show-once `vgc_*` tokens panel.
    AgentPolicies,
    /// Local database backup, Litestream YAML, and Cloud Sync panel.
    BackupAndSync,
    /// Remote server connection, Lock/Unlock, API keys, Roles/Members, and Audit panel.
    RemoteAdmin,
    /// Custom OKLCH/JSON theme editor and loader.
    CustomTheme,
}

/// Which single dropdown / menu / select overlay is currently open (at most one at a time).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OpenDropdown {
    /// No dropdown or menu open.
    #[default]
    None,
    /// Header compact Tools menu.
    ToolsMenu,
    /// Header theme preset select.
    ThemeSelect,
    /// Entry metadata tag facet selector.
    ListTag,
    /// Compact entry health selector.
    ListHealth,
    /// Compact entry sorting selector.
    ListSort,
    /// Editor template (`secret_type`) select.
    EditorTemplate,
    /// Editor addressing mode (Tree / Flat K/V) select.
    EditorViewMode,
    /// Editor parent group select.
    EditorGroup,
    /// Editor field type-hint select.
    EditorFieldType,
    /// Detail quick move/rename group select.
    DetailMoveGroup,
    /// Import modal key usage select.
    ImportKeyUsage,
    /// KeyGen modal usage select.
    KeyGenUsage,
    /// KeyGen modal key kind select.
    KeyGenKind,
    /// Export modal format select.
    ExportFormat,
    /// Group move parent select.
    GroupMoveParent,
    /// Backup/sync remote vault select.
    SyncRemoteVault,
    /// Import/merge conflict strategy select.
    MergeStrategy,
    /// Member-share domain select.
    MemberShareDomain,
    /// Header remote vault selector.
    VaultSelect,
    /// List View menu (domain, certs/keys, addressing).
    ViewMenu,
    /// Actions menu for the vault-root tree node.
    VaultRootMenu,
    /// Actions menu for one group row.
    GroupMenu(Id),
}

/// Target field for the Password Generator modal dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PwGenTarget {
    /// Standalone preview/copy without filling an editor field.
    #[default]
    Standalone,
    /// Fill `EntryEditorState.value_edit`.
    EditorValue,
    /// Fill `EntryEditorState.notes_edit`.
    EditorNotes,
}

/// Type of file import modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportModalKind {
    /// Import a key file (PKCS#8 PEM, OpenSSH private key, or `age` secret key).
    Key,
    /// Import a certificate (`.pem`, `.crt`, `.cer`, `.der`, OpenSSH cert) or `.pfx`/`.p12` bundle.
    CertificateOrPfx,
}

/// Pending confirmation for an irreversible or destructive action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DestructiveAction {
    /// Permanently revoke private key reveal/export for top-level key `key_id`.
    RevokeKey {
        /// Top-level key UUID.
        key_id: Id,
        /// Display label.
        label: String,
    },
    /// Move secret `secret_id` to trash.
    TrashSecret {
        /// Secret UUID.
        secret_id: Id,
        /// Display label.
        label: String,
    },
    /// Delete empty group `group_id`.
    TrashGroup {
        /// Group UUID.
        group_id: Id,
        /// Expected optimistic concurrency version.
        expected_row_version: u64,
        /// Display label.
        label: String,
    },
    /// Move top-level certificate `cert_id` to trash.
    DeleteCert {
        /// Certificate UUID.
        cert_id: Id,
        /// Display label.
        label: String,
    },
    /// Move top-level key `key_id` to trash.
    DeleteKey {
        /// Key UUID.
        key_id: Id,
        /// Display label.
        label: String,
    },
    /// Permanently delete attachment `attachment_id` from `secret_id`.
    DeleteAttachment {
        /// Owning secret UUID.
        secret_id: Id,
        /// Attachment UUID.
        attachment_id: Id,
        /// Display label.
        label: String,
    },
    /// Restore historical version `version_num` of `secret_id` as a new version.
    RestoreVersion {
        /// Secret UUID.
        secret_id: Id,
        /// Historical snapshot `row_version` to restore.
        version_num: u64,
        /// Display label.
        label: String,
    },
    /// Revoke expiring member-share link `share_id`.
    RevokeMemberShare {
        /// Share UUID.
        share_id: Id,
        /// Display label.
        label: String,
    },
    /// Revoke SSH agent policy `policy_id`.
    RevokeAgentPolicy {
        /// Policy UUID.
        policy_id: Id,
        /// Expected optimistic concurrency version.
        expected_row_version: u64,
        /// Display label.
        label: String,
    },
    /// Revoke issued SSH agent token `token_id`.
    RevokeAgentToken {
        /// Token UUID.
        token_id: Id,
        /// Expected optimistic concurrency version.
        expected_row_version: u64,
        /// Display label.
        label: String,
    },
    /// Revoke remote API key `key_id`.
    RevokeApiKey {
        /// API key UUID.
        key_id: Id,
        /// Display label.
        label: String,
    },
    /// Revoke local unlock slot `slot_id`.
    RevokeUnlockSlot {
        /// Unlock slot UUID.
        slot_id: Id,
        /// Expected optimistic concurrency version.
        expected_row_version: u64,
        /// Display label.
        label: String,
    },
    /// Move remote vault `vault_id` to trash.
    DeleteVault {
        /// Vault UUID.
        vault_id: Id,
        /// Display label.
        label: String,
    },
}

/// Deferred navigation target queued when leaving a dirty [`EntryEditorState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingEditorNav {
    /// Switch to another right-hand pane.
    SwitchPane(RightPaneView),
    /// Open Create editor for template `secret_type`.
    CreateEntry(String),
    /// Switch active vault in the sidebar.
    SelectVault(Id),
    /// Select an entry in the center list.
    SelectSecret {
        /// Secret UUID.
        secret_id: Id,
    },
    /// Switch active `.vgdb` profile in the sidebar.
    SwitchDbProfile(String),
}

/// Background completion stamped with the interaction context that started it.
pub(crate) struct BgTaskCompletion {
    /// [`DesktopApp::context_generation`] captured when the task was spawned.
    pub context_gen: u64,
    /// Vault the task was allowed to write into. `None` while locked.
    pub target_vault_id: Option<Id>,
    /// Task result. Dropped (and wiped) when the stamp no longer matches.
    pub outcome: BgTaskOutcome,
}

/// Completion message sent from a background Tokio task to `poll_app`.
pub(crate) enum BgTaskOutcome {
    /// Key generation finished (body produced off-thread, stored on poll).
    KeyGen {
        /// Top-level key name.
        name: String,
        /// Generation result.
        result: Result<KeyBody, ClientError>,
    },
    /// Local client init/unlock finished off-thread.
    LocalClient {
        /// `.vgdb` path.
        path: PathBuf,
        /// Optional profile alias to attach.
        alias: Option<String>,
        /// Litestream-managed plaintext container.
        litestream_managed: bool,
        /// Whether this was a fresh initialization.
        create_new: bool,
        /// Opened client.
        result: Result<LocalVaultClient, ClientError>,
    },
    /// Import file bytes read off-thread.
    ImportBytes {
        /// Entry name for the imported key/cert.
        entry_name: String,
        /// Optional key-usage hint.
        usage_hint: Option<KeyUsage>,
        /// Optional explicit passphrase (zeroized on drop).
        passphrase: Option<SecretText>,
        /// Bounded file bytes.
        result: Result<Zeroizing<Vec<u8>>, ClientError>,
    },
}

/// Active modal dialog overlay (`rune_kit::Dialog`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ActiveModal {
    /// No modal dialog open.
    #[default]
    None,
    /// CSPRNG Password / Diceware Passphrase generator modal.
    PasswordGenerator {
        /// Where `[Use Password]` writes the result.
        target: PwGenTarget,
    },
    /// Key / Keypair generation modal (top-level `vault_key`).
    KeyGen {
        /// When `true`, populates from the active Editor context.
        from_editor: bool,
    },
    /// Key / Certificate / PFX file import modal.
    CertKeyImport {
        /// Whether importing a Key or Certificate/PFX.
        kind: ImportModalKind,
    },
    /// Key / Certificate / PFX export modal.
    ExportKeyOrCert {
        /// Top-level cert/key UUID being exported.
        secret_id: Id,
        /// Whether the target is a certificate (vs key).
        is_cert: bool,
    },
    /// Create a new group modal.
    GroupCreate {
        /// Parent group ID (`None` = root).
        parent_id: Option<Id>,
    },
    /// Rename or move an existing group.
    GroupRenameMove {
        /// Target group ID.
        group_id: Id,
    },
    /// Create a passkey credential (sealed `passkey` field on a login secret).
    CreatePasskey,
    /// Create an expiring member-share link (Remote `ServerSealed` only).
    MemberShareCreate,
    /// Redeem an expiring member-share link.
    MemberShareRedeem,
    /// Inspect an immutable historical version read-only.
    VersionInspect {
        /// Owning entry ID.
        secret_id: Id,
        /// Historical snapshot `row_version`.
        version_num: u64,
    },
    /// Two-step confirmation dialog for destructive actions.
    ConfirmDestructive(DestructiveAction),
}

/// Whether [`EntryEditorState`] is creating a brand-new item or saving a new version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EntryEditorMode {
    /// Creating a new vault entry.
    #[default]
    Create,
    /// Saving a new version of `secret_id`.
    NewVersion {
        /// Existing entry UUID.
        secret_id: Id,
        /// Expected optimistic concurrency `row_version`.
        expected_row_version: u64,
    },
}

/// Structured strict `key=value` tag row in [`EntryEditorState`].
#[derive(Default)]
pub struct TagRowDraft {
    /// Tag key (`[a-z0-9][a-z0-9._-]{0,63}`).
    pub key: TextEdit,
    /// Tag value (`1..=128` NFC bytes); required for a valid pair.
    pub value: TextEdit,
}

impl TagRowDraft {
    /// Blank row.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    /// Row pre-populated from a validated pair.
    #[must_use]
    pub fn from_pair(tag: &SecretTagDto) -> Self {
        Self {
            key: TextEdit::new(tag.key.as_str()),
            value: TextEdit::new(tag.value.as_str()),
        }
    }
    /// Parse to a validated [`SecretTagDto`], if both sides are non-empty.
    ///
    /// # Errors
    /// Returns an error string on invalid `key=value` grammar.
    pub fn to_dto(&self) -> Result<Option<SecretTagDto>, String> {
        let k = self.key.text.trim();
        let v = self.value.text.trim();
        if k.is_empty() && v.is_empty() {
            return Ok(None);
        }
        if k.is_empty() || v.is_empty() {
            return Err("Tags must be complete key=value pairs.".to_owned());
        }
        SecretTagDto::parse_pair(&format!("{k}={v}"))
            .map(Some)
            .map_err(|_| {
                "Invalid tag: key must match [a-z0-9][a-z0-9._-]{0,63} and value 1..=128 bytes."
                    .to_owned()
            })
    }
}

/// Unified custom-field row in [`EntryEditorState`] (template + user extras share one engine).
pub struct CustomFieldDraft {
    /// Immutable field identifier, when editing an existing field.
    pub field_id: Option<Id>,
    /// Field key (`[a-z][a-z0-9_]{0,63}`); immutable once created.
    pub name: TextEdit,
    /// Human display label (from the template, when template-locked).
    pub label: Option<String>,
    /// Value type hint.
    pub type_hint: FieldTypeHint,
    /// Whether stored sealed. Locked `true` for mandatory-sealed hints.
    pub encrypted: bool,
    /// Whether hint/encryption are fixed by the template definition.
    pub template_locked: bool,
    /// Whether `value` was populated from a reveal (vs metadata-only edit).
    pub revealed: bool,
    /// Field value (`.secure()` when encrypted).
    pub value: TextEdit,
}

impl Default for CustomFieldDraft {
    fn default() -> Self {
        Self {
            field_id: None,
            name: TextEdit::new(""),
            label: None,
            type_hint: FieldTypeHint::Text,
            encrypted: false,
            template_locked: false,
            revealed: false,
            value: TextEdit::new(""),
        }
    }
}

impl CustomFieldDraft {
    /// New user field draft with the given storage mode.
    #[must_use]
    pub fn new_user(encrypted: bool) -> Self {
        Self {
            encrypted,
            value: if encrypted {
                TextEdit::new("").secure()
            } else {
                TextEdit::new("")
            },
            ..Self::default()
        }
    }

    /// Effective encryption after mandatory-sealed enforcement.
    #[must_use]
    pub const fn effective_encrypted(&self) -> bool {
        self.encrypted || self.type_hint.must_be_sealed()
    }
}

/// Isolated, data-driven draft state for Entry Create and Edit/NewVersion.
///
/// Rendered from the pinned [`TemplateDto`]: common slots (`value`,
/// `username`, `url`, `notes`) plus unified custom fields. Addressing is
/// either Tree (`group_id` + `leaf_key`) or Flat K/V (`key` +
/// `create_missing_groups`). Never pre-populates dummy placeholder strings
/// as real values and never wipes buffers on validation failure (`INV-UI-01`).
pub struct EntryEditorState {
    /// Create vs NewVersion mode.
    pub mode: EntryEditorMode,
    /// Template identifier (`login`, `ssh`, ..., or `custom_<uuid32hex>`).
    pub secret_type: String,
    /// Pinned template revision.
    pub template_revision: i64,
    /// Addressing presentation for this draft.
    pub view_mode: SecretViewMode,
    /// Tree addressing: parent group (`None` = root).
    pub group_id: Option<Id>,
    /// Optional icon identifier.
    pub icon_id: Option<String>,
    /// Tree addressing: leaf segment edit (labelled by the template `leaf_label`).
    pub leaf_key_edit: TextEdit,
    /// Flat addressing: full canonical key edit.
    pub key_edit: TextEdit,
    /// Primary secret value (`.secure()`; labelled by the template `value_label`).
    pub value_edit: TextEdit,
    /// Plaintext username (common slot).
    pub username_edit: TextEdit,
    /// Plaintext URL (common slot).
    pub url_edit: TextEdit,
    /// Secret notes (common slot, `.secure()`).
    pub notes_edit: TextEdit,
    /// Optional RFC3339 expiry timestamp.
    pub expires_edit: TextEdit,
    /// Strict `key=value` tag rows.
    pub tags: Vec<TagRowDraft>,
    /// Unified custom-field rows (template-defined + user extras).
    pub fields: Vec<CustomFieldDraft>,
    /// Field keys removed in this draft (emits `Clear` updates on save).
    pub removed_field_keys: Vec<String>,
    /// Inline validation error banner inside the editor.
    pub validation_error: Option<String>,

    // Passkey generation drafts (sealed `passkey` field on login)
    /// Relying Party domain (`rp_id`).
    pub passkey_rp_id_edit: TextEdit,
    /// Relying Party display name (`rp_name`).
    pub passkey_rp_name_edit: TextEdit,
    /// Account user name.
    pub passkey_user_name_edit: TextEdit,
    /// `true` => Ed25519 (disabled in FIPS mode), `false` => ES256 (P-256).
    pub passkey_alg_is_ed25519: bool,

    // Dirty-tracking snapshots (populated by `from_existing`; empty on Create)
    pub(crate) initial_value: SecretText,
    pub(crate) initial_notes: SecretText,
    pub(crate) initial_username: SecretText,
    pub(crate) initial_url: SecretText,
    pub(crate) initial_leaf: SecretText,
    pub(crate) initial_key: SecretText,
    pub(crate) initial_expires: SecretText,
    pub(crate) initial_icon_id: Option<String>,
    pub(crate) initial_tags: Vec<(String, SecretText)>,
    pub(crate) initial_field_values: Vec<(String, SecretText)>,
    pub(crate) had_reveal: bool,
    pub(crate) value_is_binary: bool,
}

impl Default for EntryEditorState {
    fn default() -> Self {
        Self::new_create("login", None, SecretViewMode::default(), None)
    }
}

fn template_field_drafts(template: Option<&TemplateDto>) -> Vec<CustomFieldDraft> {
    let Some(t) = template else {
        return Vec::new();
    };
    let mut defs: Vec<&vaelguard_core::api::TemplateFieldDto> = t
        .fields
        .iter()
        .filter(|f| f.target == TemplateFieldTarget::Custom)
        .collect();
    defs.sort_by_key(|f| f.sort_order);
    defs.into_iter()
        .map(|def| {
            let encrypted = def.storage == FieldStorage::Sealed || def.type_hint.must_be_sealed();
            CustomFieldDraft {
                field_id: None,
                name: TextEdit::new(def.field_key.as_str()),
                label: Some(def.label.clone()),
                type_hint: def.type_hint,
                encrypted,
                template_locked: true,
                revealed: false,
                value: if encrypted {
                    TextEdit::new("").secure()
                } else {
                    TextEdit::new("")
                },
            }
        })
        .collect()
}

impl EntryEditorState {
    /// Construct a completely blank Create draft for `secret_type` with ZERO dummy strings.
    /// Template custom fields are pre-created as empty locked drafts.
    #[must_use]
    pub fn new_create(
        secret_type: &str,
        group_id: Option<Id>,
        view_mode: SecretViewMode,
        template: Option<&TemplateDto>,
    ) -> Self {
        let secret_type = if secret_type.trim().is_empty() {
            "login".to_owned()
        } else {
            secret_type.trim().to_owned()
        };
        Self {
            mode: EntryEditorMode::Create,
            template_revision: template.map_or(1, |t| t.revision),
            secret_type,
            view_mode,
            group_id,
            icon_id: None,
            leaf_key_edit: TextEdit::new(""),
            key_edit: TextEdit::new(""),
            value_edit: TextEdit::new("").secure(),
            username_edit: TextEdit::new(""),
            url_edit: TextEdit::new(""),
            notes_edit: TextEdit::new("").secure(),
            expires_edit: TextEdit::new(""),
            tags: Vec::new(),
            fields: template_field_drafts(template),
            removed_field_keys: Vec::new(),
            validation_error: None,
            passkey_rp_id_edit: TextEdit::new(""),
            passkey_rp_name_edit: TextEdit::new(""),
            passkey_user_name_edit: TextEdit::new(""),
            passkey_alg_is_ed25519: false,
            initial_value: SecretText::default(),
            initial_notes: SecretText::default(),
            initial_username: SecretText::default(),
            initial_url: SecretText::default(),
            initial_leaf: SecretText::default(),
            initial_key: SecretText::default(),
            initial_expires: SecretText::default(),
            initial_icon_id: None,
            initial_tags: Vec::new(),
            initial_field_values: Vec::new(),
            had_reveal: false,
            value_is_binary: false,
        }
    }

    /// Construct a pre-populated `NewVersion` draft from `detail` and an
    /// optionally decrypted [`RevealedSecret`], preserving tags and fields.
    /// Without a reveal, sealed field values stay empty and save emits
    /// `Keep` updates so unrevealed fields are never clobbered.
    #[must_use]
    pub fn from_existing(
        detail: &SecretDetailDto,
        revealed: Option<&RevealedSecret>,
        template: Option<&TemplateDto>,
        view_mode: SecretViewMode,
    ) -> Self {
        let mut st = Self::new_create(
            &detail.secret.secret_type,
            detail.secret.group_id,
            view_mode,
            template,
        );
        st.mode = EntryEditorMode::NewVersion {
            secret_id: detail.secret.id,
            expected_row_version: detail.secret.row_version,
        };
        st.template_revision = detail.secret.template_revision;
        st.icon_id = detail.secret.icon_id.clone();
        st.leaf_key_edit
            .replace_text(detail.secret.leaf_key.as_str());
        st.key_edit.replace_text(detail.secret.key.as_str());
        st.username_edit
            .replace_text(detail.secret.username.as_deref().unwrap_or(""));
        st.url_edit
            .replace_text(detail.secret.url.as_deref().unwrap_or(""));
        st.expires_edit
            .replace_text(detail.secret.expires_at.as_deref().unwrap_or(""));
        st.tags = detail
            .secret
            .tags
            .iter()
            .map(TagRowDraft::from_pair)
            .collect();

        // Unified fields: existing descriptors first (with revealed values).
        let mut fields: Vec<CustomFieldDraft> = Vec::new();
        for f in &detail.fields {
            let revealed_value = revealed.and_then(|r| r.field_text(&f.name));
            let encrypted = f.encrypted || f.type_hint.must_be_sealed();
            fields.push(CustomFieldDraft {
                field_id: f.field_id,
                name: TextEdit::new(f.name.as_str()),
                label: f.label.clone(),
                type_hint: f.type_hint,
                encrypted,
                template_locked: template.is_some_and(|t| {
                    t.fields
                        .iter()
                        .any(|d| d.field_key == f.name && d.target == TemplateFieldTarget::Custom)
                }),
                revealed: revealed.is_some(),
                value: {
                    let mut e = TextEdit::new(revealed_value.unwrap_or(""));
                    if encrypted {
                        e = e.secure();
                    }
                    e
                },
            });
        }
        // Append template custom fields not present on the item yet.
        for draft in template_field_drafts(template) {
            let name = draft.name.text.clone();
            if !fields.iter().any(|f| f.name.text == name) {
                fields.push(draft);
            }
        }
        st.fields = fields;

        if let Some(rev) = revealed.filter(|r| r.secret_id == detail.secret.id) {
            st.had_reveal = true;
            match std::str::from_utf8(rev.value.expose()) {
                Ok(txt) => st.value_edit.replace_text(txt),
                Err(_) => st.value_is_binary = true,
            }
            if let Some(notes) = &rev.notes {
                st.notes_edit.replace_text(notes.as_str());
            }
            if let Some(pk) = rev.passkey_json() {
                if let Some(s) = pk.get("rp_id").and_then(serde_json::Value::as_str) {
                    st.passkey_rp_id_edit.replace_text(s);
                }
                if let Some(s) = pk.get("rp_name").and_then(serde_json::Value::as_str) {
                    st.passkey_rp_name_edit.replace_text(s);
                }
                if let Some(s) = pk.get("user_name").and_then(serde_json::Value::as_str) {
                    st.passkey_user_name_edit.replace_text(s);
                }
                if pk.get("alg").and_then(serde_json::Value::as_str) == Some("ed25519") {
                    st.passkey_alg_is_ed25519 = true;
                }
            }
        }

        st.initial_value = SecretText::new(st.value_edit.text.as_str());
        st.initial_notes = SecretText::new(st.notes_edit.text.as_str());
        st.initial_username = SecretText::new(st.username_edit.text.as_str());
        st.initial_url = SecretText::new(st.url_edit.text.as_str());
        st.initial_leaf = SecretText::new(st.leaf_key_edit.text.as_str());
        st.initial_key = SecretText::new(st.key_edit.text.as_str());
        st.initial_expires = SecretText::new(st.expires_edit.text.as_str());
        st.initial_icon_id = st.icon_id.clone();
        st.initial_tags = detail
            .secret
            .tags
            .iter()
            .map(|t| (t.key.clone(), SecretText::new(t.value.as_str())))
            .collect();
        st.initial_field_values = st
            .fields
            .iter()
            .map(|f| (f.name.text.clone(), SecretText::new(f.value.text.as_str())))
            .collect();
        st
    }

    /// Zeroize all sensitive secret input buffers inside this draft.
    pub fn wipe_secrets(&mut self) {
        self.value_edit.replace_text("");
        self.notes_edit.replace_text("");
        // Username/URL drafts can carry account identifiers entered alongside
        // secrets; lock/wipe must not leave them in the editor either.
        self.username_edit.replace_text("");
        self.url_edit.replace_text("");
        for f in &mut self.fields {
            f.value.replace_text("");
        }
        self.passkey_user_name_edit.replace_text("");
        self.initial_value.wipe();
        self.initial_notes.wipe();
        self.initial_username.wipe();
        self.initial_url.wipe();
        self.initial_leaf.wipe();
        self.initial_key.wipe();
        self.initial_expires.wipe();
        for (_, value) in &mut self.initial_tags {
            value.wipe();
        }
        self.initial_tags.clear();
        for (_, value) in &mut self.initial_field_values {
            value.wipe();
        }
        self.initial_field_values.clear();
        self.validation_error = None;
    }

    /// Zeroize secrets AND reset all metadata/draft fields to a clean `Create` state.
    pub fn reset_clean(
        &mut self,
        secret_type: &str,
        group_id: Option<Id>,
        view_mode: SecretViewMode,
        template: Option<&TemplateDto>,
    ) {
        self.wipe_secrets();
        *self = Self::new_create(secret_type, group_id, view_mode, template);
    }

    /// Append a blank user field draft (plain by default).
    pub fn add_field_draft(&mut self) {
        self.fields.push(CustomFieldDraft::new_user(false));
    }

    /// Remove a field draft, recording a `Clear` update for existing fields.
    pub fn remove_field_draft(&mut self, idx: usize) {
        if idx >= self.fields.len() {
            return;
        }
        let draft = self.fields.remove(idx);
        if draft.field_id.is_some() && !draft.name.text.trim().is_empty() {
            self.removed_field_keys
                .push(draft.name.text.trim().to_owned());
        }
    }

    /// Append a blank strict-tag row.
    pub fn add_tag_row(&mut self) {
        self.tags.push(TagRowDraft::default());
    }

    fn parsed_tags(&self) -> Result<Vec<SecretTagDto>, String> {
        let mut out = Vec::new();
        for row in &self.tags {
            if let Some(tag) = row.to_dto()?
                && !out.contains(&tag)
            {
                out.push(tag);
            }
        }
        Ok(out)
    }

    fn validated_expires(&self) -> Result<Option<String>, String> {
        let raw = self.expires_edit.text.trim();
        if raw.is_empty() {
            return Ok(None);
        }
        parse_rfc3339_micros(raw)
            .map(|_| Some(raw.to_owned()))
            .map_err(|_| "Expiry must be an RFC3339 timestamp.".to_owned())
    }

    fn field_dtos(&self) -> Result<Vec<SecretFieldDto>, String> {
        let mut out = Vec::new();
        for (idx, f) in self.fields.iter().enumerate() {
            let name = f.name.text.trim();
            if name.is_empty() || f.value.text.is_empty() {
                // Skip blank rows (incl. untouched template-locked drafts):
                // sending empty values would fail hint validation on create.
                continue;
            }
            if vaelguard_core::FieldKey::parse(name).is_err() {
                return Err(format!("Invalid field key '{name}'."));
            }
            out.push(SecretFieldDto {
                field_id: f.field_id,
                name: name.to_owned(),
                label: f.label.clone(),
                type_hint: f.type_hint,
                encrypted: f.effective_encrypted(),
                sort_order: i64::try_from(idx).unwrap_or(i64::MAX),
                value: Some(WireSecretText::from_str_slice(&f.value.text)),
                sealed_value: None,
                seal_id: None,
                key_id: None,
                outer_key_id: None,
            });
        }
        Ok(out)
    }

    /// Build a [`CreateSecretDto`] from this draft (Tree or Flat by `view_mode`).
    ///
    /// # Errors
    /// Returns a validation message on invalid address, tags, fields, or expiry.
    pub fn to_create_dto(&self) -> Result<CreateSecretDto, String> {
        let mut dto = CreateSecretDto {
            secret_type: self.secret_type.clone(),
            template_revision: self.template_revision,
            username: {
                let u = self.username_edit.text.trim();
                (!u.is_empty()).then(|| u.to_owned())
            },
            url: {
                let u = self.url_edit.text.trim();
                (!u.is_empty()).then(|| u.to_owned())
            },
            icon_id: self.icon_id.clone(),
            expires_at: self.validated_expires()?,
            value: Some(WireSecretBytes::new(SecretBytes::from_slice(
                self.value_edit.text.as_bytes(),
            ))),
            notes: {
                let n = &self.notes_edit.text;
                (!n.is_empty()).then(|| WireSecretText::from_str_slice(n))
            },
            fields: self.field_dtos()?,
            tags: self.parsed_tags()?,
            ..CreateSecretDto::default()
        };
        match self.view_mode {
            SecretViewMode::Tree => {
                let leaf = self.leaf_key_edit.text.trim();
                if leaf.is_empty() {
                    return Err("Title (leaf key) is required in Tree view.".to_owned());
                }
                dto.group_id = self.group_id;
                dto.leaf_key = Some(leaf.to_owned());
            }
            SecretViewMode::FlatKv => {
                let key = self.key_edit.text.trim().trim_matches('/');
                if key.is_empty() {
                    return Err("Full key is required in Flat K/V view.".to_owned());
                }
                dto.key = Some(key.to_owned());
                dto.create_missing_groups = true;
            }
        }
        Ok(dto)
    }

    /// Build an [`UpdateSecretDto`] from this draft (CAS on `expected_row_version`).
    /// Unrevealed existing sealed fields emit `Keep`; removed fields emit `Clear`.
    ///
    /// # Errors
    /// Returns a validation message on invalid address, tags, fields, or expiry.
    pub fn to_update_dto(&self, expected_row_version: u64) -> Result<UpdateSecretDto, String> {
        let patch_str = |current: &str, initial: &str| -> PatchField<String> {
            if current == initial {
                PatchField::Unchanged
            } else if current.trim().is_empty() {
                PatchField::Clear
            } else {
                PatchField::Set(current.trim().to_owned())
            }
        };
        let mut dto = UpdateSecretDto {
            expected_row_version,
            secret_type: Some(self.secret_type.clone()),
            template_revision: Some(self.template_revision),
            username: patch_str(&self.username_edit.text, self.initial_username.as_str()),
            url: patch_str(&self.url_edit.text, self.initial_url.as_str()),
            icon_id: if self.icon_id == self.initial_icon_id {
                PatchField::Unchanged
            } else {
                match &self.icon_id {
                    Some(i) => PatchField::Set(i.clone()),
                    None => PatchField::Clear,
                }
            },
            expires_at: {
                let cur = self.expires_edit.text.trim();
                if cur == self.initial_expires.as_str().trim() {
                    PatchField::Unchanged
                } else if cur.is_empty() {
                    PatchField::Clear
                } else {
                    let _ = parse_rfc3339_micros(cur)
                        .map_err(|_| "Expiry must be an RFC3339 timestamp.".to_owned())?;
                    PatchField::Set(cur.to_owned())
                }
            },
            value: {
                let cur = self.value_edit.text.as_str();
                if cur != self.initial_value.as_str() {
                    Some(WireSecretBytes::new(SecretBytes::from_slice(
                        cur.as_bytes(),
                    )))
                } else {
                    None
                }
            },
            notes: {
                let cur = self.notes_edit.text.as_str();
                if cur == self.initial_notes.as_str() {
                    PatchField::Unchanged
                } else if cur.is_empty() {
                    PatchField::Clear
                } else {
                    PatchField::Set(WireSecretText::from_str_slice(cur))
                }
            },
            tags: Some(self.parsed_tags()?),
            ..UpdateSecretDto::default()
        };

        // Custom field updates with Keep/Clear semantics.
        let mut updates: Vec<SecretFieldUpdateDto> = Vec::new();
        for (idx, f) in self.fields.iter().enumerate() {
            let name = f.name.text.trim().to_owned();
            if name.is_empty() {
                continue;
            }
            if vaelguard_core::FieldKey::parse(&name).is_err() {
                return Err(format!("Invalid field key '{name}'."));
            }
            let initial_val = self
                .initial_field_values
                .iter()
                .find(|(n, _)| n == &name)
                .map(|(_, v)| v.as_str());
            let changed = initial_val.is_none_or(|iv| iv != f.value.text);
            if f.field_id.is_none() && f.value.text.is_empty() {
                // Template-locked (or blank user) draft that was never filled
                // and does not exist on the item yet: sending an empty Set
                // would fail hint validation; skip it entirely. Existing
                // fields (`field_id` set) emptied by the user still send.
                continue;
            }
            if !f.revealed && !changed && f.field_id.is_some() {
                updates.push(SecretFieldUpdateDto::keep(name));
            } else {
                updates.push(SecretFieldUpdateDto::set(SecretFieldDto {
                    field_id: f.field_id,
                    name,
                    label: f.label.clone(),
                    type_hint: f.type_hint,
                    encrypted: f.effective_encrypted(),
                    sort_order: i64::try_from(idx).unwrap_or(i64::MAX),
                    value: Some(WireSecretText::from_str_slice(&f.value.text)),
                    sealed_value: None,
                    seal_id: None,
                    key_id: None,
                    outer_key_id: None,
                }));
            }
        }
        for removed in &self.removed_field_keys {
            updates.push(SecretFieldUpdateDto::clear(removed.clone()));
        }
        dto.fields = Some(updates);

        match self.view_mode {
            SecretViewMode::Tree => {
                let leaf = self.leaf_key_edit.text.trim();
                if leaf.is_empty() {
                    return Err("Title (leaf key) is required in Tree view.".to_owned());
                }
                dto.group_id = self.group_id;
                dto.leaf_key = Some(leaf.to_owned());
            }
            SecretViewMode::FlatKv => {
                let key = self.key_edit.text.trim().trim_matches('/');
                if key.is_empty() {
                    return Err("Full key is required in Flat K/V view.".to_owned());
                }
                dto.key = Some(key.to_owned());
                dto.create_missing_groups = true;
            }
        }
        Ok(dto)
    }

    /// Returns `true` if this draft contains unsaved user edits.
    #[must_use]
    pub fn is_dirty(&self) -> bool {
        match self.mode {
            EntryEditorMode::NewVersion { .. } => {
                // Tag contents, not just row count: compare canonical
                // trimmed key/value pairs against the initial snapshot.
                let current_tags: Vec<(&str, &str)> = self
                    .tags
                    .iter()
                    .map(|t| (t.key.text.trim(), t.value.text.trim()))
                    .filter(|(k, v)| !k.is_empty() || !v.is_empty())
                    .collect();
                let initial_tags: Vec<(&str, &str)> = self
                    .initial_tags
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                self.value_edit.text != self.initial_value.as_str()
                    || self.notes_edit.text != self.initial_notes.as_str()
                    || self.username_edit.text.trim() != self.initial_username.as_str().trim()
                    || self.url_edit.text.trim() != self.initial_url.as_str().trim()
                    || self.leaf_key_edit.text.trim() != self.initial_leaf.as_str().trim()
                    || self.key_edit.text.trim() != self.initial_key.as_str().trim()
                    || self.expires_edit.text.trim() != self.initial_expires.as_str().trim()
                    || self.icon_id != self.initial_icon_id
                    || !self.removed_field_keys.is_empty()
                    || current_tags != initial_tags
                    || self.fields.iter().enumerate().any(|(i, f)| {
                        self.initial_field_values.get(i).is_none_or(|(n, v)| {
                            n != &f.name.text || v.as_str() != f.value.text.as_str()
                        }) || !f.name.text.trim().is_empty()
                            && self
                                .initial_field_values
                                .iter()
                                .all(|(n, _)| n != &f.name.text)
                    })
            }
            EntryEditorMode::Create => {
                !self.leaf_key_edit.text.trim().is_empty()
                    || !self.key_edit.text.trim().is_empty()
                    || !self.value_edit.text.is_empty()
                    || !self.username_edit.text.trim().is_empty()
                    || !self.url_edit.text.trim().is_empty()
                    || !self.notes_edit.text.is_empty()
                    || !self.expires_edit.text.trim().is_empty()
                    || self
                        .tags
                        .iter()
                        .any(|t| !t.key.text.trim().is_empty() || !t.value.text.trim().is_empty())
                    || self.fields.iter().any(|f| !f.value.text.is_empty())
                    || !self.passkey_rp_id_edit.text.trim().is_empty()
                    || !self.passkey_rp_name_edit.text.trim().is_empty()
                    || !self.passkey_user_name_edit.text.trim().is_empty()
            }
        }
    }
}

fn clone_secret_detail(detail: &SecretDetailDto) -> SecretDetailDto {
    SecretDetailDto {
        secret: detail.secret.clone(),
        fields: detail
            .fields
            .iter()
            .map(|f| SecretFieldDto {
                field_id: f.field_id,
                name: f.name.clone(),
                label: f.label.clone(),
                type_hint: f.type_hint,
                encrypted: f.encrypted,
                sort_order: f.sort_order,
                value: f.value.as_ref().map(|v| v.duplicate()),
                sealed_value: f.sealed_value.clone(),
                seal_id: f.seal_id,
                key_id: f.key_id,
                outer_key_id: f.outer_key_id,
            })
            .collect(),
        attachments: detail.attachments.clone(),
    }
}

fn extract_cn_hint(subject: &str) -> String {
    for part in subject.split(',') {
        let trimmed = part.trim();
        if let Some(rest) = trimmed
            .strip_prefix("CN=")
            .or_else(|| trimmed.strip_prefix("cn="))
        {
            return rest.trim().to_owned();
        }
    }
    subject.trim().to_owned()
}

/// Return compatible [`CoreKeyKind`] options for `usage` respecting `fips_mode`.
#[must_use]
pub fn compatible_key_kinds(usage: KeyUsage, fips_mode: bool) -> Vec<CoreKeyKind> {
    const ALL: [CoreKeyKind; 11] = [
        CoreKeyKind::Symmetric256,
        CoreKeyKind::Symmetric192,
        CoreKeyKind::Symmetric128,
        CoreKeyKind::Ed25519,
        CoreKeyKind::X25519,
        CoreKeyKind::EcP256,
        CoreKeyKind::EcP384,
        CoreKeyKind::EcP521,
        CoreKeyKind::Rsa2048,
        CoreKeyKind::Rsa3072,
        CoreKeyKind::Rsa4096,
    ];
    ALL.iter()
        .copied()
        .filter(|kk| kk.validate_for_usage(usage, fips_mode).is_ok())
        .collect()
}

/// Choose a sensible default [`CoreKeyKind`] for `usage` respecting `fips_mode`.
#[must_use]
pub fn default_key_kind_for_usage(usage: KeyUsage, fips_mode: bool) -> CoreKeyKind {
    match usage {
        KeyUsage::Symmetric => CoreKeyKind::Symmetric256,
        KeyUsage::Age => CoreKeyKind::X25519,
        KeyUsage::Ssh => {
            if fips_mode {
                CoreKeyKind::EcP256
            } else {
                CoreKeyKind::Ed25519
            }
        }
        KeyUsage::Tls | KeyUsage::Signing | KeyUsage::Pgp => CoreKeyKind::EcP256,
    }
}

/// Human-readable label for a [`CoreKeyKind`].
#[must_use]
pub const fn key_kind_label(kk: CoreKeyKind) -> &'static str {
    match kk {
        CoreKeyKind::Rsa2048 => "RSA 2048",
        CoreKeyKind::Rsa3072 => "RSA 3072",
        CoreKeyKind::Rsa4096 => "RSA 4096",
        CoreKeyKind::EcP256 => "EC P-256",
        CoreKeyKind::EcP384 => "EC P-384",
        CoreKeyKind::EcP521 => "EC P-521",
        CoreKeyKind::Ed25519 => "Ed25519",
        CoreKeyKind::X25519 => "X25519",
        CoreKeyKind::Symmetric128 => "Symmetric 128-bit",
        CoreKeyKind::Symmetric192 => "Symmetric 192-bit",
        CoreKeyKind::Symmetric256 => "Symmetric 256-bit",
    }
}

/// Parse [`CoreKeyKind`] from either its display label (`"RSA 2048"`) or canonical slug (`"rsa-2048"`).
#[must_use]
pub fn parse_key_kind_label(raw: &str) -> Option<CoreKeyKind> {
    match raw {
        "RSA 2048" | "rsa-2048" => Some(CoreKeyKind::Rsa2048),
        "RSA 3072" | "rsa-3072" => Some(CoreKeyKind::Rsa3072),
        "RSA 4096" | "rsa-4096" => Some(CoreKeyKind::Rsa4096),
        "EC P-256" | "ec-p256" => Some(CoreKeyKind::EcP256),
        "EC P-384" | "ec-p384" => Some(CoreKeyKind::EcP384),
        "EC P-521" | "ec-p521" => Some(CoreKeyKind::EcP521),
        "Ed25519" | "ed25519" => Some(CoreKeyKind::Ed25519),
        "X25519" | "x25519" => Some(CoreKeyKind::X25519),
        "Symmetric 128-bit" | "symmetric-128" => Some(CoreKeyKind::Symmetric128),
        "Symmetric 192-bit" | "symmetric-192" => Some(CoreKeyKind::Symmetric192),
        "Symmetric 256-bit" | "symmetric-256" => Some(CoreKeyKind::Symmetric256),
        _ => None,
    }
}

/// Key Generation modal form state (top-level `vault_key`).
pub struct KeyGenModalState {
    /// Target KeyUsage.
    pub usage: KeyUsage,
    /// Target KeyKind.
    pub key_kind: CoreKeyKind,
    /// New Key name.
    pub title_edit: TextEdit,
    /// Optional comment (e.g., `alice@workstation`).
    pub comment_edit: TextEdit,
    /// Optional passphrase for encrypted exports (`.secure()`), never stored on the key row.
    pub passphrase_edit: TextEdit,
    /// Inline error message inside modal.
    pub error: Option<String>,
}

impl Default for KeyGenModalState {
    fn default() -> Self {
        Self {
            usage: KeyUsage::Ssh,
            key_kind: CoreKeyKind::Ed25519,
            title_edit: TextEdit::new(""),
            comment_edit: TextEdit::new(""),
            passphrase_edit: TextEdit::new("").secure(),
            error: None,
        }
    }
}

impl KeyGenModalState {
    /// Wipe modal secret buffers.
    pub fn wipe_secrets(&mut self) {
        self.passphrase_edit.replace_text("");
        self.error = None;
    }
}

/// Key / Certificate / PFX Import modal form state.
pub struct ImportModalState {
    /// Local filesystem path to import (`<= 2 MiB`).
    pub file_path_edit: TextEdit,
    /// Entry name for the imported key/cert.
    pub title_edit: TextEdit,
    /// Optional key usage hint for PEM key imports.
    pub key_usage_hint: KeyUsage,
    /// Optional explicit passphrase (`.secure()`).
    pub passphrase_edit: TextEdit,
    /// Loaded bounded preview from `file_path_edit`.
    pub preview: Option<ImportFilePreview>,
    /// Inline error message inside modal.
    pub error: Option<String>,
}

impl Default for ImportModalState {
    fn default() -> Self {
        Self {
            file_path_edit: TextEdit::new(""),
            title_edit: TextEdit::new(""),
            key_usage_hint: KeyUsage::Tls,
            passphrase_edit: TextEdit::new("").secure(),
            preview: None,
            error: None,
        }
    }
}

impl ImportModalState {
    /// Wipe modal secret buffers (passphrase + preview raw bytes).
    pub fn wipe_secrets(&mut self) {
        self.passphrase_edit.replace_text("");
        self.preview = None;
        self.error = None;
    }

    /// Populate entry-name hint from a parsed preview subject CN.
    pub fn apply_preview(&mut self, preview: &ImportFilePreview) {
        if let Some(meta) = &preview.cert_meta
            && self.title_edit.text.trim().is_empty()
            && !meta.subject.is_empty()
        {
            let cn = extract_cn_hint(&meta.subject);
            self.title_edit.replace_text(&cn);
        }
    }
}

/// Key / Certificate / PFX Export modal form state.
pub struct ExportModalState {
    /// Target export format.
    pub format: vaelguard_client::KeyOrCertExportFormat,
    /// Destination path for atomic `0600` file write.
    pub dest_path_edit: TextEdit,
    /// Optional explicit passphrase override (`.secure()`).
    pub passphrase_override_edit: TextEdit,
    /// Inline error message inside modal.
    pub error: Option<String>,
}

impl Default for ExportModalState {
    fn default() -> Self {
        Self {
            format: vaelguard_client::KeyOrCertExportFormat::Pkcs8EncryptedPem,
            dest_path_edit: TextEdit::new(""),
            passphrase_override_edit: TextEdit::new("").secure(),
            error: None,
        }
    }
}

impl ExportModalState {
    /// Wipe modal secret buffers.
    pub fn wipe_secrets(&mut self) {
        self.passphrase_override_edit.replace_text("");
        self.error = None;
    }
}

/// Group Create / Rename / Move modal form state.
pub struct GroupModalState {
    /// Parent group ID (`None` = root).
    pub parent_id: Option<Id>,
    /// Group display name.
    pub name_edit: TextEdit,
    /// Optional explicit slug segment (defaults to name).
    pub slug_edit: TextEdit,
    /// Selected icon slug or custom icon ID.
    pub icon_id: String,
    /// Inline error message inside modal.
    pub error: Option<String>,
}

impl Default for GroupModalState {
    fn default() -> Self {
        Self {
            parent_id: None,
            name_edit: TextEdit::new(""),
            slug_edit: TextEdit::new(""),
            icon_id: "folder".to_owned(),
            error: None,
        }
    }
}

/// Passkey creation modal form state (sealed `passkey` field generation).
pub struct PasskeyModalState {
    /// Target secret key for the new login secret.
    pub target_key_edit: TextEdit,
    /// Relying Party ID (`rp_id`).
    pub rp_id_edit: TextEdit,
    /// Relying Party display name.
    pub rp_name_edit: TextEdit,
    /// User name.
    pub user_name_edit: TextEdit,
    /// `true` => Ed25519 (disabled in FIPS mode), `false` => ES256.
    pub alg_is_ed25519: bool,
    /// Inline error message inside modal.
    pub error: Option<String>,
}

impl Default for PasskeyModalState {
    fn default() -> Self {
        Self {
            target_key_edit: TextEdit::new(""),
            rp_id_edit: TextEdit::new(""),
            rp_name_edit: TextEdit::new(""),
            user_name_edit: TextEdit::new(""),
            alg_is_ed25519: false,
            error: None,
        }
    }
}

impl PasskeyModalState {
    /// Wipe modal buffers.
    pub fn wipe_secrets(&mut self) {
        self.user_name_edit.replace_text("");
        self.error = None;
    }
}

/// Expiring member-share modal/draft state (Remote `ServerSealed` only).
/// The share token lives only in `.secure()` edits / zeroizing backend state.
pub struct MemberShareModalState {
    /// Recipient member principal UUID text.
    pub recipient_principal_id_edit: TextEdit,
    /// Target domain (`secret`, `cert`, or `key`).
    pub domain: ShareDomain,
    /// Target item UUID text.
    pub item_id_edit: TextEdit,
    /// Target vault UUID text (empty = selected vault).
    pub vault_id_edit: TextEdit,
    /// Comma-separated projection targets (default `value`).
    pub projection_edit: TextEdit,
    /// TTL in seconds text (empty = server default).
    pub ttl_secs_edit: TextEdit,
    /// Max views text (empty = unlimited).
    pub max_views_edit: TextEdit,
    /// Redeem token (`.secure()`, zeroized on dismiss).
    pub token_edit: TextEdit,
    /// Inline error message inside modal.
    pub error: Option<String>,
}

impl Default for MemberShareModalState {
    fn default() -> Self {
        Self {
            recipient_principal_id_edit: TextEdit::new(""),
            domain: ShareDomain::Secret,
            item_id_edit: TextEdit::new(""),
            vault_id_edit: TextEdit::new(""),
            projection_edit: TextEdit::new("value"),
            ttl_secs_edit: TextEdit::new(""),
            max_views_edit: TextEdit::new(""),
            token_edit: TextEdit::new("").secure(),
            error: None,
        }
    }
}

impl MemberShareModalState {
    /// Wipe the redeem token and error (called on modal cancel/dismiss).
    pub fn wipe_secrets(&mut self) {
        self.token_edit.replace_text("");
        self.error = None;
    }
}

/// Inline Move / Rename quick bar in the Detail pane.
pub struct DetailMoveState {
    /// Whether the inline Move/Rename bar is expanded.
    pub open: bool,
    /// Target group ID (`None` = Root).
    pub group_id: Option<Id>,
    /// Target leaf key (Tree) or full key (Flat K/V).
    pub key_edit: TextEdit,
    /// Addressing presentation for the move.
    pub view_mode: SecretViewMode,
}

impl Default for DetailMoveState {
    fn default() -> Self {
        Self {
            open: false,
            group_id: None,
            key_edit: TextEdit::new(""),
            view_mode: SecretViewMode::Tree,
        }
    }
}

/// Complete Rune application state for `vaelguard-desktop`.
pub struct DesktopApp {
    /// Dedicated Tokio runtime for executing async `DesktopBackend` operations.
    pub(crate) tokio_rt: Arc<tokio::runtime::Runtime>,
    /// Unified backend controller (Local `.vgdb` + Shared Daemon + Remote HTTP + Sync).
    pub backend: DesktopBackend,
    /// Selected top-level vault collection.
    pub domain_view: DomainView,
    /// Secret addressing presentation.
    pub secret_view_mode: SecretViewMode,
    /// Whether certificate and key collections are visible.
    pub cert_key_ui_enabled: bool,
    /// Capabilities advertised by the connected server, if loaded.
    pub capabilities: Option<CapabilitiesDto>,
    /// Available secret templates.
    pub templates: Vec<TemplateDto>,
    /// Certificate summaries in the active vault.
    pub certs: Vec<CertSummaryDto>,
    /// Key summaries in the active vault.
    pub keys: Vec<KeySummaryDto>,
    /// Most recently fetched dedicated SSH agent status.
    pub ssh_agent_status: Option<SshAgentStatus>,
    /// Selected certificate in the Certs domain (`None` = no selection).
    pub selected_cert_id: Option<Id>,
    /// Selected key in the Keys domain (`None` = no selection).
    pub selected_key_id: Option<Id>,
    /// Name draft for Certs/Keys create and rename.
    pub cert_key_name_edit: TextEdit,
    /// Description draft for Certs/Keys create and rename.
    pub cert_key_desc_edit: TextEdit,
    /// Public certificate PEM draft for manual Certs-domain create (not secret).
    pub cert_leaf_pem_edit: TextEdit,
    /// SSH-agent lease TTL in seconds as text (`0..=86400`; `0` revokes locally).
    pub ssh_agent_lease_ttl_edit: TextEdit,
    /// Optional API key for attaching a remote vault to the SSH agent (`.secure()`).
    pub ssh_agent_api_key_edit: TextEdit,
    /// OKLCH / JSON theme manager.
    pub theme: ThemeState,
    /// Active right-hand pane.
    pub pane: RightPaneView,
    /// Status banner `(is_error, message)` (never contains secrets).
    pub status_banner: Option<(bool, String)>,
    /// Active timed clipboard copy handle.
    pub active_copy: Option<SecretCopy>,
    /// Optional Rune frame waker installed by `AppSpec::setup`.
    pub(crate) waker: Option<Waker>,
    /// Single active dropdown/menu overlay.
    pub open_dropdown: OpenDropdown,
    /// Single active `rune_kit::Dialog` modal overlay.
    pub active_modal: ActiveModal,
    /// Busy message when a long background task is running (`close_disabled(true)`).
    pub bg_busy_label: Option<String>,
    /// Active background task completion channel (polled in `poll_app` when `waker` is installed).
    pub(crate) bg_task_rx: Option<tokio::sync::oneshot::Receiver<BgTaskCompletion>>,
    /// Bumped on lock, disconnect, mode switch, vault switch, and active-vault delete.
    context_gen: u64,
    /// Vault whose app-level caches were last aligned. `None` after a context reset,
    /// so the next sync can tell an implicit successor switch from a first selection.
    last_synced_vault_id: Option<Id>,
    /// Deferred navigation confirmation when leaving a dirty editor draft.
    pub pending_editor_nav: Option<PendingEditorNav>,
    /// Encrypted fields explicitly toggled visible during the current Reveal.
    pub revealed_hidden_fields: HashSet<String>,

    /// Decoded custom PNG icons keyed by `VaultIcon.id` (`<= 128` entries, zero `view()` decoding).
    pub(crate) custom_icon_pixels: HashMap<String, Pixels>,
    /// Decoded custom PNG pixel handles deduplicated by `sha256` (`<= 128` entries).
    pub(crate) custom_icon_pixels_by_sha: HashMap<[u8; 32], Pixels>,
    /// Tracked `sha256` digest per cached `VaultIcon.id`.
    pub(crate) custom_icon_shas: HashMap<String, [u8; 32]>,

    // Typed Entry Editor & Modal states
    pub editor: EntryEditorState,
    pub keygen_modal: KeyGenModalState,
    pub import_modal: ImportModalState,
    pub export_modal: ExportModalState,
    pub group_modal: GroupModalState,
    pub passkey_modal: PasskeyModalState,
    pub member_share_modal: MemberShareModalState,
    pub detail_move: DetailMoveState,

    // Search input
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

    // New vault inputs (Remote only)
    pub vault_slug_edit: TextEdit,
    pub vault_name_edit: TextEdit,
    pub vault_desc_edit: TextEdit,
    pub vault_kind_index: usize,
    /// Remote vault being renamed in the Vaults pane (`None` = create).
    pub editing_vault_id: Option<Id>,
    /// `row_version` captured when Edit was clicked. Not read from the live cache at save time.
    pub editing_vault_row_version: Option<u64>,
    /// Last vault save failed. The draft is kept; Reload refreshes the server record.
    pub vault_edit_conflict: bool,

    // Groups & Icons management inputs
    pub group_name_edit: TextEdit,
    pub group_rename_edit: TextEdit,
    pub group_selected_icon: String,
    pub custom_icon_path_edit: TextEdit,

    // Detail inspector quick-edit inputs (tag, unified field, attachment)
    pub detail_tag_key_edit: TextEdit,
    pub detail_tag_value_edit: TextEdit,
    pub custom_field_name_edit: TextEdit,
    pub custom_field_value_edit: TextEdit,
    pub custom_field_encrypted: bool,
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

    // age VGA2 Export / Import & .vgdb Merge + KDBX
    pub kdbx_path_edit: TextEdit,
    pub kdbx_keyfile_edit: TextEdit,
    pub kdbx_passphrase_edit: TextEdit,
    pub age_export_path_edit: TextEdit,
    pub age_export_mode_idx: usize,
    pub age_export_recipient_edit: TextEdit,
    pub age_export_passphrase_edit: TextEdit,
    pub age_export_armored: bool,
    pub age_import_path_edit: TextEdit,
    pub age_import_mode_idx: usize,
    pub age_import_secret_edit: TextEdit,
    pub age_import_ssh_path_edit: TextEdit,
    pub merge_vgdb_path_edit: TextEdit,
    pub merge_vgdb_passphrase_edit: TextEdit,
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
    pub policy_include_subgroups: bool,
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
            .field("active_modal", &self.active_modal)
            .field("domain_view", &self.domain_view)
            .field("local_passphrase_edit", &"[redacted]")
            .field("local_recovery_hex_edit", &"[redacted]")
            .field("editor", &"[redacted]")
            .field("keygen_modal", &"[redacted]")
            .field("import_modal", &"[redacted]")
            .field("export_modal", &"[redacted]")
            .field("member_share_modal", &"[redacted]")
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
        self.clear_secret_inputs();
        self.backend.lock();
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
            domain_view: DomainView::default(),
            secret_view_mode: SecretViewMode::default(),
            cert_key_ui_enabled: false,
            capabilities: None,
            templates: Vec::new(),
            certs: Vec::new(),
            keys: Vec::new(),
            ssh_agent_status: None,
            selected_cert_id: None,
            selected_key_id: None,
            cert_key_name_edit: TextEdit::new(""),
            cert_key_desc_edit: TextEdit::new(""),
            cert_leaf_pem_edit: TextEdit::new(""),
            ssh_agent_lease_ttl_edit: TextEdit::new("3600"),
            ssh_agent_api_key_edit: TextEdit::new("").secure(),
            theme: ThemeState::default(),
            pane,
            status_banner: None,
            active_copy: None,
            waker: None,
            open_dropdown: OpenDropdown::None,
            active_modal: ActiveModal::None,
            bg_busy_label: None,
            bg_task_rx: None,
            context_gen: 0,
            last_synced_vault_id: None,
            pending_editor_nav: None,
            revealed_hidden_fields: HashSet::new(),
            custom_icon_pixels: HashMap::new(),
            custom_icon_pixels_by_sha: HashMap::new(),
            custom_icon_shas: HashMap::new(),
            editor: EntryEditorState::new_create("login", None, SecretViewMode::default(), None),
            keygen_modal: KeyGenModalState::default(),
            import_modal: ImportModalState::default(),
            export_modal: ExportModalState::default(),
            group_modal: GroupModalState::default(),
            passkey_modal: PasskeyModalState::default(),
            member_share_modal: MemberShareModalState::default(),
            detail_move: DetailMoveState::default(),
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
            vault_slug_edit: TextEdit::new(""),
            vault_name_edit: TextEdit::new(""),
            vault_desc_edit: TextEdit::new(""),
            vault_kind_index: 0,
            editing_vault_id: None,
            editing_vault_row_version: None,
            vault_edit_conflict: false,
            group_name_edit: TextEdit::new(""),
            group_rename_edit: TextEdit::new(""),
            group_selected_icon: "folder".to_owned(),
            custom_icon_path_edit: TextEdit::new(""),
            detail_tag_key_edit: TextEdit::new(""),
            detail_tag_value_edit: TextEdit::new(""),
            custom_field_name_edit: TextEdit::new(""),
            custom_field_value_edit: TextEdit::new("").secure(),
            custom_field_encrypted: true,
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
            kdbx_path_edit: TextEdit::new(""),
            kdbx_keyfile_edit: TextEdit::new(""),
            kdbx_passphrase_edit: TextEdit::new("").secure(),
            age_export_path_edit: TextEdit::new("vault-export.vga2.age"),
            age_export_mode_idx: 2,
            age_export_recipient_edit: TextEdit::new(""),
            age_export_passphrase_edit: TextEdit::new("").secure(),
            age_export_armored: true,
            age_import_path_edit: TextEdit::new("vault-export.vga2.age"),
            age_import_mode_idx: 2,
            age_import_secret_edit: TextEdit::new("").secure(),
            age_import_ssh_path_edit: TextEdit::new(""),
            merge_vgdb_path_edit: TextEdit::new(""),
            merge_vgdb_passphrase_edit: TextEdit::new("").secure(),
            merge_strategy: MergeStrategy::KeepBoth,
            policy_name_edit: TextEdit::new(""),
            policy_effect_is_deny: false,
            policy_path_pattern_edit: TextEdit::new("**"),
            policy_tag_key_edit: TextEdit::new(""),
            policy_tag_value_edit: TextEdit::new(""),
            policy_fields_edit: TextEdit::new("password,username"),
            policy_commands_edit: TextEdit::new(""),
            policy_can_use: true,
            policy_can_read_meta: true,
            policy_can_reveal: false,
            policy_can_write: false,
            policy_scope_selected_group: false,
            policy_include_subgroups: true,
            policy_scope_selected_secret: false,
            selected_policy_ids: Vec::new(),
            agent_token_label_edit: TextEdit::new(""),
            agent_token_max_uses_edit: TextEdit::new(""),
            backup_dest_edit: TextEdit::new("vaelguard-backup.vgdb"),
            litestream_url_edit: TextEdit::new(""),
            selected_sync_remote_vault_id: None,
            remote_url_edit: TextEdit::new("http://127.0.0.1:8787"),
            remote_email_edit: TextEdit::new(""),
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
        app.sync_domain_state();
        app.sync_custom_icon_pixels();
        app
    }

    /// If `refresh_active` published a different vault than the one whose
    /// caches were last aligned, run the shared vault-context reset.
    pub(crate) fn note_active_vault(&mut self) {
        let now = self.backend.selected_vault_id();
        if self.last_synced_vault_id.is_some() && self.last_synced_vault_id != now {
            self.reset_interaction_context(None);
            self.sync_custom_icon_pixels();
        }
        self.last_synced_vault_id = self.backend.selected_vault_id();
    }

    /// Mirror backend domain state (capabilities/templates/certs/keys/ssh-agent)
    /// into app-level fields after any refresh.
    pub(crate) fn sync_domain_state(&mut self) {
        self.note_active_vault();
        self.capabilities = self.backend.capabilities().cloned();
        self.cert_key_ui_enabled = self.backend.cert_key_ui_enabled();
        self.templates = self.backend.templates().to_vec();
        self.certs = self.backend.certs().to_vec();
        self.keys = self.backend.keys().to_vec();
        self.ssh_agent_status = self.backend.ssh_agent_status().cloned();
        if !self.cert_key_ui_enabled && self.domain_view.requires_cert_key_ui() {
            self.domain_view = DomainView::Secrets;
        }
        if self
            .selected_cert_id
            .is_some_and(|id| !self.certs.iter().any(|c| c.id == id))
        {
            self.selected_cert_id = None;
        }
        if self
            .selected_key_id
            .is_some_and(|id| !self.keys.iter().any(|k| k.id == id))
        {
            self.selected_key_id = None;
        }
    }

    /// Switch the visible top-level domain. No-ops for Certs/Keys while the
    /// opt-in visibility is disabled. Wipes any revealed secret on switch.
    pub fn set_domain_view(&mut self, view: DomainView) {
        if view.requires_cert_key_ui() && !self.cert_key_ui_enabled {
            return;
        }
        if self.domain_view != view {
            self.backend.hide_revealed();
            self.revealed_hidden_fields.clear();
            self.domain_view = view;
        }
    }

    /// Toggle Certs & Keys visibility (opt-in; not an authorization control).
    /// Disabling while viewing Certs/Keys returns to Secrets.
    pub fn set_cert_key_ui_enabled(&mut self, enabled: bool) {
        self.cert_key_ui_enabled = enabled;
        self.backend.set_cert_key_ui_enabled(enabled);
        if !enabled && self.domain_view.requires_cert_key_ui() {
            self.backend.hide_revealed();
            self.domain_view = DomainView::Secrets;
        }
    }

    /// Switch secret addressing presentation (Tree / Flat K/V), syncing the
    /// editor's key/leaf drafts and wiping any revealed secret.
    pub fn set_secret_view_mode(&mut self, mode: SecretViewMode) {
        if self.secret_view_mode == mode {
            return;
        }
        self.backend.hide_revealed();
        self.revealed_hidden_fields.clear();
        match mode {
            SecretViewMode::FlatKv => {
                let preview = self
                    .backend
                    .preview_key_path(self.editor.group_id, self.editor.leaf_key_edit.text.trim());
                if !preview.is_empty() {
                    self.editor.key_edit.replace_text(&preview);
                }
            }
            SecretViewMode::Tree => {
                let key = self.editor.key_edit.text.trim().to_owned();
                if !key.is_empty() {
                    let leaf = key.rsplit('/').next().unwrap_or(&key).to_owned();
                    self.editor.leaf_key_edit.replace_text(&leaf);
                }
            }
        }
        self.editor.view_mode = mode;
        self.secret_view_mode = mode;
        self.backend
            .set_list_flat_kv(mode == SecretViewMode::FlatKv);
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
                let Some(ref png_bytes) = ic.png_bytes else {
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

    /// Zeroize non-editor transient secret inputs (unlock, age, merge, remote, modals, shares).
    pub fn clear_non_editor_secret_inputs(&mut self) {
        self.kdbx_passphrase_edit.replace_text("");
        self.local_passphrase_edit.replace_text("");
        self.local_recovery_hex_edit.replace_text("");
        self.local_fido2_cred_hex_edit.replace_text("");
        self.custom_field_value_edit.replace_text("");
        self.age_export_passphrase_edit.replace_text("");
        self.age_import_secret_edit.replace_text("");
        self.age_import_ssh_path_edit.replace_text("");
        self.merge_vgdb_passphrase_edit.replace_text("");
        self.remote_auth_secret_edit.replace_text("");
        self.remote_unlock_secret_edit.replace_text("");
        self.ssh_agent_api_key_edit.replace_text("");
        self.keygen_modal.wipe_secrets();
        self.import_modal.wipe_secrets();
        self.export_modal.wipe_secrets();
        self.passkey_modal.wipe_secrets();
        self.member_share_modal.wipe_secrets();
    }

    /// Zeroize ALL sensitive [`TextEdit`] input buffers in place (including editor & modal drafts).
    pub fn clear_secret_inputs(&mut self) {
        self.clear_non_editor_secret_inputs();
        self.editor.wipe_secrets();
    }

    /// Generation captured by in-flight background tasks. Mismatches are dropped.
    #[must_use]
    pub const fn context_generation(&self) -> u64 {
        self.context_gen
    }

    fn bg_stamp_current(&self, completion: &BgTaskCompletion) -> bool {
        completion.context_gen == self.context_gen
            && completion.target_vault_id == self.backend.selected_vault_id()
    }

    /// Wipe secrets first, then drop vault-scoped drafts, icon caches, and overlays.
    ///
    /// Called on lock, disconnect, mode switch, explicit vault switch, vault
    /// create, confirmed active-vault delete, and an implicit successor switch.
    /// Increments [`Self::context_generation`] so a background completion from
    /// the previous context cannot land.
    pub(crate) fn reset_interaction_context(&mut self, tx: Option<&mut Tx>) {
        self.context_gen = self.context_gen.wrapping_add(1);
        self.last_synced_vault_id = None;
        self.bg_task_rx = None;
        self.bg_busy_label = None;
        self.custom_icon_pixels.clear();
        self.custom_icon_pixels_by_sha.clear();
        self.custom_icon_shas.clear();
        self.selected_policy_ids.clear();
        self.clear_mirrored_domain();
        self.backend.wipe_transient_secrets();
        self.clear_secret_inputs();
        let view_mode = self.secret_view_mode;
        self.editor.reset_clean("login", None, view_mode, None);
        self.cancel_vault_edit();
        self.group_modal = GroupModalState::default();
        self.member_share_modal = MemberShareModalState::default();
        self.open_dropdown = OpenDropdown::None;
        self.active_modal = ActiveModal::None;
        self.pending_editor_nav = None;
        self.revealed_hidden_fields.clear();
        self.detail_move = DetailMoveState::default();
        if let Some(copy) = self.active_copy.take() {
            copy.clear_now();
        }
        if let Some(tx) = tx {
            tx.clear_secret_clipboard();
        }
        let rt = Arc::clone(&self.tokio_rt);
        let _ = rt.block_on(self.backend.local_clipboard_clear());
    }

    fn clear_mirrored_domain(&mut self) {
        self.certs.clear();
        self.keys.clear();
        self.templates.clear();
        self.selected_cert_id = None;
        self.selected_key_id = None;
        self.ssh_agent_status = None;
    }

    pub(crate) fn wipe_transient_and_clipboard(&mut self, tx: Option<&mut Tx>) {
        self.backend.wipe_transient_secrets();
        self.clear_secret_inputs();
        self.active_modal = ActiveModal::None;
        self.open_dropdown = OpenDropdown::None;
        self.pending_editor_nav = None;
        self.revealed_hidden_fields.clear();
        if let Some(copy) = self.active_copy.take() {
            copy.clear_now();
        }
        if let Some(tx) = tx {
            tx.clear_secret_clipboard();
        }
        let rt = Arc::clone(&self.tokio_rt);
        let _ = rt.block_on(self.backend.local_clipboard_clear());
    }

    pub(crate) fn enforce_fips_ui_defaults(&mut self) {
        if self.backend.has_active_fips_session() {
            self.local_use_yubikey = false;
            self.local_litestream_managed = false;
            self.editor.passkey_alg_is_ed25519 = false;
            self.passkey_modal.alg_is_ed25519 = false;
            if self.keygen_modal.usage == KeyUsage::Age {
                self.keygen_modal.usage = KeyUsage::Ssh;
            }
            if !self.keygen_modal.key_kind.is_fips_allowed() {
                self.keygen_modal.key_kind =
                    default_key_kind_for_usage(self.keygen_modal.usage, true);
            }
        }
    }

    pub(crate) fn wipe_session_and_caches(&mut self, tx: Option<&mut Tx>) {
        self.custom_icon_pixels.clear();
        self.custom_icon_pixels_by_sha.clear();
        self.custom_icon_shas.clear();
        self.selected_policy_ids.clear();
        self.selected_sync_remote_vault_id = None;
        self.detail_move = DetailMoveState::default();
        self.capabilities = None;
        self.templates.clear();
        self.certs.clear();
        self.keys.clear();
        self.selected_cert_id = None;
        self.selected_key_id = None;
        self.ssh_agent_status = None;
        self.reset_interaction_context(tx);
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
        self.domain_view = DomainView::Secrets;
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
                    self.sync_domain_state();
                    self.set_info("Remote server status refreshed.");
                }
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn set_error(&mut self, err: impl std::fmt::Display) {
        self.status_banner = Some((true, err.to_string()));
    }

    pub(crate) fn set_info(&mut self, msg: impl Into<String>) {
        self.status_banner = Some((false, msg.into()));
    }

    /// Returns `true` when the Entry Editor is active and has unsaved changes.
    #[must_use]
    pub fn is_editor_dirty(&self) -> bool {
        matches!(
            self.pane,
            RightPaneView::NewEntry | RightPaneView::NewVersion
        ) && self.editor.is_dirty()
    }

    /// Dismiss the active modal dialog and wipe any modal secret buffers (`INV-UI-01`).
    pub fn dismiss_active_modal(&mut self) {
        self.open_dropdown = OpenDropdown::None;
        match self.active_modal {
            ActiveModal::None => {}
            ActiveModal::PasswordGenerator { .. } => {
                self.backend.clear_generated_secret();
            }
            ActiveModal::KeyGen { .. } => {
                self.keygen_modal.wipe_secrets();
            }
            ActiveModal::CertKeyImport { .. } => {
                self.import_modal.wipe_secrets();
            }
            ActiveModal::ExportKeyOrCert { .. } => {
                self.export_modal.wipe_secrets();
            }
            ActiveModal::GroupCreate { .. } | ActiveModal::GroupRenameMove { .. } => {
                self.group_modal.error = None;
            }
            ActiveModal::CreatePasskey => {
                self.passkey_modal.wipe_secrets();
            }
            ActiveModal::MemberShareCreate | ActiveModal::MemberShareRedeem => {
                self.member_share_modal.wipe_secrets();
                self.backend.clear_member_share_token();
            }
            ActiveModal::VersionInspect { .. } => {
                self.backend.clear_inspected_version();
            }
            ActiveModal::ConfirmDestructive(_) => {}
        }
        self.active_modal = ActiveModal::None;
    }

    /// Discard unsaved editor changes and execute the queued [`PendingEditorNav`].
    pub fn confirm_discard_editor_and_navigate(&mut self) {
        let Some(nav) = self.pending_editor_nav.take() else {
            return;
        };
        let secret_type = self.editor.secret_type.clone();
        let group_id = self.editor.group_id;
        let view_mode = self.editor.view_mode;
        let template = self
            .backend
            .template_for(&secret_type, self.editor.template_revision)
            .cloned();
        self.editor
            .reset_clean(&secret_type, group_id, view_mode, template.as_ref());
        match nav {
            PendingEditorNav::SwitchPane(pane) => self.switch_pane(pane),
            PendingEditorNav::CreateEntry(kind) => self.open_create_editor(&kind),
            PendingEditorNav::SelectVault(vid) => self.select_vault(vid),
            PendingEditorNav::SelectSecret { secret_id } => self.select_secret(secret_id),
            PendingEditorNav::SwitchDbProfile(alias) => {
                self.editor
                    .reset_clean(&secret_type, group_id, view_mode, template.as_ref());
                self.switch_db_profile(&alias);
            }
        }
    }

    /// Keep editing the current entry draft and cancel pending navigation.
    pub fn cancel_discard_editor_nav(&mut self) {
        self.pending_editor_nav = None;
    }

    /// Switch right-hand pane while wiping revealed secrets, OTP codes, generated secrets,
    /// issued tokens/keys, and secret inputs. Guards dirty editor drafts.
    pub fn switch_pane(&mut self, pane: RightPaneView) {
        if self.pane != pane && self.is_editor_dirty() {
            self.pending_editor_nav = Some(PendingEditorNav::SwitchPane(pane));
            return;
        }
        self.wipe_transient_and_clipboard(None);
        self.pane = pane;
    }

    /// Open the Entry Editor in `Create` mode for template `secret_type` inside the active group filter.
    pub fn open_create_editor(&mut self, secret_type: &str) {
        if self.is_editor_dirty() {
            self.pending_editor_nav = Some(PendingEditorNav::CreateEntry(secret_type.to_owned()));
            return;
        }
        let group_id = self.backend.selected_group_id();
        let view_mode = self.secret_view_mode;
        let template = self.backend.template_for(secret_type, 1).cloned();
        self.wipe_transient_and_clipboard(None);
        self.editor =
            EntryEditorState::new_create(secret_type, group_id, view_mode, template.as_ref());
        self.pane = RightPaneView::NewEntry;
    }

    /// Open the Entry Editor in `NewVersion` mode for the currently selected entry, automatically
    /// revealing the current payload into the draft if not already revealed.
    pub fn open_edit_editor(&mut self) {
        let Some(detail) = self.backend.selected_detail().map(clone_secret_detail) else {
            return;
        };
        let secret_id = detail.secret.id;
        // Fail closed: an edit draft built without the revealed payload
        // could overwrite sealed fields with empty values on save, so a
        // reveal failure surfaces an error and opens nothing.
        let needs_reveal = self
            .backend
            .revealed()
            .is_none_or(|r| r.secret_id != secret_id);
        if needs_reveal {
            let rt = Arc::clone(&self.tokio_rt);
            if let Err(e) = rt.block_on(self.backend.reveal_secret(secret_id)) {
                self.set_error(format!("Could not reveal entry for editing: {e}"));
                return;
            }
        }

        let secret_type = detail.secret.secret_type.clone();
        let revision = detail.secret.template_revision;
        let template = self.backend.template_for(&secret_type, revision).cloned();
        let view_mode = self.secret_view_mode;
        let draft = EntryEditorState::from_existing(
            &detail,
            self.backend.revealed(),
            template.as_ref(),
            view_mode,
        );
        self.wipe_transient_and_clipboard(None);
        self.editor = draft;
        self.pane = RightPaneView::NewVersion;
    }

    pub(crate) fn switch_mode(&mut self, mode: BackendMode) {
        self.wipe_session_and_caches(None);
        self.backend.set_mode(mode);
        self.backend
            .set_list_flat_kv(self.secret_view_mode == SecretViewMode::FlatKv);
        self.domain_view = DomainView::Secrets;
        self.pane = match mode {
            BackendMode::Local => {
                if self.backend.is_local_unlocked() {
                    let rt = Arc::clone(&self.tokio_rt);
                    if let Err(e) = rt.block_on(self.backend.refresh_active()) {
                        self.set_error(e);
                    }
                    self.enforce_fips_ui_defaults();
                    self.sync_domain_state();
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
                    self.sync_domain_state();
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
        self.backend.hide_revealed();
        self.backend.set_search_query(self.search_edit.text.clone());
        if self.backend.is_remote_mode() && self.backend.search_all_vaults() {
            let rt = Arc::clone(&self.tokio_rt);
            if let Err(error) = rt.block_on(self.backend.refresh_remote_search()) {
                self.set_error(error);
            }
        }
    }

    pub(crate) fn toggle_search_scope(&mut self) {
        self.backend.hide_revealed();
        let all = !self.backend.search_all_vaults();
        let rt = Arc::clone(&self.tokio_rt);
        if let Err(error) = rt.block_on(self.backend.set_search_all_vaults(all)) {
            self.set_error(error);
        }
    }

    pub(crate) fn select_filter_chip(&mut self, chip: EntryFilterChip) {
        self.backend.hide_revealed();
        self.backend.set_filter_chip(chip);
    }

    pub(crate) fn select_group_scope(&mut self, scope: GroupScope) {
        self.backend.hide_revealed();
        // Explicit directory selection leaves all-vault search so RootOnly
        // shows only the active vault's root, matching the breadcrumb.
        self.backend.exit_search_all_vaults();
        self.backend.set_group_scope(scope);
    }

    pub(crate) fn select_tag_filter(&mut self, tag: Option<SecretTagDto>) {
        self.backend.hide_revealed();
        self.backend.set_tag_filter(tag);
    }

    pub(crate) fn select_vault(&mut self, vault_id: Id) {
        if self.is_editor_dirty() {
            self.pending_editor_nav = Some(PendingEditorNav::SelectVault(vault_id));
            return;
        }
        self.reset_interaction_context(None);
        self.domain_view = DomainView::Secrets;
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.select_vault(vault_id)) {
            Ok(()) => {
                self.sync_domain_state();
                self.sync_custom_icon_pixels();
                self.pane = RightPaneView::Detail;
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn select_secret(&mut self, secret_id: Id) {
        if self.is_editor_dirty() {
            self.pending_editor_nav = Some(PendingEditorNav::SelectSecret { secret_id });
            return;
        }
        self.wipe_transient_and_clipboard(None);
        self.detail_move = DetailMoveState::default();
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.select_secret(secret_id)) {
            Ok(()) => self.pane = RightPaneView::Detail,
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn copy_secret_with_ttl(&mut self, tx: &mut Tx, secret: &SecretText, msg: &str) {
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

    pub(crate) fn copy_non_secret_with_ttl(&mut self, tx: &mut Tx, text_val: &str, msg: &str) {
        let sec = SecretText::new(text_val);
        let copy = tx.copy_secret(sec.as_str(), DEFAULT_SECRET_CLIPBOARD_TTL);
        self.active_copy = Some(copy);
        self.set_info(msg);
    }

    pub(crate) fn toggle_reveal(&mut self) {
        if self.backend.revealed().is_some() {
            self.backend.hide_revealed();
            self.revealed_hidden_fields.clear();
            self.set_info("Secret hidden and wiped from memory.");
            return;
        }
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        self.revealed_hidden_fields.clear();
        let secret_id = detail.secret.id;
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.reveal_secret(secret_id)) {
            Ok(_) => self.set_info("Secret decrypted into zeroizing buffer."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn copy_revealed_secret(&mut self, tx: &mut Tx) {
        let secret = if let Some(revealed) = self.backend.revealed() {
            revealed.primary_secret_text()
        } else {
            let Some(detail) = self.backend.selected_detail() else {
                return;
            };
            let secret_id = detail.secret.id;
            let rt = Arc::clone(&self.tokio_rt);
            match rt.block_on(self.backend.reveal_secret(secret_id)) {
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

    pub(crate) fn open_pwgen_modal(&mut self, target: PwGenTarget) {
        self.open_dropdown = OpenDropdown::None;
        if self.backend.generated_secret().is_none() {
            let _ = self
                .backend
                .generate_password(&vaelguard_seal::PasswordGenConfig::default());
        }
        self.active_modal = ActiveModal::PasswordGenerator { target };
    }

    pub(crate) fn open_keygen_modal(&mut self, from_editor: bool) {
        let fips = self.backend.has_active_fips_session();
        self.open_dropdown = OpenDropdown::None;
        self.keygen_modal = KeyGenModalState::default();
        if from_editor && !self.editor.leaf_key_edit.text.trim().is_empty() {
            self.keygen_modal
                .title_edit
                .replace_text(self.editor.leaf_key_edit.text.trim());
        }
        if fips {
            if self.keygen_modal.usage == KeyUsage::Age {
                self.keygen_modal.usage = KeyUsage::Ssh;
            }
            if !self.keygen_modal.key_kind.is_fips_allowed() {
                self.keygen_modal.key_kind =
                    default_key_kind_for_usage(self.keygen_modal.usage, true);
            }
        }
        self.active_modal = ActiveModal::KeyGen { from_editor };
    }

    pub(crate) fn open_import_modal(&mut self, kind: ImportModalKind) {
        self.open_dropdown = OpenDropdown::None;
        self.import_modal = ImportModalState::default();
        if kind == ImportModalKind::Key {
            self.import_modal.key_usage_hint = KeyUsage::Ssh;
        }
        if matches!(
            self.pane,
            RightPaneView::NewEntry | RightPaneView::NewVersion
        ) && !self.editor.leaf_key_edit.text.trim().is_empty()
        {
            self.import_modal
                .title_edit
                .replace_text(self.editor.leaf_key_edit.text.trim());
        }
        self.active_modal = ActiveModal::CertKeyImport { kind };
    }

    pub(crate) fn open_export_modal(&mut self, secret_id: Id, is_cert: bool) {
        self.open_dropdown = OpenDropdown::None;
        self.export_modal = ExportModalState {
            format: if is_cert {
                vaelguard_client::KeyOrCertExportFormat::CertPem
            } else {
                vaelguard_client::KeyOrCertExportFormat::Pkcs8EncryptedPem
            },
            dest_path_edit: TextEdit::new(""),
            passphrase_override_edit: TextEdit::new("").secure(),
            error: None,
        };
        self.active_modal = ActiveModal::ExportKeyOrCert { secret_id, is_cert };
    }

    /// Poll any in-flight background Tokio operation and apply its result when ready.
    pub(crate) fn poll_bg_task(&mut self) -> bool {
        let Some(ref mut rx) = self.bg_task_rx else {
            return false;
        };
        match rx.try_recv() {
            Ok(completion) => {
                self.bg_task_rx = None;
                self.bg_busy_label = None;
                if !self.bg_stamp_current(&completion) {
                    discard_bg_outcome(completion.outcome);
                    return true;
                }
                self.handle_bg_outcome(completion.outcome);
                true
            }
            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => false,
            Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                self.bg_task_rx = None;
                self.bg_busy_label = None;
                self.set_error("Background operation terminated unexpectedly.");
                true
            }
        }
    }

    fn handle_bg_outcome(&mut self, outcome: BgTaskOutcome) {
        match outcome {
            BgTaskOutcome::KeyGen { name, result } => match result {
                Ok(key_body) => {
                    let rt = Arc::clone(&self.tokio_rt);
                    match rt.block_on(self.backend.store_generated_key_body(&name, key_body)) {
                        Ok(_) => {
                            self.sync_domain_state();
                            self.keygen_modal.wipe_secrets();
                            self.active_modal = ActiveModal::None;
                            self.set_info("Key generated and stored.");
                        }
                        Err(e) => {
                            self.keygen_modal.error = Some(e.to_string());
                            self.set_error(e);
                        }
                    }
                }
                Err(e) => {
                    self.keygen_modal.error = Some(e.to_string());
                    self.set_error(e);
                }
            },
            BgTaskOutcome::LocalClient {
                path,
                alias,
                litestream_managed,
                create_new,
                result,
            } => match result {
                Ok(client) => {
                    let rt = Arc::clone(&self.tokio_rt);
                    match rt.block_on(self.backend.finish_local_client_session(
                        path,
                        client,
                        alias.as_deref(),
                        litestream_managed,
                    )) {
                        Ok(()) => {
                            self.enforce_fips_ui_defaults();
                            self.sync_domain_state();
                            self.sync_custom_icon_pixels();
                            self.pane = RightPaneView::Detail;
                            self.set_info(if create_new {
                                if self.backend.is_fips_mode() {
                                    "FIPS VGDB1 vault initialized and unlocked."
                                } else {
                                    "Local .vgdb initialized and unlocked."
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
                Err(e) => self.set_error(e),
            },
            BgTaskOutcome::ImportBytes {
                entry_name,
                usage_hint,
                passphrase,
                result,
            } => match result {
                Ok(raw) => {
                    let rt = Arc::clone(&self.tokio_rt);
                    match rt.block_on(self.backend.import_key_or_cert_bundle(
                        &entry_name,
                        &raw,
                        usage_hint,
                        passphrase,
                    )) {
                        Ok(_) => {
                            self.sync_domain_state();
                            self.import_modal.wipe_secrets();
                            self.active_modal = ActiveModal::None;
                            self.set_info("Key/certificate imported.");
                        }
                        Err(e) => {
                            self.import_modal.error = Some(e.to_string());
                            self.set_error(e);
                        }
                    }
                }
                Err(e) => {
                    self.import_modal.error = Some(e.to_string());
                    self.set_error(e);
                }
            },
        }
    }
}

/// Zeroize a background result that no longer matches the interaction context.
fn discard_bg_outcome(outcome: BgTaskOutcome) {
    match outcome {
        BgTaskOutcome::KeyGen { result, .. } => {
            drop(result);
        }
        BgTaskOutcome::LocalClient { result, .. } => {
            if let Ok(mut client) = result {
                client.lock();
            }
        }
        BgTaskOutcome::ImportBytes {
            passphrase, result, ..
        } => {
            drop(passphrase);
            drop(result);
        }
    }
}

pub(crate) fn decode_rgba_png(raw: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    let mut decoder = png::Decoder::new(Cursor::new(raw));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().ok()?;
    let info = reader.info();
    if info.width == 0 || info.height == 0 || info.width > 256 || info.height > 256 {
        return None;
    }
    let buf_len = reader.output_buffer_size()?;
    if buf_len > PNG_DECODE_LIMIT_BYTES {
        return None;
    }
    let mut out = vec![0u8; buf_len];
    let frame = reader.next_frame(&mut out).ok()?;
    let bytes = &out[..frame.buffer_size()];
    let rgba = match frame.color_type {
        png::ColorType::Rgba => bytes.to_vec(),
        png::ColorType::Rgb => bytes
            .as_chunks::<3>()
            .0
            .iter()
            .flat_map(|c| [c[0], c[1], c[2], 255])
            .collect(),
        png::ColorType::GrayscaleAlpha => bytes
            .as_chunks::<2>()
            .0
            .iter()
            .flat_map(|c| [c[0], c[0], c[0], c[1]])
            .collect(),
        png::ColorType::Grayscale => bytes.iter().flat_map(|&g| [g, g, g, 255]).collect(),
        png::ColorType::Indexed => return None,
    };
    Some((frame.width, frame.height, rgba))
}

#[allow(dead_code)]
pub(crate) fn encode_base32_nopad(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1F) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1F) as usize;
        out.push(ALPHABET[idx] as char);
    }
    out
}

#[allow(dead_code)]
pub(crate) fn decode_base32_secret(raw: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '=')
        .collect();
    if cleaned.is_empty() {
        return Err("Base32 OTP secret cannot be empty.".to_owned());
    }
    let mut out = Vec::with_capacity(cleaned.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    for ch in cleaned.bytes() {
        let val = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a',
            b'2'..=b'7' => ch - b'2' + 26,
            _ => return Err("Invalid Base32 character in OTP secret.".to_owned()),
        };
        buffer = (buffer << 5) | u32::from(val);
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xFF) as u8);
        }
    }
    Ok(out)
}

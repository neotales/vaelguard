//! Centralized, zeroizing UI state for `vaelguard-desktop`.
//!
//! Enforces `INV-UI-01`:
//! - Separate typed [`EntryEditorState`] for Create vs Edit/NewVersion (no dummy pre-filled strings,
//!   no shared buffer corruption, no erasure on validation error).
//! - Single [`ActiveModal`] overlay stack (`rune_kit::Dialog`) that never wipes in-progress editor drafts.
//! - Single [`OpenDropdown`] enum replacing scattered dropdown open booleans.
//! - Unconditional zeroization on `lock()`, `Drop`, mode switch, and confirmed Save/Cancel.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rune::{Pixels, SecretCopy, TextEdit, Tx, Waker};
use vaelguard_client::{
    ClientError, ImportPassphraseSource, KeyOrCertExportFormat, LocalVaultClient, MergeStrategy,
};
use vaelguard_core::api::SecretDetailDto;
use vaelguard_core::{
    CertEncoding, CustomField, CustomFieldKind, Id, KeyBody, KeyKind as CoreKeyKind, KeyUsage,
    KeyVisibility, SecretBytes, SecretText, SshPrivateKey, Timestamp, TotpAlg, VaultIconKind,
    VaultSecretKind, format_rfc3339_micros,
};
use zeroize::Zeroizing;

use crate::backend::{
    BackendMode, DesktopBackend, EntryFilterChip, FolderScope, ImportFilePreview,
    RevealedKeyFormatKind, RevealedPayload, RevealedSecret,
};
use crate::theme::{ThemePreset, ThemeState};

pub(crate) const DEFAULT_SECRET_CLIPBOARD_TTL: Duration = Duration::from_secs(30);
const MAX_CACHED_ICON_PIXELS: usize = 128;
const PNG_DECODE_LIMIT_BYTES: usize = 256 * 256 * 8;

/// Active view shown in the right-hand detail/action pane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RightPaneView {
    /// Selected entry metadata + masked secret viewer + custom fields + attachments + OTP + version history.
    #[default]
    Detail,
    /// Multi-`.vgdb` switcher, shared daemon connect, and multi-factor unlock/init.
    LocalUnlock,
    /// Create a new vault.
    NewVault,
    /// Create a new typed entry (all 6 kinds including Passkey).
    NewEntry,
    /// Save a new encrypted version of the selected entry (pre-populated from revealed/metadata).
    NewVersion,
    /// Nested Groups tree & custom PNG/JPEG icon manager.
    GroupsAndIcons,
    /// Standalone CSPRNG Password & Diceware Passphrase Generator + Offline Breach Check.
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
    /// Editor entry kind select.
    EditorKind,
    /// Editor parent group select.
    EditorGroup,
    /// Editor key usage select.
    EditorKeyUsage,
    /// Editor key kind select.
    EditorKeyKind,
    /// Editor key passphrase secret select.
    EditorKeyPassphraseSecret,
    /// Editor certificate passphrase secret select.
    EditorCertPassphraseSecret,
    /// Detail quick move/rename group select.
    DetailMoveGroup,
    /// Detail passphrase secret link select.
    DetailPassphraseSecret,
    /// Import modal passphrase secret select.
    ImportPassphraseSecret,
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
    /// Link existing passkey select.
    LinkPasskeySelect,
    /// Backup/sync remote vault select.
    SyncRemoteVault,
    /// Import/merge conflict strategy select.
    MergeStrategy,
}

/// Target field for the Password Generator modal dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PwGenTarget {
    /// Standalone preview/copy without filling an editor field.
    #[default]
    Standalone,
    /// Fill `EntryEditorState.secret_value_edit`.
    EditorSecretValue,
    /// Fill `EntryEditorState.login_password_edit`.
    EditorLoginPassword,
}

/// Type of file import modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportModalKind {
    /// Import a key file (PKCS#8 PEM, OpenSSH private key, or `age` secret key).
    Key,
    /// Import a certificate (`.pem`, `.crt`, `.cer`, `.der`, OpenSSH cert) or `.pfx`/`.p12` bundle.
    CertificateOrPfx,
}

/// Pending confirmation for an irreversible or destructive action (`Revoke Key`, `Trash`,
/// `Trash Group`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DestructiveAction {
    /// Permanently revoke private key reveal/export for `secret_id`.
    RevokeKey {
        vault_id: Id,
        secret_id: Id,
        expected_key_row_version: u64,
        label: String,
    },
    /// Move entry `secret_id` to trash.
    TrashSecret {
        vault_id: Id,
        secret_id: Id,
        expected_row_version: u64,
        label: String,
    },
    /// Move group `folder_id` to trash.
    TrashGroup {
        vault_id: Id,
        folder_id: Id,
        expected_row_version: u64,
        label: String,
    },
}

/// Deferred navigation target queued when leaving a dirty [`EntryEditorState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingEditorNav {
    /// Switch to another right-hand pane.
    SwitchPane(RightPaneView),
    /// Open Create editor for `kind`.
    CreateEntry(VaultSecretKind),
    /// Switch active vault in the sidebar.
    SelectVault(Id),
    /// Select an entry in the center list.
    SelectSecret { vault_id: Id, secret_id: Id },
    /// Switch active `.vgdb` profile in the sidebar.
    SwitchDbProfile(String),
}

/// Completion message sent from a background Tokio task to `poll_app`.
pub(crate) enum BgTaskOutcome {
    KeyGen {
        vault_id: Id,
        folder_id: Option<Id>,
        title: String,
        key_kind: CoreKeyKind,
        passphrase: Option<SecretText>,
        tags: Vec<String>,
        kv_tags: Vec<(String, Option<String>)>,
        expires_at: Option<Timestamp>,
        custom_fields: Vec<CustomField>,
        existing_passphrase_id: Option<Id>,
        from_editor: bool,
        result: Result<KeyBody, ClientError>,
    },
    LocalClient {
        path: PathBuf,
        alias: Option<String>,
        litestream_managed: bool,
        create_new: bool,
        result: Result<LocalVaultClient, ClientError>,
    },
    ImportBytes {
        vault_id: Id,
        folder_id: Option<Id>,
        title: String,
        usage_hint: Option<KeyUsage>,
        pp_source: ImportPassphraseSource,
        tags: Vec<String>,
        kv_tags: Vec<(String, Option<String>)>,
        expires_at: Option<Timestamp>,
        custom_fields: Vec<CustomField>,
        from_editor: bool,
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
    /// Key / Keypair generation modal (`generate_and_store_key` or populate editor).
    KeyGen {
        /// When `true`, populates or creates from the active Editor context.
        from_editor: bool,
    },
    /// Key / Certificate / PFX file import modal.
    CertKeyImport {
        /// Whether importing a Key or Certificate/PFX.
        kind: ImportModalKind,
    },
    /// Key / Certificate / PFX export modal.
    ExportKeyOrCert {
        /// Secret ID being exported.
        secret_id: Id,
        /// Whether the target is a `Certificate` (vs `Key`).
        is_cert: bool,
    },
    /// Create a new group/subfolder modal.
    GroupCreate {
        /// Parent folder ID (`None` = root).
        parent_id: Option<Id>,
    },
    /// Rename or move an existing group (`rename_or_move_folder`).
    GroupRenameMove {
        /// Target folder ID.
        folder_id: Id,
    },
    /// Create and immediately link a Passkey inside a Login (`LoginPasskey`).
    CreateAndLinkPasskey {
        /// Owning Login entry ID.
        login_id: Id,
    },
    /// Link an existing Passkey record to a Login (`LoginPasskey`).
    LinkExistingPasskey {
        /// Owning Login entry ID.
        login_id: Id,
    },
    /// Inspect an immutable historical version read-only.
    VersionInspect {
        /// Owning entry ID.
        secret_id: Id,
        /// Historical version number being inspected.
        version_num: u64,
    },
    /// Two-step confirmation dialog for destructive actions (`Revoke Key`, `Trash`, `Trash Group`).
    ConfirmDestructive(DestructiveAction),
}

/// Whether [`EntryEditorState`] is creating a brand-new item or saving a new version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EntryEditorMode {
    /// Creating a new vault entry.
    #[default]
    Create,
    /// Saving a new encrypted version of `secret_id`.
    NewVersion {
        /// Existing entry UUID.
        secret_id: Id,
        /// Expected optimistic concurrency `row_version`.
        expected_row_version: u64,
    },
}

/// Structured key/value tag row in [`EntryEditorState`].
pub struct TagRowDraft {
    /// Tag key (`1..=64` bytes).
    pub key: TextEdit,
    /// Optional tag value (`0..=128` bytes).
    pub value: TextEdit,
}

impl Default for TagRowDraft {
    fn default() -> Self {
        Self {
            key: TextEdit::new(""),
            value: TextEdit::new(""),
        }
    }
}

/// Structured custom field row in [`EntryEditorState`] (for both `Secret` and `Login`, etc.).
pub struct CustomFieldDraft {
    /// Unique field name.
    pub name: TextEdit,
    /// Field value (masked when `hidden == true`).
    pub value: TextEdit,
    /// `true` => `CustomFieldKind::Hidden`, `false` => `CustomFieldKind::Text`.
    pub hidden: bool,
}

impl Default for CustomFieldDraft {
    fn default() -> Self {
        Self {
            name: TextEdit::new(""),
            value: TextEdit::new("").secure(),
            hidden: true,
        }
    }
}

/// Key/value field row for `SecretBody::KvFields`.
pub struct KvFieldDraft {
    /// Unique KV field name.
    pub name: TextEdit,
    /// Secret KV field value.
    pub value: TextEdit,
}

impl Default for KvFieldDraft {
    fn default() -> Self {
        Self {
            name: TextEdit::new(""),
            value: TextEdit::new("").secure(),
        }
    }
}

/// Isolated, typed draft state for Entry Create and Edit/NewVersion.
///
/// Never pre-populates dummy placeholder strings as real values and never wipes buffers on
/// validation failure (`INV-UI-01`).
pub struct EntryEditorState {
    /// Create vs NewVersion mode.
    pub mode: EntryEditorMode,
    /// Selected entry kind.
    pub kind: VaultSecretKind,
    /// Selected group/folder ID (`None` = Root / No Group).
    pub folder_id: Option<Id>,
    /// Selected icon ID (`None` = default kind icon).
    pub icon_id: Option<String>,
    /// Entry title (used directly to derive canonical path `group/title`).
    pub title_edit: TextEdit,
    /// Optional RFC3339 expiry timestamp.
    pub expires_edit: TextEdit,
    /// Structured KV tags (`0..=32`).
    pub tags: Vec<TagRowDraft>,
    /// Structured encrypted custom fields (`0..=32`).
    pub custom_fields: Vec<CustomFieldDraft>,
    /// Inline validation error banner inside the editor (preserved until fixed/cleared).
    pub validation_error: Option<String>,

    // Secret-specific
    /// `false` => `SecretBody::Opaque`, `true` => `SecretBody::KvFields`.
    pub secret_is_kv: bool,
    /// Opaque secret value input (`.secure()`).
    pub secret_value_edit: TextEdit,
    /// KV secret fields when `secret_is_kv == true`.
    pub secret_kv_fields: Vec<KvFieldDraft>,
    /// Repeatable Website URLs (`0..=32`, encoded via `CODEC_VERSION_V3`).
    pub secret_urls: Vec<TextEdit>,
    /// Secret notes (`CODEC_VERSION_V3`).
    pub secret_notes_edit: TextEdit,

    // Login-specific
    /// Mandatory non-empty Login username (`.secure()`).
    pub login_username_edit: TextEdit,
    /// Login password (`.secure()`).
    pub login_password_edit: TextEdit,
    /// Repeatable Login website URLs (`0..=32`).
    pub login_urls: Vec<TextEdit>,
    /// Login notes.
    pub login_notes_edit: TextEdit,
    /// `false` => TOTP, `true` => HOTP.
    pub login_otp_is_hotp: bool,
    /// `true` => parse `otpauth://` URI, `false` => manual Base32 secret + parameters.
    pub login_otp_use_uri: bool,
    /// `otpauth://` URI input (`.secure()`).
    pub login_otp_uri_edit: TextEdit,
    /// Manual Base32 OTP secret input (`.secure()`).
    pub login_otp_secret_edit: TextEdit,
    /// OTP hash algorithm (`SHA1` disabled in FIPS mode).
    pub login_otp_alg: TotpAlg,
    /// OTP code digits (`6` or `8`).
    pub login_otp_digits: u8,
    /// TOTP period in seconds (default `"30"`).
    pub login_otp_period_edit: TextEdit,
    /// HOTP counter (default `"0"`).
    pub login_otp_counter_edit: TextEdit,
    /// Preserved Login recovery codes across `NewVersion` edits.
    pub login_recovery_codes: Vec<SecretBytes>,

    // Key-specific
    /// Key usage category (`SSH`, `age`, `TLS`, `Signing`, `Symmetric`, `PGP`).
    pub key_usage: KeyUsage,
    /// Concrete `KeyKind` (`Rsa2048/3072/4096`, `EcP256/384/521`, `Ed25519`, `X25519`, `Symmetric*`).
    pub key_kind: CoreKeyKind,
    /// Optional non-secret comment (e.g. SSH key comment).
    pub key_comment_edit: TextEdit,
    /// Raw symmetric / pasted key material (`.secure()`).
    pub key_material_edit: TextEdit,
    /// Optional existing `Secret` item to link via `SecretLinkKind::Passphrase`.
    pub key_passphrase_secret_id: Option<Id>,
    /// Original codec format when editing an existing `Key` (`Unified`, `SshParsed`, `GenericRaw`).
    pub key_origin: Option<RevealedKeyFormatKind>,
    /// Preserved key visibility (`Public` or `Private`).
    pub key_visibility: KeyVisibility,
    /// Preserved public key blob for `Unified` / `SshParsed` `NewVersion` round-trips.
    pub key_public_blob: Option<Vec<u8>>,
    /// Preserved lowercase 64-hex SHA-256 fingerprint across `NewVersion`.
    pub key_fingerprint: String,
    /// Preserved raw binary private key material (e.g. PKCS#8 DER / 32-byte seed) for `NewVersion`.
    pub key_binary_private: Option<SecretBytes>,
    /// Preserved `SshPrivateKey` struct (including RSA `e_be`/`p_be`/`q_be`) for `SshParsed` `NewVersion`.
    pub key_ssh_private: Option<SshPrivateKey>,
    /// Snapshot of initial `key_material_edit.text` populated on `from_existing` to detect manual edits.
    pub key_initial_material_text: SecretText,

    // Certificate-specific
    /// Pasted or uploaded certificate PEM/DER/OpenSSH text (public, not `.secure()`).
    pub cert_material_edit: TextEdit,
    /// Intermediate/root PEM chain entries parsed during upload.
    pub cert_chain_pems: Vec<Vec<u8>>,
    /// Detected certificate encoding (`Pem`, `Der`, `OpensshCert`).
    pub cert_encoding: Option<CertEncoding>,
    /// Preserved raw DER bytes when editing or importing a binary `CertEncoding::Der` certificate.
    pub cert_der_bytes: Option<Vec<u8>>,
    /// Snapshot of initial `cert_material_edit.text` when backed by `cert_der_bytes`.
    pub cert_initial_material_text: String,
    /// Certificate Subject DN preview/override.
    pub cert_subject_edit: TextEdit,
    /// Certificate Issuer DN preview/override.
    pub cert_issuer_edit: TextEdit,
    /// Certificate Serial hex preview/override.
    pub cert_serial_edit: TextEdit,
    /// Certificate Valid From RFC3339 preview/override.
    pub cert_not_before_edit: TextEdit,
    /// Certificate Valid Until RFC3339 preview/override.
    pub cert_not_after_edit: TextEdit,
    /// SHA-256 leaf fingerprint preview.
    pub cert_fingerprint_preview: Option<String>,
    /// Parsed Subject Alternative Names preview.
    pub cert_sans_preview: Vec<String>,
    /// Optional existing `Secret` item to link via `SecretLinkKind::Passphrase`.
    pub cert_passphrase_secret_id: Option<Id>,

    // Note-specific
    /// Secure note body (`.secure()`).
    pub note_body_edit: TextEdit,

    // Passkey-specific
    /// Relying Party domain (`rp_id`).
    pub passkey_rp_id_edit: TextEdit,
    /// Relying Party display name (`rp_name`).
    pub passkey_rp_name_edit: TextEdit,
    /// Account user name.
    pub passkey_user_name_edit: TextEdit,
    /// `true` => Ed25519 (disabled in FIPS mode), `false` => ES256 (P-256).
    pub passkey_alg_is_ed25519: bool,
}

impl Default for EntryEditorState {
    fn default() -> Self {
        Self::new_create(VaultSecretKind::Secret, None, false)
    }
}

impl EntryEditorState {
    /// Construct a completely blank Create draft for `kind` in `folder_id` with ZERO dummy strings.
    #[must_use]
    pub fn new_create(kind: VaultSecretKind, folder_id: Option<Id>, fips_mode: bool) -> Self {
        Self {
            mode: EntryEditorMode::Create,
            kind,
            folder_id,
            icon_id: None,
            title_edit: TextEdit::new(""),
            expires_edit: TextEdit::new(""),
            tags: Vec::new(),
            custom_fields: Vec::new(),
            validation_error: None,
            secret_is_kv: false,
            secret_value_edit: TextEdit::new("").secure(),
            secret_kv_fields: vec![KvFieldDraft::default()],
            secret_urls: Vec::new(),
            secret_notes_edit: TextEdit::new(""),
            login_username_edit: TextEdit::new("").secure(),
            login_password_edit: TextEdit::new("").secure(),
            login_urls: Vec::new(),
            login_notes_edit: TextEdit::new(""),
            login_otp_is_hotp: false,
            login_otp_use_uri: true,
            login_otp_uri_edit: TextEdit::new("").secure(),
            login_otp_secret_edit: TextEdit::new("").secure(),
            login_otp_alg: if fips_mode {
                TotpAlg::Sha256
            } else {
                TotpAlg::Sha1
            },
            login_otp_digits: 6,
            login_otp_period_edit: TextEdit::new("30"),
            login_otp_counter_edit: TextEdit::new("0"),
            login_recovery_codes: Vec::new(),
            key_usage: KeyUsage::Symmetric,
            key_kind: CoreKeyKind::Symmetric256,
            key_comment_edit: TextEdit::new(""),
            key_material_edit: TextEdit::new("").secure(),
            key_passphrase_secret_id: None,
            key_origin: None,
            key_visibility: KeyVisibility::Private,
            key_public_blob: None,
            key_fingerprint: String::new(),
            key_binary_private: None,
            key_ssh_private: None,
            key_initial_material_text: SecretText::default(),
            cert_material_edit: TextEdit::new(""),
            cert_chain_pems: Vec::new(),
            cert_encoding: None,
            cert_der_bytes: None,
            cert_initial_material_text: String::new(),
            cert_subject_edit: TextEdit::new(""),
            cert_issuer_edit: TextEdit::new(""),
            cert_serial_edit: TextEdit::new(""),
            cert_not_before_edit: TextEdit::new(""),
            cert_not_after_edit: TextEdit::new(""),
            cert_fingerprint_preview: None,
            cert_sans_preview: Vec::new(),
            cert_passphrase_secret_id: None,
            note_body_edit: TextEdit::new("").secure(),
            passkey_rp_id_edit: TextEdit::new(""),
            passkey_rp_name_edit: TextEdit::new(""),
            passkey_user_name_edit: TextEdit::new(""),
            passkey_alg_is_ed25519: false,
        }
    }

    /// Construct a pre-populated `NewVersion` draft from `detail` and an optionally decrypted
    /// [`RevealedSecret`], preserving tags, URLs, notes, custom fields, OTP, and metadata.
    #[must_use]
    pub fn from_existing(
        detail: &SecretDetailDto,
        revealed: Option<&RevealedSecret>,
        kv_tags: &[(String, Option<String>)],
        passphrase_link: Option<Id>,
        fips_mode: bool,
    ) -> Self {
        let mut st = Self::new_create(
            detail.secret.secret_kind,
            detail.secret.folder_id,
            fips_mode,
        );
        st.mode = EntryEditorMode::NewVersion {
            secret_id: detail.secret.id,
            expected_row_version: detail.secret.row_version,
        };
        st.title_edit
            .replace_text(detail.secret.title.as_deref().unwrap_or(""));
        st.expires_edit
            .replace_text(detail.secret.expires_at.as_deref().unwrap_or(""));

        if !kv_tags.is_empty() {
            st.tags = kv_tags
                .iter()
                .map(|(k, v)| TagRowDraft {
                    key: TextEdit::new(k.as_str()),
                    value: TextEdit::new(v.as_deref().unwrap_or("")),
                })
                .collect();
        } else {
            st.tags = detail
                .secret
                .tags
                .iter()
                .map(|t| match t.split_once('=') {
                    Some((k, v)) => TagRowDraft {
                        key: TextEdit::new(k),
                        value: TextEdit::new(v),
                    },
                    None => TagRowDraft {
                        key: TextEdit::new(t.as_str()),
                        value: TextEdit::new(""),
                    },
                })
                .collect();
        }

        if let Some(km) = &detail.key_meta {
            st.key_usage = km.key_usage;
            st.key_visibility = km.visibility;
            st.key_fingerprint = km.fingerprint.clone();
            st.key_public_blob = km.public_blob.as_ref().map(|b| b.0.clone());
            if let Some(kk) = parse_key_kind_label(&km.algorithm) {
                st.key_kind = kk;
            } else {
                st.key_kind = default_key_kind_for_usage(km.key_usage, fips_mode);
            }
            if let Some(ref c) = km.comment {
                st.key_comment_edit.replace_text(c.as_str());
            }
            st.key_passphrase_secret_id = passphrase_link;
        }
        if let Some(cm) = &detail.cert_meta {
            st.cert_encoding = Some(cm.encoding);
            st.cert_subject_edit.replace_text(cm.subject.as_str());
            st.cert_issuer_edit.replace_text(cm.issuer.as_str());
            st.cert_serial_edit.replace_text(cm.serial.as_str());
            st.cert_not_before_edit.replace_text(cm.not_before.as_str());
            st.cert_not_after_edit.replace_text(cm.not_after.as_str());
            st.cert_fingerprint_preview = Some(cm.fingerprint.clone());
            st.cert_passphrase_secret_id = passphrase_link;
        }

        if let Some(rev) = revealed.filter(|r| r.secret_id == detail.secret.id) {
            st.custom_fields = rev
                .custom_fields
                .iter()
                .map(|cf| {
                    let mut val_edit = TextEdit::new(cf.as_display_text());
                    if cf.kind == CustomFieldKind::Hidden {
                        val_edit = val_edit.secure();
                    }
                    CustomFieldDraft {
                        name: TextEdit::new(cf.name.as_str()),
                        value: val_edit,
                        hidden: cf.kind == CustomFieldKind::Hidden,
                    }
                })
                .collect();

            match &rev.payload {
                RevealedPayload::SecretOpaque { value } => {
                    st.secret_is_kv = false;
                    if let Ok(txt) = std::str::from_utf8(value.expose()) {
                        st.secret_value_edit.replace_text(txt);
                    }
                    st.secret_urls = rev
                        .secret_urls
                        .iter()
                        .map(|u| TextEdit::new(u.as_str()))
                        .collect();
                    st.secret_notes_edit.replace_text(rev.secret_notes.as_str());
                }
                RevealedPayload::SecretKv { fields } => {
                    st.secret_is_kv = true;
                    st.secret_kv_fields = fields
                        .iter()
                        .map(|f| KvFieldDraft {
                            name: TextEdit::new(f.name.as_str()),
                            value: TextEdit::new(
                                std::str::from_utf8(f.value.expose()).unwrap_or(""),
                            )
                            .secure(),
                        })
                        .collect();
                    st.secret_urls = rev
                        .secret_urls
                        .iter()
                        .map(|u| TextEdit::new(u.as_str()))
                        .collect();
                    st.secret_notes_edit.replace_text(rev.secret_notes.as_str());
                }
                RevealedPayload::Login {
                    username,
                    password,
                    urls,
                    notes,
                    ..
                } => {
                    st.login_username_edit.replace_text(username.as_str());
                    st.login_password_edit.replace_text(password.as_str());
                    st.login_urls = urls.iter().map(|u| TextEdit::new(u.as_str())).collect();
                    st.login_notes_edit.replace_text(notes.as_str());
                    st.login_recovery_codes = rev
                        .recovery_codes
                        .iter()
                        .map(|rc| SecretBytes::from_slice(rc.expose()))
                        .collect();
                    if let Some(ref totp) = rev.totp_config {
                        st.login_otp_is_hotp = false;
                        st.login_otp_use_uri = false;
                        st.login_otp_alg = totp.alg;
                        st.login_otp_digits = totp.digits;
                        st.login_otp_period_edit
                            .replace_text(totp.period_secs.to_string());
                        st.login_otp_secret_edit
                            .replace_text(encode_base32_nopad(totp.secret.expose()));
                    } else if let Some(ref hotp) = rev.hotp_config {
                        st.login_otp_is_hotp = true;
                        st.login_otp_use_uri = false;
                        st.login_otp_alg = hotp.alg;
                        st.login_otp_digits = hotp.digits;
                        st.login_otp_counter_edit
                            .replace_text(hotp.counter.to_string());
                        st.login_otp_secret_edit
                            .replace_text(encode_base32_nopad(hotp.secret.expose()));
                    }
                }
                RevealedPayload::Certificate { encoding, leaf, .. } => {
                    st.cert_encoding = Some(*encoding);
                    st.cert_chain_pems = rev.cert_chain.clone();
                    if *encoding == CertEncoding::Der {
                        st.cert_der_bytes = Some(leaf.clone());
                        let display = vaelguard_seal::encode_cert_pem_bundle(leaf, &[])
                            .unwrap_or_else(|_| {
                                format!("<binary DER certificate: {} bytes>", leaf.len())
                            });
                        st.cert_material_edit.replace_text(&display);
                        st.cert_initial_material_text = display;
                    } else if let Ok(txt) = std::str::from_utf8(leaf) {
                        st.cert_material_edit.replace_text(txt);
                        st.cert_initial_material_text = txt.to_owned();
                    }
                }
                RevealedPayload::Key {
                    key_usage,
                    visibility,
                    public_blob,
                    comment,
                    private_material,
                    ..
                } => {
                    st.key_usage = *key_usage;
                    st.key_visibility = *visibility;
                    st.key_origin = rev.key_format_kind;
                    if let Some(pb) = public_blob {
                        st.key_public_blob = Some(pb.clone());
                    }
                    if let Some(kk) = rev.key_kind {
                        st.key_kind = kk;
                    }
                    if let Some(c) = comment {
                        st.key_comment_edit.replace_text(c.as_str());
                    }
                    st.key_ssh_private = rev.ssh_private_key.as_ref().map(clone_ssh_private);
                    st.key_binary_private = private_material
                        .as_ref()
                        .map(|pm| SecretBytes::from_slice(pm.expose()));
                    if let Some(pm) = private_material {
                        if let Ok(txt) = std::str::from_utf8(pm.expose()) {
                            st.key_material_edit.replace_text(txt);
                        } else if let Some(disp) = rev.private_key_display() {
                            st.key_material_edit.replace_text(disp.as_str());
                        }
                    }
                    st.key_initial_material_text =
                        SecretText::new(st.key_material_edit.text.as_str());
                }
                RevealedPayload::Note { body, .. } => {
                    st.note_body_edit.replace_text(body.as_str());
                }
                RevealedPayload::Passkey {
                    rp_id,
                    rp_name,
                    user_name,
                    alg,
                    ..
                } => {
                    st.passkey_rp_id_edit.replace_text(rp_id.as_str());
                    st.passkey_rp_name_edit.replace_text(rp_name.as_str());
                    st.passkey_user_name_edit.replace_text(user_name.as_str());
                    st.passkey_alg_is_ed25519 = *alg == vaelguard_core::PasskeyAlg::Ed25519;
                }
            }
        }

        st
    }

    /// Zeroize all sensitive secret input buffers inside this draft.
    pub fn wipe_secrets(&mut self) {
        self.secret_value_edit.replace_text("");
        for f in &mut self.secret_kv_fields {
            f.value.replace_text("");
        }
        for u in &mut self.secret_urls {
            u.replace_text("");
        }
        self.secret_urls.clear();
        self.secret_notes_edit.replace_text("");
        self.login_username_edit.replace_text("");
        self.login_password_edit.replace_text("");
        for u in &mut self.login_urls {
            u.replace_text("");
        }
        self.login_urls.clear();
        self.login_notes_edit.replace_text("");
        self.login_otp_uri_edit.replace_text("");
        self.login_otp_secret_edit.replace_text("");
        self.login_recovery_codes.clear();
        self.key_material_edit.replace_text("");
        self.key_binary_private = None;
        self.key_ssh_private = None;
        self.key_initial_material_text = SecretText::default();
        self.key_origin = None;
        self.key_public_blob = None;
        self.key_fingerprint.clear();
        self.cert_material_edit.replace_text("");
        self.cert_chain_pems.clear();
        self.cert_der_bytes = None;
        self.cert_initial_material_text.clear();
        self.cert_subject_edit.replace_text("");
        self.cert_issuer_edit.replace_text("");
        self.cert_serial_edit.replace_text("");
        self.cert_not_before_edit.replace_text("");
        self.cert_not_after_edit.replace_text("");
        self.cert_fingerprint_preview = None;
        self.cert_sans_preview.clear();
        self.note_body_edit.replace_text("");
        for cf in &mut self.custom_fields {
            cf.value.replace_text("");
        }
        self.validation_error = None;
    }

    /// Zeroize secrets AND reset all metadata/draft fields to a clean `Create` state.
    pub fn reset_clean(&mut self, fips_mode: bool) {
        let kind = self.kind;
        let folder_id = self.folder_id;
        self.wipe_secrets();
        *self = Self::new_create(kind, folder_id, fips_mode);
    }

    /// Returns `true` if this draft contains unsaved user edits or an active `NewVersion` session.
    #[must_use]
    pub fn is_dirty(&self) -> bool {
        if matches!(self.mode, EntryEditorMode::NewVersion { .. }) {
            return true;
        }
        !self.title_edit.text.trim().is_empty()
            || !self.expires_edit.text.trim().is_empty()
            || !self.tags.is_empty()
            || !self.custom_fields.is_empty()
            || !self.secret_value_edit.text.is_empty()
            || self
                .secret_kv_fields
                .iter()
                .any(|f| !f.name.text.is_empty() || !f.value.text.is_empty())
            || !self.secret_urls.is_empty()
            || !self.secret_notes_edit.text.is_empty()
            || !self.login_username_edit.text.is_empty()
            || !self.login_password_edit.text.is_empty()
            || !self.login_urls.is_empty()
            || !self.login_notes_edit.text.is_empty()
            || !self.login_otp_uri_edit.text.is_empty()
            || !self.login_otp_secret_edit.text.is_empty()
            || !self.key_comment_edit.text.is_empty()
            || !self.key_material_edit.text.is_empty()
            || self.key_passphrase_secret_id.is_some()
            || !self.cert_material_edit.text.is_empty()
            || self.cert_der_bytes.is_some()
            || self.cert_passphrase_secret_id.is_some()
            || !self.note_body_edit.text.is_empty()
            || !self.passkey_rp_id_edit.text.is_empty()
            || !self.passkey_rp_name_edit.text.is_empty()
            || !self.passkey_user_name_edit.text.is_empty()
    }

    /// Populate certificate fields from a parsed [`ImportFilePreview`].
    pub fn apply_cert_preview(&mut self, preview: &ImportFilePreview) {
        self.cert_encoding = preview.cert_encoding;
        self.cert_chain_pems = preview.cert_chain_pems.clone();
        if preview.cert_encoding == Some(CertEncoding::Der) {
            self.cert_der_bytes = Some(preview.raw_bytes.to_vec());
            let display = vaelguard_seal::encode_cert_pem_bundle(&preview.raw_bytes, &[])
                .unwrap_or_else(|_| {
                    format!(
                        "<binary DER certificate: {} bytes>",
                        preview.raw_bytes.len()
                    )
                });
            self.cert_material_edit.replace_text(&display);
            self.cert_initial_material_text = display;
        } else if let Ok(txt) = std::str::from_utf8(&preview.raw_bytes) {
            self.cert_der_bytes = None;
            self.cert_material_edit.replace_text(txt);
            self.cert_initial_material_text = txt.to_owned();
        }
        if let Some(ref meta) = preview.cert_meta {
            self.cert_subject_edit.replace_text(meta.subject.as_str());
            self.cert_issuer_edit.replace_text(meta.issuer.as_str());
            self.cert_serial_edit.replace_text(meta.serial.as_str());
            if let Ok(nb) = format_rfc3339_micros(meta.not_before) {
                self.cert_not_before_edit.replace_text(nb);
            }
            if let Ok(na) = format_rfc3339_micros(meta.not_after) {
                self.cert_not_after_edit.replace_text(na);
            }
            self.cert_fingerprint_preview = Some(meta.fingerprint.clone());
            self.cert_sans_preview = meta.sans.clone();
            if self.title_edit.text.trim().is_empty() && !meta.subject.is_empty() {
                let cn = extract_cn_hint(&meta.subject);
                self.title_edit.replace_text(cn);
            }
        }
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

/// Key Generation modal form state.
pub struct KeyGenModalState {
    /// Target KeyUsage.
    pub usage: KeyUsage,
    /// Target KeyKind.
    pub key_kind: CoreKeyKind,
    /// New Key entry title.
    pub title_edit: TextEdit,
    /// Optional comment (e.g., `alice@workstation`).
    pub comment_edit: TextEdit,
    /// Optional passphrase to auto-create `<title>-secret` and link via `Passphrase` (`.secure()`).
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
    pub fn wipe_secrets(&mut self) {
        self.passphrase_edit.replace_text("");
        self.error = None;
    }
}

/// Key / Certificate / PFX Import modal form state.
pub struct ImportModalState {
    /// Local filesystem path to import (`<= 2 MiB`).
    pub file_path_edit: TextEdit,
    /// Entry title (used for canonical path derivation + auto `<title>-secret`).
    pub title_edit: TextEdit,
    /// Optional key usage hint for PEM key imports.
    pub key_usage_hint: KeyUsage,
    /// Optional existing `Secret` ID to use as passphrase & link (`SecretLinkKind::Passphrase`).
    pub linked_passphrase_secret_id: Option<Id>,
    /// Optional explicit/override passphrase (`.secure()`).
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
            linked_passphrase_secret_id: None,
            passphrase_edit: TextEdit::new("").secure(),
            preview: None,
            error: None,
        }
    }
}

impl ImportModalState {
    pub fn wipe_secrets(&mut self) {
        self.passphrase_edit.replace_text("");
        self.preview = None;
        self.error = None;
    }
}

/// Key / Certificate / PFX Export modal form state.
pub struct ExportModalState {
    /// Target export format.
    pub format: KeyOrCertExportFormat,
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
            format: KeyOrCertExportFormat::Pkcs8EncryptedPem,
            dest_path_edit: TextEdit::new(""),
            passphrase_override_edit: TextEdit::new("").secure(),
            error: None,
        }
    }
}

impl ExportModalState {
    pub fn wipe_secrets(&mut self) {
        self.passphrase_override_edit.replace_text("");
        self.error = None;
    }
}

/// Group Create / Rename / Move modal form state.
pub struct GroupModalState {
    /// Parent group ID (`None` = root).
    pub parent_id: Option<Id>,
    /// Group name.
    pub name_edit: TextEdit,
    /// Optional group notes.
    pub notes_edit: TextEdit,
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
            notes_edit: TextEdit::new(""),
            icon_id: "folder".to_owned(),
            error: None,
        }
    }
}

/// Login inline Passkey Create/Link modal form state.
pub struct PasskeyLinkModalState {
    /// Relying Party ID (`rp_id`).
    pub rp_id_edit: TextEdit,
    /// Relying Party display name.
    pub rp_name_edit: TextEdit,
    /// User name.
    pub user_name_edit: TextEdit,
    /// `true` => Ed25519 (disabled in FIPS mode), `false` => ES256.
    pub alg_is_ed25519: bool,
    /// Selected existing Passkey ID for `[Link Existing Passkey]`.
    pub selected_existing_passkey_id: Option<Id>,
    /// Inline error message inside modal.
    pub error: Option<String>,
}

impl Default for PasskeyLinkModalState {
    fn default() -> Self {
        Self {
            rp_id_edit: TextEdit::new(""),
            rp_name_edit: TextEdit::new(""),
            user_name_edit: TextEdit::new(""),
            alg_is_ed25519: false,
            selected_existing_passkey_id: None,
            error: None,
        }
    }
}

/// Inline Move / Rename quick bar in the Detail pane.
pub struct DetailMoveState {
    /// Whether the inline Move/Rename bar is expanded.
    pub open: bool,
    /// Target folder ID (`None` = Root).
    pub folder_id: Option<Id>,
    /// Target title.
    pub title_edit: TextEdit,
}

impl Default for DetailMoveState {
    fn default() -> Self {
        Self {
            open: false,
            folder_id: None,
            title_edit: TextEdit::new(""),
        }
    }
}

/// Complete Rune application state for `vaelguard-desktop`.
pub struct DesktopApp {
    /// Dedicated Tokio runtime for executing async `DesktopBackend` operations.
    pub(crate) tokio_rt: Arc<tokio::runtime::Runtime>,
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
    /// Optional Rune frame waker installed by `AppSpec::setup`.
    pub(crate) waker: Option<Waker>,
    /// Single active dropdown/menu overlay.
    pub open_dropdown: OpenDropdown,
    /// Single active `rune_kit::Dialog` modal overlay.
    pub active_modal: ActiveModal,
    /// Busy message when a long background task is running (`close_disabled(true)`).
    pub bg_busy_label: Option<String>,
    /// Active background task completion channel (polled in `poll_app` when `waker` is installed).
    pub(crate) bg_task_rx: Option<tokio::sync::oneshot::Receiver<BgTaskOutcome>>,
    /// Deferred navigation confirmation when leaving a dirty editor draft.
    pub pending_editor_nav: Option<PendingEditorNav>,
    /// Custom fields of kind `Hidden` explicitly toggled visible during the current Reveal.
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
    pub passkey_modal: PasskeyLinkModalState,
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

    // Detail inspector quick-edit inputs (KV tag, custom field, attachment)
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
    pub kdbx_path_edit: TextEdit,
    pub kdbx_keyfile_edit: TextEdit,
    pub kdbx_passphrase_edit: TextEdit,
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
            .field("active_modal", &self.active_modal)
            .field("local_passphrase_edit", &"[redacted]")
            .field("local_recovery_hex_edit", &"[redacted]")
            .field("editor", &"[redacted]")
            .field("keygen_modal", &"[redacted]")
            .field("import_modal", &"[redacted]")
            .field("export_modal", &"[redacted]")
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
        let fips = backend.is_fips_mode();
        let mut app = Self {
            tokio_rt,
            backend,
            theme: ThemeState::default(),
            pane,
            status_banner: None,
            active_copy: None,
            waker: None,
            open_dropdown: OpenDropdown::None,
            active_modal: ActiveModal::None,
            bg_busy_label: None,
            bg_task_rx: None,
            pending_editor_nav: None,
            revealed_hidden_fields: HashSet::new(),
            custom_icon_pixels: HashMap::new(),
            custom_icon_pixels_by_sha: HashMap::new(),
            custom_icon_shas: HashMap::new(),
            editor: EntryEditorState::new_create(VaultSecretKind::Secret, None, fips),
            keygen_modal: KeyGenModalState::default(),
            import_modal: ImportModalState::default(),
            export_modal: ExportModalState::default(),
            group_modal: GroupModalState::default(),
            passkey_modal: PasskeyLinkModalState::default(),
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
            group_name_edit: TextEdit::new(""),
            group_rename_edit: TextEdit::new(""),
            group_notes_edit: TextEdit::new(""),
            group_selected_icon: "folder".to_owned(),
            custom_icon_path_edit: TextEdit::new(""),
            custom_icon_slug_edit: TextEdit::new(""),
            detail_tag_key_edit: TextEdit::new(""),
            detail_tag_value_edit: TextEdit::new(""),
            custom_field_name_edit: TextEdit::new(""),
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
            kdbx_path_edit: TextEdit::new(""),
            kdbx_keyfile_edit: TextEdit::new(""),
            kdbx_passphrase_edit: TextEdit::new("").secure(),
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
            policy_include_subfolders: true,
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

    /// Zeroize non-editor transient secret inputs (unlock, age, merge, remote, custom field quick-add, modals).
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
        self.keygen_modal.wipe_secrets();
        self.import_modal.wipe_secrets();
        self.export_modal.wipe_secrets();
    }

    /// Zeroize ALL sensitive [`TextEdit`] input buffers in place (including editor & modal drafts).
    pub fn clear_secret_inputs(&mut self) {
        self.clear_non_editor_secret_inputs();
        self.editor.wipe_secrets();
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
            if self.editor.key_usage == KeyUsage::Age {
                self.editor.key_usage = KeyUsage::Symmetric;
                self.editor.key_kind = CoreKeyKind::Symmetric256;
            }
            if !self.editor.key_kind.is_fips_allowed() {
                self.editor.key_kind = default_key_kind_for_usage(self.editor.key_usage, true);
            }
            if self.editor.login_otp_alg == TotpAlg::Sha1 {
                self.editor.login_otp_alg = TotpAlg::Sha256;
            }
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
            ActiveModal::CreateAndLinkPasskey { .. } | ActiveModal::LinkExistingPasskey { .. } => {
                self.passkey_modal.error = None;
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
        let fips = self.backend.has_active_fips_session();
        self.editor.reset_clean(fips);
        match nav {
            PendingEditorNav::SwitchPane(pane) => self.switch_pane(pane),
            PendingEditorNav::CreateEntry(kind) => self.open_create_editor(kind),
            PendingEditorNav::SelectVault(vid) => self.select_vault(vid),
            PendingEditorNav::SelectSecret {
                vault_id,
                secret_id,
            } => self.select_secret(vault_id, secret_id),
            PendingEditorNav::SwitchDbProfile(alias) => self.switch_db_profile(&alias),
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

    /// Open the Entry Editor in `Create` mode for `kind` inside the active folder filter.
    pub fn open_create_editor(&mut self, kind: VaultSecretKind) {
        if self.is_editor_dirty() {
            self.pending_editor_nav = Some(PendingEditorNav::CreateEntry(kind));
            return;
        }
        let fips = self.backend.has_active_fips_session();
        let folder_id = self.backend.selected_folder_id();
        self.wipe_transient_and_clipboard(None);
        self.editor = EntryEditorState::new_create(kind, folder_id, fips);
        self.pane = RightPaneView::NewEntry;
    }

    /// Open the Entry Editor in `NewVersion` mode for the currently selected entry, automatically
    /// revealing the current payload into the draft if not already revealed!
    pub fn open_edit_editor(&mut self) {
        let Some(detail) = self.backend.selected_detail().cloned() else {
            return;
        };
        let (vault_id, secret_id) = (detail.secret.vault_id, detail.secret.id);
        let is_revoked_key = detail
            .key_meta
            .as_ref()
            .is_some_and(|km| km.revoked_at.is_some());

        if self.backend.revealed().is_none() && !is_revoked_key {
            let rt = Arc::clone(&self.tokio_rt);
            let _ = rt.block_on(self.backend.reveal_secret(vault_id, secret_id, None));
        }

        let kv_tags: Vec<(String, Option<String>)> = self
            .backend
            .selected_secret_tags()
            .iter()
            .map(|t| (t.tag_key.clone(), t.tag_value.clone()))
            .collect();
        let passphrase_link = self.backend.linked_passphrase_secret_id(&detail);
        let fips = self.backend.has_active_fips_session();
        let draft = EntryEditorState::from_existing(
            &detail,
            self.backend.revealed(),
            &kv_tags,
            passphrase_link,
            fips,
        );
        self.wipe_transient_and_clipboard(None);
        self.editor = draft;
        self.pane = RightPaneView::NewVersion;
    }

    pub(crate) fn switch_mode(&mut self, mode: BackendMode) {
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

    pub(crate) fn select_folder_scope(&mut self, scope: FolderScope) {
        self.backend.hide_revealed();
        self.backend.set_folder_scope(scope);
    }

    pub(crate) fn select_tag_filter(&mut self, tag: Option<(String, Option<String>)>) {
        self.backend.hide_revealed();
        self.backend.set_tag_filter(tag);
    }

    pub(crate) fn select_vault(&mut self, vault_id: Id) {
        if self.is_editor_dirty() {
            self.pending_editor_nav = Some(PendingEditorNav::SelectVault(vault_id));
            return;
        }
        self.wipe_transient_and_clipboard(None);
        self.custom_icon_pixels.clear();
        self.custom_icon_pixels_by_sha.clear();
        self.custom_icon_shas.clear();
        self.selected_policy_ids.clear();
        self.detail_move = DetailMoveState::default();
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.select_vault(vault_id)) {
            Ok(()) => {
                self.sync_custom_icon_pixels();
                self.pane = RightPaneView::Detail;
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn select_secret(&mut self, vault_id: Id, secret_id: Id) {
        if self.is_editor_dirty() {
            self.pending_editor_nav = Some(PendingEditorNav::SelectSecret {
                vault_id,
                secret_id,
            });
            return;
        }
        self.wipe_transient_and_clipboard(None);
        self.detail_move = DetailMoveState::default();
        let rt = Arc::clone(&self.tokio_rt);
        if self.backend.selected_vault_id() != Some(vault_id) {
            if let Err(e) = rt.block_on(self.backend.select_vault(vault_id)) {
                self.set_error(e);
                return;
            }
            self.sync_custom_icon_pixels();
        }
        match rt.block_on(self.backend.select_secret(vault_id, secret_id)) {
            Ok(_) => self.pane = RightPaneView::Detail,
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
        let (vault_id, secret_id) = (detail.secret.vault_id, detail.secret.id);
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.reveal_secret(vault_id, secret_id, None)) {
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

    pub(crate) fn open_pwgen_modal(&mut self, target: PwGenTarget) {
        self.open_dropdown = OpenDropdown::None;
        if self.backend.generated_secret().is_none() {
            self.generate_secret_preview();
        }
        self.active_modal = ActiveModal::PasswordGenerator { target };
    }

    pub(crate) fn open_keygen_modal(&mut self, from_editor: bool) {
        let fips = self.backend.has_active_fips_session();
        self.open_dropdown = OpenDropdown::None;
        self.keygen_modal = KeyGenModalState::default();
        if from_editor {
            self.keygen_modal.usage = self.editor.key_usage;
            self.keygen_modal.key_kind = self.editor.key_kind;
            if !self.editor.title_edit.text.trim().is_empty() {
                self.keygen_modal
                    .title_edit
                    .replace_text(self.editor.title_edit.text.trim());
            }
            if !self.editor.key_comment_edit.text.trim().is_empty() {
                self.keygen_modal
                    .comment_edit
                    .replace_text(self.editor.key_comment_edit.text.trim());
            }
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
        ) {
            if !self.editor.title_edit.text.trim().is_empty() {
                self.import_modal
                    .title_edit
                    .replace_text(self.editor.title_edit.text.trim());
            }
            if kind == ImportModalKind::Key {
                self.import_modal.key_usage_hint = self.editor.key_usage;
                self.import_modal.linked_passphrase_secret_id =
                    self.editor.key_passphrase_secret_id;
            } else {
                self.import_modal.linked_passphrase_secret_id =
                    self.editor.cert_passphrase_secret_id;
            }
        }
        self.active_modal = ActiveModal::CertKeyImport { kind };
    }

    /// Poll any in-flight background Tokio operation and apply its result when ready.
    pub(crate) fn poll_bg_task(&mut self) -> bool {
        let Some(ref mut rx) = self.bg_task_rx else {
            return false;
        };
        match rx.try_recv() {
            Ok(outcome) => {
                self.bg_task_rx = None;
                self.bg_busy_label = None;
                self.handle_bg_outcome(outcome);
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
            BgTaskOutcome::KeyGen {
                vault_id,
                folder_id,
                title,
                key_kind,
                passphrase,
                tags,
                kv_tags,
                expires_at,
                custom_fields,
                existing_passphrase_id,
                from_editor,
                result,
            } => match result {
                Ok(key_body) => {
                    self.finish_generated_key_store(
                        vault_id,
                        folder_id,
                        &title,
                        key_kind,
                        key_body,
                        passphrase.as_ref(),
                        tags,
                        kv_tags,
                        expires_at,
                        custom_fields,
                        existing_passphrase_id,
                        from_editor,
                    );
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
                Err(e) => self.set_error(e),
            },
            BgTaskOutcome::ImportBytes {
                vault_id,
                folder_id,
                title,
                usage_hint,
                pp_source,
                tags,
                kv_tags,
                expires_at,
                custom_fields,
                from_editor,
                result,
            } => match result {
                Ok(raw) => {
                    self.finish_import_bundle_store(
                        vault_id,
                        folder_id,
                        &title,
                        &raw,
                        usage_hint,
                        pp_source,
                        tags,
                        kv_tags,
                        expires_at,
                        custom_fields,
                        from_editor,
                    );
                }
                Err(e) => {
                    self.import_modal.error = Some(e.to_string());
                    self.set_error(e);
                }
            },
        }
    }

    pub(crate) fn open_export_modal(&mut self, secret_id: Id, is_cert: bool) {
        self.open_dropdown = OpenDropdown::None;
        self.export_modal = ExportModalState {
            format: if is_cert {
                KeyOrCertExportFormat::CertPem
            } else {
                KeyOrCertExportFormat::Pkcs8EncryptedPem
            },
            dest_path_edit: TextEdit::new(""),
            passphrase_override_edit: TextEdit::new("").secure(),
            error: None,
        };
        self.active_modal = ActiveModal::ExportKeyOrCert { secret_id, is_cert };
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

pub(crate) fn clone_ssh_private(src: &SshPrivateKey) -> SshPrivateKey {
    match src {
        SshPrivateKey::Ed25519 { seed } => SshPrivateKey::Ed25519 {
            seed: vaelguard_core::KeyBytes::new(*seed.expose()),
        },
        SshPrivateKey::EcdsaNistP256 { scalar } => SshPrivateKey::EcdsaNistP256 {
            scalar: vaelguard_core::KeyBytes::new(*scalar.expose()),
        },
        SshPrivateKey::Rsa { e_be, p_be, q_be } => SshPrivateKey::Rsa {
            e_be: SecretBytes::from_slice(e_be.expose()),
            p_be: SecretBytes::from_slice(p_be.expose()),
            q_be: SecretBytes::from_slice(q_be.expose()),
        },
    }
}

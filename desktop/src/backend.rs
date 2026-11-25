//! Unified async-backed desktop controller (`DesktopBackend`) bridging Rune UI state
//! to [`vaelsguard_client::LocalVaultClient`], [`vaelsguard_client::RemoteClient`],
//! and [`vaelsguard_client::sync_vault`].
//!
//! All decrypted secret payloads, passphrases, and API keys are stored strictly in
//! zeroizing, `Debug`-redacted types ([`SecretBytes`], [`SecretText`], [`KeyBytes`]) and
//! never in bare `String`s.

use std::fmt::{self, Write as _};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use vaelsguard_client::{
    ClientError, LocalVaultClient, RemoteClient, SyncReport, generate_litestream_config, sync_vault,
};
use vaelsguard_core::api::{
    ApiKeyMetaDto, AuditEntryDto, CreateApiKeyRequestDto, CreateItemRequestDto,
    CreateVaultRequestDto, FolderDto, ItemDetailDto, ItemPayloadDto, ItemSummaryDto,
    ItemVersionMetaDto, KeyFormatDto, MeResponseDto, MemberDto, RevealItemResponseDto, RoleDto,
    SshPrivateKeyDto, SystemStatusDto, UpdateItemRequestDto, VaultDto,
};
use vaelsguard_core::{
    ActorKind, AuditOutcome, CertEncoding, EncryptionMode, Id, KeyBytes, KeyUsage, KeyVisibility,
    SecretBytes, SecretText, VaultItemKind, VaultKind, VaultLocalUnlockSlot, format_rfc3339_micros,
    parse_rfc3339_micros,
};
use vaelsguard_seal::{LocalFactorInput, LocalPasswordParams};

/// Active backend target mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BackendMode {
    /// Local single-user 1-file SQLite vault mode.
    #[default]
    Local,
    /// Remote `vaelsguard-server` HTTP API mode.
    Remote,
}

impl BackendMode {
    /// Human-readable label for UI tabs and badges.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Local => "Local",
            Self::Remote => "Remote",
        }
    }
}

/// Named KV secret field with zeroizing [`SecretBytes`] value and redacted `Debug`.
pub struct RevealedSecretField {
    /// Non-secret field key name.
    pub name: String,
    /// Zeroizing secret value bytes.
    pub value: SecretBytes,
}

impl fmt::Debug for RevealedSecretField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealedSecretField")
            .field("name", &self.name)
            .field("value", &"[redacted]")
            .finish()
    }
}

/// Decrypted payload kept in zeroizing buffers while the user has Reveal active.
pub enum RevealedPayload {
    /// Opaque secret bytes.
    SecretOpaque {
        /// Secret bytes.
        value: SecretBytes,
    },
    /// Key-value secret fields.
    SecretKv {
        /// Named secret fields.
        fields: Vec<RevealedSecretField>,
    },
    /// Login credential fields.
    Login {
        /// Username.
        username: SecretText,
        /// Password.
        password: SecretText,
        /// Associated URLs.
        urls: Vec<SecretText>,
        /// Optional TOTP secret bytes.
        totp_secret: Option<SecretBytes>,
        /// Secret notes.
        notes: SecretText,
    },
    /// Certificate payload (public leaf/chain encoding info).
    Certificate {
        /// Wire/text encoding.
        encoding: CertEncoding,
        /// Leaf certificate bytes.
        leaf: Vec<u8>,
        /// Number of intermediate/root chain certificates.
        chain_len: usize,
    },
    /// Cryptographic / SSH key payload.
    Key {
        /// Key usage classification.
        key_usage: KeyUsage,
        /// Public or private visibility.
        visibility: KeyVisibility,
        /// Algorithm label.
        algorithm: String,
        /// Optional public key blob.
        public_blob: Option<Vec<u8>>,
        /// Non-secret comment.
        comment: Option<String>,
        /// Private key material (zeroizing), if private.
        private_material: Option<SecretBytes>,
    },
    /// Secure UTF-8 note.
    Note {
        /// Secret note body.
        body: SecretText,
        /// Note tags.
        tags: Vec<SecretText>,
    },
}

impl fmt::Debug for RevealedPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SecretOpaque { .. } => f.write_str("RevealedPayload::SecretOpaque([redacted])"),
            Self::SecretKv { fields } => f
                .debug_struct("RevealedPayload::SecretKv")
                .field("field_count", &fields.len())
                .finish(),
            Self::Login { .. } => f.write_str("RevealedPayload::Login([redacted])"),
            Self::Certificate {
                encoding,
                leaf,
                chain_len,
            } => f
                .debug_struct("RevealedPayload::Certificate")
                .field("encoding", encoding)
                .field("leaf_len", &leaf.len())
                .field("chain_len", chain_len)
                .finish(),
            Self::Key {
                key_usage,
                visibility,
                algorithm,
                ..
            } => f
                .debug_struct("RevealedPayload::Key")
                .field("key_usage", key_usage)
                .field("visibility", visibility)
                .field("algorithm", algorithm)
                .field("private_material", &"[redacted]")
                .finish(),
            Self::Note { .. } => f.write_str("RevealedPayload::Note([redacted])"),
        }
    }
}

/// Active revealed entry state, wiped on Hide, entry switch, mode switch, or `lock()`.
pub struct RevealedSecret {
    /// Item UUID.
    pub item_id: Id,
    /// Item kind.
    pub item_kind: VaultItemKind,
    /// Version number decrypted.
    pub version_num: u64,
    /// Zeroizing decrypted payload.
    pub payload: RevealedPayload,
    /// Precomputed zeroizing display buffer for UI rendering (`&str` with zero frame allocations).
    display_text: SecretText,
}

impl fmt::Debug for RevealedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealedSecret")
            .field("item_id", &self.item_id)
            .field("item_kind", &self.item_kind)
            .field("version_num", &self.version_num)
            .field("payload", &self.payload)
            .field("display_text", &"[redacted]")
            .finish()
    }
}

impl RevealedSecret {
    /// Convert a decoded [`ItemPayloadDto`] into a zeroizing [`RevealedSecret`].
    #[must_use]
    pub fn from_dto(item_id: Id, version_num: u64, dto: ItemPayloadDto) -> Self {
        let item_kind = dto.item_kind();
        let payload = match dto {
            ItemPayloadDto::Secret(s) => match s {
                vaelsguard_core::api::SecretPayloadDto::Opaque { value } => {
                    RevealedPayload::SecretOpaque {
                        value: value.into_inner(),
                    }
                }
                vaelsguard_core::api::SecretPayloadDto::KvFields { fields } => {
                    RevealedPayload::SecretKv {
                        fields: fields
                            .into_iter()
                            .map(|f| RevealedSecretField {
                                name: f.name,
                                value: f.value.into_inner(),
                            })
                            .collect(),
                    }
                }
            },
            ItemPayloadDto::Login(l) => RevealedPayload::Login {
                username: l.username.into_inner(),
                password: l.password.into_inner(),
                urls: l
                    .urls
                    .into_iter()
                    .map(vaelsguard_core::api::WireSecretText::into_inner)
                    .collect(),
                totp_secret: l.totp.map(|t| t.secret.into_inner()),
                notes: l.notes.into_inner(),
            },
            ItemPayloadDto::Certificate(c) => RevealedPayload::Certificate {
                encoding: c.encoding,
                leaf: c.leaf.0,
                chain_len: c.chain.len(),
            },
            ItemPayloadDto::Key(k) => match k.body {
                KeyFormatDto::GenericRaw { bytes } => RevealedPayload::Key {
                    key_usage: k.key_usage,
                    visibility: k.visibility,
                    algorithm: k.algorithm,
                    public_blob: None,
                    comment: None,
                    private_material: Some(bytes.into_inner()),
                },
                KeyFormatDto::SshParsed {
                    pub_blob,
                    comment,
                    private,
                    ..
                } => {
                    let private_material = private.map(|p| match p {
                        SshPrivateKeyDto::Ed25519 { seed } => {
                            SecretBytes::from_slice(seed.into_inner().expose())
                        }
                        SshPrivateKeyDto::EcdsaNistP256 { scalar } => {
                            SecretBytes::from_slice(scalar.into_inner().expose())
                        }
                        SshPrivateKeyDto::Rsa { p_be, .. } => p_be.into_inner(),
                    });
                    RevealedPayload::Key {
                        key_usage: k.key_usage,
                        visibility: k.visibility,
                        algorithm: k.algorithm,
                        public_blob: Some(pub_blob.0),
                        comment: (!comment.is_empty()).then_some(comment),
                        private_material,
                    }
                }
            },
            ItemPayloadDto::Note(n) => RevealedPayload::Note {
                body: n.body.into_inner(),
                tags: n
                    .tags
                    .into_iter()
                    .map(vaelsguard_core::api::WireSecretText::into_inner)
                    .collect(),
            },
        };
        let display_text = format_revealed_display_text(&payload);
        Self {
            item_id,
            item_kind,
            version_num,
            payload,
            display_text,
        }
    }

    /// Borrow the precomputed zeroizing display text without allocating temporary `String`s.
    #[must_use]
    pub fn as_display_text(&self) -> &str {
        self.display_text.as_str()
    }

    /// Extract the primary secret material for timed clipboard [`rune::SecretCopy`].
    ///
    /// Returns `None` if the revealed payload contains only non-secret public certificate bytes
    /// with no private secret material.
    #[must_use]
    pub fn primary_secret_text(&self) -> Option<SecretText> {
        match &self.payload {
            RevealedPayload::SecretOpaque { value } => SecretText::from_utf8(value.expose()).ok(),
            RevealedPayload::SecretKv { fields } => fields
                .iter()
                .find(|f| f.name.eq_ignore_ascii_case("password"))
                .or_else(|| fields.first())
                .and_then(|f| SecretText::from_utf8(f.value.expose()).ok()),
            RevealedPayload::Login { password, .. } => Some(password.clone()),
            RevealedPayload::Key {
                private_material, ..
            } => private_material
                .as_ref()
                .map(|m| hex_encode_lower_secret(m.expose())),
            RevealedPayload::Note { body, .. } => Some(body.clone()),
            RevealedPayload::Certificate { .. } => None,
        }
    }

    /// Render a non-sensitive masked summary (never contains plaintext secrets).
    #[must_use]
    pub fn masked_summary(&self) -> String {
        match &self.payload {
            RevealedPayload::SecretOpaque { value } => {
                format!("•••••••••••• ({} bytes)", value.len())
            }
            RevealedPayload::SecretKv { fields } => {
                let names: Vec<&str> = fields.iter().map(|f| f.name.as_str()).collect();
                format!("KV fields [{}]: ••••••••••••", names.join(", "))
            }
            RevealedPayload::Login { urls, .. } => {
                format!("Login credentials (••••••••, {} URL(s))", urls.len())
            }
            RevealedPayload::Certificate {
                encoding,
                leaf,
                chain_len,
            } => format!(
                "{} certificate ({} bytes, {} chain cert(s))",
                encoding.as_str(),
                leaf.len(),
                chain_len
            ),
            RevealedPayload::Key {
                key_usage,
                visibility,
                algorithm,
                private_material,
                ..
            } => {
                let priv_info = if private_material.is_some() {
                    "private material loaded"
                } else {
                    "public only"
                };
                format!(
                    "{} {} {} ({priv_info})",
                    key_usage.as_str(),
                    visibility.as_str(),
                    algorithm
                )
            }
            RevealedPayload::Note { body, .. } => {
                format!("Secure note ({} bytes): ••••••••••••", body.len())
            }
        }
    }
}

/// Newly minted remote API key returned once by `POST /api/v1/api-keys`.
pub struct CreatedApiKey {
    /// Non-secret metadata.
    pub meta: ApiKeyMetaDto,
    /// One-time raw API key wrapped in zeroizing [`SecretText`].
    pub secret_key: SecretText,
}

impl fmt::Debug for CreatedApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedApiKey")
            .field("meta", &self.meta)
            .field("secret_key", &"[redacted]")
            .finish()
    }
}

/// Normalized vault summary across Local and Remote modes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSummary {
    /// Vault UUID.
    pub id: Id,
    /// Unique vault slug.
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// Vault classification.
    pub vault_kind: VaultKind,
    /// Encryption mode.
    pub encryption_mode: EncryptionMode,
    /// Current sync sequence.
    pub sync_seq: u64,
}

impl From<vaelsguard_core::Vault> for VaultSummary {
    fn from(v: vaelsguard_core::Vault) -> Self {
        Self {
            id: v.id,
            slug: v.slug.as_str().to_owned(),
            name: v.name,
            description: v.description,
            vault_kind: v.vault_kind,
            encryption_mode: v.encryption_mode,
            sync_seq: v.sync_seq,
        }
    }
}

impl From<VaultDto> for VaultSummary {
    fn from(v: VaultDto) -> Self {
        Self {
            id: v.id,
            slug: v.slug,
            name: v.name,
            description: v.description,
            vault_kind: v.vault_kind,
            encryption_mode: v.encryption_mode,
            sync_seq: v.sync_seq,
        }
    }
}

/// Unified audit entry summary across Local and Remote stores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditSummary {
    /// Chain sequence number.
    pub chain_seq: u64,
    /// Action name (e.g. `item.reveal`, `vault.create`).
    pub action: String,
    /// Actor kind.
    pub actor_kind: ActorKind,
    /// Outcome.
    pub outcome: AuditOutcome,
    /// Optional detail code.
    pub detail_code: Option<String>,
    /// RFC3339 timestamp.
    pub created_at: String,
}

impl AuditSummary {
    fn from_local(a: vaelsguard_core::VaultAudit) -> Result<Self, ClientError> {
        Ok(Self {
            chain_seq: a.chain_seq,
            action: a.action,
            actor_kind: a.actor_kind,
            outcome: a.outcome,
            detail_code: a.detail_code,
            created_at: format_rfc3339_micros(a.created_at)?,
        })
    }

    fn from_remote(a: AuditEntryDto) -> Self {
        Self {
            chain_seq: a.chain_seq,
            action: a.action,
            actor_kind: a.actor_kind,
            outcome: a.outcome,
            detail_code: a.detail_code,
            created_at: a.created_at,
        }
    }
}

/// Expiry indicator classification for vault items.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiryState {
    /// No expiry configured.
    None,
    /// Valid and not expiring within 30 days.
    Active,
    /// Expiring within 30 days.
    ExpiringSoon,
    /// Already expired.
    Expired,
}

/// Compute expiry status from an optional RFC3339 `expires_at` timestamp.
#[must_use]
pub fn classify_expiry(expires_at: Option<&str>) -> ExpiryState {
    let Some(raw) = expires_at else {
        return ExpiryState::None;
    };
    let Ok(exp) = parse_rfc3339_micros(raw) else {
        return ExpiryState::None;
    };
    let now = vaelsguard_core::Timestamp::now_utc();
    if exp <= now {
        ExpiryState::Expired
    } else if exp <= now + time::Duration::days(30) {
        ExpiryState::ExpiringSoon
    } else {
        ExpiryState::Active
    }
}

fn format_revealed_display_text(payload: &RevealedPayload) -> SecretText {
    let mut buf = Zeroizing::new(String::new());
    match payload {
        RevealedPayload::SecretOpaque { value } => {
            if let Ok(text) = std::str::from_utf8(value.expose()) {
                buf.push_str(text);
            } else {
                let _ = write!(&mut buf, "<{} binary bytes>", value.len());
            }
        }
        RevealedPayload::SecretKv { fields } => {
            for (idx, field) in fields.iter().enumerate() {
                if idx > 0 {
                    buf.push('\n');
                }
                let _ = write!(&mut buf, "{}: ", field.name);
                if let Ok(val) = std::str::from_utf8(field.value.expose()) {
                    buf.push_str(val);
                } else {
                    let _ = write!(&mut buf, "<{} bytes>", field.value.len());
                }
            }
        }
        RevealedPayload::Login {
            username,
            password,
            urls,
            notes,
            ..
        } => {
            let _ = writeln!(&mut buf, "Username: {}", username.as_str());
            let _ = write!(&mut buf, "Password: {}", password.as_str());
            if !urls.is_empty() {
                buf.push_str("\nURLs: ");
                for (idx, u) in urls.iter().enumerate() {
                    if idx > 0 {
                        buf.push_str(", ");
                    }
                    buf.push_str(u.as_str());
                }
            }
            if !notes.is_empty() {
                let _ = write!(&mut buf, "\nNotes: {}", notes.as_str());
            }
        }
        RevealedPayload::Certificate {
            encoding,
            leaf,
            chain_len,
        } => {
            let _ = write!(
                &mut buf,
                "Encoding: {}\nLeaf Size: {} bytes\nChain Entries: {chain_len}",
                encoding.as_str(),
                leaf.len(),
            );
        }
        RevealedPayload::Key {
            key_usage,
            visibility,
            algorithm,
            comment,
            private_material,
            ..
        } => {
            let priv_desc = if let Some(pm) = private_material {
                format!("{} bytes decrypted", pm.len())
            } else {
                "None (public only)".to_owned()
            };
            let _ = write!(
                &mut buf,
                "Usage: {}\nVisibility: {}\nAlgorithm: {algorithm}\nComment: {}\nPrivate Material: {priv_desc}",
                key_usage.as_str(),
                visibility.as_str(),
                comment.as_deref().unwrap_or("—"),
            );
        }
        RevealedPayload::Note { body, .. } => {
            buf.push_str(body.as_str());
        }
    }
    SecretText::from_utf8(buf.as_bytes()).unwrap_or_default()
}

fn hex_encode_lower_secret(bytes: &[u8]) -> SecretText {
    let mut out = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    SecretText::from_utf8(out.as_bytes()).unwrap_or_default()
}

/// Unified desktop controller bridging Local SQLite vaults, Remote HTTP server, and Sync.
pub struct DesktopBackend {
    mode: BackendMode,
    local: Option<LocalVaultClient>,
    local_db_path: Option<PathBuf>,
    remote: Option<RemoteClient>,
    remote_me: Option<MeResponseDto>,
    remote_status: Option<SystemStatusDto>,
    vaults: Vec<VaultSummary>,
    remote_vaults: Vec<VaultSummary>,
    selected_vault_id: Option<Id>,
    folders: Vec<FolderDto>,
    kind_filter: Option<VaultItemKind>,
    search_query: String,
    items: Vec<ItemSummaryDto>,
    selected_detail: Option<ItemDetailDto>,
    selected_versions: Vec<ItemVersionMetaDto>,
    revealed: Option<RevealedSecret>,
    unlock_slots: Vec<VaultLocalUnlockSlot>,
    api_keys: Vec<ApiKeyMetaDto>,
    last_created_api_key: Option<CreatedApiKey>,
    roles: Vec<RoleDto>,
    members: Vec<MemberDto>,
    audit: Vec<AuditSummary>,
    remote_audit: Vec<AuditSummary>,
    last_sync_report: Option<SyncReport>,
    last_litestream_yaml: Option<String>,
}

impl fmt::Debug for DesktopBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DesktopBackend")
            .field("mode", &self.mode)
            .field("local_unlocked", &self.is_local_unlocked())
            .field("remote_connected", &self.is_remote_connected())
            .field("vault_count", &self.vaults.len())
            .field("item_count", &self.items.len())
            .field("has_revealed", &self.revealed.is_some())
            .finish_non_exhaustive()
    }
}

impl Drop for DesktopBackend {
    fn drop(&mut self) {
        self.lock();
    }
}

impl Default for DesktopBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl DesktopBackend {
    /// Construct a fresh, locked [`DesktopBackend`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            mode: BackendMode::Local,
            local: None,
            local_db_path: None,
            remote: None,
            remote_me: None,
            remote_status: None,
            vaults: Vec::new(),
            remote_vaults: Vec::new(),
            selected_vault_id: None,
            folders: Vec::new(),
            kind_filter: None,
            search_query: String::new(),
            items: Vec::new(),
            selected_detail: None,
            selected_versions: Vec::new(),
            revealed: None,
            unlock_slots: Vec::new(),
            api_keys: Vec::new(),
            last_created_api_key: None,
            roles: Vec::new(),
            members: Vec::new(),
            audit: Vec::new(),
            remote_audit: Vec::new(),
            last_sync_report: None,
            last_litestream_yaml: None,
        }
    }

    /// Active mode (`Local` or `Remote`).
    #[must_use]
    pub const fn mode(&self) -> BackendMode {
        self.mode
    }

    /// Switch active backend mode (`Local` or `Remote`), wiping any revealed secret state.
    pub fn set_mode(&mut self, mode: BackendMode) {
        if self.mode != mode {
            self.hide_revealed();
            self.last_created_api_key = None;
            self.selected_detail = None;
            self.selected_versions.clear();
            self.vaults.clear();
            self.items.clear();
            self.folders.clear();
            self.audit.clear();
            self.selected_vault_id = None;
            self.mode = mode;
        }
    }

    /// Path of the currently open local SQLite vault file, if any.
    #[must_use]
    pub fn local_db_path(&self) -> Option<&Path> {
        self.local_db_path.as_deref()
    }

    /// Returns `true` if a local SQLite vault is open and unlocked.
    #[must_use]
    pub fn is_local_unlocked(&self) -> bool {
        self.local.as_ref().is_some_and(|c| !c.is_locked())
    }

    /// Returns `true` if a remote server client is configured.
    #[must_use]
    pub const fn is_remote_connected(&self) -> bool {
        self.remote.is_some()
    }

    /// Returns `true` if the active mode is ready for vault browsing.
    #[must_use]
    pub fn is_active_ready(&self) -> bool {
        match self.mode {
            BackendMode::Local => self.is_local_unlocked(),
            BackendMode::Remote => self.is_remote_connected(),
        }
    }

    /// Cached vault summaries for the active mode.
    #[must_use]
    pub fn vaults(&self) -> &[VaultSummary] {
        &self.vaults
    }

    /// Cached remote vault summaries (used by the Cloud Sync picker even in Local mode).
    #[must_use]
    pub fn remote_vaults(&self) -> &[VaultSummary] {
        &self.remote_vaults
    }

    /// Currently selected vault UUID.
    #[must_use]
    pub const fn selected_vault_id(&self) -> Option<Id> {
        self.selected_vault_id
    }

    /// Currently selected vault summary.
    #[must_use]
    pub fn selected_vault(&self) -> Option<&VaultSummary> {
        let id = self.selected_vault_id?;
        self.vaults.iter().find(|v| v.id == id)
    }

    /// Active item kind filter (`None` means all 5 kinds).
    #[must_use]
    pub const fn kind_filter(&self) -> Option<VaultItemKind> {
        self.kind_filter
    }

    /// Current entry search query.
    #[must_use]
    pub fn search_query(&self) -> &str {
        &self.search_query
    }

    /// Filtered entry summaries in the active vault.
    #[must_use]
    pub fn items(&self) -> &[ItemSummaryDto] {
        &self.items
    }

    /// Cached folders in the active vault.
    #[must_use]
    pub fn folders(&self) -> &[FolderDto] {
        &self.folders
    }

    /// Detailed metadata for the selected item (never carries secret payload).
    #[must_use]
    pub const fn selected_detail(&self) -> Option<&ItemDetailDto> {
        self.selected_detail.as_ref()
    }

    /// Version history for the selected item.
    #[must_use]
    pub fn selected_versions(&self) -> &[ItemVersionMetaDto] {
        &self.selected_versions
    }

    /// Currently revealed secret payload, if Reveal is active.
    #[must_use]
    pub const fn revealed(&self) -> Option<&RevealedSecret> {
        self.revealed.as_ref()
    }

    /// Local unlock slots for the open SQLite file.
    #[must_use]
    pub fn unlock_slots(&self) -> &[VaultLocalUnlockSlot] {
        &self.unlock_slots
    }

    /// Remote system lock/unlock status.
    #[must_use]
    pub const fn remote_status(&self) -> Option<&SystemStatusDto> {
        self.remote_status.as_ref()
    }

    /// Authenticated remote principal summary.
    #[must_use]
    pub const fn remote_me(&self) -> Option<&MeResponseDto> {
        self.remote_me.as_ref()
    }

    /// Remote API key metadata list.
    #[must_use]
    pub fn api_keys(&self) -> &[ApiKeyMetaDto] {
        &self.api_keys
    }

    /// Most recently created API key secret (shown once until cleared/locked).
    #[must_use]
    pub const fn last_created_api_key(&self) -> Option<&CreatedApiKey> {
        self.last_created_api_key.as_ref()
    }

    /// Remote tenant roles.
    #[must_use]
    pub fn roles(&self) -> &[RoleDto] {
        &self.roles
    }

    /// Remote tenant members.
    #[must_use]
    pub fn members(&self) -> &[MemberDto] {
        &self.members
    }

    /// Audit log entries for the active mode.
    #[must_use]
    pub fn audit(&self) -> &[AuditSummary] {
        &self.audit
    }

    /// Cached remote server audit log entries.
    #[must_use]
    pub fn remote_audit(&self) -> &[AuditSummary] {
        &self.remote_audit
    }

    /// Most recent bidirectional sync report.
    #[must_use]
    pub const fn last_sync_report(&self) -> Option<&SyncReport> {
        self.last_sync_report.as_ref()
    }

    /// Most recently generated Litestream YAML config.
    #[must_use]
    pub fn last_litestream_yaml(&self) -> Option<&str> {
        self.last_litestream_yaml.as_deref()
    }

    /// Immediately wipe any decrypted/revealed secret from memory.
    pub fn hide_revealed(&mut self) {
        self.revealed = None;
    }

    /// Immediately lock local & remote sessions (`local_mk` zeroized) and wipe all decrypted UI/cache state.
    pub fn lock(&mut self) {
        if let Some(ref mut local) = self.local {
            local.lock();
        }
        self.disconnect_remote();
        self.hide_revealed();
        self.last_created_api_key = None;
        self.unlock_slots.clear();
        self.search_query.clear();
        self.vaults.clear();
        self.items.clear();
        self.folders.clear();
        self.selected_vault_id = None;
        self.selected_detail = None;
        self.selected_versions.clear();
        self.audit.clear();
        self.last_sync_report = None;
        self.last_litestream_yaml = None;
    }

    /// Disconnect from the remote server and clear remote cached state & revealed secrets.
    pub fn disconnect_remote(&mut self) {
        self.hide_revealed();
        self.last_created_api_key = None;
        self.remote = None;
        self.remote_me = None;
        self.remote_status = None;
        self.remote_vaults.clear();
        self.api_keys.clear();
        self.roles.clear();
        self.members.clear();
        self.remote_audit.clear();
        if self.mode == BackendMode::Remote {
            self.vaults.clear();
            self.items.clear();
            self.folders.clear();
            self.selected_vault_id = None;
            self.selected_detail = None;
            self.selected_versions.clear();
            self.audit.clear();
        }
    }

    /// Update the item kind filter (`None` = All).
    pub fn set_kind_filter(&mut self, kind: Option<VaultItemKind>) {
        self.kind_filter = kind;
    }

    /// Update the item search query string.
    pub fn set_search_query(&mut self, query: impl Into<String>) {
        self.search_query = query.into();
    }

    // -----------------------------------------------------------------------
    // Local Single-User 1-File Mode
    // -----------------------------------------------------------------------

    /// Initialize a brand-new `local_single_user` SQLite vault file with 1..=8 AND-combined factors.
    ///
    /// # Errors
    /// Returns [`ClientError`] if factors are empty, sealing fails, or DB already exists with slots.
    #[allow(clippy::too_many_arguments)]
    pub async fn init_local(
        &mut self,
        path: impl AsRef<Path>,
        slot_label: &str,
        passphrase: Option<&SecretBytes>,
        keyfile_path: Option<&Path>,
        keyfile_bytes: Option<&SecretBytes>,
        recovery_key: Option<&KeyBytes>,
        password_params: LocalPasswordParams,
        litestream_managed: bool,
    ) -> Result<(), ClientError> {
        let mut factors = Vec::new();
        if let Some(pw) = passphrase
            && !pw.is_empty()
        {
            factors.push(LocalFactorInput::Password(pw));
        }
        if let Some(kp) = keyfile_path {
            factors.push(LocalFactorInput::KeyFilePath(kp));
        }
        if let Some(kb) = keyfile_bytes
            && !kb.is_empty()
        {
            factors.push(LocalFactorInput::KeyFileBytes(kb));
        }
        if let Some(rk) = recovery_key {
            factors.push(LocalFactorInput::Recovery(rk));
        }
        if factors.is_empty() {
            return Err(ClientError::InvalidInput(
                "at least one unlock factor required",
            ));
        }

        let path_ref = path.as_ref();
        let client = LocalVaultClient::init(
            path_ref,
            slot_label,
            &factors,
            password_params,
            litestream_managed,
        )
        .await?;

        self.local_db_path = Some(path_ref.to_path_buf());
        self.local = Some(client);
        self.mode = BackendMode::Local;
        self.hide_revealed();
        self.refresh_active().await?;
        Ok(())
    }

    /// Open and unlock an existing `local_single_user` SQLite vault file.
    ///
    /// # Errors
    /// Returns [`ClientError::AuthFailed`] if factors do not match any active unlock slot.
    #[allow(clippy::too_many_arguments)]
    pub async fn unlock_local(
        &mut self,
        path: impl AsRef<Path>,
        slot_id: Option<Id>,
        passphrase: Option<&SecretBytes>,
        keyfile_path: Option<&Path>,
        keyfile_bytes: Option<&SecretBytes>,
        recovery_key: Option<&KeyBytes>,
        litestream_managed: bool,
    ) -> Result<(), ClientError> {
        let mut factors = Vec::new();
        if let Some(pw) = passphrase
            && !pw.is_empty()
        {
            factors.push(LocalFactorInput::Password(pw));
        }
        if let Some(kp) = keyfile_path {
            factors.push(LocalFactorInput::KeyFilePath(kp));
        }
        if let Some(kb) = keyfile_bytes
            && !kb.is_empty()
        {
            factors.push(LocalFactorInput::KeyFileBytes(kb));
        }
        if let Some(rk) = recovery_key {
            factors.push(LocalFactorInput::Recovery(rk));
        }
        if factors.is_empty() {
            return Err(ClientError::InvalidInput(
                "at least one unlock factor required",
            ));
        }

        let path_ref = path.as_ref();
        let client =
            LocalVaultClient::unlock(path_ref, slot_id, &factors, litestream_managed).await?;

        self.local_db_path = Some(path_ref.to_path_buf());
        self.local = Some(client);
        self.mode = BackendMode::Local;
        self.hide_revealed();
        self.refresh_active().await?;
        Ok(())
    }

    /// Add an offline recovery key unlock slot to the currently unlocked local SQLite vault.
    ///
    /// # Errors
    /// Returns [`ClientError::Locked`] if local vault is locked.
    pub async fn add_recovery_slot(
        &mut self,
        slot_label: &str,
        recovery_key: &KeyBytes,
        password_params: LocalPasswordParams,
    ) -> Result<VaultLocalUnlockSlot, ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let slot = local
            .add_unlock_slot(
                slot_label,
                &[LocalFactorInput::Recovery(recovery_key)],
                password_params,
            )
            .await?;
        self.unlock_slots = local.list_unlock_slots().await?;
        Ok(slot)
    }

    /// Revoke a local unlock slot (respecting the no-lockout guard).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lockout refusal or DB error.
    pub async fn revoke_unlock_slot(
        &mut self,
        slot_id: Id,
        expected_row_version: u64,
    ) -> Result<(), ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        local
            .revoke_unlock_slot(slot_id, expected_row_version)
            .await?;
        self.unlock_slots = local.list_unlock_slots().await?;
        Ok(())
    }

    /// Create a crash-safe single-file SQLite backup via `VACUUM INTO` and integrity check.
    ///
    /// # Errors
    /// Returns [`ClientError`] if local vault is locked or backup fails.
    pub async fn backup_to(&self, dest_path: impl AsRef<Path>) -> Result<(), ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        local.backup_to(dest_path).await
    }

    /// Generate a Litestream continuous replication YAML configuration for the active local DB.
    ///
    /// # Errors
    /// Returns [`ClientError`] if no local DB path is open or `replica_url` is invalid.
    pub fn generate_litestream_config(&mut self, replica_url: &str) -> Result<String, ClientError> {
        let db_path = self
            .local_db_path
            .as_deref()
            .ok_or(ClientError::InvalidInput("no local vault database open"))?;
        let yaml = generate_litestream_config(db_path, replica_url)?;
        self.last_litestream_yaml = Some(yaml.clone());
        Ok(yaml)
    }

    // -----------------------------------------------------------------------
    // Remote Server Mode
    // -----------------------------------------------------------------------

    /// Connect to a remote `vaelsguard-server` using email and password (`session + CSRF`).
    ///
    /// # Errors
    /// Returns [`ClientError`] if URL is invalid, credentials fail, or server is unreachable.
    pub async fn connect_remote_password(
        &mut self,
        base_url: &str,
        email: &str,
        password: &SecretText,
    ) -> Result<(), ClientError> {
        let client = RemoteClient::new(base_url)?;
        client.sign_in(email, password).await?;
        self.finish_remote_connect(client).await
    }

    /// Connect to a remote `vaelsguard-server` using a Bearer API key.
    ///
    /// # Errors
    /// Returns [`ClientError`] if URL/API key is invalid or server rejects authentication.
    pub async fn connect_remote_api_key(
        &mut self,
        base_url: &str,
        api_key: SecretText,
    ) -> Result<(), ClientError> {
        let client = RemoteClient::with_api_key(base_url, api_key)?;
        self.finish_remote_connect(client).await
    }

    async fn finish_remote_connect(&mut self, client: RemoteClient) -> Result<(), ClientError> {
        let status = client.system_status().await?;
        let me = client.me().await?;
        self.remote_status = Some(status);
        self.remote_me = Some(me);
        self.remote = Some(client);
        self.refresh_remote_metadata().await?;
        if self.mode == BackendMode::Remote {
            self.refresh_active().await?;
        }
        Ok(())
    }

    /// Refresh remote lock/unlock status, vaults, API keys, roles, members, and audit entries.
    ///
    /// # Errors
    /// Returns [`ClientError`] if disconnected or HTTP calls fail.
    pub async fn refresh_remote_metadata(&mut self) -> Result<(), ClientError> {
        let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
        let status = remote.system_status().await?;
        self.remote_status = Some(status.clone());
        if let Ok(me) = remote.me().await {
            self.remote_me = Some(me);
        }

        if !status.locked {
            self.remote_vaults = remote
                .list_vaults()
                .await?
                .into_iter()
                .map(VaultSummary::from)
                .collect();
        } else {
            self.remote_vaults.clear();
        }

        self.api_keys = remote
            .list_api_keys()
            .await
            .map(|r| r.api_keys)
            .unwrap_or_default();
        self.roles = remote
            .list_roles()
            .await
            .map(|r| r.roles)
            .unwrap_or_default();
        self.members = remote
            .list_members()
            .await
            .map(|r| r.members)
            .unwrap_or_default();
        let audit_entries: Vec<AuditSummary> = remote
            .list_audit(None, 0, 50)
            .await
            .map(|r| r.audit.into_iter().map(AuditSummary::from_remote).collect())
            .unwrap_or_default();
        self.remote_audit = audit_entries;
        if self.mode == BackendMode::Remote {
            self.audit = remote
                .list_audit(self.selected_vault_id, 0, 50)
                .await
                .map(|r| r.audit.into_iter().map(AuditSummary::from_remote).collect())
                .unwrap_or_default();
        }
        Ok(())
    }

    /// Unlock the remote server with an Argon2id-derived passphrase.
    ///
    /// # Errors
    /// Returns [`ClientError`] on unauthorized/wrong passphrase or HTTP failure.
    pub async fn unlock_remote_passphrase(
        &mut self,
        passphrase: SecretText,
        kek_id: Option<String>,
    ) -> Result<SystemStatusDto, ClientError> {
        let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
        let status = remote.unlock_with_passphrase(passphrase, kek_id).await?;
        self.remote_status = Some(status.clone());
        self.refresh_remote_metadata().await?;
        if self.mode == BackendMode::Remote {
            self.refresh_active().await?;
        }
        Ok(status)
    }

    /// Unlock the remote server with a 64-character hex KEK.
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid KEK, forbidden, or HTTP failure.
    pub async fn unlock_remote_hex(
        &mut self,
        kek_hex: SecretText,
        kek_id: Option<String>,
    ) -> Result<SystemStatusDto, ClientError> {
        let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
        let status = remote.unlock_with_kek_hex(kek_hex, kek_id).await?;
        self.remote_status = Some(status.clone());
        self.refresh_remote_metadata().await?;
        if self.mode == BackendMode::Remote {
            self.refresh_active().await?;
        }
        Ok(status)
    }

    /// Lock the remote server (`POST /api/v1/system/lock`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn lock_remote(&mut self) -> Result<SystemStatusDto, ClientError> {
        let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
        let status = remote.lock_server().await?;
        self.remote_status = Some(status.clone());
        self.remote_vaults.clear();
        self.clear_created_api_key();
        if self.mode == BackendMode::Remote {
            self.hide_revealed();
            self.vaults.clear();
            self.items.clear();
            self.folders.clear();
            self.selected_vault_id = None;
            self.selected_detail = None;
            self.selected_versions.clear();
        }
        Ok(status)
    }

    /// Create a remote API key (`POST /api/v1/api-keys`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn create_remote_api_key(
        &mut self,
        name: &str,
        scopes: Vec<String>,
        expires_at: Option<String>,
    ) -> Result<&CreatedApiKey, ClientError> {
        let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
        let resp = remote
            .create_api_key(&CreateApiKeyRequestDto {
                name: name.trim().to_owned(),
                user_id: None,
                scopes,
                expires_at,
            })
            .await?;
        self.last_created_api_key = Some(CreatedApiKey {
            meta: resp.api_key,
            secret_key: resp.key.into_inner(),
        });
        self.api_keys = remote.list_api_keys().await?.api_keys;
        Ok(self
            .last_created_api_key
            .as_ref()
            .expect("just stored created key"))
    }

    /// Clear the one-time newly created API key secret from memory.
    pub fn clear_created_api_key(&mut self) {
        self.last_created_api_key = None;
    }

    /// Revoke a remote API key (`DELETE /api/v1/api-keys/{key_id}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn revoke_remote_api_key(&mut self, key_id: Id) -> Result<(), ClientError> {
        let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
        remote.revoke_api_key(key_id).await?;
        self.api_keys = remote.list_api_keys().await?.api_keys;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Cloud Sync
    // -----------------------------------------------------------------------

    /// Link the specified local vault to `remote_vault_id` and run bidirectional [`sync_vault`].
    ///
    /// # Errors
    /// Returns [`ClientError`] if local is locked, remote is disconnected/sealed, or sync fails.
    pub async fn sync_vault_with_remote(
        &mut self,
        local_vault_id: Id,
        remote_vault_id: Id,
    ) -> Result<SyncReport, ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
        let report = sync_vault(local, local_vault_id, remote, remote_vault_id).await?;
        self.last_sync_report = Some(report.clone());
        self.refresh_active().await?;
        self.refresh_remote_metadata().await?;
        Ok(report)
    }

    // -----------------------------------------------------------------------
    // Unified Vault & Item Operations (Local + Remote)
    // -----------------------------------------------------------------------

    /// Refresh vaults, items, detail, and audit logs for the active mode.
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked, unauthenticated, sealed, or IO fails.
    pub async fn refresh_active(&mut self) -> Result<(), ClientError> {
        match self.mode {
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                self.unlock_slots = local.list_unlock_slots().await?;
                self.vaults = local
                    .list_vaults()
                    .await?
                    .into_iter()
                    .map(VaultSummary::from)
                    .collect();
                self.audit = local
                    .list_audit(0, 50)
                    .await?
                    .into_iter()
                    .map(AuditSummary::from_local)
                    .collect::<Result<Vec<_>, _>>()?;
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let status = remote.system_status().await?;
                self.remote_status = Some(status.clone());
                if status.locked {
                    self.vaults.clear();
                    self.items.clear();
                    self.folders.clear();
                    self.selected_vault_id = None;
                    self.selected_detail = None;
                    self.selected_versions.clear();
                    return Ok(());
                }
                self.vaults = remote
                    .list_vaults()
                    .await?
                    .into_iter()
                    .map(VaultSummary::from)
                    .collect();
                self.remote_vaults = self.vaults.clone();
                self.audit = remote
                    .list_audit(self.selected_vault_id, 0, 50)
                    .await
                    .map(|r| r.audit.into_iter().map(AuditSummary::from_remote).collect())
                    .unwrap_or_default();
            }
        }

        if let Some(sel) = self.selected_vault_id {
            if !self.vaults.iter().any(|v| v.id == sel) {
                self.selected_vault_id = self.vaults.first().map(|v| v.id);
                self.selected_detail = None;
                self.selected_versions.clear();
                self.hide_revealed();
            }
        } else {
            self.selected_vault_id = self.vaults.first().map(|v| v.id);
        }

        self.refresh_items().await
    }

    /// Create a vault in the active mode (`Local` or `Remote`) and select it.
    ///
    /// # Errors
    /// Returns [`ClientError`] on validation, duplicate slug, lock, or server failure.
    pub async fn create_vault(
        &mut self,
        slug: &str,
        name: &str,
        description: Option<&str>,
        vault_kind: VaultKind,
    ) -> Result<VaultSummary, ClientError> {
        let created = match self.mode {
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                VaultSummary::from(
                    local
                        .create_vault(slug, name, description, vault_kind)
                        .await?,
                )
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                VaultSummary::from(
                    remote
                        .create_vault(&CreateVaultRequestDto {
                            id: None,
                            slug: slug.trim().to_owned(),
                            name: name.trim().to_owned(),
                            description: description.map(str::to_owned),
                            vault_kind: Some(vault_kind),
                            owner_kind: None,
                            encryption_mode: Some(EncryptionMode::ServerSealed),
                            dek_id: None,
                            initial_slots: Vec::new(),
                        })
                        .await?,
                )
            }
        };
        self.selected_vault_id = Some(created.id);
        self.selected_detail = None;
        self.selected_versions.clear();
        self.hide_revealed();
        self.refresh_active().await?;
        Ok(created)
    }

    /// Select an active vault and refresh its items (wiping any previously revealed secret).
    ///
    /// # Errors
    /// Returns [`ClientError`] if listing items fails.
    pub async fn select_vault(&mut self, vault_id: Id) -> Result<(), ClientError> {
        self.hide_revealed();
        self.selected_vault_id = Some(vault_id);
        self.selected_detail = None;
        self.selected_versions.clear();
        self.refresh_items().await
    }

    /// Refresh the entry list for the currently selected vault, kind filter, and search query.
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked/sealed or IO fails.
    pub async fn refresh_items(&mut self) -> Result<(), ClientError> {
        let Some(vault_id) = self.selected_vault_id else {
            self.items.clear();
            self.folders.clear();
            return Ok(());
        };
        let query = (!self.search_query.trim().is_empty()).then_some(self.search_query.trim());
        match self.mode {
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                self.folders = local.list_folders(vault_id, false).await?;
                self.items = local
                    .list_items(vault_id, self.kind_filter, false, query)
                    .await?;
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                self.folders = remote.list_folders(vault_id).await?;
                self.items = remote
                    .list_items(vault_id, self.kind_filter, false, query)
                    .await?;
            }
        }
        Ok(())
    }

    /// Select an entry and load its non-secret metadata + version history, wiping any revealed secret.
    ///
    /// # Errors
    /// Returns [`ClientError`] if missing or locked/sealed.
    pub async fn select_item(
        &mut self,
        vault_id: Id,
        item_id: Id,
    ) -> Result<&ItemDetailDto, ClientError> {
        self.hide_revealed();
        match self.mode {
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let detail = local.get_item(vault_id, item_id).await?;
                let versions_raw = local.list_item_versions(vault_id, item_id).await?;
                self.selected_versions = versions_raw
                    .into_iter()
                    .map(|v| {
                        Ok(ItemVersionMetaDto {
                            id: v.id,
                            item_id: v.item_id,
                            version_num: v.version_num,
                            dek_id: v.dek_id,
                            dek_epoch: v.dek_epoch,
                            field_manifest: v.field_manifest,
                            created_at: format_rfc3339_micros(v.created_at)?,
                        })
                    })
                    .collect::<Result<Vec<_>, ClientError>>()?;
                self.selected_detail = Some(detail);
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let detail = remote.get_item(vault_id, item_id).await?;
                let versions = remote.list_item_versions(vault_id, item_id).await?;
                self.selected_versions = versions.versions;
                self.selected_detail = Some(detail);
            }
        }
        Ok(self.selected_detail.as_ref().expect("just set"))
    }

    /// Create a typed entry in `vault_id` and select it.
    ///
    /// # Errors
    /// Returns [`ClientError`] on validation, conflict, lock, or server failure.
    pub async fn create_item(
        &mut self,
        vault_id: Id,
        req: CreateItemRequestDto,
    ) -> Result<ItemSummaryDto, ClientError> {
        let summary = match self.mode {
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                local.create_item(vault_id, req).await?
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote.create_item(vault_id, &req).await?
            }
        };
        self.selected_vault_id = Some(vault_id);
        self.refresh_active().await?;
        let _ = self.select_item(vault_id, summary.id).await?;
        Ok(summary)
    }

    /// Update an entry (appending a new encrypted version) and refresh metadata.
    ///
    /// # Errors
    /// Returns [`ClientError`] on optimistic conflict, validation, lock, or server failure.
    pub async fn update_item(
        &mut self,
        vault_id: Id,
        item_id: Id,
        req: UpdateItemRequestDto,
    ) -> Result<ItemSummaryDto, ClientError> {
        self.hide_revealed();
        let summary = match self.mode {
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                local.update_item(vault_id, item_id, req).await?
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote.update_item(vault_id, item_id, &req).await?
            }
        };
        self.refresh_active().await?;
        let _ = self.select_item(vault_id, summary.id).await?;
        Ok(summary)
    }

    /// Decrypt and store an item's secret payload in zeroizing [`RevealedSecret`].
    ///
    /// # Errors
    /// Returns [`ClientError::KeyRevoked`] for revoked keys, [`ClientError::Locked`], or IO failure.
    pub async fn reveal_item(
        &mut self,
        vault_id: Id,
        item_id: Id,
        version_num: Option<u64>,
    ) -> Result<&RevealedSecret, ClientError> {
        let revealed = match self.mode {
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let dto = local.reveal_item(vault_id, item_id, version_num).await?;
                let ver = version_num.unwrap_or_else(|| {
                    self.selected_detail
                        .as_ref()
                        .filter(|d| d.item.id == item_id)
                        .map_or(1, |d| d.item.current_version_num)
                });
                RevealedSecret::from_dto(item_id, ver, dto)
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                match remote.reveal_item(vault_id, item_id, version_num).await? {
                    RevealItemResponseDto::ServerSealed {
                        version_num: ver,
                        payload,
                        ..
                    } => RevealedSecret::from_dto(item_id, ver, payload),
                    RevealItemResponseDto::ClientE2eeDouble { .. } => {
                        return Err(ClientError::InvalidInput(
                            "client_e2ee_double items require local DEK unwrap",
                        ));
                    }
                }
            }
        };
        self.revealed = Some(revealed);
        self.refresh_audit_only().await;
        Ok(self.revealed.as_ref().expect("just set"))
    }

    async fn refresh_audit_only(&mut self) {
        match self.mode {
            BackendMode::Local => {
                if let Some(local) = self.local.as_ref()
                    && let Ok(raw) = local.list_audit(0, 50).await
                    && let Ok(parsed) = raw
                        .into_iter()
                        .map(AuditSummary::from_local)
                        .collect::<Result<Vec<_>, _>>()
                {
                    self.audit = parsed;
                }
            }
            BackendMode::Remote => {
                if let Some(remote) = self.remote.as_ref()
                    && let Ok(resp) = remote.list_audit(self.selected_vault_id, 0, 50).await
                {
                    self.audit = resp
                        .audit
                        .into_iter()
                        .map(AuditSummary::from_remote)
                        .collect();
                }
            }
        }
    }

    /// Revoke a `Key` entry (disabling future private-material reveals).
    ///
    /// # Errors
    /// Returns [`ClientError`] on conflict, lock, or HTTP failure.
    pub async fn revoke_key(
        &mut self,
        vault_id: Id,
        item_id: Id,
        expected_key_row_version: u64,
    ) -> Result<(), ClientError> {
        self.hide_revealed();
        match self.mode {
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let _ = local
                    .revoke_key_item(vault_id, item_id, expected_key_row_version)
                    .await?;
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let _ = remote
                    .revoke_key_item(vault_id, item_id, Some(expected_key_row_version))
                    .await?;
            }
        }
        self.refresh_active().await?;
        let _ = self.select_item(vault_id, item_id).await?;
        Ok(())
    }

    /// Soft-delete (trash) an item.
    ///
    /// # Errors
    /// Returns [`ClientError`] on conflict, lock, or HTTP failure.
    pub async fn trash_item(
        &mut self,
        vault_id: Id,
        item_id: Id,
        expected_row_version: u64,
    ) -> Result<(), ClientError> {
        self.hide_revealed();
        match self.mode {
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let _ = local
                    .trash_item(vault_id, item_id, expected_row_version)
                    .await?;
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let _ = remote
                    .delete_item(vault_id, item_id, false, Some(expected_row_version))
                    .await?;
            }
        }
        self.selected_detail = None;
        self.selected_versions.clear();
        self.refresh_active().await
    }
}

//! Unified async-backed desktop controller (`DesktopBackend`) bridging Rune UI state
//! to [`vaelguard_client::LocalVaultClient`] (Mark 2 single-vault `local_sqlite`),
//! [`vaelguard_daemon::DaemonClient`], [`vaelguard_client::RemoteClient`]
//! (multi-vault `remote_server`), and [`vaelguard_client::sync_vault`].
//!
//! All decrypted secret payloads, passphrases, OTP codes, generated secrets,
//! passkey private keys, `vgc_*` tokens, API keys, and member-share tokens are
//! stored strictly in zeroizing, `Debug`-redacted types ([`SecretBytes`],
//! [`SecretText`], [`KeyBytes`]) and never in bare `String`s.

pub mod filters;
mod kdbx;
pub mod ops_admin;
pub mod ops_entries;
pub mod ops_keys_certs;
pub mod reveal;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::{self, Write as _};
use std::fs::OpenOptions;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use p256::SecretKey as P256SecretKey;
use zeroize::Zeroizing;

use vaelguard_client::{
    ClientError, ClipboardBackend, ClipboardDigestMode, DbProfile, DetectedContainer,
    Fido2PrfProvider, InMemoryClipboard, LocalVaultClient, MemberShareSummaryDto, MergeReport,
    OsKeyringProvider, RemoteClient, RemoteSshIdentity, SyncReport, TimedClipboard,
    VaelguardConfig, YubiKeyProvider, default_config_path, load_config,
    read_vgdb1_header_unverified, save_config, sniff_container_format, validate_config_path,
};
use vaelguard_core::api::{
    ApiKeyMetaDto, AttachmentMetaDto, AuditEntryDto, CapabilitiesDto, CertSummaryDto,
    CreateVaultDto, GroupDto, KeySummaryDto, MeDto, MemberDto, MemberShareRedeemResponseDto,
    RoleDto, SecretDetailDto, SecretSummaryDto, SecretTagDto, SecretVersionSummaryDto,
    SystemStatusDto, TemplateDto, UpdateVaultDto, VaultDto,
};
use vaelguard_core::{
    ActorKind, AuditOutcome, Base64Bytes, EncryptionMode, GrantEffect, Id, InstanceFlavor, KeyBody,
    KeyBodyFormat, KeyBytes, KeyUsage, KeyVisibility, SecretBytes, SecretText, SshKeyAlg,
    SshPrivateKey, StoreFormat, Timestamp, VaultAgentPolicy, VaultAgentToken, VaultAttachmentMeta,
    VaultCertMeta, VaultGroup, VaultIcon, VaultIconKind, VaultKeyMeta, VaultKind,
    VaultLocalUnlockSlot, VaultSecret, format_rfc3339_micros, parse_rfc3339_micros,
};
use vaelguard_daemon::{
    AgentPolicyDto, DaemonClient, DaemonError, DaemonRequest, DaemonResponse, PingStatus,
    SshAgentStatus, UnlockedDbDto,
};
use vaelguard_seal::{BreachResult, GeneratedSecret, TotpCode, Vgdb1CipherSuite};

use filters::SearchMetadata;
pub use filters::{EntryFilterChip, EntrySort, GroupScope, HealthFilter};
pub use ops_keys_certs::ImportFilePreview;
pub use reveal::{
    PasskeyAlg, PasskeyBody, RevealedCustomField, RevealedSecret, RevealedSecretField,
    format_public_key_bytes,
};

/// Maximum permitted `.vgdb` source file size (`256 MiB`) for `merge_vgdb_file`.
pub(crate) const MAX_MERGE_VGDB_BYTES: usize = 256 * 1024 * 1024;
/// Fixed zeroizing chunk size (`8 KiB`) used when reading bounded secret files.
const READ_CHUNK_BYTES: usize = 8192;

/// Active backend target mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BackendMode {
    /// Local-first single-vault `.vgdb` SQLite mode (direct or via shared `vaelguard-daemon`).
    #[default]
    Local,
    /// Remote multi-vault `vaelguard-server` HTTP mode.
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

/// Newly minted local `vgc_*` agent bearer token (shown once until dismissed/locked).
pub struct IssuedAgentToken {
    /// Token UUID.
    pub token_id: Id,
    /// Public 16-char `vgc_*` lookup prefix.
    pub token_prefix: String,
    /// Raw `vgc_*` secret token wrapped in zeroizing [`SecretText`].
    pub raw_token: SecretText,
}

impl fmt::Debug for IssuedAgentToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedAgentToken")
            .field("token_id", &self.token_id)
            .field("token_prefix", &self.token_prefix)
            .field("raw_token", &"[redacted]")
            .finish()
    }
}

/// Newly created expiring member-share link token (shown once; remote
/// `ServerSealed` only). The token lives strictly in zeroizing [`SecretText`].
pub struct MemberShareToken {
    /// Share UUID.
    pub share_id: Id,
    /// Opaque high-entropy token (delivered once via URL `#fragment`).
    pub token: SecretText,
    /// Expiry timestamp (RFC3339).
    pub expires_at: String,
}

impl fmt::Debug for MemberShareToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemberShareToken")
            .field("share_id", &self.share_id)
            .field("token", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Non-secret agent policy projection unified across `LocalVaultClient` and `DaemonClient`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentPolicySummary {
    /// Policy UUID.
    pub id: Id,
    /// Policy name.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// `Allow` or `Deny`.
    pub effect: GrantEffect,
    /// Optional group scope.
    pub group_id: Option<Id>,
    /// Include descendant groups.
    pub include_subgroups: bool,
    /// Optional secret scope.
    pub secret_id: Option<Id>,
    /// Optional non-regex path pattern.
    pub path_pattern: Option<String>,
    /// Optional KV tag key scope.
    pub tag_key: Option<String>,
    /// Optional KV tag value scope.
    pub tag_value: Option<String>,
    /// Allowed fields.
    pub allowed_fields: Vec<String>,
    /// `UseSecret` capability (`vg x`).
    pub can_use: bool,
    /// `ReadMeta` capability.
    pub can_read_meta: bool,
    /// `ReadSecret` capability.
    pub can_reveal: bool,
    /// `Write` capability.
    pub can_write: bool,
    /// Canonical allowed commands.
    pub allowed_commands: Vec<String>,
    /// Optimistic concurrency version.
    pub row_version: u64,
    /// Revocation timestamp if revoked.
    pub revoked_at: Option<String>,
}

impl AgentPolicySummary {
    pub(crate) fn from_local(p: &VaultAgentPolicy) -> Result<Self, ClientError> {
        Ok(Self {
            id: p.id,
            name: p.name.clone(),
            description: p.description.clone(),
            effect: p.effect,
            group_id: p.group_id,
            include_subgroups: p.include_subgroups,
            secret_id: p.secret_id,
            path_pattern: p.path_pattern.clone(),
            tag_key: p.tag_key.clone(),
            tag_value: p.tag_value.clone(),
            allowed_fields: p.allowed_fields.clone(),
            can_use: p.can_use,
            can_read_meta: p.can_read_meta,
            can_reveal: p.can_reveal,
            can_write: p.can_write,
            allowed_commands: p.allowed_commands.clone(),
            row_version: p.row_version,
            revoked_at: p.revoked_at.map(format_rfc3339_micros).transpose()?,
        })
    }

    pub(crate) fn from_daemon(d: AgentPolicyDto) -> Self {
        Self {
            id: d.id,
            name: d.name,
            description: None,
            effect: d.effect,
            group_id: None,
            include_subgroups: false,
            secret_id: None,
            path_pattern: d.path_pattern,
            tag_key: None,
            tag_value: None,
            allowed_fields: d.allowed_fields,
            can_use: d.can_use,
            can_read_meta: d.can_read_meta,
            can_reveal: d.can_reveal,
            can_write: d.can_write,
            allowed_commands: d.allowed_commands,
            row_version: d.row_version,
            revoked_at: d.revoked_at,
        }
    }
}

/// Non-secret agent bearer token metadata (`token_hash` never exposed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentTokenSummary {
    /// Token UUID.
    pub id: Id,
    /// Human-readable label.
    pub label: String,
    /// Public `vgc_*` lookup prefix.
    pub token_prefix: String,
    /// Bound policy IDs.
    pub policy_ids: Vec<Id>,
    /// Optional expiry timestamp.
    pub expires_at: Option<String>,
    /// Optional max uses.
    pub max_uses: Option<u64>,
    /// Consumed uses.
    pub used_count: u64,
    /// Revocation timestamp if revoked.
    pub revoked_at: Option<String>,
    /// Optimistic concurrency version.
    pub row_version: u64,
}

impl AgentTokenSummary {
    pub(crate) fn from_local(t: VaultAgentToken) -> Result<Self, ClientError> {
        Ok(Self {
            id: t.id,
            label: t.label.clone(),
            token_prefix: t.token_prefix.clone(),
            policy_ids: t.policy_ids.clone(),
            expires_at: t.expires_at.map(format_rfc3339_micros).transpose()?,
            max_uses: t.max_uses,
            used_count: t.used_count,
            revoked_at: t.revoked_at.map(format_rfc3339_micros).transpose()?,
            row_version: t.row_version,
        })
    }
}

/// Normalized vault summary across Local, Daemon, and Remote modes.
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
    /// Optimistic concurrency version.
    pub row_version: u64,
}

impl From<vaelguard_core::Vault> for VaultSummary {
    fn from(v: vaelguard_core::Vault) -> Self {
        Self {
            id: v.id,
            slug: v.slug.as_str().to_owned(),
            name: v.name,
            description: v.description,
            vault_kind: v.vault_kind,
            encryption_mode: v.encryption_mode,
            sync_seq: v.sync_seq,
            row_version: v.row_version,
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
            row_version: v.row_version,
        }
    }
}

/// Unified audit entry summary across Local and Remote stores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditSummary {
    /// Chain sequence number.
    pub chain_seq: u64,
    /// Action name (e.g. `secret.reveal`).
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
    pub(crate) fn from_local(a: vaelguard_core::VaultAudit) -> Result<Self, ClientError> {
        Ok(Self {
            chain_seq: a.chain_seq,
            action: a.action,
            actor_kind: a.actor_kind,
            outcome: a.outcome,
            detail_code: a.detail_code,
            created_at: format_rfc3339_micros(a.created_at)?,
        })
    }

    pub(crate) fn from_remote(a: AuditEntryDto) -> Self {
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
    let now = Timestamp::now_utc();
    if exp <= now {
        ExpiryState::Expired
    } else if exp <= now + time::Duration::days(30) {
        ExpiryState::ExpiringSoon
    } else {
        ExpiryState::Active
    }
}

/// Generate a fresh Mark 2 passkey credential (ES256 or Ed25519) whose private
/// key is stored only in zeroizing [`KeyBytes`] inside [`PasskeyBody`].
///
/// # Errors
/// Returns [`ClientError`] if OS CSPRNG fails or keypair generation fails.
pub fn generate_passkey_body(
    rp_id: &str,
    rp_name: &str,
    user_name: &str,
    alg: PasskeyAlg,
) -> Result<PasskeyBody, ClientError> {
    let mut user_handle_raw = Zeroizing::new([0u8; 16]);
    getrandom::fill(&mut *user_handle_raw).map_err(|_| ClientError::Io("rng failure"))?;
    let mut cred_id_raw = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *cred_id_raw).map_err(|_| ClientError::Io("rng failure"))?;

    let (private_key, public_key) = match alg {
        PasskeyAlg::Es256 => {
            let mut scalar = Zeroizing::new([0u8; 32]);
            let sk = loop {
                getrandom::fill(&mut *scalar).map_err(|_| ClientError::Io("rng failure"))?;
                if let Ok(sk) = P256SecretKey::from_slice(&*scalar) {
                    break sk;
                }
            };
            let pub_bytes = sk.public_key().to_sec1_bytes().to_vec();
            (KeyBytes::from_zeroizing(scalar), pub_bytes)
        }
        PasskeyAlg::Ed25519 => {
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *seed).map_err(|_| ClientError::Io("rng failure"))?;
            let sk = SigningKey::from_bytes(&seed);
            let pub_bytes = sk.verifying_key().to_bytes().to_vec();
            (KeyBytes::from_zeroizing(seed), pub_bytes)
        }
    };

    Ok(PasskeyBody {
        rp_id: SecretText::new(rp_id.trim()),
        rp_name: SecretText::new(rp_name.trim()),
        user_name: SecretText::new(user_name.trim()),
        user_handle: SecretBytes::from_slice(&*user_handle_raw),
        credential_id: SecretBytes::from_slice(&*cred_id_raw),
        alg,
        private_key,
        public_key,
        sign_count: 0,
    })
}

/// Non-secret container header inspection summary for a `.vgdb` or SQLite database path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContainerProbe {
    /// `true` when the file carries a valid `VGDB1\0` whole-file encrypted container header.
    pub is_vgdb1: bool,
    /// `true` when the `VGDB1` container header has `FLAG_FIPS_MODE` set.
    pub fips_mode: bool,
    /// `VGDB1` chunk cipher suite when `is_vgdb1 == true`.
    pub cipher_suite: Option<Vgdb1CipherSuite>,
}

fn push_ssh_wire_bytes(buf: &mut Vec<u8>, slice: &[u8]) {
    let len = u32::try_from(slice.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(slice);
}

/// Generate a fresh SSH keypair [`KeyBody`] (`SshKeyAlg::EcdsaNistP256` or `SshKeyAlg::Ed25519`).
///
/// # Errors
/// Returns [`ClientError::InvalidInput`] for unsupported generation algorithms (`Rsa`), or
/// [`ClientError::Io`] if OS CSPRNG fails.
pub fn generate_ssh_key_body(alg: SshKeyAlg, comment: &str) -> Result<KeyBody, ClientError> {
    let comment_trimmed = comment.trim().to_owned();
    let (algorithm, pub_blob, private) = match alg {
        SshKeyAlg::EcdsaNistP256 => {
            let mut scalar = Zeroizing::new([0u8; 32]);
            let sk = loop {
                getrandom::fill(&mut *scalar).map_err(|_| ClientError::Io("rng failure"))?;
                if let Ok(sk) = P256SecretKey::from_slice(&*scalar) {
                    break sk;
                }
            };
            let sec1 = sk.public_key().to_sec1_bytes();
            let mut blob = Vec::with_capacity(4 + 19 + 4 + 8 + 4 + sec1.len());
            push_ssh_wire_bytes(&mut blob, b"ecdsa-sha2-nistp256");
            push_ssh_wire_bytes(&mut blob, b"nistp256");
            push_ssh_wire_bytes(&mut blob, &sec1);
            (
                "ecdsa-sha2-nistp256".to_owned(),
                blob,
                SshPrivateKey::EcdsaNistP256 {
                    scalar: KeyBytes::from_zeroizing(scalar),
                },
            )
        }
        SshKeyAlg::Ed25519 => {
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *seed).map_err(|_| ClientError::Io("rng failure"))?;
            let sk = SigningKey::from_bytes(&seed);
            let pk = sk.verifying_key().to_bytes();
            let mut blob = Vec::with_capacity(4 + 11 + 4 + 32);
            push_ssh_wire_bytes(&mut blob, b"ssh-ed25519");
            push_ssh_wire_bytes(&mut blob, &pk);
            (
                "ssh-ed25519".to_owned(),
                blob,
                SshPrivateKey::Ed25519 {
                    seed: KeyBytes::from_zeroizing(seed),
                },
            )
        }
        SshKeyAlg::Rsa => {
            return Err(ClientError::InvalidInput(
                "RSA SSH key generation is not supported; import existing key material",
            ));
        }
    };

    Ok(KeyBody {
        key_usage: KeyUsage::Ssh,
        visibility: KeyVisibility::Private,
        algorithm,
        format: KeyBodyFormat::SshParsed {
            alg,
            pub_blob,
            comment: comment_trimmed,
            private: Some(private),
        },
    })
}

pub(crate) fn validate_key_algorithm_fips(
    key_usage: KeyUsage,
    algorithm: &str,
) -> Result<(), ClientError> {
    if key_usage == KeyUsage::Age {
        return Err(ClientError::FipsDisallowed(
            "age keys are disallowed in FIPS mode",
        ));
    }
    let alg_lower = algorithm.to_ascii_lowercase();
    if alg_lower.contains("ed25519") || alg_lower.contains("x25519") || alg_lower == "age" {
        return Err(ClientError::FipsDisallowed(
            "Ed25519/X25519/age keys are disallowed in FIPS mode",
        ));
    }
    Ok(())
}

pub(crate) fn map_daemon_err(err: DaemonError) -> ClientError {
    match err {
        DaemonError::Client(e) => e,
        DaemonError::Locked(_) => ClientError::Locked,
        DaemonError::Unauthorized(_) => ClientError::AuthFailed,
        DaemonError::Forbidden(_) => ClientError::Forbidden,
        DaemonError::Conflict => ClientError::Conflict,
        DaemonError::NotFound(_) => ClientError::NotFound,
        DaemonError::KeyRevoked => ClientError::KeyRevoked,
        DaemonError::FipsDisallowed(_) => {
            ClientError::FipsDisallowed("disallowed by daemon FIPS policy")
        }
        DaemonError::InvalidInput(msg) => {
            if msg.to_ascii_lowercase().contains("fips") {
                ClientError::FipsDisallowed("disallowed by daemon FIPS policy")
            } else {
                ClientError::InvalidInput("daemon rejected input")
            }
        }
        DaemonError::Timeout(_) => ClientError::Unavailable("daemon request timed out"),
        DaemonError::AlreadyRunning | DaemonError::Unavailable(_) => {
            ClientError::Unavailable("daemon unavailable")
        }
        DaemonError::Protocol(_) | DaemonError::Io(_) => ClientError::Io("daemon IPC failure"),
    }
}

pub(crate) fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

/// Public SSH identity from an `ssh`-typed secret (plaintext `public_key`
/// field only; private material is never touched to list identities).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopSshIdentity {
    /// Owning secret identifier.
    pub secret_id: Id,
    /// Full canonical secret key.
    pub key: String,
    /// Item title (leaf segment).
    pub title: String,
    /// Full `authorized_keys` public key line.
    pub public_key_line: String,
    /// Decoded SSH wire public blob.
    pub wire_public_blob: Vec<u8>,
    /// SSH algorithm name.
    pub algorithm: String,
    /// Public-key comment, possibly empty.
    pub comment: String,
}

impl From<RemoteSshIdentity> for DesktopSshIdentity {
    fn from(r: RemoteSshIdentity) -> Self {
        Self {
            secret_id: r.secret_id,
            key: r.key,
            title: r.title,
            public_key_line: r.public_key_line,
            wire_public_blob: r.wire_public_blob,
            algorithm: r.algorithm,
            comment: r.comment,
        }
    }
}

// ---------------------------------------------------------------------------
// Local-row -> DTO conversions (singleton vault; groups supply the prefix)
// ---------------------------------------------------------------------------

pub(crate) fn group_dto_from_local(g: &VaultGroup) -> Result<GroupDto, ClientError> {
    Ok(GroupDto {
        id: g.id,
        vault_id: g.vault_id,
        parent_id: g.parent_id,
        name: g.name.clone(),
        slug: g.slug.as_str().to_owned(),
        icon_id: g.icon_id.clone(),
        sort_order: g.sort_order,
        full_prefix: g.full_prefix.as_str().to_owned(),
        created_at: format_rfc3339_micros(g.created_at)?,
        updated_at: format_rfc3339_micros(g.updated_at)?,
        row_version: g.row_version,
    })
}

pub(crate) fn secret_summary_from_local(
    secret: &VaultSecret,
    groups: &[VaultGroup],
    tags: Vec<SecretTagDto>,
) -> Result<SecretSummaryDto, ClientError> {
    let key = match secret.group_id {
        Some(gid) => {
            let prefix = groups
                .iter()
                .find(|g| g.id == gid)
                .map(|g| g.full_prefix.as_str())
                .unwrap_or("");
            if prefix.is_empty() {
                secret.leaf_key.as_str().to_owned()
            } else {
                format!("{prefix}/{}", secret.leaf_key.as_str())
            }
        }
        None => secret.leaf_key.as_str().to_owned(),
    };
    Ok(SecretSummaryDto {
        id: secret.id,
        vault_id: secret.vault_id,
        group_id: secret.group_id,
        leaf_key: secret.leaf_key.as_str().to_owned(),
        key,
        secret_type: secret.secret_type.clone(),
        template_revision: secret.template_revision,
        url: secret.url.clone(),
        url_origin: secret.url_origin.as_ref().map(|o| o.as_str().to_owned()),
        username: secret.username.clone(),
        icon_id: secret.icon_id.clone(),
        sort_order: secret.sort_order,
        tags,
        disabled: secret.disabled,
        expires_at: match secret.expires_at {
            Some(ts) => Some(format_rfc3339_micros(ts)?),
            None => None,
        },
        deleted_at: match secret.deleted_at {
            Some(ts) => Some(format_rfc3339_micros(ts)?),
            None => None,
        },
        created_at: format_rfc3339_micros(secret.created_at)?,
        updated_at: format_rfc3339_micros(secret.updated_at)?,
        row_version: secret.row_version,
    })
}

#[allow(dead_code)]
pub(crate) fn secret_summary_from_local_default(
    secret: &VaultSecret,
    groups: &[VaultGroup],
) -> Result<SecretSummaryDto, ClientError> {
    secret_summary_from_local(secret, groups, Vec::new())
}

pub(crate) fn cert_summary_from_meta(m: &VaultCertMeta) -> Result<CertSummaryDto, ClientError> {
    Ok(CertSummaryDto {
        id: m.id,
        vault_id: m.vault_id,
        name: m.name.clone(),
        description: m.description.clone(),
        encoding: m.encoding,
        fingerprint: m.fingerprint.clone(),
        subject: m.subject.clone(),
        issuer: m.issuer.clone(),
        serial: m.serial.clone(),
        not_before: format_rfc3339_micros(m.not_before)?,
        not_after: format_rfc3339_micros(m.not_after)?,
        key_id: m.key_id,
        disabled: m.disabled,
        expires_at: match m.expires_at {
            Some(ts) => Some(format_rfc3339_micros(ts)?),
            None => None,
        },
        deleted_at: match m.deleted_at {
            Some(ts) => Some(format_rfc3339_micros(ts)?),
            None => None,
        },
        created_at: format_rfc3339_micros(m.created_at)?,
        updated_at: format_rfc3339_micros(m.updated_at)?,
        row_version: m.row_version,
    })
}

pub(crate) fn key_summary_from_meta(m: &VaultKeyMeta) -> Result<KeySummaryDto, ClientError> {
    Ok(KeySummaryDto {
        id: m.id,
        vault_id: m.vault_id,
        name: m.name.clone(),
        description: m.description.clone(),
        key_usage: m.key_usage,
        key_kind: m.key_kind,
        visibility: m.visibility,
        algorithm: m.algorithm.clone(),
        fingerprint: m.fingerprint.clone(),
        public_blob: m.public_blob.clone().map(Base64Bytes),
        comment: m.comment.clone(),
        disabled: m.disabled,
        revoked_at: match m.revoked_at {
            Some(ts) => Some(format_rfc3339_micros(ts)?),
            None => None,
        },
        expires_at: match m.expires_at {
            Some(ts) => Some(format_rfc3339_micros(ts)?),
            None => None,
        },
        deleted_at: match m.deleted_at {
            Some(ts) => Some(format_rfc3339_micros(ts)?),
            None => None,
        },
        created_at: format_rfc3339_micros(m.created_at)?,
        updated_at: format_rfc3339_micros(m.updated_at)?,
        row_version: m.row_version,
    })
}

pub(crate) fn attachment_meta_from_local(m: &VaultAttachmentMeta) -> AttachmentMetaDto {
    AttachmentMetaDto {
        secret_id: m.secret_id,
        attachment_id: m.attachment_id,
        name: m.name.as_str().to_owned(),
        filename: m.filename.clone(),
        media_type: m.media_type.clone(),
        sort_order: m.sort_order,
        byte_len: m.byte_len,
        seal_id: m.seal_id,
    }
}

pub(crate) fn icon_from_meta(vault_id: Id, meta: &vaelguard_client::IconMetaDto) -> VaultIcon {
    let kind = if meta.kind == "built_in" {
        VaultIconKind::BuiltIn
    } else {
        VaultIconKind::CustomPng
    };
    let sha256 = meta.sha256.as_deref().and_then(|hex| {
        if hex.len() == 64 {
            let mut out = [0u8; 32];
            let mut ok = true;
            for i in 0..32 {
                match u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16) {
                    Ok(b) => out[i] = b,
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            ok.then_some(out)
        } else {
            None
        }
    });
    VaultIcon {
        vault_id,
        id: meta.id.clone(),
        kind,
        png_bytes: None,
        width: meta.width,
        height: meta.height,
        sha256,
        created_at: Timestamp::now_utc(),
    }
}

/// Unified desktop controller bridging the singleton local `.vgdb`, shared
/// `vaelguard-daemon`, remote `vaelguard-server`, `age`/`VGA2` export/import,
/// `.vgdb` merge, and Agent Policies.
pub struct DesktopBackend {
    pub(crate) mode: BackendMode,
    pub(crate) config_path: Option<PathBuf>,
    pub(crate) config: VaelguardConfig,
    pub(crate) active_db_alias: Option<String>,
    pub(crate) local: Option<LocalVaultClient>,
    pub(crate) local_db_path: Option<PathBuf>,
    pub(crate) detected_container: Option<ContainerProbe>,
    pub(crate) local_clipboard: TimedClipboard,
    pub(crate) use_daemon: bool,
    pub(crate) daemon_runtime_dir: Option<PathBuf>,
    pub(crate) daemon: Option<DaemonClient>,
    pub(crate) daemon_ping: Option<PingStatus>,
    pub(crate) daemon_unlocked: bool,
    pub(crate) yubikey_provider: Option<Arc<dyn YubiKeyProvider>>,
    pub(crate) fido2_provider: Option<Arc<dyn Fido2PrfProvider>>,
    pub(crate) keyring_provider: Option<Arc<dyn OsKeyringProvider>>,
    pub(crate) remote: Option<RemoteClient>,
    pub(crate) remote_auth_mode: Option<vaelguard_client::AuthModeDto>,
    pub(crate) remote_me: Option<MeDto>,
    pub(crate) remote_status: Option<SystemStatusDto>,
    pub(crate) capabilities: Option<CapabilitiesDto>,
    pub(crate) cert_key_ui_enabled: bool,
    pub(crate) cert_key_ui_touched: bool,
    pub(crate) vaults: Vec<VaultSummary>,
    pub(crate) remote_vaults: Vec<VaultSummary>,
    pub(crate) selected_vault_id: Option<Id>,
    pub(crate) groups: Vec<GroupDto>,
    pub(crate) group_icon_ids: HashMap<Id, Option<String>>,
    pub(crate) group_scope: GroupScope,
    /// When set, the entry list ignores directory scope (Flat K/V).
    pub(crate) list_flat_kv: bool,
    pub(crate) filter_chip: EntryFilterChip,
    pub(crate) health_filter: HealthFilter,
    pub(crate) entry_sort: EntrySort,
    pub(crate) search_metadata: HashMap<Id, SearchMetadata>,
    pub(crate) tag_filter: Option<SecretTagDto>,
    pub(crate) vault_tags: Vec<SecretTagDto>,
    pub(crate) secret_tags_by_id: HashMap<Id, Vec<SecretTagDto>>,
    pub(crate) icons: Vec<VaultIcon>,
    pub(crate) secret_icon_ids: HashMap<Id, Option<String>>,
    pub(crate) search_query: String,
    pub(crate) search_all_vaults: bool,
    pub(crate) cross_vault_secrets: Vec<SecretSummaryDto>,
    pub(crate) all_vault_secrets: Vec<SecretSummaryDto>,
    pub(crate) secrets: Vec<SecretSummaryDto>,
    pub(crate) vault_refresh_count: u64,
    pub(crate) selected_detail: Option<SecretDetailDto>,
    pub(crate) selected_secret_icon_id: Option<String>,
    pub(crate) selected_secret_tags: Vec<SecretTagDto>,
    pub(crate) selected_attachments: Vec<AttachmentMetaDto>,
    pub(crate) selected_versions: Vec<SecretVersionSummaryDto>,
    pub(crate) revealed: Option<RevealedSecret>,
    pub(crate) inspected_version: Option<RevealedSecret>,
    pub(crate) revealed_cert: Option<vaelguard_core::api::CertDetailDto>,
    pub(crate) revealed_key: Option<vaelguard_core::api::KeyDetailDto>,
    pub(crate) totp_code: Option<TotpCode>,
    pub(crate) totp_expires_at: Option<u64>,
    pub(crate) totp_ttl_label: String,
    pub(crate) hotp_code: Option<SecretText>,
    pub(crate) generated_secret: Option<GeneratedSecret>,
    pub(crate) generated_entropy_label: String,
    pub(crate) breach_result: Option<BreachResult>,
    pub(crate) unlock_slots: Vec<VaultLocalUnlockSlot>,
    pub(crate) agent_policies: Vec<AgentPolicySummary>,
    pub(crate) agent_tokens: Vec<AgentTokenSummary>,
    pub(crate) last_issued_agent_token: Option<IssuedAgentToken>,
    pub(crate) api_keys: Vec<ApiKeyMetaDto>,
    pub(crate) last_created_api_key: Option<CreatedApiKey>,
    pub(crate) roles: Vec<RoleDto>,
    pub(crate) members: Vec<MemberDto>,
    pub(crate) audit: Vec<AuditSummary>,
    pub(crate) remote_audit: Vec<AuditSummary>,
    pub(crate) last_sync_report: Option<SyncReport>,
    pub(crate) last_merge_report: Option<MergeReport>,
    pub(crate) last_litestream_yaml: Option<String>,
    pub(crate) templates: Vec<TemplateDto>,
    pub(crate) certs: Vec<CertSummaryDto>,
    pub(crate) keys: Vec<KeySummaryDto>,
    pub(crate) ssh_agent_status: Option<SshAgentStatus>,
    pub(crate) ssh_secret_identities: Vec<DesktopSshIdentity>,
    pub(crate) member_shares: Vec<MemberShareSummaryDto>,
    pub(crate) last_member_share_token: Option<MemberShareToken>,
    pub(crate) redeemed_member_share: Option<MemberShareRedeemResponseDto>,
}

impl fmt::Debug for DesktopBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DesktopBackend")
            .field("mode", &self.mode)
            .field("active_db_alias", &self.active_db_alias)
            .field("local_unlocked", &self.is_local_unlocked())
            .field("fips_mode", &self.is_fips_mode())
            .field("is_vgdb1", &self.is_vgdb1_container())
            .field("daemon_connected", &self.is_daemon_connected())
            .field("remote_connected", &self.is_remote_connected())
            .field("vault_count", &self.vaults.len())
            .field("secret_count", &self.secrets.len())
            .field("has_revealed", &self.revealed.is_some())
            .field(
                "has_member_share_token",
                &self.last_member_share_token.is_some(),
            )
            .field("has_totp_code", &self.totp_code.is_some())
            .field("has_hotp_code", &self.hotp_code.is_some())
            .field("has_generated_secret", &self.generated_secret.is_some())
            .field(
                "has_issued_agent_token",
                &self.last_issued_agent_token.is_some(),
            )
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
        let config_path = default_config_path().ok();
        let config = config_path
            .as_deref()
            .and_then(|p| load_config(p).ok())
            .unwrap_or_default();
        let active_db_alias = config.active_db.clone();
        let local_db_path = active_db_alias
            .as_deref()
            .and_then(|a| config.databases.get(a))
            .map(|p| p.path.clone());
        let detected_container = local_db_path
            .as_deref()
            .and_then(|p| Self::probe_container(p).ok());
        let local_clipboard = TimedClipboard::new(Arc::new(InMemoryClipboard::new()))
            .expect("OS CSPRNG must succeed for local TimedClipboard");

        Self {
            mode: BackendMode::Local,
            config_path,
            config,
            active_db_alias,
            local: None,
            local_db_path,
            detected_container,
            local_clipboard,
            use_daemon: false,
            daemon_runtime_dir: None,
            daemon: None,
            daemon_ping: None,
            daemon_unlocked: false,
            yubikey_provider: None,
            fido2_provider: None,
            keyring_provider: None,
            remote: None,
            remote_auth_mode: None,
            remote_me: None,
            remote_status: None,
            capabilities: None,
            cert_key_ui_enabled: false,
            cert_key_ui_touched: false,
            vaults: Vec::new(),
            remote_vaults: Vec::new(),
            selected_vault_id: None,
            groups: Vec::new(),
            group_icon_ids: HashMap::new(),
            group_scope: GroupScope::RootOnly,
            list_flat_kv: false,
            filter_chip: EntryFilterChip::All,
            health_filter: HealthFilter::All,
            entry_sort: EntrySort::Name,
            search_metadata: HashMap::new(),
            tag_filter: None,
            vault_tags: Vec::new(),
            secret_tags_by_id: HashMap::new(),
            icons: Vec::new(),
            secret_icon_ids: HashMap::new(),
            search_query: String::new(),
            search_all_vaults: false,
            cross_vault_secrets: Vec::new(),
            all_vault_secrets: Vec::new(),
            secrets: Vec::new(),
            vault_refresh_count: 0,
            selected_detail: None,
            selected_secret_icon_id: None,
            selected_secret_tags: Vec::new(),
            selected_attachments: Vec::new(),
            selected_versions: Vec::new(),
            revealed: None,
            inspected_version: None,
            revealed_cert: None,
            revealed_key: None,
            totp_code: None,
            totp_expires_at: None,
            totp_ttl_label: String::new(),
            hotp_code: None,
            generated_secret: None,
            generated_entropy_label: String::new(),
            breach_result: None,
            unlock_slots: Vec::new(),
            agent_policies: Vec::new(),
            agent_tokens: Vec::new(),
            last_issued_agent_token: None,
            api_keys: Vec::new(),
            last_created_api_key: None,
            roles: Vec::new(),
            members: Vec::new(),
            audit: Vec::new(),
            remote_audit: Vec::new(),
            last_sync_report: None,
            last_merge_report: None,
            last_litestream_yaml: None,
            templates: Vec::new(),
            certs: Vec::new(),
            keys: Vec::new(),
            ssh_agent_status: None,
            ssh_secret_identities: Vec::new(),
            member_shares: Vec::new(),
            last_member_share_token: None,
            redeemed_member_share: None,
        }
    }

    /// Active mode (`Local` or `Remote`).
    #[must_use]
    pub const fn mode(&self) -> BackendMode {
        self.mode
    }

    /// Switch active backend mode (`Local` or `Remote`), wiping all sensitive transient state.
    pub fn set_mode(&mut self, mode: BackendMode) {
        if self.mode != mode {
            self.wipe_active_view_cache();
            self.mode = mode;
        }
    }

    /// Return `true` when operating against a remote `vaelguard-server`.
    #[must_use]
    pub const fn is_remote_mode(&self) -> bool {
        matches!(self.mode, BackendMode::Remote)
    }

    /// Configure custom hardware and OS keyring providers (primarily for testing).
    pub fn set_providers(
        &mut self,
        yubikey: Option<Arc<dyn YubiKeyProvider>>,
        fido2: Option<Arc<dyn Fido2PrfProvider>>,
        keyring: Option<Arc<dyn OsKeyringProvider>>,
    ) {
        self.yubikey_provider = yubikey;
        self.fido2_provider = fido2;
        self.keyring_provider = keyring;
    }

    /// Path of the currently open or selected local `.vgdb` / SQLite file, if any.
    #[must_use]
    pub fn local_db_path(&self) -> Option<&Path> {
        self.local_db_path.as_deref()
    }

    /// Inspect an on-disk `.vgdb` / SQLite container header without deriving `local_mk`.
    ///
    /// # Errors
    /// Returns [`ClientError`] if the file is missing, symlinked, or malformed.
    pub fn probe_container(path: impl AsRef<Path>) -> Result<ContainerProbe, ClientError> {
        let path_ref = path.as_ref();
        if path_ref == Path::new(":memory:") {
            return Ok(ContainerProbe {
                is_vgdb1: false,
                fips_mode: false,
                cipher_suite: None,
            });
        }
        match sniff_container_format(path_ref)? {
            DetectedContainer::PlainSqlite => Ok(ContainerProbe {
                is_vgdb1: false,
                fips_mode: false,
                cipher_suite: None,
            }),
            DetectedContainer::Vgdb1 => {
                let header = read_vgdb1_header_unverified(path_ref)?;
                Ok(ContainerProbe {
                    is_vgdb1: true,
                    fips_mode: header.fips_mode(),
                    cipher_suite: Some(header.cipher_suite),
                })
            }
        }
    }

    pub(crate) fn refresh_detected_container(&mut self) {
        self.detected_container = self
            .local_db_path
            .as_deref()
            .and_then(|p| Self::probe_container(p).ok());
    }

    /// Cached non-secret header inspection for the currently selected `local_db_path`, if any.
    #[must_use]
    pub const fn detected_container(&self) -> Option<ContainerProbe> {
        self.detected_container
    }

    fn active_daemon_db(&self) -> Option<&UnlockedDbDto> {
        if !(self.use_daemon && self.daemon.is_some() && self.daemon_unlocked) {
            return None;
        }
        let ping = self.daemon_ping.as_ref()?;
        let path = self.local_db_path.as_ref()?;
        let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.clone());
        ping.dbs.iter().find(|d| d.path == *path || d.path == canon)
    }

    /// Returns `true` if any active local `.vgdb` or connected daemon session enforces strict
    /// `FIPS_MODE`, regardless of the currently selected UI `BackendMode`.
    #[must_use]
    pub fn has_active_fips_session(&self) -> bool {
        if let Some(ref local) = self.local
            && !local.is_locked()
        {
            return local.is_fips_mode();
        }
        if self.use_daemon && self.daemon.is_some() {
            if self.daemon_ping.as_ref().is_some_and(|p| p.fips_only) {
                return true;
            }
            if let Some(db) = self.active_daemon_db() {
                return db.fips_mode;
            }
        }
        false
    }

    /// Returns `true` if any active local `.vgdb` or connected daemon session uses the `VGDB1`
    /// whole-file encrypted container format, regardless of `self.mode`.
    #[must_use]
    pub fn has_active_vgdb1_container(&self) -> bool {
        if let Some(ref local) = self.local
            && !local.is_locked()
        {
            return local.is_vgdb1_container();
        }
        if let Some(db) = self.active_daemon_db() {
            return db.is_vgdb1;
        }
        false
    }

    /// Returns `true` if the active local `.vgdb` or connected daemon DB enforces strict `FIPS_MODE`.
    #[must_use]
    pub fn is_fips_mode(&self) -> bool {
        self.mode == BackendMode::Local && self.has_active_fips_session()
    }

    /// Returns `true` if the active local `.vgdb` or connected daemon DB uses the `VGDB1`
    /// whole-file encrypted container format.
    #[must_use]
    pub fn is_vgdb1_container(&self) -> bool {
        self.mode == BackendMode::Local && self.has_active_vgdb1_container()
    }

    /// Returns `true` when a direct local legacy plaintext SQLite `.vgdb` file is currently open
    /// and eligible for upgrading to `VGDB1`.
    #[must_use]
    pub fn is_legacy_plaintext_open(&self) -> bool {
        self.mode == BackendMode::Local
            && self.has_direct_local_client()
            && !self.is_vgdb1_container()
            && self
                .local_db_path
                .as_deref()
                .is_some_and(|p| p != Path::new(":memory:"))
    }

    /// Borrow Desktop's local [`TimedClipboard`] manager.
    #[must_use]
    pub const fn local_clipboard(&self) -> &TimedClipboard {
        &self.local_clipboard
    }

    /// Replace the backing [`ClipboardBackend`] used by Desktop's local [`TimedClipboard`],
    /// always using `HMAC-SHA256` lease verification.
    ///
    /// # Errors
    /// Returns [`ClientError::Io`] if OS CSPRNG initialization fails.
    pub fn set_local_clipboard_backend(
        &mut self,
        backend: Arc<dyn ClipboardBackend>,
    ) -> Result<(), ClientError> {
        self.local_clipboard =
            TimedClipboard::new_with_mode(backend, ClipboardDigestMode::HmacSha256)?;
        Ok(())
    }

    /// Synchronize Desktop's local [`TimedClipboard`] digest mode (`HMAC-SHA256`).
    pub async fn sync_local_clipboard_digest_mode(&self) {
        self.local_clipboard
            .set_digest_mode(ClipboardDigestMode::HmacSha256)
            .await;
    }

    /// Return the current [`ClipboardDigestMode`] of Desktop's local [`TimedClipboard`].
    pub async fn local_clipboard_digest_mode(&self) -> ClipboardDigestMode {
        self.local_clipboard.digest_mode().await
    }

    /// Place `secret` onto Desktop's local [`TimedClipboard`] with `ttl` auto-clear.
    ///
    /// # Errors
    /// Returns [`ClientError`] if writing to the clipboard backend fails.
    pub async fn local_clipboard_set(
        &self,
        secret: &SecretText,
        ttl: Duration,
    ) -> Result<u64, ClientError> {
        self.sync_local_clipboard_digest_mode().await;
        self.local_clipboard.set_secret(secret, ttl).await
    }

    /// Immediately clear Desktop's local [`TimedClipboard`].
    ///
    /// # Errors
    /// Returns [`ClientError`] if clearing the clipboard backend fails.
    pub async fn local_clipboard_clear(&self) -> Result<(), ClientError> {
        self.local_clipboard.clear_now().await
    }

    /// Returns `true` if a local `.vgdb` vault is open and unlocked (directly or via shared daemon).
    #[must_use]
    pub fn is_local_unlocked(&self) -> bool {
        self.local.as_ref().is_some_and(|c| !c.is_locked())
            || (self.use_daemon && self.daemon.is_some() && self.daemon_unlocked)
    }

    /// Returns `true` if directly holding an unlocked [`LocalVaultClient`].
    #[must_use]
    pub fn has_direct_local_client(&self) -> bool {
        self.local.as_ref().is_some_and(|c| !c.is_locked())
    }

    /// Singleton local vault UUID (`local.vault_id()`), when a direct client is open.
    #[must_use]
    pub fn local_vault_id(&self) -> Option<Id> {
        self.local.as_ref().map(LocalVaultClient::vault_id)
    }

    /// Returns `true` if connected to a local `vaelguard-daemon`.
    #[must_use]
    pub const fn is_daemon_connected(&self) -> bool {
        self.daemon.is_some()
    }

    /// Returns `true` if an unlocked database session is held via the connected `vaelguard-daemon`.
    #[must_use]
    pub fn is_daemon_unlocked(&self) -> bool {
        self.use_daemon && self.daemon.is_some() && self.daemon_unlocked
    }

    /// Whether shared daemon routing is enabled.
    #[must_use]
    pub const fn use_daemon(&self) -> bool {
        self.use_daemon
    }

    /// Toggle shared daemon routing.
    pub fn set_use_daemon(&mut self, enabled: bool) {
        self.use_daemon = enabled;
    }

    /// Most recent `PingStatus` from `vaelguard-daemon`.
    #[must_use]
    pub const fn daemon_ping(&self) -> Option<&PingStatus> {
        self.daemon_ping.as_ref()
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

    /// Cached vault summaries for the active mode. In `Local` mode this holds
    /// exactly the singleton vault.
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

    /// Active entry filter chip.
    #[must_use]
    pub const fn filter_chip(&self) -> EntryFilterChip {
        self.filter_chip
    }

    /// Active Mark 2 `secret_type` filter derived from the chip (`None` = all).
    #[must_use]
    pub fn secret_type_filter(&self) -> Option<&'static str> {
        self.filter_chip.as_secret_type()
    }

    /// Active group scope filter (`All`, `RootOnly`, or `Group(id)`).
    #[must_use]
    pub const fn group_scope(&self) -> GroupScope {
        self.group_scope
    }

    /// Active group filter ID (`None` means `All` or `RootOnly`).
    #[must_use]
    pub const fn selected_group_id(&self) -> Option<Id> {
        self.group_scope.group_id()
    }

    /// Active strict `key=value` tag filter.
    #[must_use]
    pub const fn tag_filter(&self) -> Option<&SecretTagDto> {
        self.tag_filter.as_ref()
    }

    /// Distinct strict tags discovered in the active vault.
    #[must_use]
    pub fn vault_tags(&self) -> &[SecretTagDto] {
        &self.vault_tags
    }

    /// Icons registered in the active vault (built-in + custom PNG).
    #[must_use]
    pub fn icons(&self) -> &[VaultIcon] {
        &self.icons
    }

    /// Look up the `icon_id` assigned to a group.
    #[must_use]
    pub fn group_icon_id(&self, group_id: Id) -> Option<&str> {
        self.group_icon_ids
            .get(&group_id)
            .and_then(|v| v.as_deref())
    }

    /// Look up the `icon_id` assigned to a secret.
    #[must_use]
    pub fn secret_icon_id(&self, secret_id: Id) -> Option<&str> {
        self.secret_icon_ids
            .get(&secret_id)
            .and_then(|v| v.as_deref())
    }

    /// Current entry search query.
    #[must_use]
    pub fn search_query(&self) -> &str {
        &self.search_query
    }

    /// Filtered entry summaries in the active vault.
    #[must_use]
    pub fn secrets(&self) -> &[SecretSummaryDto] {
        &self.secrets
    }

    /// Unfiltered cached entry summaries in the active vault.
    #[must_use]
    pub fn all_vault_secrets(&self) -> &[SecretSummaryDto] {
        &self.all_vault_secrets
    }

    /// Number of vault-level secret refreshes executed on this backend.
    #[must_use]
    pub const fn vault_refresh_count(&self) -> u64 {
        self.vault_refresh_count
    }

    /// Cached Mark 2 groups in the active vault, ordered by the store.
    #[must_use]
    pub fn groups(&self) -> &[GroupDto] {
        &self.groups
    }

    /// Alias for [`Self::groups`] (pre-Mark-2 name).
    #[must_use]
    pub fn folders(&self) -> &[GroupDto] {
        &self.groups
    }

    /// Detailed metadata for the selected secret (never carries secret payload).
    #[must_use]
    pub const fn selected_detail(&self) -> Option<&SecretDetailDto> {
        self.selected_detail.as_ref()
    }

    /// Optional icon ID assigned to the currently selected secret.
    #[must_use]
    pub fn selected_secret_icon_id(&self) -> Option<&str> {
        self.selected_secret_icon_id.as_deref()
    }

    /// Strict tags attached to the currently selected secret.
    #[must_use]
    pub fn selected_secret_tags(&self) -> &[SecretTagDto] {
        &self.selected_secret_tags
    }

    /// Attachment metadata list for the currently selected secret (blobs never preloaded).
    #[must_use]
    pub fn selected_attachments(&self) -> &[AttachmentMetaDto] {
        &self.selected_attachments
    }

    /// Version history for the selected secret.
    #[must_use]
    pub fn selected_versions(&self) -> &[SecretVersionSummaryDto] {
        &self.selected_versions
    }

    /// Currently revealed secret payload, if Reveal is active.
    #[must_use]
    pub const fn revealed(&self) -> Option<&RevealedSecret> {
        self.revealed.as_ref()
    }

    /// Currently inspected historical version payload, if Version History Inspect is open.
    #[must_use]
    pub const fn inspected_version(&self) -> Option<&RevealedSecret> {
        self.inspected_version.as_ref()
    }

    /// Currently revealed top-level certificate, if any (public material only).
    #[must_use]
    pub const fn revealed_cert(&self) -> Option<&vaelguard_core::api::CertDetailDto> {
        self.revealed_cert.as_ref()
    }

    /// Currently revealed top-level key detail, if any (private material is
    /// zeroizing/redacted; revoked keys never reach this state).
    #[must_use]
    pub const fn revealed_key(&self) -> Option<&vaelguard_core::api::KeyDetailDto> {
        self.revealed_key.as_ref()
    }

    /// Cached capabilities for the active deployment, when loaded.
    #[must_use]
    pub const fn capabilities(&self) -> Option<&CapabilitiesDto> {
        self.capabilities.as_ref()
    }

    /// Whether Certs & Keys domains are visible in this deployment view
    /// (hidden by default for `User`/`Family`/Local, visible by default for `Business`).
    #[must_use]
    pub const fn cert_key_ui_enabled(&self) -> bool {
        self.cert_key_ui_enabled
    }

    /// Set the Certs & Keys visibility opt-in (a user preference, not an ACL).
    pub fn set_cert_key_ui_enabled(&mut self, enabled: bool) {
        self.cert_key_ui_enabled = enabled;
        self.cert_key_ui_touched = true;
    }

    /// Available secret templates (9 built-ins plus custom revisions).
    #[must_use]
    pub fn templates(&self) -> &[TemplateDto] {
        &self.templates
    }

    /// Top-level certificate summaries in the active vault.
    #[must_use]
    pub fn certs(&self) -> &[CertSummaryDto] {
        &self.certs
    }

    /// Top-level key summaries in the active vault.
    #[must_use]
    pub fn keys(&self) -> &[KeySummaryDto] {
        &self.keys
    }

    /// Most recently fetched dedicated SSH agent status.
    #[must_use]
    pub const fn ssh_agent_status(&self) -> Option<&SshAgentStatus> {
        self.ssh_agent_status.as_ref()
    }

    /// SSH identities from `ssh`-typed secrets (plaintext `public_key` only).
    #[must_use]
    pub fn ssh_secret_identities(&self) -> &[DesktopSshIdentity] {
        &self.ssh_secret_identities
    }

    /// Member-share summaries visible to the caller (Remote `ServerSealed` only).
    #[must_use]
    pub fn member_shares(&self) -> &[MemberShareSummaryDto] {
        &self.member_shares
    }

    /// One-time member-share token from the most recent creation.
    #[must_use]
    pub const fn last_member_share_token(&self) -> Option<&MemberShareToken> {
        self.last_member_share_token.as_ref()
    }

    /// Most recently redeemed member-share projection (zeroizing/redacted).
    #[must_use]
    pub const fn redeemed_member_share(&self) -> Option<&MemberShareRedeemResponseDto> {
        self.redeemed_member_share.as_ref()
    }

    /// Currently computed TOTP code, automatically suppressed once `now >= expires_at`.
    #[must_use]
    pub fn totp_code(&self) -> Option<&TotpCode> {
        let exp = self.totp_expires_at;
        self.totp_code
            .as_ref()
            .filter(|_| exp.is_none_or(|e| current_unix_secs() < e))
    }

    /// Clear any cached TOTP code whose validity window has elapsed (`now >= expires_at`).
    pub fn expire_stale_totp(&mut self) -> bool {
        self.expire_stale_totp_at(current_unix_secs())
    }

    /// Clear any cached TOTP code whose validity window has elapsed at `now_secs`.
    pub fn expire_stale_totp_at(&mut self, now_secs: u64) -> bool {
        if let Some(exp) = self.totp_expires_at
            && now_secs >= exp
        {
            self.totp_code = None;
            self.totp_expires_at = None;
            self.totp_ttl_label.clear();
            return true;
        }
        false
    }

    /// Preformatted TOTP TTL metadata string (non-secret).
    #[must_use]
    pub fn totp_ttl_label(&self) -> &str {
        &self.totp_ttl_label
    }

    /// Return remaining seconds for the active TOTP code, if active.
    #[must_use]
    pub fn totp_remaining_secs(&self) -> Option<u64> {
        let exp = self.totp_expires_at?;
        let now = current_unix_secs();
        (now < exp).then(|| exp - now)
    }

    /// Most recently computed HOTP code, if any.
    #[must_use]
    pub const fn hotp_code(&self) -> Option<&SecretText> {
        self.hotp_code.as_ref()
    }

    /// Most recently generated password or Diceware passphrase, if any.
    #[must_use]
    pub const fn generated_secret(&self) -> Option<&GeneratedSecret> {
        self.generated_secret.as_ref()
    }

    /// Preformatted entropy metadata string (non-secret).
    #[must_use]
    pub fn generated_entropy_label(&self) -> &str {
        &self.generated_entropy_label
    }

    /// Most recent offline breach check result, if any.
    #[must_use]
    pub const fn breach_result(&self) -> Option<BreachResult> {
        self.breach_result
    }

    /// Local unlock slots for the open SQLite file.
    #[must_use]
    pub fn unlock_slots(&self) -> &[VaultLocalUnlockSlot] {
        &self.unlock_slots
    }

    /// Scoped agent policies in the active vault.
    #[must_use]
    pub fn agent_policies(&self) -> &[AgentPolicySummary] {
        &self.agent_policies
    }

    /// Agent bearer token metadata rows in the active vault.
    #[must_use]
    pub fn agent_tokens(&self) -> &[AgentTokenSummary] {
        &self.agent_tokens
    }

    /// One-time newly minted `vgc_*` agent token (shown once until dismissed/locked).
    #[must_use]
    pub const fn last_issued_agent_token(&self) -> Option<&IssuedAgentToken> {
        self.last_issued_agent_token.as_ref()
    }

    /// Remote system lock/unlock status.
    #[must_use]
    pub const fn remote_status(&self) -> Option<&SystemStatusDto> {
        self.remote_status.as_ref()
    }

    /// Server authentication capabilities discovered at connection time.
    #[must_use]
    pub const fn remote_auth_mode(&self) -> Option<&vaelguard_client::AuthModeDto> {
        self.remote_auth_mode.as_ref()
    }

    /// Authenticated remote principal summary.
    #[must_use]
    pub const fn remote_me(&self) -> Option<&MeDto> {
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

    /// Most recent `.age` import or `.vgdb` merge report.
    #[must_use]
    pub const fn last_merge_report(&self) -> Option<&MergeReport> {
        self.last_merge_report.as_ref()
    }

    /// Most recently generated Litestream YAML config.
    #[must_use]
    pub fn last_litestream_yaml(&self) -> Option<&str> {
        self.last_litestream_yaml.as_deref()
    }

    /// Immediately wipe all transient decrypted/sensitive buffers.
    pub fn wipe_transient_secrets(&mut self) {
        self.revealed = None;
        self.inspected_version = None;
        self.revealed_cert = None;
        self.revealed_key = None;
        self.totp_code = None;
        self.totp_expires_at = None;
        self.totp_ttl_label.clear();
        self.hotp_code = None;
        self.generated_secret = None;
        self.generated_entropy_label.clear();
        self.breach_result = None;
        self.last_created_api_key = None;
        self.last_issued_agent_token = None;
        self.last_member_share_token = None;
        self.redeemed_member_share = None;
    }

    /// Immediately wipe any decrypted/revealed secret, inspected version, and OTP buffers.
    pub fn hide_revealed(&mut self) {
        self.revealed = None;
        self.inspected_version = None;
        self.revealed_cert = None;
        self.revealed_key = None;
        self.totp_code = None;
        self.totp_expires_at = None;
        self.totp_ttl_label.clear();
        self.hotp_code = None;
    }

    /// Clear the currently inspected historical version buffer.
    pub fn clear_inspected_version(&mut self) {
        self.inspected_version = None;
    }

    /// Clear the one-time newly generated secret buffer.
    pub fn clear_generated_secret(&mut self) {
        self.generated_secret = None;
        self.generated_entropy_label.clear();
        self.breach_result = None;
    }

    /// Clear the one-time newly issued `vgc_*` agent token from memory.
    pub fn clear_issued_agent_token(&mut self) {
        self.last_issued_agent_token = None;
    }

    /// Clear the one-time member-share token from memory.
    pub fn clear_member_share_token(&mut self) {
        self.last_member_share_token = None;
        self.redeemed_member_share = None;
    }

    pub(crate) fn wipe_active_view_cache(&mut self) {
        self.wipe_transient_secrets();
        self.search_query.clear();
        self.search_all_vaults = false;
        self.cross_vault_secrets.clear();
        self.vaults.clear();
        self.all_vault_secrets.clear();
        self.secrets.clear();
        self.groups.clear();
        self.group_icon_ids.clear();
        self.group_scope = GroupScope::RootOnly;
        self.filter_chip = EntryFilterChip::All;
        self.health_filter = HealthFilter::All;
        self.entry_sort = EntrySort::Name;
        self.search_metadata.clear();
        self.tag_filter = None;
        self.vault_tags.clear();
        self.secret_tags_by_id.clear();
        self.icons.clear();
        self.secret_icon_ids.clear();
        self.selected_vault_id = None;
        self.selected_detail = None;
        self.selected_secret_icon_id = None;
        self.selected_secret_tags.clear();
        self.selected_attachments.clear();
        self.selected_versions.clear();
        self.agent_policies.clear();
        self.agent_tokens.clear();
        self.audit.clear();
        self.templates.clear();
        self.certs.clear();
        self.keys.clear();
        self.ssh_secret_identities.clear();
        self.member_shares.clear();
        self.last_sync_report = None;
        self.last_merge_report = None;
        self.last_litestream_yaml = None;
    }

    pub(crate) fn wipe_local_session_and_caches(&mut self) {
        if let Some(ref mut local) = self.local {
            local.lock();
        }
        self.local = None;
        self.daemon_unlocked = false;
        self.unlock_slots.clear();
        self.wipe_active_view_cache();
    }

    pub(crate) fn wipe_remote_session_and_caches(&mut self) {
        self.wipe_transient_secrets();
        self.remote_vaults.clear();
        self.api_keys.clear();
        self.roles.clear();
        self.members.clear();
        self.remote_audit.clear();
        self.member_shares.clear();
        if self.mode == BackendMode::Remote {
            self.wipe_active_view_cache();
        }
    }

    /// Immediately lock local & remote sessions (`local_mk` zeroized) and wipe all decrypted state.
    pub fn lock(&mut self) {
        self.local_clipboard.clear_now_blocking();
        self.wipe_local_session_and_caches();
        self.daemon_ping = None;
        self.disconnect_remote();
        self.wipe_active_view_cache();
        self.capabilities = None;
        self.ssh_agent_status = None;
    }

    /// Lock the active database session in the shared `vaelguard-daemon` (if connected) and
    /// clear the daemon clipboard before locking local state.
    ///
    /// # Errors
    /// Returns [`ClientError`] if the daemon IPC call fails.
    pub async fn lock_daemon_and_local(&mut self) -> Result<(), ClientError> {
        let mut first_err = None;
        if let Some(ref mut daemon) = self.daemon {
            if let Some(ref path) = self.local_db_path
                && let Err(e) = daemon
                    .request(&DaemonRequest::LockDb {
                        db_path: path.clone(),
                    })
                    .await
            {
                first_err = Some(map_daemon_err(e));
            }
            let _ = daemon.request(&DaemonRequest::ClipboardClear).await;
        }
        let _ = self.local_clipboard.clear_now().await;
        self.lock();
        self.sync_local_clipboard_digest_mode().await;
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Disconnect from the remote server and clear remote cached state & revealed secrets.
    pub fn disconnect_remote(&mut self) {
        self.remote = None;
        self.remote_auth_mode = None;
        self.remote_me = None;
        self.remote_status = None;
        self.wipe_remote_session_and_caches();
    }

    /// Re-compute [`Self::secrets`] purely in memory from the cached vault secret list.
    pub fn apply_secret_filters(&mut self) {
        let q_trimmed = self.search_query.trim();
        let query_active = !q_trimmed.is_empty();
        // Remote all-vault search is already filtered by the server. An empty
        // query must not treat a sticky `search_all_vaults` flag as a search:
        // directory scope (including RootOnly) stays in force, and the source
        // stays the active vault.
        let q_lower = (query_active
            && !(self.search_all_vaults && self.mode == BackendMode::Remote))
            .then(|| q_trimmed.to_ascii_lowercase());
        let chip = self.filter_chip;
        let search_active = query_active;
        let group_scope = self.group_scope.effective(self.list_flat_kv, search_active);
        let tag_filter = self.tag_filter.clone();

        let source = if self.search_all_vaults && query_active {
            &self.cross_vault_secrets
        } else {
            &self.all_vault_secrets
        };
        self.secrets = source
            .iter()
            .filter(|it| {
                if !chip.matches(it) {
                    return false;
                }
                let metadata = self.search_metadata.get(&it.id);
                let expiry = classify_expiry(it.expires_at.as_deref());
                if !match self.health_filter {
                    HealthFilter::All => true,
                    HealthFilter::ExpiringSoon => expiry == ExpiryState::ExpiringSoon,
                    HealthFilter::Expired => expiry == ExpiryState::Expired,
                    HealthFilter::Revoked => metadata.is_some_and(|m| m.revoked),
                } {
                    return false;
                }
                match group_scope {
                    GroupScope::All => {}
                    GroupScope::RootOnly => {
                        if it.group_id.is_some() {
                            return false;
                        }
                    }
                    GroupScope::Group(gid) => {
                        if it.group_id != Some(gid) {
                            return false;
                        }
                    }
                }
                if let Some(ref q) = q_lower {
                    let path_match = it.key.to_ascii_lowercase().contains(q.as_str());
                    let leaf_match = it.leaf_key.to_ascii_lowercase().contains(q.as_str());
                    let other_match = it.tags.iter().any(|t| {
                        t.key.to_ascii_lowercase().contains(q.as_str())
                            || t.value.to_ascii_lowercase().contains(q.as_str())
                            || t.as_pair().to_ascii_lowercase().contains(q.as_str())
                    }) || it
                        .username
                        .as_deref()
                        .is_some_and(|t| t.to_ascii_lowercase().contains(q.as_str()))
                        || it
                            .url_origin
                            .as_deref()
                            .is_some_and(|t| t.to_ascii_lowercase().contains(q.as_str()))
                        || metadata.is_some_and(|m| m.text.contains(q.as_str()));
                    if !path_match && !leaf_match && !other_match {
                        return false;
                    }
                }
                if let Some(ref tf) = tag_filter {
                    let matched = it.tags.iter().any(|t| t == tf)
                        || self
                            .secret_tags_by_id
                            .get(&it.id)
                            .is_some_and(|tags| tags.iter().any(|t| t == tf));
                    if !matched {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();
        self.secrets.sort_by(|a, b| {
            let order = match self.entry_sort {
                EntrySort::Name => a.leaf_key.to_lowercase().cmp(&b.leaf_key.to_lowercase()),
                EntrySort::Updated => b.updated_at.cmp(&a.updated_at),
                EntrySort::Expiry => match (&a.expires_at, &b.expires_at) {
                    (Some(a), Some(b)) => a.cmp(b),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                },
                EntrySort::Kind => a.secret_type.cmp(&b.secret_type),
            };
            order
                .then_with(|| a.key.to_lowercase().cmp(&b.key.to_lowercase()))
                .then_with(|| a.id.cmp(&b.id))
        });
    }

    /// Active health filter.
    #[must_use]
    pub const fn health_filter(&self) -> HealthFilter {
        self.health_filter
    }
    /// Active entry sort.
    #[must_use]
    pub const fn entry_sort(&self) -> EntrySort {
        self.entry_sort
    }
    /// Set health filter and re-filter in memory.
    pub fn set_health_filter(&mut self, health: HealthFilter) {
        self.health_filter = health;
        self.apply_secret_filters();
    }
    /// Set entry sort and re-filter in memory.
    pub fn set_entry_sort(&mut self, sort: EntrySort) {
        self.entry_sort = sort;
        self.apply_secret_filters();
    }
    /// Whether any entry filter is active.
    #[must_use]
    pub fn has_entry_filters(&self) -> bool {
        !self.search_query.is_empty()
            || self.filter_chip != EntryFilterChip::All
            || self.health_filter != HealthFilter::All
            || self.tag_filter.is_some()
            || matches!(self.group_scope, GroupScope::Group(_))
    }
    /// Clear all entry filters and return the explorer to the vault root.
    pub fn clear_entry_filters(&mut self) {
        self.search_query.clear();
        self.filter_chip = EntryFilterChip::All;
        self.health_filter = HealthFilter::All;
        self.tag_filter = None;
        self.group_scope = GroupScope::RootOnly;
        self.apply_secret_filters();
    }

    /// Update the active entry filter chip in memory.
    pub fn set_filter_chip(&mut self, chip: EntryFilterChip) {
        self.filter_chip = chip;
        self.apply_secret_filters();
    }

    /// Update the Mark 2 `secret_type` filter (`None` = All) in memory.
    pub fn set_secret_type_filter(&mut self, secret_type: Option<&str>) {
        self.filter_chip = EntryFilterChip::from_secret_type(secret_type);
        self.apply_secret_filters();
    }

    /// Update the active group scope in memory.
    pub fn set_group_scope(&mut self, scope: GroupScope) {
        self.group_scope = scope;
        self.apply_secret_filters();
    }

    /// Leave all-vault search so a directory click shows only that directory
    /// of the active vault. Does not clear the search query.
    pub fn exit_search_all_vaults(&mut self) {
        if !self.search_all_vaults && self.cross_vault_secrets.is_empty() {
            return;
        }
        self.search_all_vaults = false;
        self.cross_vault_secrets.clear();
        self.apply_secret_filters();
    }

    /// Drop every cache that belongs to the previously selected vault.
    ///
    /// Does not publish a new [`Self::selected_vault_id`]. Callers clear first,
    /// then publish the successor (or `None`) and refresh.
    pub(crate) fn clear_active_vault_material(&mut self) {
        self.wipe_transient_secrets();
        self.groups.clear();
        self.group_icon_ids.clear();
        self.secrets.clear();
        self.all_vault_secrets.clear();
        self.cross_vault_secrets.clear();
        self.search_all_vaults = false;
        self.search_metadata.clear();
        self.group_scope = GroupScope::RootOnly;
        self.tag_filter = None;
        self.vault_tags.clear();
        self.secret_tags_by_id.clear();
        self.icons.clear();
        self.secret_icon_ids.clear();
        self.selected_detail = None;
        self.selected_secret_icon_id = None;
        self.selected_secret_tags.clear();
        self.selected_attachments.clear();
        self.selected_versions.clear();
        self.agent_policies.clear();
        self.agent_tokens.clear();
        self.templates.clear();
        self.certs.clear();
        self.keys.clear();
        self.ssh_secret_identities.clear();
        self.member_shares.clear();
        self.audit.clear();
    }

    /// Whether the entry list ignores directory scope (Flat K/V).
    pub fn set_list_flat_kv(&mut self, flat: bool) {
        if self.list_flat_kv == flat {
            return;
        }
        self.list_flat_kv = flat;
        self.apply_secret_filters();
    }

    /// Update the active group filter (`None` = all groups, not the vault root) in memory.
    pub fn set_group_filter(&mut self, group_id: Option<Id>) {
        self.group_scope = match group_id {
            Some(id) => GroupScope::Group(id),
            None => GroupScope::All,
        };
        self.apply_secret_filters();
    }

    /// Update the active strict tag filter (`None` = All tags) in memory.
    pub fn set_tag_filter(&mut self, tag: Option<SecretTagDto>) {
        self.tag_filter = tag;
        self.apply_secret_filters();
    }

    /// Update the secret search query string and filter cached secrets in memory.
    pub fn set_search_query(&mut self, query: impl Into<String>) {
        self.search_query = query.into();
        self.apply_secret_filters();
    }

    /// Whether the list searches across vaults (Remote only; Local is singleton).
    #[must_use]
    pub const fn search_all_vaults(&self) -> bool {
        self.search_all_vaults
    }

    /// Load metadata summaries once when entering all-vault search.
    /// Local SQLite supports exactly one vault, so this is a no-op refresh
    /// of the singleton cache in `Local` mode.
    ///
    /// # Errors
    /// Returns an error without retaining partial results if any vault cannot be listed.
    pub async fn set_search_all_vaults(&mut self, all: bool) -> Result<(), ClientError> {
        self.search_all_vaults = false;
        self.cross_vault_secrets.clear();
        self.apply_secret_filters();
        if all {
            if self.mode == BackendMode::Remote {
                self.search_all_vaults = true;
                if let Err(error) = self.refresh_remote_search().await {
                    self.search_all_vaults = false;
                    self.apply_secret_filters();
                    return Err(error);
                }
            } else {
                // Singleton local vault: cross-vault cache is the vault itself.
                self.cross_vault_secrets = self.all_vault_secrets.clone();
                self.search_all_vaults = true;
            }
            self.tag_filter = None;
            self.health_filter = HealthFilter::All;
        }
        self.apply_secret_filters();
        Ok(())
    }

    /// Refresh remote all-vault metadata search without retaining partial results on failure.
    ///
    /// # Errors
    /// Returns an error when the server is locked, unavailable, or a hit cannot be loaded.
    pub async fn refresh_remote_search(&mut self) -> Result<(), ClientError> {
        self.cross_vault_secrets.clear();
        self.apply_secret_filters();
        let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
        if remote.system_status().await?.locked {
            return Err(ClientError::VaultLocked);
        }
        let response = remote
            .search(&vaelguard_client::RemoteSearchQuery {
                query: self.search_query.clone(),
                limit: Some(200),
                ..Default::default()
            })
            .await?;
        let mut summaries = Vec::new();
        for hit in response.hits {
            let Some(vault) = hit.vault_id else {
                continue;
            };
            let id: Id = hit.secret_id.parse().map_err(|_| ClientError::Decode)?;
            summaries.push(remote.get_secret(vault, id).await?.secret);
        }
        self.cross_vault_secrets = summaries;
        self.apply_secret_filters();
        Ok(())
    }

    /// Fetch capabilities for the active deployment and cache them.
    /// Local synthesizes `User` single-vault capabilities; Remote queries
    /// `GET /api/v1/capabilities`. Applies the Business-default
    /// `cert_key_ui_enabled` visibility unless the user has explicitly toggled it.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock/transport failure.
    pub async fn get_capabilities(&mut self) -> Result<CapabilitiesDto, ClientError> {
        let caps = match self.mode {
            BackendMode::Local => {
                let scope_id = self.local.as_ref().map(LocalVaultClient::scope_id);
                CapabilitiesDto {
                    store_format: StoreFormat::LocalSqlite,
                    scope_id,
                    flavor: Some(InstanceFlavor::User),
                    certs_enabled: false,
                    keys_enabled: false,
                    multi_vault: false,
                    multi_tenant: false,
                    sharing_enabled: false,
                    encryption_modes: vec![EncryptionMode::ServerSealed],
                    auth_sources: Vec::new(),
                }
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote.capabilities().await?
            }
        };
        self.apply_capabilities(&caps);
        Ok(caps)
    }

    pub(crate) fn apply_capabilities(&mut self, caps: &CapabilitiesDto) {
        if !self.cert_key_ui_touched {
            self.cert_key_ui_enabled = caps.flavor == Some(InstanceFlavor::Business)
                || caps.certs_enabled
                || caps.keys_enabled;
        }
        self.capabilities = Some(caps.clone());
    }

    /// Refresh vaults and (when a vault is selected) its secrets/groups/certs/keys.
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked, unauthenticated, sealed, or IO fails.
    pub async fn refresh_active(&mut self) -> Result<(), ClientError> {
        match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
                    let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
                    let vaults = match daemon
                        .request(&DaemonRequest::ListVaults { db_path })
                        .await
                        .map_err(map_daemon_err)?
                    {
                        DaemonResponse::Vaults(v) => v,
                        _ => return Err(ClientError::Io("unexpected daemon list vaults")),
                    };
                    self.vaults = vaults.into_iter().map(VaultSummary::from).collect();
                    self.unlock_slots.clear();
                    self.audit.clear();
                } else {
                    let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                    self.unlock_slots = local.list_unlock_slots().await?;
                    // Singleton: exactly one vault via local.vault().
                    let vault = local.vault().await?;
                    self.vaults = vec![VaultSummary::from(vault)];
                }
                // Local capabilities are synthesized without a round-trip.
                let caps = CapabilitiesDto {
                    store_format: StoreFormat::LocalSqlite,
                    scope_id: self.local.as_ref().map(LocalVaultClient::scope_id),
                    flavor: Some(InstanceFlavor::User),
                    certs_enabled: false,
                    keys_enabled: false,
                    multi_vault: false,
                    multi_tenant: false,
                    sharing_enabled: false,
                    encryption_modes: vec![EncryptionMode::ServerSealed],
                    auth_sources: Vec::new(),
                };
                self.apply_capabilities(&caps);
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let status = remote.system_status().await?;
                self.remote_status = Some(status.clone());
                if status.locked {
                    self.wipe_remote_session_and_caches();
                    return Ok(());
                }
                let remote_caps = remote.capabilities().await.ok();
                self.vaults = remote
                    .list_vaults()
                    .await?
                    .into_iter()
                    .map(VaultSummary::from)
                    .collect();
                self.remote_vaults = self.vaults.clone();
                if let Some(caps) = remote_caps {
                    self.apply_capabilities(&caps);
                }
            }
        }

        if let Some(sel) = self.selected_vault_id {
            if !self.vaults.iter().any(|v| v.id == sel) {
                let successor = self.vaults.first().map(|v| v.id);
                self.clear_active_vault_material();
                self.selected_vault_id = successor;
            }
        } else {
            self.selected_vault_id = self
                .config
                .active_vault
                .as_deref()
                .and_then(|slug| self.vaults.iter().find(|v| v.slug == slug))
                .or_else(|| self.vaults.first())
                .map(|v| v.id);
        }

        // Audit is vault-scoped. Fetch it only after the successor id is published
        // so a disappeared vault cannot leak its log into the next context.
        match self.mode {
            BackendMode::Local => {
                if !(self.use_daemon && self.daemon_unlocked && self.local.is_none())
                    && let Some(local) = self.local.as_ref()
                {
                    self.audit = local
                        .list_audit(0, 50)
                        .await?
                        .into_iter()
                        .map(AuditSummary::from_local)
                        .collect::<Result<Vec<_>, _>>()?;
                }
            }
            BackendMode::Remote => {
                if let Some(remote) = self.remote.as_ref() {
                    self.audit = remote
                        .list_audit(self.selected_vault_id, 0, 50)
                        .await
                        .map(|r| r.audit.into_iter().map(AuditSummary::from_remote).collect())
                        .unwrap_or_default();
                }
            }
        }

        self.refresh_secrets().await
    }

    /// Create and select a remote vault. Local SQLite stores exactly one vault.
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
                return Err(ClientError::Unsupported("local SQLite supports one vault"));
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                VaultSummary::from(
                    remote
                        .create_vault(&CreateVaultDto {
                            id: None,
                            slug: slug.trim().to_owned(),
                            name: name.trim().to_owned(),
                            description: description.map(str::to_owned),
                            vault_kind: Some(vault_kind),
                            encryption_mode: Some(EncryptionMode::ServerSealed),
                            current_inner_key_id: None,
                            initial_slots: Vec::new(),
                        })
                        .await?,
                )
            }
        };
        self.clear_active_vault_material();
        self.selected_vault_id = Some(created.id);
        self.refresh_active().await?;
        Ok(created)
    }

    /// Rename a remote vault (`name`, `slug`, `description`). Local SQLite supports one vault.
    ///
    /// # Errors
    /// `expected_row_version` is the version captured when editing started, not the
    /// live cache. Returns [`ClientError::Unsupported`] in Local mode, or [`ClientError`]
    /// on a stale version or server failure. The caller's draft is left untouched.
    pub async fn update_vault(
        &mut self,
        vault_id: Id,
        slug: &str,
        name: &str,
        description: Option<&str>,
        expected_row_version: u64,
    ) -> Result<VaultSummary, ClientError> {
        match self.mode {
            BackendMode::Local => Err(ClientError::Unsupported("local SQLite supports one vault")),
            BackendMode::Remote => {
                // Use the version captured when Edit was clicked, not the live cache.
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let updated = VaultSummary::from(
                    remote
                        .update_vault(
                            vault_id,
                            &UpdateVaultDto {
                                expected_row_version,
                                slug: Some(slug.trim().to_owned()),
                                name: Some(name.trim().to_owned()),
                                description: Some(description.unwrap_or("").to_owned()),
                                vault_kind: None,
                                encryption_mode: None,
                                rekey_required: None,
                            },
                        )
                        .await?,
                );
                self.refresh_active().await?;
                Ok(updated)
            }
        }
    }

    /// Delete (trash) a remote vault. Local SQLite supports exactly one vault.
    ///
    /// # Errors
    /// Returns [`ClientError::Unsupported`] in Local mode, or [`ClientError`] on server failure.
    pub async fn delete_vault(&mut self, vault_id: Id) -> Result<(), ClientError> {
        match self.mode {
            BackendMode::Local => Err(ClientError::Unsupported("local SQLite supports one vault")),
            BackendMode::Remote => {
                let expected = self
                    .vaults
                    .iter()
                    .find(|v| v.id == vault_id)
                    .map(|v| v.row_version);
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote.delete_vault(vault_id, expected).await?;
                // Drop the confirmed delete from both caches before the fallible
                // refresh, so a failed refresh cannot resurrect the trashed vault.
                self.vaults.retain(|v| v.id != vault_id);
                self.remote_vaults.retain(|v| v.id != vault_id);
                if self.selected_vault_id == Some(vault_id) {
                    // Clear the deleted vault completely before a successor is chosen,
                    // even if no vault remains or the refresh below fails.
                    self.clear_active_vault_material();
                    self.selected_vault_id = None;
                }
                self.refresh_active().await
            }
        }
    }

    /// Select an active vault and refresh its secrets (wiping any previously revealed secret).
    /// In Local mode only the singleton `local.vault_id()` is selectable.
    ///
    /// # Errors
    /// Returns [`ClientError`] if listing secrets fails or (Local) the id is not the singleton.
    pub async fn select_vault(&mut self, vault_id: Id) -> Result<(), ClientError> {
        if self.mode == BackendMode::Local
            && let Some(local) = self.local.as_ref()
            && local.vault_id() != vault_id
        {
            return Err(ClientError::NotFound);
        }
        self.clear_active_vault_material();
        self.selected_vault_id = Some(vault_id);
        if let Some(slug) = self
            .vaults
            .iter()
            .find(|v| v.id == vault_id)
            .map(|v| v.slug.clone())
        {
            self.config.active_vault = Some(slug);
        }
        self.refresh_vault_secrets().await
    }

    /// Load vault secrets, groups, tags, icons, templates, certs, keys, and
    /// SSH identities once per vault load/mutation and cache them on [`Self`].
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked/sealed or IO fails. Local mode fails
    /// closed for any vault other than the singleton.
    pub async fn refresh_vault_secrets(&mut self) -> Result<(), ClientError> {
        let Some(vault_id) = self.selected_vault_id else {
            self.all_vault_secrets.clear();
            self.secrets.clear();
            self.groups.clear();
            self.group_icon_ids.clear();
            self.vault_tags.clear();
            self.secret_tags_by_id.clear();
            self.icons.clear();
            self.secret_icon_ids.clear();
            self.agent_policies.clear();
            self.agent_tokens.clear();
            self.templates.clear();
            self.certs.clear();
            self.keys.clear();
            self.ssh_secret_identities.clear();
            return Ok(());
        };
        self.vault_refresh_count = self.vault_refresh_count.saturating_add(1);
        self.search_metadata.clear();
        match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    let vault_slug = self
                        .vaults
                        .iter()
                        .find(|v| v.id == vault_id)
                        .map(|v| v.slug.clone())
                        .ok_or(ClientError::NotFound)?;
                    let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
                    let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
                    let all_secrets = match daemon
                        .request(&DaemonRequest::ListSecrets {
                            db_path,
                            vault_slug,
                            secret_type: None,
                            include_deleted: false,
                            query: None,
                        })
                        .await
                        .map_err(map_daemon_err)?
                    {
                        DaemonResponse::SecretsList(it) => it,
                        _ => return Err(ClientError::Io("unexpected daemon list secrets")),
                    };
                    self.groups.clear();
                    self.group_icon_ids.clear();
                    self.icons.clear();
                    self.secret_icon_ids.clear();
                    self.templates.clear();
                    self.certs.clear();
                    self.keys.clear();
                    self.ssh_secret_identities.clear();
                    // Tags ride on the summaries in Mark 2.
                    let mut tag_set: BTreeSet<(String, String)> = BTreeSet::new();
                    let mut tags_by_id: HashMap<Id, Vec<SecretTagDto>> = HashMap::new();
                    for item in &all_secrets {
                        for t in &item.tags {
                            tag_set.insert((t.key.clone(), t.value.clone()));
                        }
                        tags_by_id.insert(item.id, item.tags.clone());
                        self.secret_icon_ids.insert(item.id, item.icon_id.clone());
                    }
                    self.vault_tags = tag_set
                        .into_iter()
                        .map(|(key, value)| SecretTagDto { key, value })
                        .collect();
                    self.secret_tags_by_id = tags_by_id;
                    self.all_vault_secrets = all_secrets;
                    self.apply_secret_filters();
                    let _ = self.refresh_agent_state(vault_id).await;
                } else {
                    let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                    if local.vault_id() != vault_id {
                        return Err(ClientError::NotFound);
                    }
                    let raw_groups = local.list_groups().await?;
                    self.group_icon_ids = raw_groups
                        .iter()
                        .map(|g| (g.id, g.icon_id.clone()))
                        .collect();
                    self.groups = raw_groups
                        .iter()
                        .map(group_dto_from_local)
                        .collect::<Result<Vec<_>, _>>()?;

                    self.icons = local.list_icons().await?;

                    let raw_secrets = local.list_secrets(false).await?;
                    self.secret_icon_ids = raw_secrets
                        .iter()
                        .map(|s| (s.id, s.icon_id.clone()))
                        .collect();

                    let mut tag_set: BTreeSet<(String, String)> = BTreeSet::new();
                    let mut tags_by_id: HashMap<Id, Vec<SecretTagDto>> = HashMap::new();
                    let mut summaries = Vec::with_capacity(raw_secrets.len());
                    for secret in &raw_secrets {
                        let tag_rows = local.list_secret_tags(secret.id).await?;
                        let mut dtos = Vec::with_capacity(tag_rows.len());
                        for t in tag_rows {
                            tag_set.insert((t.tag_key.clone(), t.tag_value.clone()));
                            dtos.push(SecretTagDto {
                                key: t.tag_key,
                                value: t.tag_value,
                            });
                        }
                        if !dtos.is_empty() {
                            tags_by_id.insert(secret.id, dtos.clone());
                        }
                        summaries.push(secret_summary_from_local(secret, &raw_groups, dtos)?);
                    }
                    self.vault_tags = tag_set
                        .into_iter()
                        .map(|(key, value)| SecretTagDto { key, value })
                        .collect();
                    self.secret_tags_by_id = tags_by_id;
                    self.all_vault_secrets = summaries;

                    self.templates = local
                        .list_templates(false)
                        .await?
                        .iter()
                        .map(TemplateDto::from_manifest)
                        .collect();
                    self.certs = local
                        .list_certs(false)
                        .await?
                        .iter()
                        .map(cert_summary_from_meta)
                        .collect::<Result<Vec<_>, _>>()?;
                    self.keys = local
                        .list_keys(false)
                        .await?
                        .iter()
                        .map(key_summary_from_meta)
                        .collect::<Result<Vec<_>, _>>()?;
                    self.ssh_secret_identities = local
                        .list_ssh_secret_identities()
                        .await?
                        .into_iter()
                        .map(|i| DesktopSshIdentity {
                            secret_id: i.secret_id,
                            key: i.key.as_str().to_owned(),
                            title: i.title,
                            public_key_line: i.public_key_line,
                            wire_public_blob: i.wire_public_blob,
                            algorithm: i.algorithm,
                            comment: i.comment,
                        })
                        .collect();
                    self.apply_secret_filters();
                    let _ = self.refresh_agent_state(vault_id).await;
                }
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                self.groups = remote.list_groups(vault_id).await?;
                self.group_icon_ids = self
                    .groups
                    .iter()
                    .map(|g| (g.id, g.icon_id.clone()))
                    .collect();
                let all_secrets = remote.list_secrets(vault_id, false).await?;
                self.secret_icon_ids = all_secrets
                    .iter()
                    .map(|s| (s.id, s.icon_id.clone()))
                    .collect();
                let mut tag_set: BTreeSet<(String, String)> = BTreeSet::new();
                let mut tags_by_id: HashMap<Id, Vec<SecretTagDto>> = HashMap::new();
                for item in &all_secrets {
                    for t in &item.tags {
                        tag_set.insert((t.key.clone(), t.value.clone()));
                    }
                    if !item.tags.is_empty() {
                        tags_by_id.insert(item.id, item.tags.clone());
                    }
                }
                self.vault_tags = tag_set
                    .into_iter()
                    .map(|(key, value)| SecretTagDto { key, value })
                    .collect();
                self.secret_tags_by_id = tags_by_id;
                self.icons = remote
                    .list_icons(vault_id)
                    .await
                    .unwrap_or_default()
                    .iter()
                    .map(|m| icon_from_meta(vault_id, m))
                    .collect();
                self.templates = remote.list_templates(false).await.unwrap_or_default();
                self.certs = remote.list_certs(vault_id, false).await.unwrap_or_default();
                self.keys = remote.list_keys(vault_id, false).await.unwrap_or_default();
                self.ssh_secret_identities = remote
                    .list_ssh_secret_identities(vault_id)
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .map(DesktopSshIdentity::from)
                    .collect();
                self.agent_policies.clear();
                self.agent_tokens.clear();
                self.all_vault_secrets = all_secrets;
                self.apply_secret_filters();
            }
        }
        if self.search_all_vaults {
            self.cross_vault_secrets
                .retain(|item| item.vault_id != vault_id);
            self.cross_vault_secrets
                .extend(self.all_vault_secrets.iter().cloned());
        }
        self.apply_secret_filters();
        Ok(())
    }

    /// Alias for [`Self::refresh_vault_secrets`].
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked/sealed or IO fails.
    pub async fn refresh_secrets(&mut self) -> Result<(), ClientError> {
        self.refresh_vault_secrets().await
    }

    pub(crate) fn lookup_cached_secret_type(&self, secret_id: Id) -> Option<String> {
        if let Some(detail) = self
            .selected_detail
            .as_ref()
            .filter(|d| d.secret.id == secret_id)
        {
            return Some(detail.secret.secret_type.clone());
        }
        self.all_vault_secrets
            .iter()
            .find(|s| s.id == secret_id)
            .map(|s| s.secret_type.clone())
    }

    #[allow(dead_code)]
    pub(crate) async fn resolve_remote_secret_type(
        &self,
        remote: &RemoteClient,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<String, ClientError> {
        if let Some(t) = self.lookup_cached_secret_type(secret_id) {
            return Ok(t);
        }
        Ok(remote
            .get_secret(vault_id, secret_id)
            .await?
            .secret
            .secret_type)
    }

    pub(crate) async fn refresh_agent_state(&mut self, _vault_id: Id) -> Result<(), ClientError> {
        match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    // Daemon policy listing is implemented in ops_admin (agent_state).
                    return self.refresh_daemon_agent_state().await;
                }
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                // Include revoked rows: summaries carry `revoked_at` for UI
                // display and post-revoke verification.
                self.agent_policies = local
                    .list_agent_policies(true)
                    .await?
                    .iter()
                    .map(AgentPolicySummary::from_local)
                    .collect::<Result<Vec<_>, _>>()?;
                self.agent_tokens = local
                    .list_agent_tokens(true)
                    .await?
                    .into_iter()
                    .map(AgentTokenSummary::from_local)
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(())
            }
            BackendMode::Remote => {
                self.agent_policies.clear();
                self.agent_tokens.clear();
                Ok(())
            }
        }
    }

    pub(crate) async fn refresh_daemon_agent_state(&mut self) -> Result<(), ClientError> {
        let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
        let vault_slug = self
            .vaults
            .first()
            .map(|v| v.slug.clone())
            .ok_or(ClientError::NotFound)?;
        let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
        match daemon
            .request(&DaemonRequest::PolicyList {
                db_path,
                vault_slug,
                include_revoked: true,
            })
            .await
            .map_err(map_daemon_err)?
        {
            DaemonResponse::Policies(p) => {
                self.agent_policies = p.into_iter().map(AgentPolicySummary::from_daemon).collect();
                Ok(())
            }
            _ => Err(ClientError::Io("unexpected daemon policy list")),
        }
    }

    pub(crate) async fn refresh_audit_only(&mut self) {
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

    /// Override the `config.json` path and load its non-secret profiles.
    ///
    /// # Errors
    /// Returns [`ClientError`] if path validation or config parsing fails.
    pub fn load_config_from(
        &mut self,
        path: impl AsRef<Path>,
    ) -> Result<&VaelguardConfig, ClientError> {
        let p = path.as_ref();
        validate_config_path(p)?;
        let cfg = load_config(p)?;
        self.config_path = Some(p.to_path_buf());
        self.active_db_alias = cfg.active_db.clone();
        if let Some(ref alias) = self.active_db_alias
            && let Some(prof) = cfg.databases.get(alias)
        {
            self.local_db_path = Some(prof.path.clone());
        }
        self.config = cfg;
        self.refresh_detected_container();
        Ok(&self.config)
    }

    /// Borrow the loaded non-secret [`VaelguardConfig`].
    #[must_use]
    pub const fn config(&self) -> &VaelguardConfig {
        &self.config
    }

    /// Borrow configured `.vgdb` database profiles keyed by alias.
    #[must_use]
    pub fn db_profiles(&self) -> &BTreeMap<String, DbProfile> {
        &self.config.databases
    }

    /// Currently active `.vgdb` profile alias, if any.
    #[must_use]
    pub fn active_db_alias(&self) -> Option<&str> {
        self.active_db_alias.as_deref()
    }

    /// Persist current [`VaelguardConfig`] to `config_path` (creating `0700` dir / `0600` file).
    ///
    /// # Errors
    /// Returns [`ClientError`] if no config path is resolvable or saving fails.
    pub fn save_config(&self) -> Result<(), ClientError> {
        let path = match &self.config_path {
            Some(p) => p.clone(),
            None => default_config_path()?,
        };
        save_config(&path, &self.config)
    }
}

/// Validate a Litestream replica URL, rejecting inline credentials before generating YAML.
///
/// # Errors
/// Returns [`ClientError::InvalidInput`] if `replica_url` is empty, contains control bytes, or
/// includes `@` inside the URL authority.
pub fn validate_litestream_replica_url(replica_url: &str) -> Result<(), ClientError> {
    let trimmed = replica_url.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(ClientError::InvalidInput(
            "invalid replica_url for litestream",
        ));
    }
    if let Some((_, after_scheme)) = trimmed.split_once("://") {
        let authority = after_scheme
            .split(['/', '?', '#'])
            .next()
            .unwrap_or(after_scheme);
        if authority.contains('@') {
            return Err(ClientError::InvalidInput(
                "litestream replica URL must not contain inline credentials",
            ));
        }
    } else if let Some((_, after_colon)) = trimmed.split_once(':') {
        let authority = after_colon
            .split(['/', '?', '#'])
            .next()
            .unwrap_or(after_colon);
        if authority.contains('@') {
            return Err(ClientError::InvalidInput(
                "litestream replica URL must not contain inline credentials",
            ));
        }
    }
    Ok(())
}

pub(crate) fn check_no_symlink_ancestors(dir: &Path) -> Result<(), ClientError> {
    let mut cur = Some(dir);
    while let Some(p) = cur {
        if p.as_os_str().is_empty() {
            break;
        }
        let meta = std::fs::symlink_metadata(p)
            .map_err(|_| ClientError::InvalidInput("ancestor directory does not exist"))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(ClientError::InvalidInput(
                "refusing symlinked or non-directory ancestor",
            ));
        }
        cur = p.parent();
    }
    Ok(())
}

pub(crate) fn read_bounded_zeroizing(
    path: &Path,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        check_no_symlink_ancestors(parent)?;
    }
    let lmeta = std::fs::symlink_metadata(path)
        .map_err(|_| ClientError::Io("failed inspecting source file"))?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(ClientError::InvalidInput(
            "refusing symlinked or non-regular source file",
        ));
    }
    if lmeta.len() > max_bytes as u64 {
        return Err(ClientError::InvalidInput("file exceeds size bound"));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts
        .open(path)
        .map_err(|_| ClientError::Io("failed opening source file"))?;
    let fmeta = file
        .metadata()
        .map_err(|_| ClientError::Io("failed stating source file"))?;
    if fmeta.file_type().is_symlink()
        || !fmeta.file_type().is_file()
        || fmeta.len() > max_bytes as u64
    {
        return Err(ClientError::InvalidInput(
            "source is not a bounded regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(ClientError::InvalidInput(
                "source file changed concurrently during open",
            ));
        }
    }

    let est_chunks = (fmeta.len() as usize)
        .min(max_bytes)
        .div_ceil(READ_CHUNK_BYTES)
        .max(1);
    let mut chunks: Vec<(Box<Zeroizing<[u8; READ_CHUNK_BYTES]>>, usize)> =
        Vec::with_capacity(est_chunks);
    let mut total: usize = 0;
    loop {
        let mut chunk = Box::new(Zeroizing::new([0u8; READ_CHUNK_BYTES]));
        let n = match file.read(&mut **chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(ClientError::Io("failed reading source file")),
        };
        total = total
            .checked_add(n)
            .filter(|&t| t <= max_bytes)
            .ok_or(ClientError::InvalidInput("file exceeds size bound"))?;
        chunks.push((chunk, n));
    }

    let mut buf = Zeroizing::new(Vec::with_capacity(total));
    for (chunk, n) in &chunks {
        buf.extend_from_slice(&chunk[..*n]);
    }
    drop(chunks);
    Ok(buf)
}

#[cfg(unix)]
fn current_uid() -> Result<u32, ClientError> {
    use std::os::unix::fs::MetadataExt;
    if let Ok(meta) = std::fs::metadata("/proc/self") {
        return Ok(meta.uid());
    }
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let _guard = handle.enter();
        let (a, _b) = tokio::net::UnixStream::pair()
            .map_err(|_| ClientError::Io("failed creating unix socket pair for uid check"))?;
        let cred = a
            .peer_cred()
            .map_err(|_| ClientError::Io("failed reading peer_cred for uid check"))?;
        return Ok(cred.uid());
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .map_err(|_| ClientError::Io("failed creating runtime for uid check"))?;
    rt.block_on(async {
        let (a, _b) = tokio::net::UnixStream::pair()
            .map_err(|_| ClientError::Io("failed creating unix socket pair for uid check"))?;
        let cred = a
            .peer_cred()
            .map_err(|_| ClientError::Io("failed reading peer_cred for uid check"))?;
        Ok(cred.uid())
    })
}

pub(crate) fn validate_regular_nonsymlink_file(
    path: &Path,
    max_bytes: Option<usize>,
) -> Result<(), ClientError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        check_no_symlink_ancestors(parent)?;
    }
    let lmeta =
        std::fs::symlink_metadata(path).map_err(|_| ClientError::Io("failed inspecting file"))?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(ClientError::InvalidInput(
            "refusing symlinked or non-regular file",
        ));
    }
    if let Some(limit) = max_bytes
        && lmeta.len() > limit as u64
    {
        return Err(ClientError::InvalidInput("file exceeds size bound"));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|_| ClientError::Io("failed opening file"))?;
    let fmeta = file
        .metadata()
        .map_err(|_| ClientError::Io("failed stating file"))?;
    if fmeta.file_type().is_symlink() || !fmeta.file_type().is_file() {
        return Err(ClientError::InvalidInput("source is not a regular file"));
    }
    if let Some(limit) = max_bytes
        && fmeta.len() > limit as u64
    {
        return Err(ClientError::InvalidInput("file exceeds size bound"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(ClientError::InvalidInput(
                "file changed concurrently during open",
            ));
        }
        let uid = current_uid()?;
        if fmeta.uid() != uid {
            return Err(ClientError::InvalidInput("file owner mismatch"));
        }
    }
    Ok(())
}

pub(crate) fn write_secret_file_0600(dest: &Path, bytes: &[u8]) -> Result<(), ClientError> {
    let parent =
        dest.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or(ClientError::InvalidInput(
                "destination has no parent directory",
            ))?;
    check_no_symlink_ancestors(parent)?;
    let pmeta = std::fs::symlink_metadata(parent)
        .map_err(|_| ClientError::InvalidInput("destination parent directory does not exist"))?;
    if pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir() {
        return Err(ClientError::InvalidInput(
            "destination parent directory is symlinked or not a directory",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = current_uid()?;
        if pmeta.uid() != 0 && pmeta.uid() != uid {
            return Err(ClientError::InvalidInput(
                "untrusted destination parent directory owner",
            ));
        }
        if let Ok(meta) = std::fs::symlink_metadata(dest)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.uid() != uid)
        {
            return Err(ClientError::InvalidInput(
                "refusing symlinked, non-regular, or untrusted export target",
            ));
        }
    }
    #[cfg(not(unix))]
    if let Ok(meta) = std::fs::symlink_metadata(dest)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(ClientError::InvalidInput(
            "refusing symlinked or non-regular export target",
        ));
    }

    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes).map_err(|_| ClientError::Io("rng failure"))?;
    let mut suffix = String::with_capacity(16);
    for b in rand_bytes {
        let _ = write!(&mut suffix, "{b:02x}");
    }
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(ClientError::InvalidInput("invalid destination filename"))?;
    let tmp_path = parent.join(format!(".{file_name}.tmp-{suffix}"));

    let write_res = (|| -> Result<(), ClientError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|_| ClientError::Io("failed creating temp output file"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|_| ClientError::Io("failed setting output file permissions"))?;
        }
        f.write_all(bytes)
            .map_err(|_| ClientError::Io("failed writing output file"))?;
        f.sync_all()
            .map_err(|_| ClientError::Io("failed syncing output file"))?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = current_uid()?;
        if let Ok(meta) = std::fs::symlink_metadata(dest)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.uid() != uid)
        {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ClientError::InvalidInput(
                "refusing symlinked, non-regular, or untrusted export target",
            ));
        }
    }
    #[cfg(not(unix))]
    if let Ok(meta) = std::fs::symlink_metadata(dest)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(ClientError::InvalidInput(
            "refusing symlinked or non-regular export target",
        ));
    }

    if std::fs::rename(&tmp_path, dest).is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(ClientError::Io("failed renaming output file"));
    }
    Ok(())
}

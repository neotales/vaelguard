//! Unified async-backed desktop controller (`DesktopBackend`) bridging Rune UI state
//! to [`vaelguard_client::LocalVaultClient`], [`vaelguard_daemon::DaemonClient`],
//! [`vaelguard_client::RemoteClient`], and [`vaelguard_client::sync_vault`].
//!
//! All decrypted secret payloads, passphrases, OTP codes, generated secrets, passkey private
//! keys, `vgc_*` tokens, and API keys are stored strictly in zeroizing, `Debug`-redacted
//! types ([`SecretBytes`], [`SecretText`], [`KeyBytes`]) and never in bare `String`s.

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
    Fido2PrfProvider, InMemoryClipboard, LocalVaultClient, MergeReport, OsKeyringProvider,
    RemoteClient, SyncReport, TimedClipboard, VaelguardConfig, YubiKeyProvider,
    default_config_path, load_config, read_vgdb1_header_unverified, save_config,
    sniff_container_format, validate_config_path,
};
use vaelguard_core::api::{
    ApiKeyMetaDto, AuditEntryDto, CreateVaultRequestDto, FolderDto, KeyFormatDto, KeyMetaInputDto,
    MeResponseDto, MemberDto, RoleDto, SecretDetailDto, SecretSummaryDto, SecretVersionMetaDto,
    SshKeyAlgDto, SystemStatusDto, TotpAlgDto, VaultDto, VaultPayloadDto,
};
use vaelguard_core::{
    ActorKind, AuditOutcome, EncryptionMode, GrantEffect, Id, KeyBody, KeyBodyFormat, KeyBytes,
    KeyUsage, KeyVisibility, PasskeyAlg, PasskeyBody, Payload, SecretBytes, SecretText, SshKeyAlg,
    SshPrivateKey, TotpAlg, VaultAgentPolicy, VaultAgentToken, VaultIcon, VaultKind,
    VaultLocalUnlockSlot, VaultSecretKind, VaultSecretTag, VaultStore, format_rfc3339_micros,
    parse_rfc3339_micros,
};
use vaelguard_daemon::{
    AgentPolicyDto, DaemonClient, DaemonError, DaemonRequest, DaemonResponse, PingStatus,
    UnlockedDbDto,
};
use vaelguard_seal::{BreachResult, GeneratedSecret, TotpCode, Vgdb1CipherSuite};

use filters::SearchMetadata;
pub use filters::{EntryFilterChip, EntrySort, FolderScope, HealthFilter};
pub use ops_keys_certs::ImportFilePreview;
pub use reveal::{
    RevealedCustomField, RevealedKeyFormatKind, RevealedPayload, RevealedSecret,
    RevealedSecretField, format_public_key_bytes,
};

use vaelguard_client::AttachmentMetaSummary;

/// Maximum permitted `.vgdb` source file size (`256 MiB`) for `merge_vgdb_file`.
pub(crate) const MAX_MERGE_VGDB_BYTES: usize = 256 * 1024 * 1024;
/// Fixed zeroizing chunk size (`8 KiB`) used when reading bounded secret files.
const READ_CHUNK_BYTES: usize = 8192;

/// Active backend target mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BackendMode {
    /// Local-first `.vgdb` SQLite vault mode (direct or via shared `vaelguard-daemon`).
    #[default]
    Local,
    /// Remote `vaelguard-server` HTTP API mode.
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
    /// Optional group/folder scope.
    pub folder_id: Option<Id>,
    /// Include descendant folders.
    pub include_subfolders: bool,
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
            folder_id: p.folder_id,
            include_subfolders: p.include_subfolders,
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
            folder_id: None,
            include_subfolders: false,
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
            label: t.label,
            token_prefix: t.token_prefix,
            policy_ids: t.policy_ids,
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
    let now = vaelguard_core::Timestamp::now_utc();
    if exp <= now {
        ExpiryState::Expired
    } else if exp <= now + time::Duration::days(30) {
        ExpiryState::ExpiringSoon
    } else {
        ExpiryState::Active
    }
}

/// Generate a fresh WebAuthn/FIDO2 [`PasskeyBody`] with a CSPRNG keypair (`Es256` or `Ed25519`).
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
        backup_eligible: true,
        backup_state: false,
        custom_fields: Vec::new(),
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

pub(crate) fn validate_desktop_secret_request_fips(
    payload: Option<&VaultPayloadDto>,
    key_meta_in: Option<&KeyMetaInputDto>,
) -> Result<(), ClientError> {
    if let Some(p) = payload {
        match p {
            VaultPayloadDto::Login(login) => {
                if let Some(ref totp) = login.totp
                    && totp.alg == TotpAlgDto::Sha1
                {
                    return Err(ClientError::FipsDisallowed(
                        "SHA-1 TOTP is disallowed in FIPS mode",
                    ));
                }
                if let Some(ref hotp) = login.hotp
                    && hotp.alg == TotpAlgDto::Sha1
                {
                    return Err(ClientError::FipsDisallowed(
                        "SHA-1 HOTP is disallowed in FIPS mode",
                    ));
                }
            }
            VaultPayloadDto::Key(k) => {
                if matches!(
                    k.body,
                    KeyFormatDto::SshParsed {
                        alg: SshKeyAlgDto::Ed25519,
                        ..
                    }
                ) {
                    return Err(ClientError::FipsDisallowed(
                        "Ed25519 SSH keys are disallowed in FIPS mode",
                    ));
                }
                if let KeyFormatDto::Unified { key_kind, .. } = k.body
                    && !key_kind.is_fips_allowed()
                {
                    return Err(ClientError::FipsDisallowed(
                        "Ed25519/X25519 keys are disallowed in FIPS mode",
                    ));
                }
                validate_key_algorithm_fips(k.key_usage, &k.algorithm)?;
            }
            VaultPayloadDto::Secret(_)
            | VaultPayloadDto::Certificate(_)
            | VaultPayloadDto::Note(_) => {}
        }
    }
    if let Some(km) = key_meta_in {
        validate_key_algorithm_fips(km.key_usage, &km.algorithm)?;
    }
    Ok(())
}

pub(crate) fn validate_desktop_payload_fips(
    payload: &Payload,
    key_meta_in: Option<&KeyMetaInputDto>,
) -> Result<(), ClientError> {
    match payload {
        Payload::Login(login) => {
            if let Some(ref totp) = login.totp
                && totp.alg == TotpAlg::Sha1
            {
                return Err(ClientError::FipsDisallowed(
                    "SHA-1 TOTP is disallowed in FIPS mode",
                ));
            }
        }
        Payload::Passkey(pk) => {
            if pk.alg == PasskeyAlg::Ed25519 {
                return Err(ClientError::FipsDisallowed(
                    "Ed25519 passkeys are disallowed in FIPS mode",
                ));
            }
        }
        Payload::Key(kb) => {
            if matches!(
                kb.format,
                KeyBodyFormat::SshParsed {
                    alg: SshKeyAlg::Ed25519,
                    ..
                }
            ) {
                return Err(ClientError::FipsDisallowed(
                    "Ed25519 SSH keys are disallowed in FIPS mode",
                ));
            }
            if let KeyBodyFormat::Unified(ref u) = kb.format
                && !u.key_kind.is_fips_allowed()
            {
                return Err(ClientError::FipsDisallowed(
                    "Ed25519/X25519 keys are disallowed in FIPS mode",
                ));
            }
            validate_key_algorithm_fips(kb.key_usage, &kb.algorithm)?;
        }
        Payload::Extended { inner, hotp, .. } => {
            if let Some(h) = hotp
                && h.alg == TotpAlg::Sha1
            {
                return Err(ClientError::FipsDisallowed(
                    "SHA-1 HOTP is disallowed in FIPS mode",
                ));
            }
            validate_desktop_payload_fips(inner, None)?;
        }
        Payload::Secret(_)
        | Payload::Note(_)
        | Payload::Certificate(_)
        | Payload::FolderLabel(_)
        | Payload::SecretMetadata(_)
        | Payload::AttachmentMeta(_)
        | Payload::WrappedDek(_)
        | Payload::PrincipalKeyBackup(_)
        | Payload::WrappedLocalMk(_) => {}
    }
    if let Some(km) = key_meta_in {
        validate_key_algorithm_fips(km.key_usage, &km.algorithm)?;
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

/// Unified desktop controller bridging Local `.vgdb` vaults, shared `vaelguard-daemon`,
/// Remote HTTP server, `age` export/import, `.vgdb` merge, and Agent Policies.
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
    pub(crate) remote_me: Option<MeResponseDto>,
    pub(crate) remote_status: Option<SystemStatusDto>,
    pub(crate) vaults: Vec<VaultSummary>,
    pub(crate) remote_vaults: Vec<VaultSummary>,
    pub(crate) selected_vault_id: Option<Id>,
    pub(crate) folders: Vec<FolderDto>,
    pub(crate) folder_icon_ids: HashMap<Id, Option<String>>,
    pub(crate) folder_scope: FolderScope,
    pub(crate) filter_chip: EntryFilterChip,
    pub(crate) health_filter: HealthFilter,
    pub(crate) entry_sort: EntrySort,
    pub(crate) search_metadata: HashMap<Id, SearchMetadata>,
    pub(crate) tag_filter: Option<(String, Option<String>)>,
    pub(crate) vault_tags: Vec<(String, Option<String>)>,
    pub(crate) secret_tags_by_id: HashMap<Id, Vec<(String, Option<String>)>>,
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
    pub(crate) selected_secret_tags: Vec<VaultSecretTag>,
    pub(crate) selected_attachments: Vec<AttachmentMetaSummary>,
    pub(crate) selected_versions: Vec<SecretVersionMetaDto>,
    pub(crate) revealed: Option<RevealedSecret>,
    pub(crate) inspected_version: Option<RevealedSecret>,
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
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod remote_state_tests {
    use super::*;

    #[tokio::test]
    async fn remote_search_failure_and_vault_switch_clear_transient_state() {
        let mut backend = DesktopBackend::new();
        backend.mode = BackendMode::Remote;
        backend.search_all_vaults = true;
        assert!(backend.set_search_all_vaults(true).await.is_err());
        assert!(!backend.search_all_vaults());
        assert!(backend.cross_vault_secrets.is_empty());
        backend.revealed = Some(RevealedSecret::from_payload(
            Id::now_v7(),
            1,
            vaelguard_core::codec::Payload::Note(vaelguard_core::codec::NoteBody {
                body: vaelguard_core::SecretBytes::new(b"transient".to_vec()),
                tags: Vec::new(),
                custom_fields: Vec::new(),
            }),
        ));
        backend.hotp_code = Some(SecretText::new("transient".to_owned()));
        backend.totp_expires_at = Some(42);
        let vault = Id::now_v7();
        assert!(backend.select_vault(vault).await.is_err());
        assert_eq!(backend.selected_vault_id, Some(vault));
        assert!(backend.revealed.is_none());
        assert!(backend.hotp_code.is_none());
        assert!(backend.totp_expires_at.is_none());
    }

    #[test]
    fn disconnect_clears_discovered_auth_mode() {
        let mut backend = DesktopBackend::new();
        assert!(backend.remote_auth_mode().is_none());
        backend.remote_auth_mode = Some(vaelguard_client::AuthModeDto {
            mode: "hybrid".to_owned(),
            standalone_enabled: true,
            vaelspire_enabled: true,
        });
        assert_eq!(backend.remote_auth_mode().unwrap().mode, "hybrid");
        backend.disconnect_remote();
        assert!(backend.remote_auth_mode().is_none());
    }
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
            .field("has_inspected_version", &self.inspected_version.is_some())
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
            vaults: Vec::new(),
            remote_vaults: Vec::new(),
            selected_vault_id: None,
            folders: Vec::new(),
            folder_icon_ids: HashMap::new(),
            folder_scope: FolderScope::All,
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
    /// `FIPS_MODE`, regardless of the currently selected UI `BackendMode` (`Local` or `Remote`).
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

    /// Active entry filter chip.
    #[must_use]
    pub const fn filter_chip(&self) -> EntryFilterChip {
        self.filter_chip
    }

    /// Active secret kind filter (`None` means all kinds).
    #[must_use]
    pub const fn kind_filter(&self) -> Option<VaultSecretKind> {
        self.filter_chip.as_kind()
    }

    /// Active folder scope filter (`All`, `RootOnly`, or `Folder(id)`).
    #[must_use]
    pub const fn folder_scope(&self) -> FolderScope {
        self.folder_scope
    }

    /// Active group/folder filter ID (`None` means `All` or `RootOnly`).
    #[must_use]
    pub const fn selected_folder_id(&self) -> Option<Id> {
        self.folder_scope.folder_id()
    }

    /// Active KV tag filter (`(key, optional value)`).
    #[must_use]
    pub const fn tag_filter(&self) -> Option<&(String, Option<String>)> {
        self.tag_filter.as_ref()
    }

    /// Distinct KV/plain tags discovered in the active vault.
    #[must_use]
    pub fn vault_tags(&self) -> &[(String, Option<String>)] {
        &self.vault_tags
    }

    /// Icons registered in the active vault (built-in + custom PNG).
    #[must_use]
    pub fn icons(&self) -> &[VaultIcon] {
        &self.icons
    }

    /// Look up the `icon_id` assigned to a folder/group.
    #[must_use]
    pub fn folder_icon_id(&self, folder_id: Id) -> Option<&str> {
        self.folder_icon_ids
            .get(&folder_id)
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

    /// Unfiltered cached entry summaries in the active vault (for pickers such as Passphrase Secret or Passkeys).
    #[must_use]
    pub fn all_vault_secrets(&self) -> &[SecretSummaryDto] {
        &self.all_vault_secrets
    }

    /// Number of vault-level secret decryption/query refreshes executed on this backend.
    #[must_use]
    pub const fn vault_refresh_count(&self) -> u64 {
        self.vault_refresh_count
    }

    /// Cached folders/groups in the active vault.
    #[must_use]
    pub fn folders(&self) -> &[FolderDto] {
        &self.folders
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

    /// KV/plain tags attached to the currently selected secret.
    #[must_use]
    pub fn selected_secret_tags(&self) -> &[VaultSecretTag] {
        &self.selected_secret_tags
    }

    /// Attachment metadata list for the currently selected secret (blobs never preloaded).
    #[must_use]
    pub fn selected_attachments(&self) -> &[AttachmentMetaSummary] {
        &self.selected_attachments
    }

    /// Version history for the selected secret.
    #[must_use]
    pub fn selected_versions(&self) -> &[SecretVersionMetaDto] {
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

    /// Preformatted TOTP TTL metadata string (non-secret, zero `view()` allocation).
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

    /// Preformatted entropy metadata string (non-secret, zero `view()` allocation).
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

    /// Immediately wipe all transient decrypted/sensitive buffers (revealed payload, inspected
    /// historical version, OTP codes, generated passwords, show-once API keys, and `vgc_*` tokens).
    pub fn wipe_transient_secrets(&mut self) {
        self.revealed = None;
        self.inspected_version = None;
        self.totp_code = None;
        self.totp_expires_at = None;
        self.totp_ttl_label.clear();
        self.hotp_code = None;
        self.generated_secret = None;
        self.generated_entropy_label.clear();
        self.breach_result = None;
        self.last_created_api_key = None;
        self.last_issued_agent_token = None;
    }

    /// Immediately wipe any decrypted/revealed secret, inspected version, and OTP buffers from memory.
    pub fn hide_revealed(&mut self) {
        self.revealed = None;
        self.inspected_version = None;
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

    pub(crate) fn wipe_active_view_cache(&mut self) {
        self.wipe_transient_secrets();
        self.search_query.clear();
        self.search_all_vaults = false;
        self.cross_vault_secrets.clear();
        self.vaults.clear();
        self.all_vault_secrets.clear();
        self.secrets.clear();
        self.folders.clear();
        self.folder_icon_ids.clear();
        self.folder_scope = FolderScope::All;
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
        if self.mode == BackendMode::Remote {
            self.wipe_active_view_cache();
        }
    }

    /// Immediately lock local & remote sessions (`local_mk` zeroized) and wipe all decrypted UI/cache state.
    pub fn lock(&mut self) {
        self.local_clipboard.clear_now_blocking();
        self.wipe_local_session_and_caches();
        self.daemon_ping = None;
        self.disconnect_remote();
        self.wipe_active_view_cache();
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

    /// Re-compute [`Self::secrets`] purely in memory from the cached vault secret list using the
    /// active filter chip, folder scope, search-query, and KV tag filters (zero SQLite queries or decryption).
    pub fn apply_secret_filters(&mut self) {
        let q_trimmed = self.search_query.trim();
        let q_lower = (!q_trimmed.is_empty()
            && !(self.search_all_vaults && self.mode == BackendMode::Remote))
            .then(|| q_trimmed.to_ascii_lowercase());
        let chip = self.filter_chip;
        let folder_scope = self.folder_scope;
        let tag_filter = self.tag_filter.as_ref();

        let source = if self.search_all_vaults {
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
                match if self.search_all_vaults {
                    FolderScope::All
                } else {
                    folder_scope
                } {
                    FolderScope::All => {}
                    FolderScope::RootOnly => {
                        if it.folder_id.is_some() {
                            return false;
                        }
                    }
                    FolderScope::Folder(fid) => {
                        if it.folder_id != Some(fid) {
                            return false;
                        }
                    }
                }
                if let Some(ref q) = q_lower {
                    let path_match = it.path.to_ascii_lowercase().contains(q.as_str());
                    let title_match = it
                        .title
                        .as_deref()
                        .is_some_and(|t| t.to_ascii_lowercase().contains(q.as_str()));
                    let other_match = it
                        .tags
                        .iter()
                        .any(|t| t.to_ascii_lowercase().contains(q.as_str()))
                        || it
                            .summary
                            .as_deref()
                            .is_some_and(|t| t.to_ascii_lowercase().contains(q.as_str()))
                        || metadata.is_some_and(|m| m.text.contains(q.as_str()))
                        || self.secret_tags_by_id.get(&it.id).is_some_and(|tags| {
                            tags.iter().any(|(key, value)| {
                                key.to_ascii_lowercase().contains(q.as_str())
                                    || value.as_deref().is_some_and(|v| {
                                        v.to_ascii_lowercase().contains(q.as_str())
                                    })
                            })
                        });
                    if !path_match && !title_match && !other_match {
                        return false;
                    }
                }
                if let Some((tk, tv)) = tag_filter {
                    let matched = self.secret_tags_by_id.get(&it.id).is_some_and(|tags| {
                        tags.iter().any(|(k, v)| {
                            k == tk
                                && match tv {
                                    Some(expected) => v.as_deref() == Some(expected.as_str()),
                                    None => true,
                                }
                        })
                    });
                    if !matched {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();
        let name = |it: &SecretSummaryDto| it.title.as_deref().unwrap_or(&it.path).to_lowercase();
        self.secrets.sort_by(|a, b| {
            let order = match self.entry_sort {
                EntrySort::Name => name(a).cmp(&name(b)),
                EntrySort::Updated => b.updated_at.cmp(&a.updated_at),
                EntrySort::Expiry => match (&a.expires_at, &b.expires_at) {
                    (Some(a), Some(b)) => a.cmp(b),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                },
                EntrySort::Kind => a.secret_kind.as_str().cmp(b.secret_kind.as_str()),
            };
            order
                .then_with(|| name(a).cmp(&name(b)))
                .then_with(|| a.id.cmp(&b.id))
        });
    }

    #[must_use]
    pub const fn health_filter(&self) -> HealthFilter {
        self.health_filter
    }
    #[must_use]
    pub const fn entry_sort(&self) -> EntrySort {
        self.entry_sort
    }
    pub fn set_health_filter(&mut self, health: HealthFilter) {
        self.health_filter = health;
        self.apply_secret_filters();
    }
    pub fn set_entry_sort(&mut self, sort: EntrySort) {
        self.entry_sort = sort;
        self.apply_secret_filters();
    }
    #[must_use]
    pub fn has_entry_filters(&self) -> bool {
        !self.search_query.is_empty()
            || self.filter_chip != EntryFilterChip::All
            || self.health_filter != HealthFilter::All
            || self.tag_filter.is_some()
            || self.folder_scope != FolderScope::All
    }
    pub fn clear_entry_filters(&mut self) {
        self.search_query.clear();
        self.filter_chip = EntryFilterChip::All;
        self.health_filter = HealthFilter::All;
        self.tag_filter = None;
        self.folder_scope = FolderScope::All;
        self.apply_secret_filters();
    }

    /// Update the active entry filter chip in memory.
    pub fn set_filter_chip(&mut self, chip: EntryFilterChip) {
        self.filter_chip = chip;
        self.apply_secret_filters();
    }

    /// Update the secret kind filter (`None` = All) in memory.
    pub fn set_kind_filter(&mut self, kind: Option<VaultSecretKind>) {
        self.filter_chip = EntryFilterChip::from_kind(kind);
        self.apply_secret_filters();
    }

    /// Update the active group/folder scope (`All`, `RootOnly`, or `Folder(id)`) in memory.
    pub fn set_folder_scope(&mut self, scope: FolderScope) {
        self.folder_scope = scope;
        self.apply_secret_filters();
    }

    /// Update the active group/folder filter (`None` = All groups) in memory.
    pub fn set_folder_filter(&mut self, folder_id: Option<Id>) {
        self.folder_scope = match folder_id {
            Some(id) => FolderScope::Folder(id),
            None => FolderScope::All,
        };
        self.apply_secret_filters();
    }

    /// Update the active KV tag filter (`None` = All tags) in memory.
    pub fn set_tag_filter(&mut self, tag: Option<(String, Option<String>)>) {
        self.tag_filter = tag;
        self.apply_secret_filters();
    }

    /// Update the secret search query string and filter cached secrets in memory.
    pub fn set_search_query(&mut self, query: impl Into<String>) {
        self.search_query = query.into();
        self.apply_secret_filters();
    }

    /// Whether the list searches the metadata cache for every local vault.
    #[must_use]
    pub const fn search_all_vaults(&self) -> bool {
        self.search_all_vaults
    }

    /// Load metadata summaries once when entering all-vault search.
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
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let mut summaries = Vec::new();
                for vault in &self.vaults {
                    summaries.extend(local.list_secrets(vault.id, None, false, None).await?);
                }
                self.cross_vault_secrets = summaries;
                self.search_all_vaults = true;
            }
            self.folder_scope = FolderScope::All;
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
        for hit in response
            .hits
            .into_iter()
            .filter(|hit| hit.source == "vault")
        {
            let vault = hit
                .source_id
                .as_deref()
                .and_then(|id| Id::parse_str(id).ok())
                .ok_or(ClientError::Decode)?;
            let id = Id::parse_str(&hit.id).map_err(|_| ClientError::Decode)?;
            let kind = match hit.kind.as_str() {
                "secret" => VaultSecretKind::Secret,
                "cert" => VaultSecretKind::Certificate,
                "key" => VaultSecretKind::Key,
                "login" => VaultSecretKind::Login,
                "note" => VaultSecretKind::Note,
                "passkey" => VaultSecretKind::Passkey,
                _ => return Err(ClientError::Decode),
            };
            summaries.push(remote.get_secret(vault, kind, id).await?.secret);
        }
        self.cross_vault_secrets = summaries;
        self.apply_secret_filters();
        Ok(())
    }

    /// Refresh vaults, items, groups, tags, icons, agent policies, and audit logs for the active mode.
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
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let status = remote.system_status().await?;
                self.remote_status = Some(status.clone());
                if status.locked {
                    self.wipe_remote_session_and_caches();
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
                self.folder_scope = FolderScope::All;
                self.tag_filter = None;
                self.selected_detail = None;
                self.selected_secret_icon_id = None;
                self.selected_secret_tags.clear();
                self.selected_attachments.clear();
                self.selected_versions.clear();
                self.hide_revealed();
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

        self.refresh_secrets().await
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
        self.folder_scope = FolderScope::All;
        self.tag_filter = None;
        self.selected_detail = None;
        self.selected_secret_icon_id = None;
        self.selected_secret_tags.clear();
        self.selected_attachments.clear();
        self.selected_versions.clear();
        self.hide_revealed();
        self.refresh_active().await?;
        Ok(created)
    }

    /// Select an active vault and refresh its secrets (wiping any previously revealed secret).
    ///
    /// # Errors
    /// Returns [`ClientError`] if listing secrets fails.
    pub async fn select_vault(&mut self, vault_id: Id) -> Result<(), ClientError> {
        self.hide_revealed();
        self.selected_vault_id = Some(vault_id);
        self.folder_scope = FolderScope::All;
        self.tag_filter = None;
        self.selected_detail = None;
        self.selected_secret_icon_id = None;
        self.selected_secret_tags.clear();
        self.selected_attachments.clear();
        self.selected_versions.clear();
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

    /// Loads and decrypts vault secret summaries, `secret_icon_ids`, and `secret_tags_by_id` once
    /// per vault load/mutation and caches them on [`Self`].
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked/sealed or IO fails.
    pub async fn refresh_vault_secrets(&mut self) -> Result<(), ClientError> {
        let Some(vault_id) = self.selected_vault_id else {
            self.all_vault_secrets.clear();
            self.secrets.clear();
            self.folders.clear();
            self.folder_icon_ids.clear();
            self.vault_tags.clear();
            self.secret_tags_by_id.clear();
            self.icons.clear();
            self.secret_icon_ids.clear();
            self.agent_policies.clear();
            self.agent_tokens.clear();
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
                            kind: None,
                            include_deleted: false,
                            query: None,
                        })
                        .await
                        .map_err(map_daemon_err)?
                    {
                        DaemonResponse::SecretsList(it) => it,
                        _ => return Err(ClientError::Io("unexpected daemon list secrets")),
                    };
                    self.folders.clear();
                    self.folder_icon_ids.clear();
                    self.vault_tags.clear();
                    self.secret_tags_by_id.clear();
                    self.icons.clear();
                    self.secret_icon_ids.clear();
                    self.all_vault_secrets = all_secrets;
                    self.apply_secret_filters();
                    let _ = self.refresh_agent_state(vault_id).await;
                } else {
                    let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                    self.folders = local.list_folders(vault_id, false).await?;

                    let raw_folders = local
                        .store()
                        .list_folders(local.tenant_id(), vault_id, false)
                        .await?;
                    self.folder_icon_ids =
                        raw_folders.into_iter().map(|f| (f.id, f.icon_id)).collect();

                    self.icons = local.list_icons(vault_id).await?;
                    let raw_secrets = local
                        .store()
                        .list_secrets(local.tenant_id(), vault_id, false)
                        .await?;
                    self.secret_icon_ids =
                        raw_secrets.into_iter().map(|i| (i.id, i.icon_id)).collect();

                    let all_secrets = local.list_secrets(vault_id, None, false, None).await?;
                    for item in &all_secrets {
                        if matches!(
                            item.secret_kind,
                            VaultSecretKind::Key | VaultSecretKind::Certificate
                        ) {
                            let detail = local.get_secret(vault_id, item.id).await?;
                            self.search_metadata
                                .insert(item.id, search_metadata(&detail));
                        }
                    }

                    let mut tag_set: BTreeSet<(String, Option<String>)> = BTreeSet::new();
                    let mut tags_by_id: HashMap<Id, Vec<(String, Option<String>)>> =
                        HashMap::with_capacity(all_secrets.len());
                    for it in &all_secrets {
                        if let Ok(tags) = local.list_secret_tags(vault_id, it.id).await {
                            let mut per_secret = Vec::with_capacity(tags.len());
                            for t in tags {
                                tag_set.insert((t.tag_key.clone(), t.tag_value.clone()));
                                per_secret.push((t.tag_key, t.tag_value));
                            }
                            tags_by_id.insert(it.id, per_secret);
                        }
                    }
                    self.vault_tags = tag_set.into_iter().collect();
                    self.secret_tags_by_id = tags_by_id;
                    self.all_vault_secrets = all_secrets;
                    self.apply_secret_filters();
                    let _ = self.refresh_agent_state(vault_id).await;
                }
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                self.folders = remote.list_folders(vault_id).await?;
                let all_secrets = remote.list_items(vault_id, None, false, None).await?;
                for item in &all_secrets {
                    if matches!(
                        item.secret_kind,
                        VaultSecretKind::Key | VaultSecretKind::Certificate
                    ) {
                        let detail = remote
                            .get_secret(vault_id, item.secret_kind, item.id)
                            .await?;
                        self.search_metadata
                            .insert(item.id, search_metadata(&detail));
                    }
                }
                self.folder_icon_ids.clear();
                self.vault_tags.clear();
                self.secret_tags_by_id.clear();
                self.icons.clear();
                self.secret_icon_ids.clear();
                self.agent_policies.clear();
                self.agent_tokens.clear();
                self.all_vault_secrets = all_secrets;
                self.apply_secret_filters();
            }
        }
        // Plain metadata tags are available in every mode, even without the local KV table.
        let mut tags: BTreeSet<_> = self.vault_tags.iter().cloned().collect();
        for item in &self.all_vault_secrets {
            let values = self.secret_tags_by_id.entry(item.id).or_default();
            for tag in &item.tags {
                let exists = values.iter().any(|(key, value)| match value {
                    Some(value) => format!("{key}={value}") == *tag,
                    None => key == tag,
                });
                if !exists {
                    values.push((tag.clone(), None));
                    tags.insert((tag.clone(), None));
                }
            }
        }
        self.vault_tags = tags.into_iter().collect();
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

    pub(crate) fn lookup_cached_secret_kind(&self, secret_id: Id) -> Option<VaultSecretKind> {
        if let Some(detail) = self
            .selected_detail
            .as_ref()
            .filter(|d| d.secret.id == secret_id)
        {
            return Some(detail.secret.secret_kind);
        }
        self.all_vault_secrets
            .iter()
            .find(|s| s.id == secret_id)
            .map(|s| s.secret_kind)
    }

    pub(crate) async fn resolve_remote_secret_kind(
        &self,
        remote: &RemoteClient,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<VaultSecretKind, ClientError> {
        if let Some(kind) = self.lookup_cached_secret_kind(secret_id) {
            return Ok(kind);
        }
        let all = remote.list_items(vault_id, None, true, None).await?;
        all.into_iter()
            .find(|s| s.id == secret_id)
            .map(|s| s.secret_kind)
            .ok_or(ClientError::NotFound)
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

fn search_metadata(detail: &SecretDetailDto) -> SearchMetadata {
    let mut metadata = SearchMetadata::default();
    if let Some(key) = &detail.key_meta {
        metadata.text = format!(
            "{} {} {}",
            key.fingerprint,
            key.algorithm,
            key.comment.as_deref().unwrap_or_default()
        )
        .to_ascii_lowercase();
        metadata.revoked = key.revoked_at.is_some();
    }
    if let Some(cert) = &detail.cert_meta {
        metadata.text = format!(
            "{} {} {} {}",
            cert.subject, cert.issuer, cert.serial, cert.fingerprint
        )
        .to_ascii_lowercase();
    }
    metadata
}

/// Validate a Litestream replica URL, rejecting inline credentials (`scheme://user:pass@host` /
/// `@` in authority) before generating, caching, or rendering YAML.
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

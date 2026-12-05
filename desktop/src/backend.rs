//! Unified async-backed desktop controller (`DesktopBackend`) bridging Rune UI state
//! to [`vaelguard_client::LocalVaultClient`], [`vaelguard_daemon::DaemonClient`],
//! [`vaelguard_client::RemoteClient`], and [`vaelguard_client::sync_vault`].
//!
//! All decrypted secret payloads, passphrases, OTP codes, generated secrets, passkey private
//! keys, `vgc_*` tokens, and API keys are stored strictly in zeroizing, `Debug`-redacted
//! types ([`SecretBytes`], [`SecretText`], [`KeyBytes`]) and never in bare `String`s.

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
    AgeExportTarget, AgeImportIdentity, AttachmentMetaSummary, ClientError, ClipboardBackend,
    ClipboardDigestMode, DbProfile, DetectedContainer, Fido2PrfProvider, Fido2TokenCliProvider,
    InMemoryClipboard, InitVgdbOptions, KeyringPurpose, LocalVaultClient, MergeReport,
    MergeStrategy, OsKeyringProvider, ProviderUnlockInputs, RemoteClient, SyncReport,
    SystemKeyringProvider, TimedClipboard, UnlockSlotHint, VaelguardConfig, VgdbContainerMode,
    YkmanCliProvider, YubiKeyProvider, check_password_offline_for_mode, default_config_path,
    export_vault_age as client_export_vault_age, generate_litestream_config,
    import_vault_age as client_import_vault_age, list_unlock_slot_hints,
    list_unlock_slot_hints_with_options, load_config, merge_vgdb as client_merge_vgdb,
    read_vgdb1_header_unverified, save_config, sidecar_lock_path, sniff_container_format,
    store_unlock_password_in_keyring, sync_vault, unlock_with_required_providers_with_options,
    upsert_slot_factor_hint, validate_config_path,
};
use vaelguard_core::api::{
    ApiKeyMetaDto, AuditEntryDto, CertMetaInputDto, CreateApiKeyRequestDto, CreateSecretRequestDto,
    CreateVaultRequestDto, CustomFieldKindDto, FolderDto, KeyFormatDto, KeyMetaInputDto,
    MeResponseDto, MemberDto, RevealSecretResponseDto, RoleDto, SecretDetailDto, SecretSummaryDto,
    SecretVersionMetaDto, SshKeyAlgDto, SshPrivateKeyDto, SystemStatusDto, TotpAlgDto,
    UpdateSecretRequestDto, VaultDto, VaultPayloadDto,
};
use vaelguard_core::{
    ActorKind, AuditOutcome, CertEncoding, CustomField, CustomFieldKind, EncryptionMode,
    GrantEffect, HotpConfig, Id, KeyBody, KeyBodyFormat, KeyBytes, KeyStatus, KeyUsage,
    KeyVisibility, LocalFactorKind, MAX_ATTACHMENT_BYTES, MAX_ICON_BYTES, PasskeyAlg, PasskeyBody,
    Payload, PayloadCodec, SecretBytes, SecretText, SshKeyAlg, SshPrivateKey, StoreKind, Timestamp,
    TotpAlg, VaultAgentPolicy, VaultAgentToken, VaultAuditInput, VaultIcon, VaultKind,
    VaultLocalUnlockSlot, VaultSecretKind, VaultSecretTag, VaultSlug, VaultStore, floor_micros,
    format_rfc3339_micros, parse_rfc3339_micros, validate_agent_policy,
};
use vaelguard_daemon::{
    AgentPolicyDto, DaemonClient, DaemonError, DaemonRequest, DaemonResponse, PingStatus,
    PolicyUpsertInput, UnlockedDbDto, WireFactorInput,
};
use vaelguard_seal::{
    BreachResult, CipherId, FactorManifest, GeneratedSecret, LocalFactorDescriptor,
    LocalFactorInput, LocalPasswordParams, PassphraseGenConfig, PasswordGenConfig, TotpCode,
    Vgdb1CipherSuite, generate_passphrase, generate_password, seal_local_mk_with_manifest,
    yubikey_domain_challenge,
};
use vaelguard_store_sqlite::{OpenOptions as SqliteOpenOptions, open_with_options};

/// Maximum permitted `.vgdb` source file size (`256 MiB`) for `merge_vgdb_file`.
const MAX_MERGE_VGDB_BYTES: usize = 256 * 1024 * 1024;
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

/// Decrypted custom field held in zeroizing buffers while Reveal is active.
pub struct RevealedCustomField {
    /// Non-secret field label.
    pub name: String,
    /// Display hint (`Text` or `Hidden`).
    pub kind: CustomFieldKind,
    /// Raw decrypted field bytes.
    pub value: SecretBytes,
    /// Precomputed UTF-8 display text for zero-allocation `view()` rendering.
    display_text: SecretText,
}

impl fmt::Debug for RevealedCustomField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealedCustomField")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("value", &"[redacted]")
            .finish()
    }
}

impl RevealedCustomField {
    /// Construct from a domain [`CustomField`].
    #[must_use]
    pub fn from_domain(field: CustomField) -> Self {
        let display_text = if let Ok(text) = std::str::from_utf8(field.value.expose()) {
            SecretText::from_utf8(text.as_bytes()).unwrap_or_default()
        } else {
            let mut buf = Zeroizing::new(String::new());
            let _ = write!(&mut buf, "<{} binary bytes>", field.value.len());
            SecretText::from_utf8(buf.as_bytes()).unwrap_or_default()
        };
        Self {
            name: field.name,
            kind: field.kind,
            value: field.value,
            display_text,
        }
    }

    /// Borrow the precomputed zeroizing display text without allocating in `view()`.
    #[must_use]
    pub fn as_display_text(&self) -> &str {
        self.display_text.as_str()
    }

    /// Return `true` if this field's value is valid UTF-8 and safe to copy in `view()`.
    #[must_use]
    pub fn is_copyable(&self) -> bool {
        std::str::from_utf8(self.value.expose()).is_ok()
    }

    /// Borrow copyable UTF-8 [`SecretText`] for timed clipboard copy.
    #[must_use]
    pub fn copyable_text(&self) -> Option<SecretText> {
        SecretText::from_utf8(self.value.expose()).ok()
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
    /// WebAuthn / FIDO2 passkey credential.
    Passkey {
        /// Relying Party domain.
        rp_id: SecretText,
        /// Relying Party display name.
        rp_name: SecretText,
        /// Account username.
        user_name: SecretText,
        /// Opaque user handle.
        user_handle: SecretBytes,
        /// Credential identifier.
        credential_id: SecretBytes,
        /// Signing algorithm.
        alg: PasskeyAlg,
        /// 32-byte private key scalar or seed.
        private_key: KeyBytes,
        /// Public key bytes.
        public_key: Vec<u8>,
        /// Signature counter.
        sign_count: u32,
        /// Backup eligibility flag.
        backup_eligible: bool,
        /// Backup state flag.
        backup_state: bool,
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
            Self::Passkey {
                alg,
                sign_count,
                backup_eligible,
                backup_state,
                ..
            } => f
                .debug_struct("RevealedPayload::Passkey")
                .field("alg", alg)
                .field("sign_count", sign_count)
                .field("backup_eligible", backup_eligible)
                .field("backup_state", backup_state)
                .field("private_key", &"[redacted]")
                .finish(),
        }
    }
}

/// Active revealed entry state, wiped on Hide, entry switch, mode switch, or `lock()`.
pub struct RevealedSecret {
    /// Secret UUID.
    pub secret_id: Id,
    /// Secret kind.
    pub secret_kind: VaultSecretKind,
    /// Version number decrypted.
    pub version_num: u64,
    /// Zeroizing decrypted payload.
    pub payload: RevealedPayload,
    /// Encrypted custom fields decoded alongside this secret.
    pub custom_fields: Vec<RevealedCustomField>,
    /// Whether the login entry configures RFC 6238 TOTP.
    pub has_totp: bool,
    /// Whether the login entry configures RFC 4226 HOTP.
    pub has_hotp: bool,
    /// Current HOTP counter when `has_hotp` is true.
    pub hotp_counter: Option<u64>,
    /// Precomputed zeroizing display buffer for UI rendering (`&str` with zero frame allocations).
    display_text: SecretText,
}

impl fmt::Debug for RevealedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealedSecret")
            .field("secret_id", &self.secret_id)
            .field("secret_kind", &self.secret_kind)
            .field("version_num", &self.version_num)
            .field("payload", &self.payload)
            .field("custom_field_count", &self.custom_fields.len())
            .field("has_totp", &self.has_totp)
            .field("has_hotp", &self.has_hotp)
            .field("display_text", &"[redacted]")
            .finish()
    }
}

impl RevealedSecret {
    /// Convert a decoded domain [`Payload`] into a zeroizing [`RevealedSecret`].
    #[must_use]
    pub fn from_payload(secret_id: Id, version_num: u64, payload: Payload) -> Self {
        let mut custom_fields_raw: Vec<CustomField> = Vec::new();
        let mut hotp_cfg: Option<HotpConfig> = None;

        let base_payload = match payload {
            Payload::Extended {
                inner,
                custom_fields,
                hotp,
                ..
            } => {
                custom_fields_raw = custom_fields;
                hotp_cfg = hotp;
                *inner
            }
            other => other,
        };

        let mut has_totp = false;
        let has_hotp = hotp_cfg.is_some();
        let hotp_counter = hotp_cfg.as_ref().map(|h| h.counter);

        let (secret_kind, revealed_payload) = match base_payload {
            Payload::Secret(s) => (
                VaultSecretKind::Secret,
                match s {
                    vaelguard_core::SecretBody::Opaque(value) => {
                        RevealedPayload::SecretOpaque { value }
                    }
                    vaelguard_core::SecretBody::KvFields(fields) => RevealedPayload::SecretKv {
                        fields: fields
                            .into_iter()
                            .map(|f| RevealedSecretField {
                                name: f.name,
                                value: f.value,
                            })
                            .collect(),
                    },
                },
            ),
            Payload::Login(l) => {
                has_totp = l.totp.is_some();
                custom_fields_raw.extend(l.custom_fields);
                let username = SecretText::from_utf8(l.username.expose()).unwrap_or_default();
                let password = SecretText::from_utf8(l.password.expose()).unwrap_or_default();
                let notes = SecretText::from_utf8(l.notes.expose()).unwrap_or_default();
                (
                    VaultSecretKind::Login,
                    RevealedPayload::Login {
                        username,
                        password,
                        urls: l.urls,
                        totp_secret: l.totp.map(|t| t.secret),
                        notes,
                    },
                )
            }
            Payload::Certificate(c) => (
                VaultSecretKind::Certificate,
                RevealedPayload::Certificate {
                    encoding: c.encoding,
                    leaf: c.leaf,
                    chain_len: c.chain.len(),
                },
            ),
            Payload::Key(k) => {
                let revealed_key = match k.format {
                    vaelguard_core::KeyBodyFormat::GenericRaw(bytes) => RevealedPayload::Key {
                        key_usage: k.key_usage,
                        visibility: k.visibility,
                        algorithm: k.algorithm,
                        public_blob: None,
                        comment: None,
                        private_material: Some(bytes),
                    },
                    vaelguard_core::KeyBodyFormat::SshParsed {
                        pub_blob,
                        comment,
                        private,
                        ..
                    } => {
                        let private_material = private.map(|p| match p {
                            vaelguard_core::SshPrivateKey::Ed25519 { seed } => {
                                SecretBytes::from_slice(seed.expose())
                            }
                            vaelguard_core::SshPrivateKey::EcdsaNistP256 { scalar } => {
                                SecretBytes::from_slice(scalar.expose())
                            }
                            vaelguard_core::SshPrivateKey::Rsa { p_be, .. } => p_be,
                        });
                        RevealedPayload::Key {
                            key_usage: k.key_usage,
                            visibility: k.visibility,
                            algorithm: k.algorithm,
                            public_blob: Some(pub_blob),
                            comment: (!comment.is_empty()).then_some(comment),
                            private_material,
                        }
                    }
                    vaelguard_core::KeyBodyFormat::Unified(u) => RevealedPayload::Key {
                        key_usage: k.key_usage,
                        visibility: k.visibility,
                        algorithm: k.algorithm,
                        public_blob: u.public_key,
                        comment: (!u.comment.is_empty()).then_some(u.comment),
                        private_material: u.private_key,
                    },
                };
                (VaultSecretKind::Key, revealed_key)
            }
            Payload::Note(n) => {
                custom_fields_raw.extend(n.custom_fields);
                (
                    VaultSecretKind::Note,
                    RevealedPayload::Note {
                        body: SecretText::from_utf8(n.body.expose()).unwrap_or_default(),
                        tags: n.tags,
                    },
                )
            }
            Payload::Passkey(p) => {
                custom_fields_raw.extend(p.custom_fields);
                (
                    VaultSecretKind::Passkey,
                    RevealedPayload::Passkey {
                        rp_id: p.rp_id,
                        rp_name: p.rp_name,
                        user_name: p.user_name,
                        user_handle: p.user_handle,
                        credential_id: p.credential_id,
                        alg: p.alg,
                        private_key: p.private_key,
                        public_key: p.public_key,
                        sign_count: p.sign_count,
                        backup_eligible: p.backup_eligible,
                        backup_state: p.backup_state,
                    },
                )
            }
            _ => (
                VaultSecretKind::Secret,
                RevealedPayload::SecretOpaque {
                    value: SecretBytes::new(Vec::new()),
                },
            ),
        };

        let custom_fields = custom_fields_raw
            .into_iter()
            .map(RevealedCustomField::from_domain)
            .collect();
        let display_text = format_revealed_display_text(&revealed_payload);
        Self {
            secret_id,
            secret_kind,
            version_num,
            payload: revealed_payload,
            custom_fields,
            has_totp,
            has_hotp,
            hotp_counter,
            display_text,
        }
    }

    /// Convert a decoded [`VaultPayloadDto`] into a zeroizing [`RevealedSecret`].
    #[must_use]
    pub fn from_dto(secret_id: Id, version_num: u64, dto: VaultPayloadDto) -> Self {
        let secret_kind = dto.secret_kind();
        let mut has_totp = false;
        let mut custom_fields_raw: Vec<RevealedCustomField> = Vec::new();
        let payload = match dto {
            VaultPayloadDto::Secret(s) => match s {
                vaelguard_core::api::SecretPayloadDto::Opaque { value, .. } => {
                    RevealedPayload::SecretOpaque {
                        value: value.into_inner(),
                    }
                }
                vaelguard_core::api::SecretPayloadDto::KvFields { fields, .. } => {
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
            VaultPayloadDto::Login(l) => {
                has_totp = l.totp.is_some();
                custom_fields_raw = l
                    .custom_fields
                    .into_iter()
                    .map(|cf| {
                        RevealedCustomField::from_domain(CustomField {
                            name: cf.name,
                            kind: match cf.kind {
                                CustomFieldKindDto::Hidden => CustomFieldKind::Hidden,
                                CustomFieldKindDto::Text => CustomFieldKind::Text,
                            },
                            value: cf.value.into_inner(),
                        })
                    })
                    .collect();
                RevealedPayload::Login {
                    username: l.username.into_inner(),
                    password: l.password.into_inner(),
                    urls: l
                        .urls
                        .into_iter()
                        .map(vaelguard_core::api::WireSecretText::into_inner)
                        .collect(),
                    totp_secret: l.totp.map(|t| t.secret.into_inner()),
                    notes: l.notes.into_inner(),
                }
            }
            VaultPayloadDto::Certificate(c) => RevealedPayload::Certificate {
                encoding: c.encoding,
                leaf: c.leaf.0,
                chain_len: c.chain.len(),
            },
            VaultPayloadDto::Key(k) => match k.body {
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
                KeyFormatDto::Unified {
                    public_key,
                    private_key,
                    comment,
                    ..
                } => RevealedPayload::Key {
                    key_usage: k.key_usage,
                    visibility: k.visibility,
                    algorithm: k.algorithm,
                    public_blob: public_key.map(|b| b.0),
                    comment: (!comment.is_empty()).then_some(comment),
                    private_material: private_key
                        .map(vaelguard_core::api::WireSecretBytes::into_inner),
                },
            },
            VaultPayloadDto::Note(n) => {
                custom_fields_raw = n
                    .custom_fields
                    .into_iter()
                    .map(|cf| {
                        RevealedCustomField::from_domain(CustomField {
                            name: cf.name,
                            kind: match cf.kind {
                                CustomFieldKindDto::Hidden => CustomFieldKind::Hidden,
                                CustomFieldKindDto::Text => CustomFieldKind::Text,
                            },
                            value: cf.value.into_inner(),
                        })
                    })
                    .collect();
                RevealedPayload::Note {
                    body: n.body.into_inner(),
                    tags: n
                        .tags
                        .into_iter()
                        .map(vaelguard_core::api::WireSecretText::into_inner)
                        .collect(),
                }
            }
        };
        let display_text = format_revealed_display_text(&payload);
        Self {
            secret_id,
            secret_kind,
            version_num,
            payload,
            custom_fields: custom_fields_raw,
            has_totp,
            has_hotp: false,
            hotp_counter: None,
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
            RevealedPayload::Passkey { credential_id, .. } => {
                Some(hex_encode_lower_secret(credential_id.expose()))
            }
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
            RevealedPayload::Passkey {
                alg, sign_count, ..
            } => {
                let alg_str = match alg {
                    PasskeyAlg::Es256 => "ES256",
                    PasskeyAlg::Ed25519 => "Ed25519",
                };
                format!("Passkey ({alg_str}, sign_count={sign_count}): ••••••••••••")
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
    fn from_local(p: &VaultAgentPolicy) -> Result<Self, ClientError> {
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

    fn from_daemon(d: AgentPolicyDto) -> Self {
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
    fn from_local(t: VaultAgentToken) -> Result<Self, ClientError> {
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
    fn from_local(a: vaelguard_core::VaultAudit) -> Result<Self, ClientError> {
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

fn validate_key_algorithm_fips(key_usage: KeyUsage, algorithm: &str) -> Result<(), ClientError> {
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

fn validate_desktop_secret_request_fips(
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

fn validate_desktop_payload_fips(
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

fn decimal_len(mut n: usize) -> usize {
    if n == 0 {
        return 1;
    }
    let mut digits = 0;
    while n > 0 {
        n /= 10;
        digits += 1;
    }
    digits
}

fn exact_revealed_display_len(payload: &RevealedPayload) -> usize {
    match payload {
        RevealedPayload::SecretOpaque { value } => {
            if let Ok(text) = std::str::from_utf8(value.expose()) {
                text.len()
            } else {
                "<".len() + decimal_len(value.len()) + " binary bytes>".len()
            }
        }
        RevealedPayload::SecretKv { fields } => fields
            .iter()
            .enumerate()
            .map(|(idx, field)| {
                let sep = usize::from(idx > 0);
                let val_len = if let Ok(val) = std::str::from_utf8(field.value.expose()) {
                    val.len()
                } else {
                    "<".len() + decimal_len(field.value.len()) + " bytes>".len()
                };
                sep + field.name.len() + ": ".len() + val_len
            })
            .sum(),
        RevealedPayload::Login {
            username,
            password,
            urls,
            notes,
            ..
        } => {
            let mut total = "Username: ".len()
                + username.as_str().len()
                + "\nPassword: ".len()
                + password.as_str().len();
            if !urls.is_empty() {
                total += "\nURLs: ".len();
                for (idx, u) in urls.iter().enumerate() {
                    if idx > 0 {
                        total += ", ".len();
                    }
                    total += u.as_str().len();
                }
            }
            if !notes.is_empty() {
                total += "\nNotes: ".len() + notes.as_str().len();
            }
            total
        }
        RevealedPayload::Certificate {
            encoding,
            leaf,
            chain_len,
        } => {
            "Encoding: ".len()
                + encoding.as_str().len()
                + "\nLeaf Size: ".len()
                + decimal_len(leaf.len())
                + " bytes\nChain Entries: ".len()
                + decimal_len(*chain_len)
        }
        RevealedPayload::Key {
            key_usage,
            visibility,
            algorithm,
            comment,
            private_material,
            ..
        } => {
            let priv_len = if let Some(pm) = private_material {
                decimal_len(pm.len()) + " bytes decrypted".len()
            } else {
                "None (public only)".len()
            };
            "Usage: ".len()
                + key_usage.as_str().len()
                + "\nVisibility: ".len()
                + visibility.as_str().len()
                + "\nAlgorithm: ".len()
                + algorithm.len()
                + "\nComment: ".len()
                + comment.as_deref().unwrap_or("—").len()
                + "\nPrivate Material: ".len()
                + priv_len
        }
        RevealedPayload::Note { body, .. } => body.as_str().len(),
        RevealedPayload::Passkey {
            rp_id,
            rp_name,
            user_name,
            user_handle,
            credential_id,
            alg,
            private_key,
            sign_count,
            ..
        } => {
            let alg_len = match alg {
                PasskeyAlg::Es256 => "ES256".len(),
                PasskeyAlg::Ed25519 => "Ed25519".len(),
            };
            let mut total = "RP ID: ".len() + rp_id.as_str().len() + "\n".len();
            if !rp_name.is_empty() {
                total += "RP Name: ".len() + rp_name.as_str().len() + "\n".len();
            }
            total += "User: ".len() + user_name.as_str().len() + "\n".len();
            total += "Algorithm: ".len()
                + alg_len
                + " | Sign Count: ".len()
                + decimal_len(*sign_count as usize)
                + "\n".len();
            total += "User Handle: ".len() + user_handle.expose().len() * 2;
            total += "\nCredential ID: ".len() + credential_id.expose().len() * 2;
            total += "\nPrivate Key: [protected, ".len()
                + decimal_len(private_key.expose().len())
                + " bytes]".len();
            total
        }
    }
}

fn format_revealed_display_text(payload: &RevealedPayload) -> SecretText {
    let exact_len = exact_revealed_display_len(payload);
    let mut raw = String::new();
    raw.reserve_exact(exact_len);
    let mut buf = Zeroizing::new(raw);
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
        RevealedPayload::Passkey {
            rp_id,
            rp_name,
            user_name,
            user_handle,
            credential_id,
            alg,
            private_key,
            sign_count,
            ..
        } => {
            let alg_str = match alg {
                PasskeyAlg::Es256 => "ES256",
                PasskeyAlg::Ed25519 => "Ed25519",
            };
            let _ = writeln!(&mut buf, "RP ID: {}", rp_id.as_str());
            if !rp_name.is_empty() {
                let _ = writeln!(&mut buf, "RP Name: {}", rp_name.as_str());
            }
            let _ = writeln!(&mut buf, "User: {}", user_name.as_str());
            let _ = writeln!(&mut buf, "Algorithm: {alg_str} | Sign Count: {sign_count}");
            let _ = write!(&mut buf, "User Handle: ");
            append_hex_lower(&mut buf, user_handle.expose());
            let _ = write!(&mut buf, "\nCredential ID: ");
            append_hex_lower(&mut buf, credential_id.expose());
            let _ = write!(
                &mut buf,
                "\nPrivate Key: [protected, {} bytes]",
                private_key.expose().len()
            );
        }
    }
    SecretText::from_utf8(buf.as_bytes()).unwrap_or_default()
}

fn append_hex_lower(out: &mut Zeroizing<String>, bytes: &[u8]) {
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
}

fn hex_encode_lower_secret(bytes: &[u8]) -> SecretText {
    let mut out = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    append_hex_lower(&mut out, bytes);
    SecretText::from_utf8(out.as_bytes()).unwrap_or_default()
}

fn map_daemon_err(err: DaemonError) -> ClientError {
    match err {
        DaemonError::Unauthorized(m) => {
            let _ = m;
            ClientError::AuthFailed
        }
        DaemonError::Forbidden(_) => ClientError::Forbidden,
        DaemonError::FipsDisallowed(m) => ClientError::FipsDisallowed(m),
        DaemonError::NotFound(_) => ClientError::NotFound,
        DaemonError::Conflict => ClientError::Conflict,
        DaemonError::KeyRevoked => ClientError::KeyRevoked,
        DaemonError::Locked(_) => ClientError::Locked,
        DaemonError::InvalidInput(m) => ClientError::InvalidInput(m),
        DaemonError::Timeout(m) => ClientError::Timeout(m),
        DaemonError::Unavailable(m) => ClientError::Unavailable(m),
        DaemonError::Protocol(m) | DaemonError::Io(m) => ClientError::Io(m),
        DaemonError::AlreadyRunning => ClientError::Conflict,
        DaemonError::Client(e) => e,
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

/// Unified desktop controller bridging Local `.vgdb` vaults, shared `vaelguard-daemon`,
/// Remote HTTP server, `age` export/import, `.vgdb` merge, and Agent Policies.
pub struct DesktopBackend {
    mode: BackendMode,
    config_path: Option<PathBuf>,
    config: VaelguardConfig,
    active_db_alias: Option<String>,
    local: Option<LocalVaultClient>,
    local_db_path: Option<PathBuf>,
    detected_container: Option<ContainerProbe>,
    local_clipboard: TimedClipboard,
    use_daemon: bool,
    daemon_runtime_dir: Option<PathBuf>,
    daemon: Option<DaemonClient>,
    daemon_ping: Option<PingStatus>,
    daemon_unlocked: bool,
    yubikey_provider: Option<Arc<dyn YubiKeyProvider>>,
    fido2_provider: Option<Arc<dyn Fido2PrfProvider>>,
    keyring_provider: Option<Arc<dyn OsKeyringProvider>>,
    remote: Option<RemoteClient>,
    remote_me: Option<MeResponseDto>,
    remote_status: Option<SystemStatusDto>,
    vaults: Vec<VaultSummary>,
    remote_vaults: Vec<VaultSummary>,
    selected_vault_id: Option<Id>,
    folders: Vec<FolderDto>,
    folder_icon_ids: HashMap<Id, Option<String>>,
    selected_folder_id: Option<Id>,
    kind_filter: Option<VaultSecretKind>,
    tag_filter: Option<(String, Option<String>)>,
    vault_tags: Vec<(String, Option<String>)>,
    secret_tags_by_id: HashMap<Id, Vec<(String, Option<String>)>>,
    icons: Vec<VaultIcon>,
    secret_icon_ids: HashMap<Id, Option<String>>,
    search_query: String,
    all_vault_secrets: Vec<SecretSummaryDto>,
    secrets: Vec<SecretSummaryDto>,
    vault_refresh_count: u64,
    selected_detail: Option<SecretDetailDto>,
    selected_secret_icon_id: Option<String>,
    selected_secret_tags: Vec<VaultSecretTag>,
    selected_attachments: Vec<AttachmentMetaSummary>,
    selected_versions: Vec<SecretVersionMetaDto>,
    revealed: Option<RevealedSecret>,
    totp_code: Option<TotpCode>,
    totp_expires_at: Option<u64>,
    totp_ttl_label: String,
    hotp_code: Option<SecretText>,
    generated_secret: Option<GeneratedSecret>,
    generated_entropy_label: String,
    breach_result: Option<BreachResult>,
    unlock_slots: Vec<VaultLocalUnlockSlot>,
    agent_policies: Vec<AgentPolicySummary>,
    agent_tokens: Vec<AgentTokenSummary>,
    last_issued_agent_token: Option<IssuedAgentToken>,
    api_keys: Vec<ApiKeyMetaDto>,
    last_created_api_key: Option<CreatedApiKey>,
    roles: Vec<RoleDto>,
    members: Vec<MemberDto>,
    audit: Vec<AuditSummary>,
    remote_audit: Vec<AuditSummary>,
    last_sync_report: Option<SyncReport>,
    last_merge_report: Option<MergeReport>,
    last_litestream_yaml: Option<String>,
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
            remote_me: None,
            remote_status: None,
            vaults: Vec::new(),
            remote_vaults: Vec::new(),
            selected_vault_id: None,
            folders: Vec::new(),
            folder_icon_ids: HashMap::new(),
            selected_folder_id: None,
            kind_filter: None,
            tag_filter: None,
            vault_tags: Vec::new(),
            secret_tags_by_id: HashMap::new(),
            icons: Vec::new(),
            secret_icon_ids: HashMap::new(),
            search_query: String::new(),
            all_vault_secrets: Vec::new(),
            secrets: Vec::new(),
            vault_refresh_count: 0,
            selected_detail: None,
            selected_secret_icon_id: None,
            selected_secret_tags: Vec::new(),
            selected_attachments: Vec::new(),
            selected_versions: Vec::new(),
            revealed: None,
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
    /// Uses [`sniff_container_format`] and [`read_vgdb1_header_unverified`]
    /// (`Vgdb1Header::decode_unverified`).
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

    fn refresh_detected_container(&mut self) {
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

    /// Place `secret` onto Desktop's local [`TimedClipboard`] with `ttl` auto-clear, enforcing
    /// `ClipboardDigestMode::HmacSha256` whenever [`Self::has_active_fips_session`] is `true`.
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

    /// Active secret kind filter (`None` means all 6 kinds).
    #[must_use]
    pub const fn kind_filter(&self) -> Option<VaultSecretKind> {
        self.kind_filter
    }

    /// Active group/folder filter ID (`None` means all groups).
    #[must_use]
    pub const fn selected_folder_id(&self) -> Option<Id> {
        self.selected_folder_id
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

    /// Immediately wipe all transient decrypted/sensitive buffers (revealed payload, OTP codes,
    /// generated passwords, show-once API keys, and show-once `vgc_*` tokens).
    pub fn wipe_transient_secrets(&mut self) {
        self.revealed = None;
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

    /// Immediately wipe any decrypted/revealed secret and OTP buffers from memory.
    pub fn hide_revealed(&mut self) {
        self.revealed = None;
        self.totp_code = None;
        self.totp_expires_at = None;
        self.totp_ttl_label.clear();
        self.hotp_code = None;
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

    fn wipe_active_view_cache(&mut self) {
        self.wipe_transient_secrets();
        self.search_query.clear();
        self.vaults.clear();
        self.all_vault_secrets.clear();
        self.secrets.clear();
        self.folders.clear();
        self.folder_icon_ids.clear();
        self.selected_folder_id = None;
        self.kind_filter = None;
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

    fn wipe_local_session_and_caches(&mut self) {
        if let Some(ref mut local) = self.local {
            local.lock();
        }
        self.local = None;
        self.daemon_unlocked = false;
        self.unlock_slots.clear();
        self.wipe_active_view_cache();
    }

    fn wipe_remote_session_and_caches(&mut self) {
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
        self.remote_me = None;
        self.remote_status = None;
        self.wipe_remote_session_and_caches();
    }

    /// Re-compute [`Self::secrets`] purely in memory from the cached vault secret list using the
    /// active kind, folder, search-query, and KV tag filters (zero SQLite queries or decryption).
    pub fn apply_secret_filters(&mut self) {
        let q_trimmed = self.search_query.trim();
        let q_lower = (!q_trimmed.is_empty()).then(|| q_trimmed.to_ascii_lowercase());
        let kind_filter = self.kind_filter;
        let folder_filter = self.selected_folder_id;
        let tag_filter = self.tag_filter.as_ref();

        self.secrets = self
            .all_vault_secrets
            .iter()
            .filter(|it| {
                if let Some(k) = kind_filter
                    && it.secret_kind != k
                {
                    return false;
                }
                if let Some(fid) = folder_filter
                    && it.folder_id != Some(fid)
                {
                    return false;
                }
                if let Some(ref q) = q_lower {
                    let path_match = it.path.to_ascii_lowercase().contains(q.as_str());
                    let title_match = it
                        .title
                        .as_deref()
                        .is_some_and(|t| t.to_ascii_lowercase().contains(q.as_str()));
                    if !path_match && !title_match {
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
    }

    /// Update the secret kind filter (`None` = All) in memory.
    pub fn set_kind_filter(&mut self, kind: Option<VaultSecretKind>) {
        self.kind_filter = kind;
        self.apply_secret_filters();
    }

    /// Update the active group/folder filter (`None` = All groups) in memory.
    pub fn set_folder_filter(&mut self, folder_id: Option<Id>) {
        self.selected_folder_id = folder_id;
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

    // -----------------------------------------------------------------------
    // Multi-.vgdb Configuration Profiles (`config.json`)
    // -----------------------------------------------------------------------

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

    /// Attach an existing `.vgdb` file under `alias` in [`VaelguardConfig`] and persist `config.json`.
    ///
    /// # Errors
    /// Returns [`ClientError`] if alias/path is invalid or saving fails.
    pub fn attach_vgdb(
        &mut self,
        alias: &str,
        path: impl AsRef<Path>,
        default_vault: Option<&str>,
        litestream: bool,
    ) -> Result<(), ClientError> {
        let alias = alias.trim();
        VaultSlug::parse(alias)?;
        let p = path.as_ref();
        validate_config_path(p)?;
        let default_vault_clean = default_vault
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| VaultSlug::parse(s).map(|v| v.as_str().to_owned()))
            .transpose()?;

        self.config.databases.insert(
            alias.to_owned(),
            DbProfile {
                path: p.to_path_buf(),
                default_vault: default_vault_clean,
                litestream,
            },
        );
        if self.config.active_db.is_none() {
            self.config.active_db = Some(alias.to_owned());
            self.active_db_alias = Some(alias.to_owned());
            self.local_db_path = Some(p.to_path_buf());
            self.refresh_detected_container();
        }
        if self.config_path.is_some() {
            self.save_config()?;
        }
        Ok(())
    }

    /// Remove a `.vgdb` profile alias from [`VaelguardConfig`].
    ///
    /// # Errors
    /// Returns [`ClientError::NotFound`] if the alias does not exist, or [`ClientError`] on save error.
    pub fn remove_vgdb_profile(&mut self, alias: &str) -> Result<(), ClientError> {
        if self.config.databases.remove(alias).is_none() {
            return Err(ClientError::NotFound);
        }
        self.lock();
        if self.active_db_alias.as_deref() == Some(alias) {
            self.active_db_alias = self.config.databases.keys().next().cloned();
            self.config.active_db = self.active_db_alias.clone();
            self.local_db_path = self
                .active_db_alias
                .as_deref()
                .and_then(|a| self.config.databases.get(a))
                .map(|p| p.path.clone());
            self.refresh_detected_container();
        }
        if self.config_path.is_some() {
            self.save_config()?;
        }
        Ok(())
    }

    /// Switch the active `.vgdb` profile, locking the previous direct session, wiping all
    /// transient secrets, and checking whether the shared daemon already holds the target unlocked.
    ///
    /// # Errors
    /// Returns [`ClientError::NotFound`] if `alias` is unknown.
    pub async fn switch_vgdb_profile(&mut self, alias: &str) -> Result<PathBuf, ClientError> {
        let profile = self
            .config
            .databases
            .get(alias)
            .ok_or(ClientError::NotFound)?
            .clone();

        self.wipe_local_session_and_caches();

        self.active_db_alias = Some(alias.to_owned());
        self.config.active_db = Some(alias.to_owned());
        self.local_db_path = Some(profile.path.clone());
        self.refresh_detected_container();
        if let Some(ref dv) = profile.default_vault {
            self.config.active_vault = Some(dv.clone());
        }
        if self.config_path.is_some() {
            self.save_config()?;
        }

        if self.use_daemon && self.daemon.is_some() {
            let _ = self.sync_daemon_unlocked_status().await;
            if self.daemon_unlocked {
                self.refresh_active().await?;
            }
        }
        self.sync_local_clipboard_digest_mode().await;
        Ok(profile.path)
    }

    // -----------------------------------------------------------------------
    // Shared Local Daemon Connection (`vaelguard-daemon`)
    // -----------------------------------------------------------------------

    /// Connect to a running `vaelguard-daemon` via `DaemonClient::connect_human` (or `connect_human_default`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on missing `daemon.token`, socket unavailability, or peer UID mismatch.
    pub async fn connect_daemon(
        &mut self,
        runtime_dir: Option<&Path>,
    ) -> Result<PingStatus, ClientError> {
        let mut client = match runtime_dir {
            Some(dir) => DaemonClient::connect_human(dir).await,
            None => DaemonClient::connect_human_default().await,
        }
        .map_err(map_daemon_err)?;

        let ping = match client
            .request(&DaemonRequest::Ping)
            .await
            .map_err(map_daemon_err)?
        {
            DaemonResponse::Ping(st) => st,
            _ => return Err(ClientError::Io("unexpected daemon ping response")),
        };

        self.wipe_local_session_and_caches();
        self.daemon_runtime_dir = runtime_dir.map(Path::to_path_buf);
        self.daemon = Some(client);
        self.daemon_ping = Some(ping.clone());
        self.use_daemon = true;

        if self.local_db_path.is_none()
            && let Some(first_db) = ping.unlocked_dbs.first()
        {
            self.local_db_path = Some(first_db.clone());
        }
        self.refresh_detected_container();
        self.update_daemon_unlocked_from_ping(&ping);
        self.sync_local_clipboard_digest_mode().await;
        if self.daemon_unlocked && self.local.is_none() {
            self.mode = BackendMode::Local;
            self.refresh_active().await?;
        }
        Ok(ping)
    }

    /// Disconnect from `vaelguard-daemon` (without shutting down the daemon itself) and lock
    /// the local session so all cached vault/policy/icon state is cleared.
    pub fn disconnect_daemon(&mut self) {
        self.daemon = None;
        self.daemon_ping = None;
        self.daemon_unlocked = false;
        self.use_daemon = false;
        self.lock();
    }

    fn update_daemon_unlocked_from_ping(&mut self, ping: &PingStatus) {
        self.daemon_unlocked = self.local_db_path.as_ref().is_some_and(|p| {
            let canon = std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
            ping.unlocked_dbs.iter().any(|u| u == p || u == &canon)
        });
    }

    async fn sync_daemon_unlocked_status(&mut self) -> Result<(), ClientError> {
        let Some(ref mut daemon) = self.daemon else {
            self.daemon_unlocked = false;
            return Ok(());
        };
        let ping = match daemon
            .request(&DaemonRequest::Ping)
            .await
            .map_err(map_daemon_err)?
        {
            DaemonResponse::Ping(st) => st,
            _ => return Err(ClientError::Io("unexpected daemon ping response")),
        };
        self.daemon_ping = Some(ping.clone());
        self.update_daemon_unlocked_from_ping(&ping);
        Ok(())
    }

    /// Place a secret on the shared `vaelguard-daemon` timed clipboard (`daemon.sock`).
    ///
    /// # Errors
    /// Returns [`ClientError`] if daemon is disconnected or IPC fails.
    pub async fn daemon_clipboard_set(
        &mut self,
        secret: &SecretText,
        ttl_secs: Option<u64>,
    ) -> Result<(), ClientError> {
        let daemon = self
            .daemon
            .as_mut()
            .ok_or(ClientError::Unavailable("daemon not connected"))?;
        let _ = daemon
            .request(&DaemonRequest::ClipboardSet {
                secret: secret.clone(),
                ttl_secs,
            })
            .await
            .map_err(map_daemon_err)?;
        Ok(())
    }

    /// Clear the shared `vaelguard-daemon` timed clipboard immediately.
    ///
    /// # Errors
    /// Returns [`ClientError`] if daemon is disconnected or IPC fails.
    pub async fn daemon_clipboard_clear(&mut self) -> Result<(), ClientError> {
        let daemon = self
            .daemon
            .as_mut()
            .ok_or(ClientError::Unavailable("daemon not connected"))?;
        let _ = daemon
            .request(&DaemonRequest::ClipboardClear)
            .await
            .map_err(map_daemon_err)?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Local Single-User 1-File / Multi-.vgdb Init & Multi-Factor Unlock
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
        self.refresh_detected_container();
        self.sync_local_clipboard_digest_mode().await;
        self.hide_revealed();
        self.refresh_active().await?;
        Ok(())
    }

    /// Initialize a brand-new `.vgdb` database via [`LocalVaultClient::init_vgdb`] (creating the
    /// `"default"` personal vault automatically), optionally attach it to `config.json`, and
    /// optionally enroll OS Keyring / FIDO2 PRF factors or cache the unlock password in OS Keyring
    /// (enforcing the anti-collapse guard via [`store_unlock_password_in_keyring`]).
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid factors, anti-collapse refusal, or DB/config error.
    #[allow(clippy::too_many_arguments)]
    pub async fn init_vgdb(
        &mut self,
        alias: Option<&str>,
        path: impl AsRef<Path>,
        slot_label: &str,
        passphrase: Option<&SecretBytes>,
        keyfile_path: Option<&Path>,
        recovery_key: Option<&KeyBytes>,
        use_os_keyring_factor: bool,
        cache_password_in_keyring: bool,
        fido2_prf_factor: Option<&KeyBytes>,
        password_params: LocalPasswordParams,
        litestream_managed: bool,
    ) -> Result<(), ClientError> {
        self.init_vgdb_with_factors(
            alias,
            path,
            slot_label,
            passphrase,
            keyfile_path,
            recovery_key,
            use_os_keyring_factor,
            cache_password_in_keyring,
            fido2_prf_factor,
            password_params,
            litestream_managed,
            false,
            1,
            false,
            None,
        )
        .await
    }

    /// Initialize a brand-new `.vgdb` database with optional hardware (`YubiKeyChallenge` &
    /// `Fido2HmacSecret`) enrollment, pre-validating alias/path/anti-collapse/factors BEFORE
    /// creating any `.vgdb` file on disk so failed creation never leaves an orphan database.
    ///
    /// Defaults to [`VgdbContainerMode::Vgdb1Default`] (or [`VgdbContainerMode::PlainSqlite`] when
    /// `litestream_managed == true`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on validation, anti-collapse, hardware provider, or DB/config error.
    #[allow(clippy::too_many_arguments)]
    pub async fn init_vgdb_with_factors(
        &mut self,
        alias: Option<&str>,
        path: impl AsRef<Path>,
        slot_label: &str,
        passphrase: Option<&SecretBytes>,
        keyfile_path: Option<&Path>,
        recovery_key: Option<&KeyBytes>,
        use_os_keyring_factor: bool,
        cache_password_in_keyring: bool,
        fido2_prf_factor: Option<&KeyBytes>,
        password_params: LocalPasswordParams,
        litestream_managed: bool,
        use_yubikey_factor: bool,
        yubikey_slot: u8,
        use_fido2_factor: bool,
        fido2_credential_id: Option<&[u8]>,
    ) -> Result<(), ClientError> {
        let container = if litestream_managed {
            VgdbContainerMode::PlainSqlite
        } else {
            VgdbContainerMode::Vgdb1Default
        };
        self.init_vgdb_with_factors_and_options(
            alias,
            path,
            slot_label,
            passphrase,
            keyfile_path,
            recovery_key,
            use_os_keyring_factor,
            cache_password_in_keyring,
            fido2_prf_factor,
            password_params,
            litestream_managed,
            use_yubikey_factor,
            yubikey_slot,
            use_fido2_factor,
            fido2_credential_id,
            container,
        )
        .await
    }

    /// Initialize a brand-new `.vgdb` database with explicit [`VgdbContainerMode`] (`Vgdb1Default`,
    /// `Vgdb1Fips`, or `PlainSqlite`) and optional hardware enrollment, rejecting disallowed
    /// factors (`YubiKeyChallenge`, Litestream) in FIPS mode BEFORE touching disk.
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`] on disallowed FIPS options/factors, or
    /// [`ClientError`] on validation, anti-collapse, hardware provider, or DB/config error.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub async fn init_vgdb_with_factors_and_options(
        &mut self,
        alias: Option<&str>,
        path: impl AsRef<Path>,
        slot_label: &str,
        passphrase: Option<&SecretBytes>,
        keyfile_path: Option<&Path>,
        recovery_key: Option<&KeyBytes>,
        use_os_keyring_factor: bool,
        cache_password_in_keyring: bool,
        fido2_prf_factor: Option<&KeyBytes>,
        password_params: LocalPasswordParams,
        litestream_managed: bool,
        use_yubikey_factor: bool,
        yubikey_slot: u8,
        use_fido2_factor: bool,
        fido2_credential_id: Option<&[u8]>,
        container: VgdbContainerMode,
    ) -> Result<(), ClientError> {
        let is_fips = container == VgdbContainerMode::Vgdb1Fips;
        if is_fips && use_yubikey_factor {
            return Err(ClientError::FipsDisallowed(
                "YubiKey HMAC-SHA1 factor is disallowed in FIPS mode",
            ));
        }
        if litestream_managed && container != VgdbContainerMode::PlainSqlite {
            if is_fips {
                return Err(ClientError::FipsDisallowed(
                    "litestream is disallowed in FIPS mode",
                ));
            }
            return Err(ClientError::InvalidInput(
                "litestream requires PlainSqlite container mode",
            ));
        }

        let mut kr_secret = Zeroizing::new([0u8; 32]);
        if use_os_keyring_factor && cache_password_in_keyring {
            return Err(ClientError::Forbidden);
        }

        let slot_label_trimmed = slot_label.trim();
        if slot_label_trimmed.is_empty() || slot_label_trimmed.len() > 128 {
            return Err(ClientError::InvalidInput("invalid unlock slot label"));
        }

        let clean_alias = alias.map(str::trim).filter(|s| !s.is_empty());
        if let Some(al) = clean_alias {
            VaultSlug::parse(al)?;
        }

        let path_ref = path.as_ref();
        validate_config_path(path_ref)?;
        if let Ok(meta) = std::fs::symlink_metadata(path_ref) {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(ClientError::InvalidInput(
                    "refusing symlinked or non-regular database path",
                ));
            }
            return Err(ClientError::Conflict);
        }

        if use_yubikey_factor && !matches!(yubikey_slot, 1 | 2) {
            return Err(ClientError::InvalidInput("yubikey slot must be 1 or 2"));
        }
        if let Some(cred_id) = fido2_credential_id
            && (cred_id.is_empty() || cred_id.len() > 256)
        {
            return Err(ClientError::InvalidInput(
                "FIDO2 credential ID must be 1..=256 bytes",
            ));
        }
        if use_fido2_factor && fido2_prf_factor.is_none() && fido2_credential_id.is_none() {
            return Err(ClientError::InvalidInput(
                "FIDO2 credential ID is required to enroll FIDO2 PRF",
            ));
        }

        let needs_keyring = use_os_keyring_factor
            || (cache_password_in_keyring && passphrase.is_some_and(|p| !p.is_empty()));
        if needs_keyring {
            let sys_kr;
            let kr_provider: &dyn OsKeyringProvider = match self.keyring_provider.as_deref() {
                Some(p) => p,
                None => {
                    sys_kr = SystemKeyringProvider::new();
                    &sys_kr
                }
            };
            if !kr_provider.is_available() {
                return Err(ClientError::Unavailable("OS keyring provider unavailable"));
            }
        }

        let kr_key = if use_os_keyring_factor {
            getrandom::fill(&mut *kr_secret).map_err(|_| ClientError::Io("rng failure"))?;
            Some(KeyBytes::new(*kr_secret))
        } else {
            None
        };

        let slot_id = Id::now_v7();
        let db_id = *slot_id.as_bytes();
        let mut mk_raw = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *mk_raw).map_err(|_| ClientError::Io("rng failure"))?;
        let local_mk = KeyBytes::from_zeroizing(mk_raw);

        // Pre-resolve hardware factors BEFORE creating any `.vgdb` file on disk so
        // invalid factors/passwords/keyfiles/missing tokens fail closed without orphan files.
        let mut yk_response = None;
        let mut enrolled_fido_prf: Option<KeyBytes> = None;
        let mut descriptors = Vec::new();
        let mut factor_count: usize = 0;

        let push_salt = || -> Result<[u8; 32], ClientError> {
            let mut salt = [0u8; 32];
            getrandom::fill(&mut salt).map_err(|_| ClientError::Io("rng failure"))?;
            Ok(salt)
        };

        if let Some(pw) = passphrase
            && !pw.is_empty()
        {
            if use_yubikey_factor {
                descriptors.push(LocalFactorDescriptor::Password {
                    mem_kib: password_params.mem_kib,
                    time: password_params.time,
                    parallelism: password_params.parallelism,
                    salt: push_salt()?,
                });
            }
            factor_count += 1;
        }
        if keyfile_path.is_some() {
            if use_yubikey_factor {
                descriptors.push(LocalFactorDescriptor::KeyFile { salt: push_salt()? });
            }
            factor_count += 1;
        }
        if recovery_key.is_some() {
            if use_yubikey_factor {
                descriptors.push(LocalFactorDescriptor::Recovery { salt: push_salt()? });
            }
            factor_count += 1;
        }
        if kr_key.is_some() {
            if use_yubikey_factor {
                descriptors.push(LocalFactorDescriptor::OsKeyring { salt: push_salt()? });
            }
            factor_count += 1;
        }

        let fido_factor_idx: Option<u8> = if let Some(fido) = fido2_prf_factor {
            let idx = u8::try_from(factor_count)
                .map_err(|_| ClientError::InvalidInput("too many unlock factors"))?;
            let _ = fido;
            if use_yubikey_factor {
                descriptors.push(LocalFactorDescriptor::Fido2HmacSecret { salt: push_salt()? });
            }
            factor_count += 1;
            Some(idx)
        } else if use_fido2_factor {
            let idx = u8::try_from(factor_count)
                .map_err(|_| ClientError::InvalidInput("too many unlock factors"))?;
            let cred_id = fido2_credential_id.ok_or(ClientError::InvalidInput(
                "FIDO2 credential ID is required to enroll FIDO2 PRF",
            ))?;
            let salt = push_salt()?;
            let cli_fido = if self.fido2_provider.is_none() {
                Some(Fido2TokenCliProvider::new(
                    "vaelguard.local",
                    "/dev/hidraw0",
                )?)
            } else {
                None
            };
            let fido_provider: &dyn Fido2PrfProvider = self
                .fido2_provider
                .as_deref()
                .or(cli_fido.as_ref().map(|p| p as &dyn Fido2PrfProvider))
                .ok_or(ClientError::Unavailable("FIDO2 PRF provider unavailable"))?;
            let prf = fido_provider.evaluate_prf(cred_id, &salt).await?;
            enrolled_fido_prf = Some(prf);
            if use_yubikey_factor {
                descriptors.push(LocalFactorDescriptor::Fido2HmacSecret { salt });
            }
            factor_count += 1;
            Some(idx)
        } else {
            None
        };

        let yk_factor_idx: Option<u8> = if use_yubikey_factor {
            let idx = factor_count;
            let idx_u8 = u8::try_from(idx)
                .map_err(|_| ClientError::InvalidInput("too many unlock factors"))?;
            let challenge = push_salt()?;
            let domain_chal = yubikey_domain_challenge(&db_id, slot_id, idx, &challenge)?;
            let cli_yk = YkmanCliProvider::new();
            let yk_provider: &dyn YubiKeyProvider = self
                .yubikey_provider
                .as_deref()
                .unwrap_or(&cli_yk as &dyn YubiKeyProvider);
            let resp = yk_provider
                .challenge_response(yubikey_slot, &domain_chal)
                .await?;
            yk_response = Some(resp);
            descriptors.push(LocalFactorDescriptor::YubiKeyChallenge {
                slot: yubikey_slot,
                challenge,
            });
            Some(idx_u8)
        } else {
            None
        };

        let mut factors = Vec::new();
        if let Some(pw) = passphrase
            && !pw.is_empty()
        {
            factors.push(LocalFactorInput::Password(pw));
        }
        if let Some(kp) = keyfile_path {
            factors.push(LocalFactorInput::KeyFilePath(kp));
        }
        if let Some(rk) = recovery_key {
            factors.push(LocalFactorInput::Recovery(rk));
        }
        if let Some(ref kr) = kr_key {
            factors.push(LocalFactorInput::OsKeyring(kr));
        }
        if let Some(fido) = fido2_prf_factor {
            factors.push(LocalFactorInput::Fido2HmacSecret(fido));
        } else if let Some(ref prf) = enrolled_fido_prf {
            factors.push(LocalFactorInput::Fido2HmacSecret(prf));
        }
        if let Some(ref yk_resp) = yk_response {
            factors.push(LocalFactorInput::YubiKeyResponse(yk_resp));
        }
        if factors.is_empty() {
            return Err(ClientError::InvalidInput(
                "at least one unlock factor required",
            ));
        }

        let yk_sealed = if use_yubikey_factor {
            let manifest = FactorManifest { descriptors };
            let sealed = seal_local_mk_with_manifest(
                &db_id,
                slot_id,
                1,
                &local_mk,
                &manifest,
                &factors,
                CipherId::XChaCha20Poly1305,
            )?;
            Some(sealed)
        } else {
            None
        };
        drop(local_mk);

        let existed_before = std::fs::symlink_metadata(path_ref).is_ok();
        let lock_path = sidecar_lock_path(path_ref).ok();
        let lock_existed_before = lock_path
            .as_ref()
            .is_some_and(|lp| std::fs::symlink_metadata(lp).is_ok());
        let init_res: Result<LocalVaultClient, ClientError> = async {
            let client = if let Some((factor_manifest, wrapped_local_mk)) = yk_sealed {
                let store = open_with_options(
                    path_ref,
                    SqliteOpenOptions {
                        store_kind: StoreKind::LocalSingleUser,
                        litestream_managed,
                        ..SqliteOpenOptions::default()
                    },
                )
                .await?;
                if !store.list_local_unlock_slots().await?.is_empty() {
                    return Err(ClientError::Conflict);
                }
                let now = floor_micros(Timestamp::now_utc())?;
                store
                    .create_local_unlock_slot(&VaultLocalUnlockSlot {
                        id: slot_id,
                        slot_label: slot_label_trimmed.to_owned(),
                        factor_manifest,
                        wrapped_local_mk,
                        status: KeyStatus::Active,
                        created_at: now,
                        updated_at: now,
                        revoked_at: None,
                        row_version: 1,
                    })
                    .await?;
                store
                    .append_audit(VaultAuditInput {
                        id: Id::now_v7(),
                        tenant_id: Some(slot_id),
                        vault_id: None,
                        actor_kind: ActorKind::User,
                        actor_id: Some(slot_id),
                        token_id: None,
                        action: "local.init".to_owned(),
                        subject_kind: Some("local_unlock_slot".to_owned()),
                        subject_id: Some(slot_id),
                        outcome: AuditOutcome::Ok,
                        ip: None,
                        user_agent: None,
                        detail_code: None,
                        created_at: now,
                    })
                    .await?;
                drop(store);

                let mut client =
                    LocalVaultClient::unlock(path_ref, Some(slot_id), &factors, litestream_managed)
                        .await?;
                if let Some(yk_idx) = yk_factor_idx {
                    upsert_slot_factor_hint(
                        &client,
                        slot_id,
                        yk_idx,
                        LocalFactorKind::YubiKeyChallenge,
                        &format!(r#"{{"slot":{yubikey_slot}}}"#),
                    )
                    .await?;
                }
                if let Some(f_idx) = fido_factor_idx
                    && let Some(cred_id) = fido2_credential_id
                {
                    let mut cred_hex = String::with_capacity(cred_id.len() * 2);
                    for b in cred_id {
                        let _ = write!(&mut cred_hex, "{b:02x}");
                    }
                    upsert_slot_factor_hint(
                        &client,
                        slot_id,
                        f_idx,
                        LocalFactorKind::Fido2HmacSecret,
                        &format!(r#"{{"rp_id":"vaelguard.local","credential_id":"{cred_hex}"}}"#),
                    )
                    .await?;
                }
                let _ = client
                    .create_vault("default", "Default", None, VaultKind::Personal)
                    .await?;
                if container == VgdbContainerMode::Vgdb1Default {
                    client.lock();
                    drop(client);
                    LocalVaultClient::seal_plaintext_vgdb_with_options(
                        path_ref,
                        Some(slot_id),
                        &factors,
                        false,
                        None,
                        password_params,
                    )
                    .await?
                } else {
                    client
                }
            } else {
                let client = LocalVaultClient::init_vgdb_with_options(
                    path_ref,
                    slot_label_trimmed,
                    &factors,
                    password_params,
                    InitVgdbOptions {
                        container,
                        litestream_managed,
                        ..InitVgdbOptions::default()
                    },
                )
                .await?;
                if let Some(f_idx) = fido_factor_idx
                    && let Some(cred_id) = fido2_credential_id
                {
                    let mut cred_hex = String::with_capacity(cred_id.len() * 2);
                    for b in cred_id {
                        let _ = write!(&mut cred_hex, "{b:02x}");
                    }
                    if let Err(err) = upsert_slot_factor_hint(
                        &client,
                        client.active_slot_id(),
                        f_idx,
                        LocalFactorKind::Fido2HmacSecret,
                        &format!(r#"{{"rp_id":"vaelguard.local","credential_id":"{cred_hex}"}}"#),
                    )
                    .await
                    {
                        drop(client);
                        return Err(err);
                    }
                }
                client
            };

            if let Some(ref kr_val) = kr_key {
                let sys_kr;
                let kr_provider: &dyn OsKeyringProvider = match self.keyring_provider.as_deref() {
                    Some(p) => p,
                    None => {
                        sys_kr = SystemKeyringProvider::new();
                        &sys_kr
                    }
                };
                kr_provider
                    .store_secret(
                        *client.db_id(),
                        client.active_slot_id(),
                        KeyringPurpose::Factor,
                        &SecretBytes::from_slice(kr_val.expose()),
                    )
                    .await?;
            }

            if cache_password_in_keyring
                && let Some(pw) = passphrase
                && !pw.is_empty()
            {
                let sys_kr;
                let kr_provider: &dyn OsKeyringProvider = match self.keyring_provider.as_deref() {
                    Some(p) => p,
                    None => {
                        sys_kr = SystemKeyringProvider::new();
                        &sys_kr
                    }
                };
                store_unlock_password_in_keyring(&client, client.active_slot_id(), kr_provider, pw)
                    .await?;
            }

            Ok(client)
        }
        .await;

        let client = match init_res {
            Ok(c) => c,
            Err(e) => {
                if !existed_before {
                    let _ = std::fs::remove_file(path_ref);
                    let mut wal = path_ref.as_os_str().to_os_string();
                    wal.push("-wal");
                    let _ = std::fs::remove_file(PathBuf::from(wal));
                    let mut shm = path_ref.as_os_str().to_os_string();
                    shm.push("-shm");
                    let _ = std::fs::remove_file(PathBuf::from(shm));
                    if !lock_existed_before && let Some(ref lp) = lock_path {
                        let _ = std::fs::remove_file(lp);
                    }
                }
                return Err(e);
            }
        };

        self.lock();
        self.local_db_path = Some(path_ref.to_path_buf());
        self.local = Some(client);
        self.mode = BackendMode::Local;
        self.refresh_detected_container();
        self.sync_local_clipboard_digest_mode().await;
        self.refresh_active().await?;

        if let Some(al) = clean_alias {
            self.attach_vgdb(al, path_ref, Some("default"), litestream_managed)?;
            self.active_db_alias = Some(al.to_owned());
            self.config.active_db = Some(al.to_owned());
            if self.config_path.is_some() {
                self.save_config()?;
            }
        }

        Ok(())
    }

    /// Cache `password` in the OS keyring for `slot_id` (enforcing the anti-collapse guard).
    ///
    /// # Errors
    /// Returns [`ClientError::Locked`] if locked, [`ClientError::Forbidden`] if the slot already
    /// includes an `OsKeyring` factor, or [`ClientError`] on keyring failure.
    pub async fn cache_unlock_password_in_keyring(
        &self,
        slot_id: Id,
        password: &SecretBytes,
    ) -> Result<(), ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let sys_kr;
        let kr_provider: &dyn OsKeyringProvider = match self.keyring_provider.as_deref() {
            Some(p) => p,
            None => {
                sys_kr = SystemKeyringProvider::new();
                &sys_kr
            }
        };
        store_unlock_password_in_keyring(local, slot_id, kr_provider, password).await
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
        self.unlock_local_with_options(
            path,
            slot_id,
            passphrase,
            keyfile_path,
            keyfile_bytes,
            recovery_key,
            litestream_managed,
            false,
        )
        .await
    }

    /// Open and unlock an existing `.vgdb` / SQLite vault file with optional `require_fips`
    /// enforcement.
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`] when `require_fips == true` on a non-FIPS or
    /// plaintext container, [`ClientError::AuthFailed`] if factors do not match, or [`ClientError`].
    #[allow(clippy::too_many_arguments)]
    pub async fn unlock_local_with_options(
        &mut self,
        path: impl AsRef<Path>,
        slot_id: Option<Id>,
        passphrase: Option<&SecretBytes>,
        keyfile_path: Option<&Path>,
        keyfile_bytes: Option<&SecretBytes>,
        recovery_key: Option<&KeyBytes>,
        litestream_managed: bool,
        require_fips: bool,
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
        let client = LocalVaultClient::unlock_with_options(
            path_ref,
            slot_id,
            &factors,
            litestream_managed,
            require_fips,
        )
        .await?;

        self.lock();
        self.local_db_path = Some(path_ref.to_path_buf());
        self.local = Some(client);
        self.mode = BackendMode::Local;
        self.refresh_detected_container();
        self.sync_local_clipboard_digest_mode().await;
        self.refresh_active().await?;
        Ok(())
    }

    /// Unlock an existing `.vgdb` database using multi-factor providers (`Password`, `KeyFile`,
    /// `OsKeyring`, `YubiKey`, `Fido2Prf`, `Recovery`) OR through the connected `vaelguard-daemon`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on discovery, provider, or authentication failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn unlock_with_factors(
        &mut self,
        path: impl AsRef<Path>,
        slot_id: Option<Id>,
        passphrase: Option<&SecretBytes>,
        keyfile_path: Option<&Path>,
        recovery_key: Option<&KeyBytes>,
        use_os_keyring: bool,
        use_yubikey: bool,
        yubikey_slot: u8,
        use_fido2: bool,
        fido2_credential_id_override: Option<&[u8]>,
        litestream_managed: bool,
    ) -> Result<(), ClientError> {
        self.unlock_with_factors_and_options(
            path,
            slot_id,
            passphrase,
            keyfile_path,
            recovery_key,
            use_os_keyring,
            use_yubikey,
            yubikey_slot,
            use_fido2,
            fido2_credential_id_override,
            litestream_managed,
            false,
        )
        .await
    }

    /// Unlock an existing `.vgdb` database using multi-factor providers or `vaelguard-daemon`
    /// with optional strict `require_fips` policy enforcement.
    ///
    /// Automatically inspects `Vgdb1Header::decode_unverified` (via
    /// [`list_unlock_slot_hints_with_options`] / [`LocalVaultClient::is_fips_mode`] /
    /// [`PingStatus::dbs`]) and switches Desktop's [`TimedClipboard`] to `HMAC-SHA256` whenever a
    /// FIPS container is unlocked.
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`] on FIPS policy violations, or [`ClientError`] on
    /// discovery, provider, or authentication failure.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub async fn unlock_with_factors_and_options(
        &mut self,
        path: impl AsRef<Path>,
        slot_id: Option<Id>,
        passphrase: Option<&SecretBytes>,
        keyfile_path: Option<&Path>,
        recovery_key: Option<&KeyBytes>,
        use_os_keyring: bool,
        use_yubikey: bool,
        yubikey_slot: u8,
        use_fido2: bool,
        fido2_credential_id_override: Option<&[u8]>,
        litestream_managed: bool,
        require_fips: bool,
    ) -> Result<(), ClientError> {
        if require_fips && use_yubikey {
            return Err(ClientError::FipsDisallowed(
                "YubiKey HMAC-SHA1 factor is disallowed in FIPS mode",
            ));
        }
        let path_ref = path.as_ref();

        if self.use_daemon && self.daemon.is_some() {
            let mut wire_factors = Vec::new();
            if let Some(pw) = passphrase
                && !pw.is_empty()
            {
                wire_factors.push(WireFactorInput::Password(SecretBytes::from_slice(
                    pw.expose(),
                )));
            }
            if let Some(kp) = keyfile_path {
                wire_factors.push(WireFactorInput::KeyFilePath(kp.to_path_buf()));
            }
            if let Some(rk) = recovery_key {
                wire_factors.push(WireFactorInput::Recovery(KeyBytes::new(*rk.expose())));
            }
            if !wire_factors.is_empty() && !use_os_keyring && !use_yubikey && !use_fido2 {
                let daemon = self
                    .daemon
                    .as_mut()
                    .ok_or(ClientError::Unavailable("daemon not connected"))?;
                let _ = daemon
                    .request(&DaemonRequest::UnlockDb {
                        db_path: path_ref.to_path_buf(),
                        slot_id,
                        idle_ttl_secs: Some(self.config.idle_lock_secs),
                        litestream: litestream_managed,
                        require_fips,
                        factors: wire_factors,
                    })
                    .await
                    .map_err(map_daemon_err)?;
                self.lock();
                self.local_db_path = Some(path_ref.to_path_buf());
                self.daemon_unlocked = true;
                self.mode = BackendMode::Local;
                self.refresh_detected_container();
                self.sync_daemon_unlocked_status().await?;
                self.sync_local_clipboard_digest_mode().await;
                self.refresh_active().await?;
                return Ok(());
            }
        }

        if use_yubikey && !matches!(yubikey_slot, 1 | 2) {
            return Err(ClientError::InvalidInput("yubikey slot must be 1 or 2"));
        }

        if use_yubikey
            && let Ok(probe) = Self::probe_container(path_ref)
            && probe.fips_mode
        {
            return Err(ClientError::FipsDisallowed(
                "YubiKey HMAC-SHA1 factor is disallowed in FIPS mode",
            ));
        }

        let sys_kr = SystemKeyringProvider::new();
        let kr_ref: Option<&dyn OsKeyringProvider> = if use_os_keyring {
            Some(
                self.keyring_provider
                    .as_deref()
                    .unwrap_or(&sys_kr as &dyn OsKeyringProvider),
            )
        } else {
            None
        };

        let cli_yk = YkmanCliProvider::new();
        let yk_ref: Option<&dyn YubiKeyProvider> = if use_yubikey {
            Some(
                self.yubikey_provider
                    .as_deref()
                    .unwrap_or(&cli_yk as &dyn YubiKeyProvider),
            )
        } else {
            None
        };

        let cli_fido = if use_fido2 && self.fido2_provider.is_none() {
            Some(Fido2TokenCliProvider::new(
                "vaelguard.local",
                "/dev/hidraw0",
            )?)
        } else {
            None
        };
        let fido_ref: Option<&dyn Fido2PrfProvider> = if use_fido2 {
            self.fido2_provider
                .as_deref()
                .or(cli_fido.as_ref().map(|p| p as &dyn Fido2PrfProvider))
        } else {
            None
        };

        let inputs = ProviderUnlockInputs {
            password: passphrase.filter(|p| !p.is_empty()),
            keyfile_path,
            keyfile_bytes: None,
            recovery: recovery_key,
            yubikey: yk_ref,
            fido2: fido_ref,
            keyring: kr_ref,
            fido2_credential_id_override,
        };

        let client = if use_yubikey || use_fido2 {
            // Fail closed when hardware factors are requested: never fall back to a password-only
            // slot or a different YubiKey slot than the user-selected `yubikey_slot`.
            let hints =
                list_unlock_slot_hints_with_options(path_ref, litestream_managed, require_fips)
                    .await?;
            let matching_slots: Vec<UnlockSlotHint> = hints
                .into_iter()
                .filter(|h| slot_id.is_none_or(|target| h.slot_id == target))
                .filter(|h| {
                    !use_yubikey
                        || (h.factors.iter().any(|f| {
                            f.kind == LocalFactorKind::YubiKeyChallenge
                                && f.yubikey_slot == Some(yubikey_slot)
                        }) && !h.factors.iter().any(|f| {
                            f.kind == LocalFactorKind::YubiKeyChallenge
                                && f.yubikey_slot != Some(yubikey_slot)
                        }))
                })
                .filter(|h| {
                    !use_fido2
                        || h.factors
                            .iter()
                            .any(|f| f.kind == LocalFactorKind::Fido2HmacSecret)
                })
                .collect();
            if matching_slots.is_empty() {
                return Err(ClientError::AuthFailed);
            }
            let mut unlocked = None;
            let mut last_err = ClientError::AuthFailed;
            for cand in matching_slots {
                match unlock_with_required_providers_with_options(
                    path_ref,
                    Some(cand.slot_id),
                    &inputs,
                    &[],
                    litestream_managed,
                    require_fips,
                )
                .await
                {
                    Ok(c) => {
                        unlocked = Some(c);
                        break;
                    }
                    Err(e) => last_err = e,
                }
            }
            unlocked.ok_or(last_err)?
        } else {
            unlock_with_required_providers_with_options(
                path_ref,
                slot_id,
                &inputs,
                &[],
                litestream_managed,
                require_fips,
            )
            .await?
        };
        self.lock();
        self.local_db_path = Some(path_ref.to_path_buf());
        self.local = Some(client);
        self.mode = BackendMode::Local;
        self.refresh_detected_container();
        self.sync_local_clipboard_digest_mode().await;
        self.refresh_active().await?;
        Ok(())
    }

    /// Upgrade/seal a legacy plaintext SQLite `.vgdb` at `path` into a whole-file encrypted
    /// `VGDB1` container via [`LocalVaultClient::seal_plaintext_vgdb_with_options`], optionally
    /// upgrading to strict `FIPS_MODE` (`fips_mode == true`).
    ///
    /// Closes any active direct local handle first so SQLite WAL/SHM checkpoints cleanly before
    /// atomic container replacement.
    ///
    /// # Errors
    /// Returns [`ClientError::Conflict`] if already `VGDB1`, [`ClientError::FipsDisallowed`] if
    /// disallowed items/factors exist under `fips_mode`, or [`ClientError`] on auth/DB/I/O error.
    #[allow(clippy::too_many_arguments)]
    pub async fn seal_plaintext_vgdb_with_options(
        &mut self,
        path: impl AsRef<Path>,
        slot_id: Option<Id>,
        passphrase: Option<&SecretBytes>,
        keyfile_path: Option<&Path>,
        recovery_key: Option<&KeyBytes>,
        fips_mode: bool,
        cipher_suite: Option<Vgdb1CipherSuite>,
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
        if let Some(rk) = recovery_key {
            factors.push(LocalFactorInput::Recovery(rk));
        }
        if factors.is_empty() {
            return Err(ClientError::InvalidInput(
                "at least one unlock factor required to seal database",
            ));
        }

        let path_ref = path.as_ref();
        // Release any active daemon or direct SQLite handle on the legacy DB before checkpointing
        // and replacing it (using wipe_local_session_and_caches so `self.remote` stays connected).
        if self.daemon_unlocked
            && let Some(ref mut daemon) = self.daemon
        {
            daemon
                .request(&DaemonRequest::LockDb {
                    db_path: path_ref.to_path_buf(),
                })
                .await
                .map_err(map_daemon_err)?;
            self.sync_daemon_unlocked_status().await?;
            if self.daemon_unlocked {
                return Err(ClientError::Conflict);
            }
        }
        if self.local.is_some() || self.daemon_unlocked {
            self.wipe_local_session_and_caches();
        }
        let client = LocalVaultClient::seal_plaintext_vgdb_with_options(
            path_ref,
            slot_id,
            &factors,
            fips_mode,
            cipher_suite,
            LocalPasswordParams::default(),
        )
        .await?;

        self.wipe_local_session_and_caches();
        self.local_db_path = Some(path_ref.to_path_buf());
        self.local = Some(client);
        self.mode = BackendMode::Local;
        self.refresh_detected_container();
        self.sync_local_clipboard_digest_mode().await;
        self.refresh_active().await?;
        Ok(())
    }

    /// Discover non-secret unlock slot hints (including hardware challenges/salts) for `path`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on database open/read failure.
    pub async fn discover_unlock_slots(
        &self,
        path: impl AsRef<Path>,
        litestream_managed: bool,
    ) -> Result<Vec<UnlockSlotHint>, ClientError> {
        list_unlock_slot_hints(path, litestream_managed).await
    }

    /// Discover non-secret unlock slot hints for `path` with optional `require_fips` policy
    /// enforcement (inspects `Vgdb1Header::decode_unverified`).
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`] when `require_fips == true` on a non-FIPS or
    /// plaintext database, or [`ClientError`] on database open/read failure.
    pub async fn discover_unlock_slots_with_options(
        &self,
        path: impl AsRef<Path>,
        litestream_managed: bool,
        require_fips: bool,
    ) -> Result<Vec<UnlockSlotHint>, ClientError> {
        list_unlock_slot_hints_with_options(path, litestream_managed, require_fips).await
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
    /// Rejects FIPS-mode databases (`ClientError::FipsDisallowed`), `VGDB1` encrypted containers
    /// (`ClientError::InvalidInput`, since Litestream requires a plaintext WAL), and replica URLs
    /// containing inline credentials (`scheme://user:pass@host` / `@` in authority) before
    /// generating or caching YAML.
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`] when `has_active_fips_session()`, or
    /// [`ClientError`] if the database is `VGDB1`, no local DB path is open, or `replica_url` is
    /// invalid or carries inline credentials.
    pub fn generate_litestream_config(&mut self, replica_url: &str) -> Result<String, ClientError> {
        if self.has_active_fips_session() {
            self.last_litestream_yaml = None;
            return Err(ClientError::FipsDisallowed(
                "Litestream WAL replication is disallowed in FIPS mode",
            ));
        }
        let db_path = self
            .local_db_path
            .as_deref()
            .ok_or(ClientError::InvalidInput("no local vault database open"))?;
        if self.has_active_vgdb1_container()
            || Self::probe_container(db_path).is_ok_and(|p| p.is_vgdb1)
        {
            self.last_litestream_yaml = None;
            return Err(ClientError::InvalidInput(
                "litestream is incompatible with VGDB1 encrypted containers",
            ));
        }
        if let Err(e) = validate_litestream_replica_url(replica_url) {
            self.last_litestream_yaml = None;
            return Err(e);
        }
        let yaml = match generate_litestream_config(db_path, replica_url) {
            Ok(y) => y,
            Err(e) => {
                self.last_litestream_yaml = None;
                return Err(e);
            }
        };
        self.last_litestream_yaml = Some(yaml.clone());
        Ok(yaml)
    }

    // -----------------------------------------------------------------------
    // Nested Groups, KV Tags & Icons
    // -----------------------------------------------------------------------

    /// Create an encrypted nested group (folder) inside `vault_id`.
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked, invalid name, or DB error.
    pub async fn create_group(
        &mut self,
        vault_id: Id,
        parent_id: Option<Id>,
        name: &str,
        icon: Option<&str>,
        notes: Option<&str>,
    ) -> Result<FolderDto, ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let mut created = local
            .create_group(vault_id, parent_id, name, icon, notes)
            .await?;
        if let Some(icon_id) = icon
            && vaelguard_core::validate_icon_id(icon_id).is_ok()
            && local
                .set_group_icon(vault_id, created.id, Some(icon_id), created.row_version)
                .await
                .is_ok()
        {
            created.row_version = created.row_version.saturating_add(1);
        }
        self.refresh_secrets().await?;
        Ok(created)
    }

    /// Rename a group by creating the renamed group, migrating any child groups/secrets, and
    /// trashing the old empty group (preserving notes, parent, icon, `cert_meta`, and `key_meta`).
    /// Rejects groups containing revoked keys before mutating, and rolls back created/moved
    /// records if migration fails.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, revoked key, conflict, or DB failure.
    #[allow(clippy::too_many_lines)]
    pub async fn rename_group(
        &mut self,
        vault_id: Id,
        folder_id: Id,
        new_name: &str,
        expected_row_version: u64,
    ) -> Result<FolderDto, ClientError> {
        struct PendingSecretMove {
            id: Id,
            path: String,
            title: Option<String>,
            tags: Vec<String>,
            summary: Option<String>,
            row_version: u64,
            payload: Payload,
            key_meta: Option<KeyMetaInputDto>,
            cert_meta: Option<CertMetaInputDto>,
        }

        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let existing_folder = local
            .store()
            .get_folder(local.tenant_id(), vault_id, folder_id)
            .await?;
        if existing_folder.row_version != expected_row_version {
            return Err(ClientError::Conflict);
        }
        let dto = self
            .folders
            .iter()
            .find(|f| f.id == folder_id)
            .cloned()
            .ok_or(ClientError::NotFound)?;

        let all_folders = local.list_groups(vault_id, false).await?;
        let child_folders: Vec<FolderDto> = all_folders
            .into_iter()
            .filter(|f| f.parent_id == Some(folder_id))
            .collect();

        let all_secrets = local.list_secrets(vault_id, None, false, None).await?;
        let folder_secrets: Vec<SecretSummaryDto> = all_secrets
            .into_iter()
            .filter(|i| i.folder_id == Some(folder_id))
            .collect();

        // Pre-validate every secret in the group (e.g. revoked keys) and load metadata/payloads
        // BEFORE creating any new folder or mutating state.
        let mut pending_secrets = Vec::with_capacity(folder_secrets.len());
        for it in folder_secrets {
            let detail = local.get_secret(vault_id, it.id).await?;
            if it.secret_kind == VaultSecretKind::Key
                && detail
                    .key_meta
                    .as_ref()
                    .is_some_and(|km| km.revoked_at.is_some())
            {
                return Err(ClientError::KeyRevoked);
            }
            let payload = local
                .reveal_secret_payload_for_agent(vault_id, it.id)
                .await?;
            let key_meta = detail.key_meta.map(|km| KeyMetaInputDto {
                key_usage: km.key_usage,
                visibility: km.visibility,
                algorithm: km.algorithm,
                fingerprint: km.fingerprint,
                public_blob: km.public_blob,
                comment: km.comment,
            });
            let cert_meta = detail.cert_meta.map(|cm| CertMetaInputDto {
                encoding: Some(cm.encoding),
                fingerprint: Some(cm.fingerprint),
                subject: cm.subject,
                issuer: cm.issuer,
                serial: cm.serial,
                not_before: cm.not_before,
                not_after: cm.not_after,
            });
            pending_secrets.push(PendingSecretMove {
                id: it.id,
                path: it.path,
                title: it.title,
                tags: it.tags,
                summary: it.summary,
                row_version: it.row_version,
                payload,
                key_meta,
                cert_meta,
            });
        }

        let mut new_group = local
            .create_group(
                vault_id,
                dto.parent_id,
                new_name.trim(),
                dto.icon.as_deref(),
                dto.notes.as_deref(),
            )
            .await?;
        if let Some(ref ic) = existing_folder.icon_id {
            match local
                .set_group_icon(vault_id, new_group.id, Some(ic), new_group.row_version)
                .await
            {
                Ok(_) => new_group.row_version = new_group.row_version.saturating_add(1),
                Err(e) => {
                    let _ = local
                        .trash_group(vault_id, new_group.id, new_group.row_version)
                        .await;
                    return Err(e);
                }
            }
        }

        struct PendingSecretRollback {
            id: Id,
            path: String,
            title: Option<String>,
            tags: Vec<String>,
            summary: Option<String>,
            cur_row_version: u64,
            key_meta: Option<KeyMetaInputDto>,
            cert_meta: Option<CertMetaInputDto>,
        }

        let mut moved_folders: Vec<(Id, u64)> = Vec::with_capacity(child_folders.len());
        let mut moved_secrets: Vec<PendingSecretRollback> =
            Vec::with_capacity(pending_secrets.len());

        for child in child_folders {
            match local
                .move_group(vault_id, child.id, Some(new_group.id), child.row_version)
                .await
            {
                Ok(_) => moved_folders.push((child.id, child.row_version.saturating_add(1))),
                Err(e) => {
                    for (fid, rv) in moved_folders.into_iter().rev() {
                        let _ = local.move_group(vault_id, fid, Some(folder_id), rv).await;
                    }
                    let _ = local
                        .trash_group(vault_id, new_group.id, new_group.row_version)
                        .await;
                    return Err(e);
                }
            }
        }

        for p in pending_secrets {
            let rollback_info = PendingSecretRollback {
                id: p.id,
                path: p.path.clone(),
                title: p.title.clone(),
                tags: p.tags.clone(),
                summary: p.summary.clone(),
                cur_row_version: p.row_version,
                key_meta: p.key_meta.clone(),
                cert_meta: p.cert_meta.clone(),
            };
            match local
                .update_secret_payload(
                    vault_id,
                    p.id,
                    Some(new_group.id),
                    &p.path,
                    p.title.as_deref(),
                    p.tags,
                    p.summary.as_deref(),
                    p.payload,
                    p.key_meta.as_ref(),
                    p.cert_meta.as_ref(),
                    p.row_version,
                )
                .await
            {
                Ok(updated) => {
                    let mut rb = rollback_info;
                    rb.cur_row_version = updated.row_version;
                    moved_secrets.push(rb);
                }
                Err(e) => {
                    for secret in moved_secrets.into_iter().rev() {
                        if let Ok(rb_payload) = local
                            .reveal_secret_payload_for_agent(vault_id, secret.id)
                            .await
                        {
                            let _ = local
                                .update_secret_payload(
                                    vault_id,
                                    secret.id,
                                    Some(folder_id),
                                    &secret.path,
                                    secret.title.as_deref(),
                                    secret.tags,
                                    secret.summary.as_deref(),
                                    rb_payload,
                                    secret.key_meta.as_ref(),
                                    secret.cert_meta.as_ref(),
                                    secret.cur_row_version,
                                )
                                .await;
                        }
                    }
                    for (fid, rv) in moved_folders.into_iter().rev() {
                        let _ = local.move_group(vault_id, fid, Some(folder_id), rv).await;
                    }
                    let _ = local
                        .trash_group(vault_id, new_group.id, new_group.row_version)
                        .await;
                    return Err(e);
                }
            }
        }

        if let Err(e) = local
            .trash_group(vault_id, folder_id, expected_row_version)
            .await
        {
            for secret in moved_secrets.into_iter().rev() {
                if let Ok(rb_payload) = local
                    .reveal_secret_payload_for_agent(vault_id, secret.id)
                    .await
                {
                    let _ = local
                        .update_secret_payload(
                            vault_id,
                            secret.id,
                            Some(folder_id),
                            &secret.path,
                            secret.title.as_deref(),
                            secret.tags,
                            secret.summary.as_deref(),
                            rb_payload,
                            secret.key_meta.as_ref(),
                            secret.cert_meta.as_ref(),
                            secret.cur_row_version,
                        )
                        .await;
                }
            }
            for (fid, rv) in moved_folders.into_iter().rev() {
                let _ = local.move_group(vault_id, fid, Some(folder_id), rv).await;
            }
            let _ = local
                .trash_group(vault_id, new_group.id, new_group.row_version)
                .await;
            return Err(e);
        }

        if self.selected_folder_id == Some(folder_id) {
            self.selected_folder_id = Some(new_group.id);
        }
        self.refresh_secrets().await?;
        Ok(new_group)
    }

    /// Move a group to a new parent group (`None` for root).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, cycle/depth violation, or conflict.
    pub async fn move_group(
        &mut self,
        vault_id: Id,
        folder_id: Id,
        new_parent_id: Option<Id>,
        expected_row_version: u64,
    ) -> Result<(), ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let _ = local
            .move_group(vault_id, folder_id, new_parent_id, expected_row_version)
            .await?;
        self.refresh_secrets().await
    }

    /// Soft-delete (trash) an empty group.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, non-empty conflict, or DB error.
    pub async fn trash_group(
        &mut self,
        vault_id: Id,
        folder_id: Id,
        expected_row_version: u64,
    ) -> Result<(), ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let _ = local
            .trash_group(vault_id, folder_id, expected_row_version)
            .await?;
        if self.selected_folder_id == Some(folder_id) {
            self.selected_folder_id = None;
        }
        self.refresh_secrets().await
    }

    /// Assign or clear a built-in or custom icon on a group.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid icon ID, or conflict.
    pub async fn set_group_icon(
        &mut self,
        vault_id: Id,
        folder_id: Id,
        icon_id: Option<&str>,
        expected_row_version: u64,
    ) -> Result<(), ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let _ = local
            .set_group_icon(vault_id, folder_id, icon_id, expected_row_version)
            .await?;
        self.refresh_secrets().await
    }

    /// Replace KV/plain tags on a secret (`vault_secret_tags`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, validation failure, or DB failure.
    pub async fn set_secret_tags(
        &mut self,
        vault_id: Id,
        secret_id: Id,
        tags: &[(&str, Option<&str>)],
    ) -> Result<(), ClientError> {
        {
            let local = self.local.as_ref().ok_or(ClientError::Locked)?;
            let _ = local.set_secret_tags(vault_id, secret_id, tags).await?;
        }
        self.refresh_secrets().await?;
        if self
            .selected_detail
            .as_ref()
            .is_some_and(|d| d.secret.id == secret_id)
        {
            let local = self.local.as_ref().ok_or(ClientError::Locked)?;
            self.selected_secret_tags = local.list_secret_tags(vault_id, secret_id).await?;
        }
        Ok(())
    }

    /// Validate, normalize (`validate_and_normalize_icon`), and import a custom PNG/JPEG icon
    /// from raw bytes into `vault_id`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, image validation failure, or DB error.
    pub async fn import_custom_icon_bytes(
        &mut self,
        vault_id: Id,
        slug: Option<&str>,
        raw_bytes: &[u8],
    ) -> Result<VaultIcon, ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let icon = local.upsert_custom_icon(vault_id, slug, raw_bytes).await?;
        self.icons = local.list_icons(vault_id).await?;
        Ok(icon)
    }

    /// Read a PNG/JPEG file (`<= 128 KiB`, `O_NOFOLLOW`), normalize, and import as a custom icon.
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid path, oversized file, image validation failure, or DB error.
    pub async fn import_custom_icon_file(
        &mut self,
        vault_id: Id,
        slug: Option<&str>,
        path: impl AsRef<Path>,
    ) -> Result<VaultIcon, ClientError> {
        let p = path.as_ref().to_path_buf();
        validate_config_path(&p)?;
        let raw = tokio::task::spawn_blocking(move || read_bounded_zeroizing(&p, MAX_ICON_BYTES))
            .await
            .map_err(|_| ClientError::Io("icon read task panicked"))??;
        self.import_custom_icon_bytes(vault_id, slug, &raw).await
    }

    /// Assign or clear an icon (`BUILTIN_ICONS` slug or custom `VaultIcon.id`) on a secret.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid icon ID, or conflict.
    pub async fn set_secret_icon(
        &mut self,
        vault_id: Id,
        secret_id: Id,
        icon_id: Option<&str>,
    ) -> Result<(), ClientError> {
        let expected_rv = {
            let local = self.local.as_ref().ok_or(ClientError::Locked)?;
            let secret = local
                .store()
                .get_secret(local.tenant_id(), vault_id, secret_id)
                .await?;
            secret.row_version
        };
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let _ = local
            .set_secret_icon(vault_id, secret_id, icon_id, expected_rv)
            .await?;
        self.refresh_secrets().await?;
        let _ = self.select_secret(vault_id, secret_id).await?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Custom Fields, Attachments, Passkeys & Live TOTP / HOTP
    // -----------------------------------------------------------------------

    /// Replace encrypted custom fields on any of the 6 secret kinds (`Secret`, `Login`, `Cert`,
    /// `Key`, `Note`, `Passkey`) and refresh metadata + revealed view if open.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, codec violation, or DB failure.
    pub async fn set_secret_custom_fields(
        &mut self,
        vault_id: Id,
        secret_id: Id,
        fields: Vec<CustomField>,
    ) -> Result<(), ClientError> {
        let was_revealed = self
            .revealed
            .as_ref()
            .is_some_and(|r| r.secret_id == secret_id);
        let expected_rv = {
            let local = self.local.as_ref().ok_or(ClientError::Locked)?;
            local
                .store()
                .get_secret(local.tenant_id(), vault_id, secret_id)
                .await?
                .row_version
        };
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let _ = local
            .set_secret_custom_fields(vault_id, secret_id, fields, expected_rv)
            .await?;
        self.refresh_active().await?;
        let _ = self.select_secret(vault_id, secret_id).await?;
        if was_revealed {
            let _ = self.reveal_secret(vault_id, secret_id, None).await?;
        }
        Ok(())
    }

    /// Attach raw encrypted bytes (`<= 16 MiB`) to a secret.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, oversized payload, unsafe filename, or DB error.
    pub async fn put_attachment_bytes(
        &mut self,
        vault_id: Id,
        secret_id: Id,
        filename: &str,
        content_type: &str,
        plaintext: &SecretBytes,
    ) -> Result<AttachmentMetaSummary, ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let meta = local
            .put_secret_attachment(vault_id, secret_id, filename, content_type, plaintext)
            .await?;
        self.selected_attachments = local.list_secret_attachments(vault_id, secret_id).await?;
        Ok(meta)
    }

    /// Read a local file (`<= 16 MiB`) into [`SecretBytes`] and attach it encrypted to a secret.
    ///
    /// # Errors
    /// Returns [`ClientError`] on path validation, size limit, lock, or DB error.
    pub async fn attach_file(
        &mut self,
        vault_id: Id,
        secret_id: Id,
        src_path: impl AsRef<Path>,
        content_type: &str,
    ) -> Result<AttachmentMetaSummary, ClientError> {
        let p = src_path.as_ref().to_path_buf();
        validate_config_path(&p)?;
        let filename = p
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(ClientError::InvalidInput("invalid attachment filename"))?
            .to_owned();
        let raw = tokio::task::spawn_blocking(move || {
            read_bounded_zeroizing(&p, MAX_ATTACHMENT_BYTES as usize)
        })
        .await
        .map_err(|_| ClientError::Io("attachment read task panicked"))??;
        let sec = SecretBytes::from_slice(&raw);
        self.put_attachment_bytes(vault_id, secret_id, &filename, content_type, &sec)
            .await
    }

    /// Decrypt an attachment and write it atomically (`0600`) to `dest_path`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, integrity mismatch, or file I/O failure.
    pub async fn export_attachment(
        &self,
        vault_id: Id,
        attachment_id: Id,
        dest_path: impl AsRef<Path>,
    ) -> Result<AttachmentMetaSummary, ClientError> {
        let dest = dest_path.as_ref().to_path_buf();
        validate_config_path(&dest)?;
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let (summary, plaintext) = local.get_secret_attachment(vault_id, attachment_id).await?;
        tokio::task::spawn_blocking(move || write_secret_file_0600(&dest, plaintext.expose()))
            .await
            .map_err(|_| ClientError::Io("attachment export task panicked"))??;
        Ok(summary)
    }

    /// Permanently delete an encrypted attachment.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn delete_attachment(
        &mut self,
        vault_id: Id,
        attachment_id: Id,
        secret_id: Id,
    ) -> Result<(), ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let _ = local
            .delete_secret_attachment(vault_id, attachment_id)
            .await?;
        self.selected_attachments = local.list_secret_attachments(vault_id, secret_id).await?;
        Ok(())
    }

    /// Create a WebAuthn/FIDO2 passkey secret directly via [`LocalVaultClient::create_secret_payload`].
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`] for `Ed25519` passkeys when `is_fips_mode()`, or
    /// [`ClientError`] on lock, validation, or DB failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_passkey_secret(
        &mut self,
        vault_id: Id,
        folder_id: Option<Id>,
        path: &str,
        title: Option<&str>,
        tags: Vec<String>,
        icon_id: Option<&str>,
        body: PasskeyBody,
    ) -> Result<SecretSummaryDto, ClientError> {
        if self.has_active_fips_session() && body.alg == PasskeyAlg::Ed25519 {
            return Err(ClientError::FipsDisallowed(
                "Ed25519 passkeys are disallowed in FIPS mode",
            ));
        }
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let created = local
            .create_secret_payload(
                vault_id,
                folder_id,
                path,
                title,
                tags,
                None,
                icon_id,
                false,
                None,
                Payload::Passkey(body),
                None,
                None,
            )
            .await?;
        self.selected_vault_id = Some(vault_id);
        self.refresh_active().await?;
        let detail = self.select_secret(vault_id, created.id).await?;
        Ok(detail.secret.clone())
    }

    /// Generate and store a fresh SSH key secret (`SshKeyAlg::EcdsaNistP256` or `SshKeyAlg::Ed25519`)
    /// in `vault_id`.
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`] for `SshKeyAlg::Ed25519` when `is_fips_mode()`, or
    /// [`ClientError`] on lock, validation, or DB failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_ssh_key_secret(
        &mut self,
        vault_id: Id,
        folder_id: Option<Id>,
        path: &str,
        title: Option<&str>,
        tags: Vec<String>,
        icon_id: Option<&str>,
        alg: SshKeyAlg,
        comment: &str,
    ) -> Result<SecretSummaryDto, ClientError> {
        if self.has_active_fips_session() && alg == SshKeyAlg::Ed25519 {
            return Err(ClientError::FipsDisallowed(
                "Ed25519 SSH keys are disallowed in FIPS mode",
            ));
        }
        let body = generate_ssh_key_body(alg, comment)?;
        self.create_secret_payload(
            vault_id,
            folder_id,
            path,
            title,
            tags,
            icon_id,
            None,
            Payload::Key(body),
            None,
            None,
        )
        .await
    }

    /// Compute the live RFC 6238 TOTP code for a `Login` secret and store it in [`SecretText`].
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked, missing TOTP config, or computation fails.
    pub async fn compute_totp(
        &mut self,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<&TotpCode, ClientError> {
        let now_secs = current_unix_secs();
        let totp = if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
            let vault_slug = self
                .vaults
                .iter()
                .find(|v| v.id == vault_id)
                .map(|v| v.slug.clone())
                .ok_or(ClientError::NotFound)?;
            let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
            let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
            match daemon
                .request(&DaemonRequest::ComputeOtp {
                    db_path,
                    vault_slug,
                    secret_id,
                    is_hotp: false,
                    unix_secs: now_secs,
                })
                .await
                .map_err(map_daemon_err)?
            {
                DaemonResponse::Otp {
                    code,
                    remaining_secs,
                    period_secs,
                } => TotpCode {
                    code,
                    remaining_secs: remaining_secs.unwrap_or(30),
                    period_secs: period_secs.unwrap_or(30),
                },
                _ => return Err(ClientError::Io("unexpected daemon otp response")),
            }
        } else {
            let local = self.local.as_ref().ok_or(ClientError::Locked)?;
            local
                .compute_secret_totp(vault_id, secret_id, now_secs)
                .await?
        };
        self.totp_ttl_label = format!("{}s / {}s", totp.remaining_secs, totp.period_secs);
        self.totp_expires_at = Some(now_secs.saturating_add(u64::from(totp.remaining_secs.max(1))));
        self.totp_code = Some(totp);
        Ok(self.totp_code.as_ref().expect("just set"))
    }

    /// Return the Unix epoch second when the cached TOTP code expires, if one is cached.
    #[must_use]
    pub const fn totp_expires_at(&self) -> Option<u64> {
        self.totp_expires_at
    }

    /// Atomically increment the HOTP counter via `compute_and_advance_secret_hotp` and store the
    /// resulting code in [`SecretText`].
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked, missing HOTP config, or persistence fails.
    pub async fn advance_hotp(
        &mut self,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<&SecretText, ClientError> {
        let code = if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
            let vault_slug = self
                .vaults
                .iter()
                .find(|v| v.id == vault_id)
                .map(|v| v.slug.clone())
                .ok_or(ClientError::NotFound)?;
            let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
            let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
            match daemon
                .request(&DaemonRequest::ComputeOtp {
                    db_path,
                    vault_slug,
                    secret_id,
                    is_hotp: true,
                    unix_secs: current_unix_secs(),
                })
                .await
                .map_err(map_daemon_err)?
            {
                DaemonResponse::Otp { code, .. } => code,
                _ => return Err(ClientError::Io("unexpected daemon hotp response")),
            }
        } else {
            let local = self.local.as_ref().ok_or(ClientError::Locked)?;
            local
                .compute_and_advance_secret_hotp(vault_id, secret_id)
                .await?
        };
        let was_revealed = self
            .revealed
            .as_ref()
            .is_some_and(|r| r.secret_id == secret_id);
        self.hotp_code = Some(code);
        let preserved_hotp = self.hotp_code.clone();
        let preserved_totp = self.totp_code.clone();
        let preserved_totp_exp = self.totp_expires_at;
        let preserved_ttl = self.totp_ttl_label.clone();
        self.refresh_active().await?;
        let _ = self.select_secret(vault_id, secret_id).await?;
        if was_revealed {
            let _ = self.reveal_secret(vault_id, secret_id, None).await?;
        }
        self.hotp_code = preserved_hotp;
        self.totp_code = preserved_totp;
        self.totp_expires_at = preserved_totp_exp;
        self.totp_ttl_label = preserved_ttl;
        Ok(self.hotp_code.as_ref().expect("just set"))
    }

    // -----------------------------------------------------------------------
    // Password & Diceware Generator + Offline Breach Check
    // -----------------------------------------------------------------------

    /// Generate a CSPRNG password into zeroizing [`GeneratedSecret`].
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid config or CSPRNG failure.
    pub fn generate_password(
        &mut self,
        cfg: &PasswordGenConfig,
    ) -> Result<&GeneratedSecret, ClientError> {
        let generated = generate_password(cfg)?;
        self.breach_result = None;
        self.generated_entropy_label = format!("Entropy: {:.1} bits", generated.entropy_bits);
        self.generated_secret = Some(generated);
        Ok(self.generated_secret.as_ref().expect("just set"))
    }

    /// Generate a CSPRNG Diceware passphrase into zeroizing [`GeneratedSecret`].
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid config or CSPRNG failure.
    pub fn generate_passphrase(
        &mut self,
        cfg: &PassphraseGenConfig,
    ) -> Result<&GeneratedSecret, ClientError> {
        let generated = generate_passphrase(cfg)?;
        self.breach_result = None;
        self.generated_entropy_label = format!("Entropy: {:.1} bits", generated.entropy_bits);
        self.generated_secret = Some(generated);
        Ok(self.generated_secret.as_ref().expect("just set"))
    }

    /// Check `password` offline against a sorted `40HEX:COUNT` HIBP hashlist file (`<= 8 KiB` RAM).
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`] when `is_fips_mode()`, or [`ClientError`] on
    /// invalid/symlinked hashlist path or malformed records.
    pub fn check_password_breach_offline(
        &mut self,
        password: &SecretBytes,
        hashlist_path: &Path,
    ) -> Result<BreachResult, ClientError> {
        let res = check_password_offline_for_mode(
            password,
            hashlist_path,
            self.has_active_fips_session(),
        )?;
        self.breach_result = Some(res);
        Ok(res)
    }

    // -----------------------------------------------------------------------
    // `age` Export / Import & `.vgdb` Merge
    // -----------------------------------------------------------------------

    /// Export `vault_id` to an `age`-encrypted `VGA1` archive at `out_path`.
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`] when `is_fips_mode()`, or [`ClientError`] on lock,
    /// recipient/passphrase error, or I/O failure.
    pub async fn export_vault_age(
        &self,
        vault_id: Id,
        out_path: &Path,
        target: &AgeExportTarget,
        armored: bool,
    ) -> Result<(), ClientError> {
        if self.has_active_fips_session() {
            return Err(ClientError::FipsDisallowed(
                "age export is disallowed in FIPS mode",
            ));
        }
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        client_export_vault_age(local, vault_id, out_path, target, armored).await
    }

    /// Decrypt an `age`-encrypted `VGA1` archive and merge it into `vault_slug`.
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`] when `has_active_fips_session()`, or
    /// [`ClientError`] on lock, decryption failure, or merge conflict.
    pub async fn import_vault_age(
        &mut self,
        vault_slug: &str,
        archive_path: &Path,
        identity: &AgeImportIdentity,
        strategy: MergeStrategy,
    ) -> Result<MergeReport, ClientError> {
        if self.has_active_fips_session() {
            return Err(ClientError::FipsDisallowed(
                "age import is disallowed in FIPS mode",
            ));
        }
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let report =
            client_import_vault_age(local, vault_slug, archive_path, identity, strategy).await?;
        self.last_merge_report = Some(report.clone());
        self.refresh_active().await?;
        Ok(report)
    }

    /// Unlock a source `.vgdb` database, merge `vault_slug` into the active local `.vgdb` using
    /// `strategy`, and immediately lock/drop the source handle.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, source auth failure, or merge failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn merge_vgdb_file(
        &mut self,
        src_path: &Path,
        src_passphrase: Option<&SecretBytes>,
        src_keyfile_path: Option<&Path>,
        src_recovery_key: Option<&KeyBytes>,
        vault_slug: &str,
        strategy: MergeStrategy,
        litestream: bool,
    ) -> Result<MergeReport, ClientError> {
        if self.local.is_none() {
            return Err(if self.daemon_unlocked {
                ClientError::InvalidInput(
                    "merging another .vgdb requires direct local unlock (not daemon-only mode)",
                )
            } else {
                ClientError::Locked
            });
        }
        validate_config_path(src_path)?;
        validate_regular_nonsymlink_file(src_path, Some(MAX_MERGE_VGDB_BYTES))?;
        if let Some(kp) = src_keyfile_path {
            validate_config_path(kp)?;
            validate_regular_nonsymlink_file(kp, Some(64 * 1024))?;
        }
        if let Some(ref cur_path) = self.local_db_path {
            let src_canon = std::fs::canonicalize(src_path)
                .map_err(|_| ClientError::Io("failed resolving source .vgdb path"))?;
            let dst_canon = std::fs::canonicalize(cur_path)
                .map_err(|_| ClientError::Io("failed resolving active .vgdb path"))?;
            if src_canon == dst_canon {
                return Err(ClientError::InvalidInput(
                    "cannot merge a .vgdb database into itself",
                ));
            }
        }

        let dst = self.local.as_ref().ok_or(ClientError::Locked)?;
        let mut factors = Vec::new();
        if let Some(pw) = src_passphrase
            && !pw.is_empty()
        {
            factors.push(LocalFactorInput::Password(pw));
        }
        if let Some(kp) = src_keyfile_path {
            factors.push(LocalFactorInput::KeyFilePath(kp));
        }
        if let Some(rk) = src_recovery_key {
            factors.push(LocalFactorInput::Recovery(rk));
        }
        if factors.is_empty() {
            return Err(ClientError::InvalidInput(
                "at least one source unlock factor required",
            ));
        }
        let mut src = LocalVaultClient::unlock_with_options(
            src_path,
            None,
            &factors,
            litestream,
            dst.is_fips_mode(),
        )
        .await?;
        let res = client_merge_vgdb(dst, &src, vault_slug, strategy).await;
        src.lock();
        let report = res?;
        self.last_merge_report = Some(report.clone());
        self.refresh_active().await?;
        Ok(report)
    }

    // -----------------------------------------------------------------------
    // Agent Policies & `vgc_*` Tokens
    // -----------------------------------------------------------------------

    /// Create or update an agent authorization policy in `vault_id`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, policy validation failure, or DB/daemon failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_or_update_agent_policy(
        &mut self,
        vault_id: Id,
        name: &str,
        description: Option<&str>,
        effect: GrantEffect,
        folder_id: Option<Id>,
        include_subfolders: bool,
        secret_id: Option<Id>,
        path_pattern: Option<String>,
        tag_key: Option<String>,
        tag_value: Option<String>,
        allowed_fields: Vec<String>,
        can_use: bool,
        can_read_meta: bool,
        can_reveal: bool,
        can_write: bool,
        allowed_commands: Vec<String>,
    ) -> Result<(), ClientError> {
        if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
            let vault_slug = self
                .vaults
                .iter()
                .find(|v| v.id == vault_id)
                .map(|v| v.slug.clone())
                .ok_or(ClientError::NotFound)?;
            let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
            let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
            let _ = daemon
                .request(&DaemonRequest::PolicyUpsert {
                    db_path,
                    vault_slug,
                    policy: PolicyUpsertInput {
                        id: None,
                        name: name.trim().to_owned(),
                        description: description.map(str::to_owned),
                        effect,
                        folder_id,
                        include_subfolders,
                        secret_id,
                        path_pattern,
                        tag_key,
                        tag_value,
                        allowed_fields,
                        can_use,
                        can_read_meta,
                        can_reveal,
                        can_write,
                        allowed_commands,
                        priority: 0,
                        disabled: false,
                    },
                })
                .await
                .map_err(map_daemon_err)?;
            self.refresh_agent_state(vault_id).await?;
            return Ok(());
        }

        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let now = floor_micros(Timestamp::now_utc())?;
        let policy = VaultAgentPolicy {
            id: Id::now_v7(),
            tenant_id: local.tenant_id(),
            vault_id,
            name: name.trim().to_owned(),
            description: description.map(str::to_owned),
            effect,
            folder_id,
            include_subfolders,
            secret_id,
            path_pattern,
            tag_key,
            tag_value,
            allowed_fields,
            can_use,
            can_read_meta,
            can_reveal,
            can_write,
            allowed_commands,
            priority: 0,
            disabled: false,
            created_at: now,
            updated_at: now,
            revoked_at: None,
            row_version: 1,
        };
        validate_agent_policy(&policy)?;
        let _ = local.upsert_agent_policy(&policy).await?;
        self.refresh_agent_state(vault_id).await
    }

    /// Revoke an active agent authorization policy.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, or DB/daemon failure.
    pub async fn revoke_agent_policy(
        &mut self,
        vault_id: Id,
        policy_id: Id,
        expected_row_version: u64,
    ) -> Result<(), ClientError> {
        if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
            let vault_slug = self
                .vaults
                .iter()
                .find(|v| v.id == vault_id)
                .map(|v| v.slug.clone())
                .ok_or(ClientError::NotFound)?;
            let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
            let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
            let _ = daemon
                .request(&DaemonRequest::PolicyRevoke {
                    db_path,
                    vault_slug,
                    policy_id,
                    expected_row_version,
                })
                .await
                .map_err(map_daemon_err)?;
            self.refresh_agent_state(vault_id).await?;
            return Ok(());
        }

        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let _ = local
            .revoke_agent_policy(vault_id, policy_id, expected_row_version)
            .await?;
        self.refresh_agent_state(vault_id).await
    }

    /// Mint a show-once `vgc_*` agent bearer token bound to `policy_ids`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid policy IDs/label, or DB/daemon failure.
    pub async fn issue_agent_token(
        &mut self,
        vault_id: Id,
        label: &str,
        policy_ids: &[Id],
        expires_at: Option<Timestamp>,
        max_uses: Option<u64>,
    ) -> Result<&IssuedAgentToken, ClientError> {
        let issued = if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
            let vault_slug = self
                .vaults
                .iter()
                .find(|v| v.id == vault_id)
                .map(|v| v.slug.clone())
                .ok_or(ClientError::NotFound)?;
            let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
            let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
            match daemon
                .request(&DaemonRequest::IssueAgentToken {
                    db_path,
                    vault_slug,
                    label: label.trim().to_owned(),
                    policy_ids: policy_ids.to_vec(),
                    expires_at,
                    max_uses,
                })
                .await
                .map_err(map_daemon_err)?
            {
                DaemonResponse::IssuedToken {
                    token_id,
                    token_prefix,
                    raw_token,
                } => IssuedAgentToken {
                    token_id,
                    token_prefix,
                    raw_token,
                },
                _ => return Err(ClientError::Io("unexpected daemon token response")),
            }
        } else {
            let local = self.local.as_ref().ok_or(ClientError::Locked)?;
            let (tok, raw_token) = local
                .issue_agent_token(vault_id, label.trim(), policy_ids, expires_at, max_uses)
                .await?;
            IssuedAgentToken {
                token_id: tok.id,
                token_prefix: tok.token_prefix,
                raw_token,
            }
        };

        self.last_issued_agent_token = Some(issued);
        self.refresh_agent_state(vault_id).await?;
        Ok(self.last_issued_agent_token.as_ref().expect("just set"))
    }

    /// Revoke an active `vgc_*` agent bearer token.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, or DB failure.
    pub async fn revoke_agent_token(
        &mut self,
        vault_id: Id,
        token_id: Id,
        expected_row_version: u64,
    ) -> Result<(), ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        local
            .revoke_agent_token(vault_id, token_id, expected_row_version)
            .await?;
        self.refresh_agent_state(vault_id).await
    }

    async fn refresh_agent_state(&mut self, vault_id: Id) -> Result<(), ClientError> {
        if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
            let vault_slug = self
                .vaults
                .iter()
                .find(|v| v.id == vault_id)
                .map(|v| v.slug.clone())
                .ok_or(ClientError::NotFound)?;
            let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
            let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
            let policies = match daemon
                .request(&DaemonRequest::PolicyList {
                    db_path,
                    vault_slug,
                    include_revoked: true,
                })
                .await
                .map_err(map_daemon_err)?
            {
                DaemonResponse::Policies(p) => p,
                _ => return Err(ClientError::Io("unexpected daemon policy list")),
            };
            self.agent_policies = policies
                .into_iter()
                .map(AgentPolicySummary::from_daemon)
                .collect();
            self.agent_tokens.clear();
            return Ok(());
        }

        if let Some(local) = self.local.as_ref() {
            self.agent_policies = local
                .list_agent_policies(vault_id, true)
                .await?
                .iter()
                .map(AgentPolicySummary::from_local)
                .collect::<Result<Vec<_>, _>>()?;
            self.agent_tokens = local
                .list_agent_tokens(vault_id, true)
                .await?
                .into_iter()
                .map(AgentTokenSummary::from_local)
                .collect::<Result<Vec<_>, _>>()?;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Remote Server Mode
    // -----------------------------------------------------------------------

    /// Connect to a remote `vaelguard-server` using email and password (`session + CSRF`).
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

    /// Connect to a remote `vaelguard-server` using a Bearer API key.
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

        if status.locked {
            self.wipe_remote_session_and_caches();
            return Ok(());
        }
        self.remote_vaults = remote
            .list_vaults()
            .await?
            .into_iter()
            .map(VaultSummary::from)
            .collect();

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
        if self.has_active_fips_session() {
            return Err(ClientError::FipsDisallowed(
                "Argon2id passphrase remote server unlock is disallowed in FIPS mode; use KEK hex",
            ));
        }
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
        self.wipe_remote_session_and_caches();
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
    /// Returns [`ClientError::FipsDisallowed`] when `is_fips_mode()`, or [`ClientError`] if local
    /// is locked, remote is disconnected/sealed, or sync fails.
    pub async fn sync_vault_with_remote(
        &mut self,
        local_vault_id: Id,
        remote_vault_id: Id,
    ) -> Result<SyncReport, ClientError> {
        if self.has_active_fips_session() {
            return Err(ClientError::FipsDisallowed(
                "remote non-FIPS sync is disallowed in FIPS mode",
            ));
        }
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
        let report = sync_vault(local, local_vault_id, remote, remote_vault_id).await?;
        self.last_sync_report = Some(report.clone());
        self.refresh_active().await?;
        self.refresh_remote_metadata().await?;
        Ok(report)
    }

    // -----------------------------------------------------------------------
    // Unified Vault & Secret Operations (Local + Daemon + Remote)
    // -----------------------------------------------------------------------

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
                self.selected_folder_id = None;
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
        self.selected_folder_id = None;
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
        self.selected_folder_id = None;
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

    /// Refresh the entry list, groups, KV tags, icons, and agent policies for the active vault.
    ///
    /// Loads and decrypts vault secret summaries, `secret_icon_ids`, and `secret_tags_by_id` once
    /// per vault load/mutation and caches them on [`Self`] so search-query, folder, kind, and tag
    /// filtering runs purely in memory.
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
        Ok(())
    }

    /// Alias for [`Self::refresh_vault_secrets`].
    ///
    /// # Errors
    /// Returns [`ClientError`] if locked/sealed or IO fails.
    pub async fn refresh_secrets(&mut self) -> Result<(), ClientError> {
        self.refresh_vault_secrets().await
    }

    fn lookup_cached_secret_kind(&self, secret_id: Id) -> Option<VaultSecretKind> {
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

    async fn resolve_remote_secret_kind(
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

    /// Select an entry and load its non-secret metadata + attachments + tags + version history,
    /// wiping any revealed secret & OTP codes.
    ///
    /// # Errors
    /// Returns [`ClientError`] if missing or locked/sealed.
    pub async fn select_secret(
        &mut self,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<&SecretDetailDto, ClientError> {
        self.hide_revealed();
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
                    let detail = match daemon
                        .request(&DaemonRequest::GetSecret {
                            db_path,
                            vault_slug,
                            secret_id,
                        })
                        .await
                        .map_err(map_daemon_err)?
                    {
                        DaemonResponse::SecretDetail(d) => d,
                        _ => return Err(ClientError::Io("unexpected daemon get secret")),
                    };
                    self.selected_versions.clear();
                    self.selected_secret_tags.clear();
                    self.selected_attachments.clear();
                    self.selected_secret_icon_id = None;
                    self.selected_detail = Some(detail);
                } else {
                    let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                    let detail = local.get_secret(vault_id, secret_id).await?;
                    let versions_raw = local.list_secret_versions(vault_id, secret_id).await?;
                    self.selected_versions = versions_raw
                        .into_iter()
                        .map(|v| {
                            Ok(SecretVersionMetaDto {
                                id: v.id,
                                secret_id: v.secret_id,
                                version_num: v.version_num,
                                dek_id: v.dek_id,
                                dek_epoch: v.dek_epoch,
                                field_manifest: v.field_manifest,
                                created_at: format_rfc3339_micros(v.created_at)?,
                            })
                        })
                        .collect::<Result<Vec<_>, ClientError>>()?;
                    self.selected_secret_tags = local.list_secret_tags(vault_id, secret_id).await?;
                    self.selected_attachments =
                        local.list_secret_attachments(vault_id, secret_id).await?;
                    self.selected_secret_icon_id =
                        self.secret_icon_ids.get(&secret_id).cloned().flatten();
                    self.selected_detail = Some(detail);
                }
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let kind = self
                    .resolve_remote_secret_kind(remote, vault_id, secret_id)
                    .await?;
                let detail = remote.get_secret(vault_id, kind, secret_id).await?;
                let versions = remote
                    .list_secret_versions(vault_id, kind, secret_id)
                    .await?;
                self.selected_versions = versions.versions;
                self.selected_secret_tags.clear();
                self.selected_attachments.clear();
                self.selected_secret_icon_id = None;
                self.selected_detail = Some(detail);
            }
        }
        Ok(self.selected_detail.as_ref().expect("just set"))
    }

    /// Create a typed entry in `vault_id` and select it.
    ///
    /// # Errors
    /// Returns [`ClientError`] on validation, conflict, lock, or server failure.
    pub async fn create_secret(
        &mut self,
        vault_id: Id,
        req: CreateSecretRequestDto,
    ) -> Result<SecretSummaryDto, ClientError> {
        if self.has_active_fips_session() {
            validate_desktop_secret_request_fips(req.payload.as_ref(), req.key_meta.as_ref())?;
        }
        let summary = match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    return Err(ClientError::InvalidInput(
                        "daemon mode secret creation requires create_secret_payload",
                    ));
                }
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                local.create_secret(vault_id, req).await?
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote.create_secret(vault_id, &req).await?
            }
        };
        self.selected_vault_id = Some(vault_id);
        self.refresh_active().await?;
        let _ = self.select_secret(vault_id, summary.id).await?;
        Ok(summary)
    }

    /// Create a local entry directly from a domain [`Payload`] (supporting all 6 kinds, custom
    /// fields, HOTP, group assignment, and icon ID) — routed through `vaelguard-daemon`
    /// (`DaemonRequest::PutSecret`) when connected in daemon-only mode.
    ///
    /// # Errors
    /// Returns [`ClientError`] on validation, lock, or DB/daemon failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_secret_payload(
        &mut self,
        vault_id: Id,
        folder_id: Option<Id>,
        path: &str,
        title: Option<&str>,
        tags: Vec<String>,
        icon_id: Option<&str>,
        expires_at: Option<Timestamp>,
        payload: Payload,
        key_meta_in: Option<&KeyMetaInputDto>,
        cert_meta_in: Option<&CertMetaInputDto>,
    ) -> Result<SecretSummaryDto, ClientError> {
        if self.has_active_fips_session() {
            validate_desktop_payload_fips(&payload, key_meta_in)?;
        }
        let secret_id = if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
            let vault_slug = self
                .vaults
                .iter()
                .find(|v| v.id == vault_id)
                .map(|v| v.slug.clone())
                .ok_or(ClientError::NotFound)?;
            let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
            let encoded = PayloadCodec::encode(&payload)?;
            let payload_bytes = SecretBytes::from_slice(encoded.expose());
            let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
            match daemon
                .request(&DaemonRequest::PutSecret {
                    db_path,
                    vault_slug,
                    secret_id: None,
                    folder_id,
                    path: path.to_owned(),
                    title: title.map(str::to_owned),
                    tags,
                    summary: None,
                    icon_id: icon_id.map(str::to_owned),
                    disabled: false,
                    expires_at,
                    payload_bytes,
                    expected_row_version: None,
                    key_meta: key_meta_in.cloned(),
                    cert_meta: cert_meta_in.cloned(),
                })
                .await
                .map_err(map_daemon_err)?
            {
                DaemonResponse::PutSecretResult(summary) => summary.id,
                _ => return Err(ClientError::Io("unexpected daemon PutSecret response")),
            }
        } else {
            let local = self.local.as_ref().ok_or(ClientError::Locked)?;
            local
                .create_secret_payload(
                    vault_id,
                    folder_id,
                    path,
                    title,
                    tags,
                    None,
                    icon_id,
                    false,
                    expires_at,
                    payload,
                    key_meta_in,
                    cert_meta_in,
                )
                .await?
                .id
        };
        self.selected_vault_id = Some(vault_id);
        self.refresh_active().await?;
        let detail = self.select_secret(vault_id, secret_id).await?;
        Ok(detail.secret.clone())
    }

    /// Update an entry (appending a new encrypted version) and refresh metadata.
    ///
    /// # Errors
    /// Returns [`ClientError`] on optimistic conflict, validation, lock, or server failure.
    pub async fn update_secret(
        &mut self,
        vault_id: Id,
        secret_id: Id,
        req: UpdateSecretRequestDto,
    ) -> Result<SecretSummaryDto, ClientError> {
        if self.has_active_fips_session() {
            validate_desktop_secret_request_fips(req.payload.as_ref(), req.key_meta.as_ref())?;
        }
        self.hide_revealed();
        let summary = match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    return Err(ClientError::InvalidInput(
                        "daemon mode secret updates require update_secret_payload",
                    ));
                }
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                local.update_secret(vault_id, secret_id, req).await?
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let kind = self
                    .resolve_remote_secret_kind(remote, vault_id, secret_id)
                    .await?;
                remote
                    .update_secret(vault_id, kind, secret_id, &req)
                    .await?
            }
        };
        self.refresh_active().await?;
        let _ = self.select_secret(vault_id, summary.id).await?;
        Ok(summary)
    }

    /// Update a local entry directly from a domain [`Payload`], appending a new encrypted version
    /// — routed through `vaelguard-daemon` (`DaemonRequest::PutSecret`) when connected in
    /// daemon-only mode.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, conflict, or DB/daemon failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_secret_payload(
        &mut self,
        vault_id: Id,
        secret_id: Id,
        folder_id: Option<Id>,
        path: &str,
        title: Option<&str>,
        tags: Vec<String>,
        payload: Payload,
        key_meta_in: Option<&KeyMetaInputDto>,
        cert_meta_in: Option<&CertMetaInputDto>,
        expected_row_version: u64,
    ) -> Result<SecretSummaryDto, ClientError> {
        if self.has_active_fips_session() {
            validate_desktop_payload_fips(&payload, key_meta_in)?;
        }
        self.hide_revealed();
        let updated_id = if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
            let vault_slug = self
                .vaults
                .iter()
                .find(|v| v.id == vault_id)
                .map(|v| v.slug.clone())
                .ok_or(ClientError::NotFound)?;
            let existing_detail = self
                .selected_detail
                .as_ref()
                .filter(|d| d.secret.id == secret_id);
            let existing_icon = self.secret_icon_ids.get(&secret_id).cloned().flatten();
            let existing_disabled = existing_detail.is_some_and(|d| d.secret.disabled);
            let existing_expires = existing_detail
                .and_then(|d| d.secret.expires_at.as_deref())
                .and_then(|s| parse_rfc3339_micros(s).ok());
            let db_path = self.local_db_path.clone().ok_or(ClientError::Locked)?;
            let encoded = PayloadCodec::encode(&payload)?;
            let payload_bytes = SecretBytes::from_slice(encoded.expose());
            let daemon = self.daemon.as_mut().ok_or(ClientError::Locked)?;
            match daemon
                .request(&DaemonRequest::PutSecret {
                    db_path,
                    vault_slug,
                    secret_id: Some(secret_id),
                    folder_id,
                    path: path.to_owned(),
                    title: title.map(str::to_owned),
                    tags,
                    summary: None,
                    icon_id: existing_icon,
                    disabled: existing_disabled,
                    expires_at: existing_expires,
                    payload_bytes,
                    expected_row_version: Some(expected_row_version),
                    key_meta: key_meta_in.cloned(),
                    cert_meta: cert_meta_in.cloned(),
                })
                .await
                .map_err(map_daemon_err)?
            {
                DaemonResponse::PutSecretResult(summary) => summary.id,
                _ => return Err(ClientError::Io("unexpected daemon PutSecret response")),
            }
        } else {
            let local = self.local.as_ref().ok_or(ClientError::Locked)?;
            local
                .update_secret_payload(
                    vault_id,
                    secret_id,
                    folder_id,
                    path,
                    title,
                    tags,
                    None,
                    payload,
                    key_meta_in,
                    cert_meta_in,
                    expected_row_version,
                )
                .await?
                .id
        };
        self.refresh_active().await?;
        let detail = self.select_secret(vault_id, updated_id).await?;
        Ok(detail.secret.clone())
    }

    /// Decrypt and store a secret's payload in zeroizing [`RevealedSecret`].
    ///
    /// # Errors
    /// Returns [`ClientError::KeyRevoked`] for revoked keys, [`ClientError::Locked`], or IO failure.
    pub async fn reveal_secret(
        &mut self,
        vault_id: Id,
        secret_id: Id,
        version_num: Option<u64>,
    ) -> Result<&RevealedSecret, ClientError> {
        let ver = version_num.unwrap_or_else(|| {
            self.selected_detail
                .as_ref()
                .filter(|d| d.secret.id == secret_id)
                .map_or(1, |d| d.secret.current_version_num)
        });
        let revealed = match self.mode {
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
                    let (secret_kind, payload_bytes) = match daemon
                        .request(&DaemonRequest::RevealSecret {
                            db_path,
                            vault_slug,
                            secret_id,
                            version_num,
                        })
                        .await
                        .map_err(map_daemon_err)?
                    {
                        DaemonResponse::RevealedPayload {
                            secret_kind,
                            payload_bytes,
                        } => (secret_kind, payload_bytes),
                        _ => return Err(ClientError::Io("unexpected daemon reveal response")),
                    };
                    let payload =
                        PayloadCodec::decode_for_secret_kind(payload_bytes.expose(), secret_kind)?;
                    RevealedSecret::from_payload(secret_id, ver, payload)
                } else {
                    let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                    let payload = local
                        .reveal_secret_payload(vault_id, secret_id, version_num)
                        .await?;
                    RevealedSecret::from_payload(secret_id, ver, payload)
                }
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let kind = self
                    .resolve_remote_secret_kind(remote, vault_id, secret_id)
                    .await?;
                match remote
                    .reveal_secret(vault_id, kind, secret_id, version_num)
                    .await?
                {
                    RevealSecretResponseDto::ServerSealed {
                        version_num: ver,
                        payload,
                        ..
                    } => RevealedSecret::from_dto(secret_id, ver, payload),
                    RevealSecretResponseDto::ClientE2eeDouble { .. } => {
                        return Err(ClientError::InvalidInput(
                            "client_e2ee_double secrets require local DEK unwrap",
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
        secret_id: Id,
        expected_key_row_version: u64,
    ) -> Result<(), ClientError> {
        self.hide_revealed();
        match self.mode {
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let _ = local
                    .revoke_key_secret(vault_id, secret_id, expected_key_row_version)
                    .await?;
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let _ = remote
                    .revoke_key_secret(vault_id, secret_id, Some(expected_key_row_version))
                    .await?;
            }
        }
        self.refresh_active().await?;
        let _ = self.select_secret(vault_id, secret_id).await?;
        Ok(())
    }

    /// Soft-delete (trash) a secret.
    ///
    /// # Errors
    /// Returns [`ClientError`] on conflict, lock, or HTTP failure.
    pub async fn trash_secret(
        &mut self,
        vault_id: Id,
        secret_id: Id,
        expected_row_version: u64,
    ) -> Result<(), ClientError> {
        self.hide_revealed();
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
                    let _ = daemon
                        .request(&DaemonRequest::DeleteSecret {
                            db_path,
                            vault_slug,
                            secret_id,
                            expected_row_version,
                            purge: false,
                        })
                        .await
                        .map_err(map_daemon_err)?;
                } else {
                    let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                    let _ = local
                        .trash_secret(vault_id, secret_id, expected_row_version)
                        .await?;
                }
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let kind = self
                    .resolve_remote_secret_kind(remote, vault_id, secret_id)
                    .await?;
                let _ = remote
                    .delete_secret(vault_id, kind, secret_id, false, Some(expected_row_version))
                    .await?;
            }
        }
        self.selected_detail = None;
        self.selected_secret_icon_id = None;
        self.selected_secret_tags.clear();
        self.selected_attachments.clear();
        self.selected_versions.clear();
        self.refresh_active().await
    }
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

fn check_no_symlink_ancestors(dir: &Path) -> Result<(), ClientError> {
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

fn read_bounded_zeroizing(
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

fn validate_regular_nonsymlink_file(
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

fn write_secret_file_0600(dest: &Path, bytes: &[u8]) -> Result<(), ClientError> {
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

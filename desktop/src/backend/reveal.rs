//! Zeroizing revealed payload models and preformatted display buffers.
//!
//! All decrypted secret payloads, passphrases, OTP secrets, passkey private keys,
//! and custom field values reside strictly in [`SecretBytes`], [`SecretText`], and [`KeyBytes`]
//! with redacted `Debug` implementations and zero per-frame allocations in `view()`.

use std::fmt::{self, Write as _};

use vaelguard_core::api::{
    CustomFieldKindDto, KeyFormatDto, TotpAlgDto, VaultPayloadDto, WireSecretText,
};
use vaelguard_core::{
    CertEncoding, CustomField, CustomFieldKind, HotpConfig, Id, KeyBytes, KeyKind as CoreKeyKind,
    KeyUsage, KeyVisibility, PasskeyAlg, Payload, SecretBytes, SecretText, SshKeyAlg,
    SshPrivateKey, TotpAlg, TotpConfig, VaultSecretKind,
};
use vaelguard_seal::{encode_spki_public_pem, format_openssh_public_key};
use zeroize::Zeroizing;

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

/// Original codec format of a revealed `Key` entry so `Edit / NewVersion` preserves
/// `Unified` or `SshParsed` without downgrading to `GenericRaw`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevealedKeyFormatKind {
    /// `KeyBodyFormat::GenericRaw` (`0x01`).
    GenericRaw,
    /// `KeyBodyFormat::SshParsed` (`0x02`).
    SshParsed(SshKeyAlg),
    /// `KeyBodyFormat::Unified` (`0x03`).
    Unified,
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
    /// Optional associated URLs on `Secret` entries (`CODEC_VERSION_V3`).
    pub secret_urls: Vec<SecretText>,
    /// Optional UTF-8 notes on `Secret` entries (`CODEC_VERSION_V3`).
    pub secret_notes: SecretText,
    /// Whether the login entry configures RFC 6238 TOTP.
    pub has_totp: bool,
    /// Decoded TOTP configuration when present (used to pre-populate Edit/NewVersion).
    pub totp_config: Option<TotpConfig>,
    /// Whether the login entry configures RFC 4226 HOTP.
    pub has_hotp: bool,
    /// Current HOTP counter when `has_hotp` is true.
    pub hotp_counter: Option<u64>,
    /// Decoded HOTP configuration when present (used to pre-populate Edit/NewVersion).
    pub hotp_config: Option<HotpConfig>,
    /// Concrete `KeyKind` when the entry uses `KeyBodyFormat::Unified`.
    pub key_kind: Option<CoreKeyKind>,
    /// Original key format (`Unified`, `SshParsed`, or `GenericRaw`).
    pub key_format_kind: Option<RevealedKeyFormatKind>,
    /// Full decoded `SshPrivateKey` (including RSA `e_be`/`p_be`/`q_be`) when `SshParsed`.
    pub ssh_private_key: Option<SshPrivateKey>,
    /// Intermediate/root certificate chain bytes when `secret_kind == Certificate`.
    pub cert_chain: Vec<Vec<u8>>,
    /// Recovery codes preserved when editing a Login.
    pub recovery_codes: Vec<SecretBytes>,
    /// Precomputed zeroizing display buffer for UI rendering (`&str` with zero frame allocations).
    display_text: SecretText,
    /// Precomputed zeroizing private-key text (UTF-8 PEM/age or lowercase hex) for Key entries.
    private_key_display: Option<SecretText>,
}

impl fmt::Debug for RevealedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealedSecret")
            .field("secret_id", &self.secret_id)
            .field("secret_kind", &self.secret_kind)
            .field("version_num", &self.version_num)
            .field("payload", &self.payload)
            .field("custom_field_count", &self.custom_fields.len())
            .field("secret_url_count", &self.secret_urls.len())
            .field("has_secret_notes", &(!self.secret_notes.is_empty()))
            .field("has_totp", &self.has_totp)
            .field("has_hotp", &self.has_hotp)
            .field("key_kind", &self.key_kind)
            .field("display_text", &"[redacted]")
            .finish()
    }
}

impl RevealedSecret {
    /// Convert a decoded domain [`Payload`] into a zeroizing [`RevealedSecret`] (non-FIPS display).
    #[must_use]
    pub fn from_payload(secret_id: Id, version_num: u64, payload: Payload) -> Self {
        Self::from_payload_with_fips(secret_id, version_num, payload, false)
    }

    /// Convert a decoded domain [`Payload`] into a zeroizing [`RevealedSecret`], enforcing
    /// `fips_mode` when formatting PKCS#8 PEM private keys.
    #[must_use]
    pub fn from_payload_with_fips(
        secret_id: Id,
        version_num: u64,
        payload: Payload,
        fips_mode: bool,
    ) -> Self {
        let mut custom_fields_raw: Vec<CustomField> = Vec::new();
        let mut hotp_cfg: Option<HotpConfig> = None;
        let mut secret_urls: Vec<SecretText> = Vec::new();
        let mut secret_notes = SecretText::default();

        let base_payload = match payload {
            Payload::Extended {
                inner,
                custom_fields,
                hotp,
                urls,
                notes,
            } => {
                custom_fields_raw = custom_fields;
                hotp_cfg = hotp;
                secret_urls = urls;
                secret_notes = SecretText::from_utf8(notes.expose()).unwrap_or_default();
                *inner
            }
            other => other,
        };

        let mut totp_config: Option<TotpConfig> = None;
        let has_hotp = hotp_cfg.is_some();
        let hotp_counter = hotp_cfg.as_ref().map(|h| h.counter);
        let mut key_kind: Option<CoreKeyKind> = None;
        let mut key_format_kind: Option<RevealedKeyFormatKind> = None;
        let mut ssh_private_key: Option<SshPrivateKey> = None;
        let mut cert_chain: Vec<Vec<u8>> = Vec::new();
        let mut recovery_codes: Vec<SecretBytes> = Vec::new();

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
                custom_fields_raw.extend(l.custom_fields);
                let username = SecretText::from_utf8(l.username.expose()).unwrap_or_default();
                let password = SecretText::from_utf8(l.password.expose()).unwrap_or_default();
                let notes = SecretText::from_utf8(l.notes.expose()).unwrap_or_default();
                let totp_secret = l
                    .totp
                    .as_ref()
                    .map(|t| SecretBytes::from_slice(t.secret.expose()));
                totp_config = l.totp;
                recovery_codes = l.recovery_codes;
                (
                    VaultSecretKind::Login,
                    RevealedPayload::Login {
                        username,
                        password,
                        urls: l.urls,
                        totp_secret,
                        notes,
                    },
                )
            }
            Payload::Certificate(c) => {
                cert_chain = c.chain;
                (
                    VaultSecretKind::Certificate,
                    RevealedPayload::Certificate {
                        encoding: c.encoding,
                        leaf: c.leaf,
                        chain_len: cert_chain.len(),
                    },
                )
            }
            Payload::Key(k) => {
                let revealed_key = match k.format {
                    vaelguard_core::KeyBodyFormat::GenericRaw(bytes) => {
                        key_format_kind = Some(RevealedKeyFormatKind::GenericRaw);
                        RevealedPayload::Key {
                            key_usage: k.key_usage,
                            visibility: k.visibility,
                            algorithm: k.algorithm,
                            public_blob: None,
                            comment: None,
                            private_material: Some(bytes),
                        }
                    }
                    vaelguard_core::KeyBodyFormat::SshParsed {
                        alg,
                        pub_blob,
                        comment,
                        private,
                    } => {
                        key_format_kind = Some(RevealedKeyFormatKind::SshParsed(alg));
                        let (private_material, cloned_ssh_priv) = match private {
                            Some(vaelguard_core::SshPrivateKey::Ed25519 { seed }) => {
                                let mat = SecretBytes::from_slice(seed.expose());
                                (Some(mat), Some(SshPrivateKey::Ed25519 { seed }))
                            }
                            Some(vaelguard_core::SshPrivateKey::EcdsaNistP256 { scalar }) => {
                                let mat = SecretBytes::from_slice(scalar.expose());
                                (Some(mat), Some(SshPrivateKey::EcdsaNistP256 { scalar }))
                            }
                            Some(vaelguard_core::SshPrivateKey::Rsa { e_be, p_be, q_be }) => {
                                let mat = SecretBytes::from_slice(p_be.expose());
                                (Some(mat), Some(SshPrivateKey::Rsa { e_be, p_be, q_be }))
                            }
                            None => (None, None),
                        };
                        ssh_private_key = cloned_ssh_priv;
                        RevealedPayload::Key {
                            key_usage: k.key_usage,
                            visibility: k.visibility,
                            algorithm: k.algorithm,
                            public_blob: Some(pub_blob),
                            comment: (!comment.is_empty()).then_some(comment),
                            private_material,
                        }
                    }
                    vaelguard_core::KeyBodyFormat::Unified(u) => {
                        key_kind = Some(u.key_kind);
                        key_format_kind = Some(RevealedKeyFormatKind::Unified);
                        RevealedPayload::Key {
                            key_usage: k.key_usage,
                            visibility: k.visibility,
                            algorithm: k.algorithm,
                            public_blob: u.public_key,
                            comment: (!u.comment.is_empty()).then_some(u.comment),
                            private_material: u.private_key,
                        }
                    }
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
        let display_text =
            format_revealed_display_text(&revealed_payload, &secret_urls, &secret_notes);
        let private_key_display =
            compute_private_key_display(&revealed_payload, key_kind, fips_mode);
        Self {
            secret_id,
            secret_kind,
            version_num,
            payload: revealed_payload,
            custom_fields,
            secret_urls,
            secret_notes,
            has_totp: totp_config.is_some(),
            totp_config,
            has_hotp,
            hotp_counter,
            hotp_config: hotp_cfg,
            key_kind,
            key_format_kind,
            ssh_private_key,
            cert_chain,
            recovery_codes,
            display_text,
            private_key_display,
        }
    }

    /// Convert a decoded [`VaultPayloadDto`] into a zeroizing [`RevealedSecret`] (non-FIPS display).
    #[must_use]
    pub fn from_dto(secret_id: Id, version_num: u64, dto: VaultPayloadDto) -> Self {
        Self::from_dto_with_fips(secret_id, version_num, dto, false)
    }

    /// Convert a decoded [`VaultPayloadDto`] into a zeroizing [`RevealedSecret`], enforcing
    /// `fips_mode` when formatting PKCS#8 PEM private keys.
    #[must_use]
    pub fn from_dto_with_fips(
        secret_id: Id,
        version_num: u64,
        dto: VaultPayloadDto,
        fips_mode: bool,
    ) -> Self {
        let secret_kind = dto.secret_kind();
        let mut totp_config: Option<TotpConfig> = None;
        let mut hotp_config: Option<HotpConfig> = None;
        let mut custom_fields_raw: Vec<RevealedCustomField> = Vec::new();
        let mut secret_urls: Vec<SecretText> = Vec::new();
        let mut secret_notes = SecretText::default();
        let mut key_kind: Option<CoreKeyKind> = None;
        let mut key_format_kind: Option<RevealedKeyFormatKind> = None;
        let mut ssh_private_key: Option<SshPrivateKey> = None;
        let mut cert_chain: Vec<Vec<u8>> = Vec::new();
        let mut recovery_codes: Vec<SecretBytes> = Vec::new();

        let payload = match dto {
            VaultPayloadDto::Secret(s) => match s {
                vaelguard_core::api::SecretPayloadDto::Opaque {
                    value,
                    urls,
                    notes,
                    custom_fields,
                } => {
                    secret_urls = urls.into_iter().map(WireSecretText::into_inner).collect();
                    secret_notes = notes.into_inner();
                    custom_fields_raw = dto_custom_fields_to_revealed(custom_fields);
                    RevealedPayload::SecretOpaque {
                        value: value.into_inner(),
                    }
                }
                vaelguard_core::api::SecretPayloadDto::KvFields {
                    fields,
                    urls,
                    notes,
                    custom_fields,
                } => {
                    secret_urls = urls.into_iter().map(WireSecretText::into_inner).collect();
                    secret_notes = notes.into_inner();
                    custom_fields_raw = dto_custom_fields_to_revealed(custom_fields);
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
                custom_fields_raw = dto_custom_fields_to_revealed(l.custom_fields);
                let totp_secret = l.totp.as_ref().map(|t| t.secret.duplicate().into_inner());
                totp_config = l.totp.map(|t| TotpConfig {
                    alg: dto_alg_to_domain(t.alg),
                    digits: t.digits,
                    period_secs: t.period_secs,
                    secret: t.secret.into_inner(),
                });
                hotp_config = l.hotp.map(|h| HotpConfig {
                    alg: dto_alg_to_domain(h.alg),
                    digits: h.digits,
                    counter: h.counter,
                    secret: h.secret.into_inner(),
                });
                recovery_codes = l
                    .recovery_codes
                    .into_iter()
                    .map(|r| r.into_inner())
                    .collect();
                RevealedPayload::Login {
                    username: l.username.into_inner(),
                    password: l.password.into_inner(),
                    urls: l.urls.into_iter().map(WireSecretText::into_inner).collect(),
                    totp_secret,
                    notes: l.notes.into_inner(),
                }
            }
            VaultPayloadDto::Certificate(c) => {
                cert_chain = c.chain.into_iter().map(|b| b.0).collect();
                RevealedPayload::Certificate {
                    encoding: c.encoding,
                    leaf: c.leaf.0,
                    chain_len: cert_chain.len(),
                }
            }
            VaultPayloadDto::Key(k) => match k.body {
                KeyFormatDto::GenericRaw { bytes } => {
                    key_format_kind = Some(RevealedKeyFormatKind::GenericRaw);
                    RevealedPayload::Key {
                        key_usage: k.key_usage,
                        visibility: k.visibility,
                        algorithm: k.algorithm,
                        public_blob: None,
                        comment: None,
                        private_material: Some(bytes.into_inner()),
                    }
                }
                KeyFormatDto::SshParsed {
                    alg,
                    pub_blob,
                    comment,
                    private,
                } => {
                    let domain_alg = match alg {
                        vaelguard_core::api::SshKeyAlgDto::Ed25519 => SshKeyAlg::Ed25519,
                        vaelguard_core::api::SshKeyAlgDto::EcdsaNistP256 => {
                            SshKeyAlg::EcdsaNistP256
                        }
                        vaelguard_core::api::SshKeyAlgDto::Rsa => SshKeyAlg::Rsa,
                    };
                    key_format_kind = Some(RevealedKeyFormatKind::SshParsed(domain_alg));
                    let (private_material, cloned_ssh_priv) = match private {
                        Some(vaelguard_core::api::SshPrivateKeyDto::Ed25519 { seed }) => {
                            let k_inner = seed.into_inner();
                            let mat = SecretBytes::from_slice(k_inner.expose());
                            (Some(mat), Some(SshPrivateKey::Ed25519 { seed: k_inner }))
                        }
                        Some(vaelguard_core::api::SshPrivateKeyDto::EcdsaNistP256 { scalar }) => {
                            let k_inner = scalar.into_inner();
                            let mat = SecretBytes::from_slice(k_inner.expose());
                            (
                                Some(mat),
                                Some(SshPrivateKey::EcdsaNistP256 { scalar: k_inner }),
                            )
                        }
                        Some(vaelguard_core::api::SshPrivateKeyDto::Rsa { e_be, p_be, q_be }) => {
                            let e = e_be.into_inner();
                            let p = p_be.into_inner();
                            let q = q_be.into_inner();
                            let mat = SecretBytes::from_slice(p.expose());
                            (
                                Some(mat),
                                Some(SshPrivateKey::Rsa {
                                    e_be: e,
                                    p_be: p,
                                    q_be: q,
                                }),
                            )
                        }
                        None => (None, None),
                    };
                    ssh_private_key = cloned_ssh_priv;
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
                    key_kind: kk,
                    public_key,
                    private_key,
                    comment,
                } => {
                    key_kind = Some(kk);
                    key_format_kind = Some(RevealedKeyFormatKind::Unified);
                    RevealedPayload::Key {
                        key_usage: k.key_usage,
                        visibility: k.visibility,
                        algorithm: k.algorithm,
                        public_blob: public_key.map(|b| b.0),
                        comment: (!comment.is_empty()).then_some(comment),
                        private_material: private_key
                            .map(vaelguard_core::api::WireSecretBytes::into_inner),
                    }
                }
            },
            VaultPayloadDto::Note(n) => {
                custom_fields_raw = dto_custom_fields_to_revealed(n.custom_fields);
                RevealedPayload::Note {
                    body: n.body.into_inner(),
                    tags: n.tags.into_iter().map(WireSecretText::into_inner).collect(),
                }
            }
        };
        let display_text = format_revealed_display_text(&payload, &secret_urls, &secret_notes);
        let private_key_display = compute_private_key_display(&payload, key_kind, fips_mode);
        let has_hotp = hotp_config.is_some();
        let hotp_counter = hotp_config.as_ref().map(|h| h.counter);
        Self {
            secret_id,
            secret_kind,
            version_num,
            payload,
            custom_fields: custom_fields_raw,
            secret_urls,
            secret_notes,
            has_totp: totp_config.is_some(),
            totp_config,
            has_hotp,
            hotp_counter,
            hotp_config,
            key_kind,
            key_format_kind,
            ssh_private_key,
            cert_chain,
            recovery_codes,
            display_text,
            private_key_display,
        }
    }

    /// Borrow the precomputed zeroizing display text without allocating temporary `String`s.
    #[must_use]
    pub fn as_display_text(&self) -> &str {
        self.display_text.as_str()
    }

    /// Borrow precomputed private key display text (masked unless shown inside `secure_revealed_text`).
    #[must_use]
    pub fn private_key_display(&self) -> Option<&SecretText> {
        self.private_key_display.as_ref()
    }

    /// Format public key material for display/copy if present.
    #[must_use]
    pub fn formatted_public_key(&self) -> Option<String> {
        let RevealedPayload::Key {
            key_usage,
            public_blob: Some(pub_bytes),
            comment,
            ..
        } = &self.payload
        else {
            return None;
        };
        format_public_key_bytes(*key_usage, self.key_kind, pub_bytes, comment.as_deref())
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
            } => self.private_key_display.clone().or_else(|| {
                private_material
                    .as_ref()
                    .map(|m| hex_encode_lower_secret(m.expose()))
            }),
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

/// Format public key bytes into a human-readable SPKI PEM, OpenSSH authorized_keys line, or `age1...` string.
#[must_use]
pub fn format_public_key_bytes(
    key_usage: KeyUsage,
    key_kind: Option<CoreKeyKind>,
    pub_bytes: &[u8],
    comment: Option<&str>,
) -> Option<String> {
    if pub_bytes.is_empty() {
        return None;
    }
    if key_usage == KeyUsage::Age
        && let Ok(text) = std::str::from_utf8(pub_bytes)
        && text.starts_with("age1")
    {
        return Some(text.to_owned());
    }
    if let Some(kk) = key_kind {
        let unified = vaelguard_core::UnifiedKeyMaterial {
            key_kind: kk,
            public_key: Some(pub_bytes.to_vec()),
            private_key: None,
            comment: comment.unwrap_or_default().to_owned(),
        };
        if key_usage == KeyUsage::Ssh
            && let Ok(line) = format_openssh_public_key(&unified)
        {
            return Some(line);
        }
        if let Ok(pem) = encode_spki_public_pem(&unified) {
            return Some(pem);
        }
    }
    if key_usage == KeyUsage::Ssh {
        let b64 = encode_base64_standard(pub_bytes);
        let tag = ssh_tag_from_wire(pub_bytes).unwrap_or("ssh-key");
        return Some(match comment.filter(|c| !c.is_empty()) {
            Some(c) => format!("{tag} {b64} {c}"),
            None => format!("{tag} {b64}"),
        });
    }
    if let Ok(text) = std::str::from_utf8(pub_bytes) {
        return Some(text.to_owned());
    }
    let mut hex = String::with_capacity(pub_bytes.len() * 2);
    for b in pub_bytes {
        let _ = write!(&mut hex, "{b:02x}");
    }
    Some(hex)
}

fn encode_base64_standard(bytes: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let b2 = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((n >> 18) & 0x3F) as usize] as char);
        out.push(TBL[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TBL[((n >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TBL[(n & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn ssh_tag_from_wire(blob: &[u8]) -> Option<&str> {
    if blob.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]) as usize;
    let slice = blob.get(4..4usize.checked_add(len)?)?;
    std::str::from_utf8(slice).ok()
}

fn compute_private_key_display(
    payload: &RevealedPayload,
    key_kind: Option<CoreKeyKind>,
    fips_mode: bool,
) -> Option<SecretText> {
    let RevealedPayload::Key {
        key_usage,
        private_material: Some(priv_bytes),
        ..
    } = payload
    else {
        return None;
    };
    if *key_usage == KeyUsage::Age
        && let Ok(text) = std::str::from_utf8(priv_bytes.expose())
    {
        return SecretText::from_utf8(text.as_bytes()).ok();
    }
    if let Some(kk) = key_kind
        && !kk.is_symmetric()
        && *key_usage != KeyUsage::Age
        && let Ok(pem) = vaelguard_seal::encode_pkcs8_plain_pem(priv_bytes.expose(), fips_mode)
    {
        return SecretText::from_utf8(pem.as_bytes()).ok();
    }
    if let Ok(text) = std::str::from_utf8(priv_bytes.expose())
        && text.contains("-----BEGIN")
    {
        return SecretText::from_utf8(text.as_bytes()).ok();
    }
    Some(hex_encode_lower_secret(priv_bytes.expose()))
}

fn dto_alg_to_domain(alg: TotpAlgDto) -> TotpAlg {
    match alg {
        TotpAlgDto::Sha1 => TotpAlg::Sha1,
        TotpAlgDto::Sha256 => TotpAlg::Sha256,
        TotpAlgDto::Sha512 => TotpAlg::Sha512,
    }
}

fn dto_custom_fields_to_revealed(
    fields: Vec<vaelguard_core::api::CustomFieldDto>,
) -> Vec<RevealedCustomField> {
    fields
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
        .collect()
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

fn append_urls_notes_len(urls: &[SecretText], notes: &SecretText) -> usize {
    let mut extra = 0usize;
    if !urls.is_empty() {
        extra += "\nURLs: ".len();
        for (idx, u) in urls.iter().enumerate() {
            if idx > 0 {
                extra += ", ".len();
            }
            extra += u.as_str().len();
        }
    }
    if !notes.is_empty() {
        extra += "\nNotes: ".len() + notes.as_str().len();
    }
    extra
}

fn exact_revealed_display_len(
    payload: &RevealedPayload,
    secret_urls: &[SecretText],
    secret_notes: &SecretText,
) -> usize {
    match payload {
        RevealedPayload::SecretOpaque { value } => {
            let base = if let Ok(text) = std::str::from_utf8(value.expose()) {
                text.len()
            } else {
                "<".len() + decimal_len(value.len()) + " binary bytes>".len()
            };
            base + append_urls_notes_len(secret_urls, secret_notes)
        }
        RevealedPayload::SecretKv { fields } => {
            let base: usize = fields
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
                .sum();
            base + append_urls_notes_len(secret_urls, secret_notes)
        }
        RevealedPayload::Login {
            username,
            password,
            urls,
            notes,
            ..
        } => {
            "Username: ".len()
                + username.as_str().len()
                + "\nPassword: ".len()
                + password.as_str().len()
                + append_urls_notes_len(urls, notes)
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

fn write_urls_notes(buf: &mut Zeroizing<String>, urls: &[SecretText], notes: &SecretText) {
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
        let _ = write!(buf, "\nNotes: {}", notes.as_str());
    }
}

fn format_revealed_display_text(
    payload: &RevealedPayload,
    secret_urls: &[SecretText],
    secret_notes: &SecretText,
) -> SecretText {
    let exact_len = exact_revealed_display_len(payload, secret_urls, secret_notes);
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
            write_urls_notes(&mut buf, secret_urls, secret_notes);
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
            write_urls_notes(&mut buf, secret_urls, secret_notes);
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
            write_urls_notes(&mut buf, urls, notes);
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

pub(crate) fn append_hex_lower(out: &mut Zeroizing<String>, bytes: &[u8]) {
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
}

pub(crate) fn hex_encode_lower_secret(bytes: &[u8]) -> SecretText {
    let mut raw = String::new();
    raw.reserve_exact(bytes.len().saturating_mul(2));
    let mut buf = Zeroizing::new(raw);
    append_hex_lower(&mut buf, bytes);
    SecretText::from_utf8(buf.as_bytes()).unwrap_or_default()
}

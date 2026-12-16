//! Mark 2 top-level Certs (`vault_cert`) & Keys (`vault_key`) domains,
//! expiring member-share links (Remote `ServerSealed` only), and bounded
//! key/cert/PFX import-preview helpers. Certs pair to keys via the optional
//! `cert.key_id` FK — never via secret links. Private key material lives
//! strictly in zeroizing/redacted buffers.

use std::path::Path;

use vaelguard_client::{
    ClientError, ImportBundleOutcome, KeyOrCertExportFormat, validate_config_path,
};
use vaelguard_core::api::{
    Base64Bytes, CertDetailDto, CreateCertDto, CreateKeyDto, KeyDetailDto, KeySummaryDto,
    MemberShareCreateDto, MemberShareRedeemDto, MemberShareRedeemResponseDto, SecretFieldDto,
    SecretSummaryDto, UpdateCertDto, UpdateKeyDto, WireSecretBytes, WireSecretText,
};
use vaelguard_core::{
    CertEncoding, EncryptionMode, FieldTypeHint, Id, KeyBody, KeyBodyFormat, KeyBytes,
    KeyKind as CoreKeyKind, KeyUsage, KeyVisibility, SecretBytes, SecretText, SshKeyAlg, Timestamp,
    UnifiedKeyMaterial, Vgpm2Codec, Vgpm2Payload, format_rfc3339_micros,
};
use vaelguard_seal::{
    MAX_CRYPTO_FILE_BYTES, ParsedCertMetadata, detect_cert_encoding, encode_cert_pem_bundle,
    encrypt_openssh_private_key, extract_pem_cert_chain, format_openssh_public_key,
    is_openssh_private_key_encrypted, is_pfx_der, parse_cert_metadata,
};
use zeroize::Zeroizing;

use super::{
    BackendMode, DesktopBackend, MemberShareToken, cert_summary_from_meta, key_summary_from_meta,
    read_bounded_zeroizing,
};

/// Non-secret preview extracted from a bounded (`<= 2 MiB`) key/certificate/PFX file prior to import.
#[derive(Debug, Clone)]
pub struct ImportFilePreview {
    /// Raw bounded file bytes (wrapped in `Zeroizing` in case the file contains a private key).
    pub raw_bytes: Zeroizing<Vec<u8>>,
    /// Whether the file requires a decryption passphrase (PFX, `ENCRYPTED PRIVATE KEY`, encrypted OpenSSH).
    pub requires_passphrase: bool,
    /// Human-readable detected file format summary.
    pub detected_format: &'static str,
    /// Parsed X.509 or OpenSSH certificate metadata when the file is a plain certificate.
    pub cert_meta: Option<ParsedCertMetadata>,
    /// Intermediate/root PEM chain entries if plain PEM certificate bundle.
    pub cert_chain_pems: Vec<Vec<u8>>,
    /// Detected certificate encoding if plain certificate.
    pub cert_encoding: Option<CertEncoding>,
}

fn key_body_to_create_dto(name: &str, body: &KeyBody) -> Result<CreateKeyDto, ClientError> {
    let (key_kind, public_blob, private_key) = match &body.format {
        KeyBodyFormat::Unified(u) => (
            Some(u.key_kind),
            u.public_key.clone(),
            u.private_key
                .as_ref()
                .map(|p| WireSecretBytes::new(SecretBytes::from_slice(p.expose()))),
        ),
        KeyBodyFormat::GenericRaw(bytes) => (
            None,
            None,
            Some(WireSecretBytes::new(SecretBytes::from_slice(
                bytes.expose(),
            ))),
        ),
        KeyBodyFormat::SshParsed {
            pub_blob, private, ..
        } => (
            None,
            Some(pub_blob.clone()),
            match private {
                Some(_) => {
                    let encoded = Vgpm2Codec::encode(&Vgpm2Payload::Key(KeyBody {
                        key_usage: body.key_usage,
                        visibility: body.visibility,
                        algorithm: body.algorithm.clone(),
                        format: match &body.format {
                            KeyBodyFormat::SshParsed {
                                alg,
                                pub_blob: pb,
                                comment,
                                private: pr,
                            } => KeyBodyFormat::SshParsed {
                                alg: *alg,
                                pub_blob: pb.clone(),
                                comment: comment.clone(),
                                private: match pr {
                                    Some(vaelguard_core::SshPrivateKey::Ed25519 { seed }) => {
                                        Some(vaelguard_core::SshPrivateKey::Ed25519 {
                                            seed: KeyBytes::new(*seed.expose()),
                                        })
                                    }
                                    Some(vaelguard_core::SshPrivateKey::EcdsaNistP256 {
                                        scalar,
                                    }) => Some(vaelguard_core::SshPrivateKey::EcdsaNistP256 {
                                        scalar: KeyBytes::new(*scalar.expose()),
                                    }),
                                    Some(vaelguard_core::SshPrivateKey::Rsa {
                                        e_be,
                                        p_be,
                                        q_be,
                                    }) => Some(vaelguard_core::SshPrivateKey::Rsa {
                                        e_be: SecretBytes::from_slice(e_be.expose()),
                                        p_be: SecretBytes::from_slice(p_be.expose()),
                                        q_be: SecretBytes::from_slice(q_be.expose()),
                                    }),
                                    None => None,
                                },
                            },
                            _ => unreachable!(),
                        },
                    }))
                    .map_err(ClientError::from)?;
                    Some(WireSecretBytes::new(encoded))
                }
                None => None,
            },
        ),
    };
    Ok(CreateKeyDto {
        id: None,
        name: name.to_owned(),
        description: None,
        key_usage: body.key_usage,
        key_kind,
        visibility: body.visibility,
        algorithm: body.algorithm.clone(),
        fingerprint: None,
        public_blob: public_blob.map(Base64Bytes),
        comment: None,
        private_key,
        private_cipher: None,
        seal_id: None,
        key_id_dek: None,
        outer_key_id: None,
        disabled: false,
        expires_at: None,
    })
}

fn key_body_private_bytes(body: &KeyBody) -> Option<SecretBytes> {
    match &body.format {
        KeyBodyFormat::Unified(u) => u
            .private_key
            .as_ref()
            .map(|p| SecretBytes::from_slice(p.expose())),
        KeyBodyFormat::GenericRaw(bytes) => Some(SecretBytes::from_slice(bytes.expose())),
        KeyBodyFormat::SshParsed { .. } => Vgpm2Codec::encode(&Vgpm2Payload::Key(KeyBody {
            key_usage: body.key_usage,
            visibility: body.visibility,
            algorithm: body.algorithm.clone(),
            format: match &body.format {
                KeyBodyFormat::SshParsed {
                    alg,
                    pub_blob,
                    comment,
                    private,
                } => KeyBodyFormat::SshParsed {
                    alg: *alg,
                    pub_blob: pub_blob.clone(),
                    comment: comment.clone(),
                    private: match private {
                        Some(vaelguard_core::SshPrivateKey::Ed25519 { seed }) => {
                            Some(vaelguard_core::SshPrivateKey::Ed25519 {
                                seed: vaelguard_core::KeyBytes::new(*seed.expose()),
                            })
                        }
                        Some(vaelguard_core::SshPrivateKey::EcdsaNistP256 { scalar }) => {
                            Some(vaelguard_core::SshPrivateKey::EcdsaNistP256 {
                                scalar: vaelguard_core::KeyBytes::new(*scalar.expose()),
                            })
                        }
                        Some(vaelguard_core::SshPrivateKey::Rsa { e_be, p_be, q_be }) => {
                            Some(vaelguard_core::SshPrivateKey::Rsa {
                                e_be: SecretBytes::from_slice(e_be.expose()),
                                p_be: SecretBytes::from_slice(p_be.expose()),
                                q_be: SecretBytes::from_slice(q_be.expose()),
                            })
                        }
                        None => None,
                    },
                },
                _ => unreachable!(),
            },
        }))
        .ok(),
    }
}

fn cert_detail_duplicate(d: &CertDetailDto) -> CertDetailDto {
    CertDetailDto {
        cert: d.cert.clone(),
        leaf: d.leaf.clone(),
        chain: d.chain.clone(),
        cert_cipher: d.cert_cipher.clone(),
        seal_id: d.seal_id,
        key_id_dek: d.key_id_dek,
        outer_key_id: d.outer_key_id,
    }
}

fn key_detail_duplicate(d: &KeyDetailDto) -> KeyDetailDto {
    KeyDetailDto {
        key: d.key.clone(),
        private_key: d.private_key.as_ref().map(|v| v.duplicate()),
        private_cipher: d.private_cipher.clone(),
        seal_id: d.seal_id,
        key_id_dek: d.key_id_dek,
        outer_key_id: d.outer_key_id,
    }
}

fn redeem_response_duplicate(d: &MemberShareRedeemResponseDto) -> MemberShareRedeemResponseDto {
    MemberShareRedeemResponseDto {
        share_id: d.share_id,
        vault_id: d.vault_id,
        domain: d.domain,
        item_id: d.item_id,
        pinned_row_version: d.pinned_row_version,
        projection: d.projection.clone(),
        value: d.value.as_ref().map(|v| v.duplicate()),
        fields: d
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
        leaf: d.leaf.clone(),
        public_blob: d.public_blob.clone(),
    }
}

impl DesktopBackend {
    // -- Certs -----------------------------------------------------------------

    /// Refresh the top-level cert cache for the active vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock/transport failure.
    pub async fn list_certs(&mut self, include_deleted: bool) -> Result<(), ClientError> {
        self.certs = match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    Vec::new()
                } else {
                    let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                    local
                        .list_certs(include_deleted)
                        .await?
                        .iter()
                        .map(cert_summary_from_meta)
                        .collect::<Result<Vec<_>, _>>()?
                }
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote.list_certs(vault_id, include_deleted).await?
            }
        };
        Ok(())
    }

    /// Create a top-level certificate (`vault_cert`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid name/meta, lock, or transport failure.
    pub async fn create_cert(&mut self, dto: CreateCertDto) -> Result<CertDetailDto, ClientError> {
        let detail = match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    return Err(ClientError::Unsupported(
                        "cert writes require a direct local client",
                    ));
                }
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let meta = local.create_cert(dto).await?;
                let body = local.reveal_cert(meta.id).await?;
                CertDetailDto {
                    cert: cert_summary_from_meta(&meta)?,
                    leaf: Some(Base64Bytes(body.leaf.clone())),
                    chain: body.chain.iter().map(|c| Base64Bytes(c.clone())).collect(),
                    cert_cipher: None,
                    seal_id: None,
                    key_id_dek: None,
                    outer_key_id: None,
                }
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote.create_cert(vault_id, &dto).await?
            }
        };
        self.refresh_secrets().await?;
        Ok(detail)
    }

    /// Fetch one certificate detail (public leaf/chain).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock/missing cert or transport failure.
    pub async fn get_cert(&mut self, cert_id: Id) -> Result<CertDetailDto, ClientError> {
        let detail = match self.mode {
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let meta = local.get_cert_meta(cert_id).await?;
                let body = local.reveal_cert(cert_id).await?;
                CertDetailDto {
                    cert: cert_summary_from_meta(&meta)?,
                    leaf: Some(Base64Bytes(body.leaf.clone())),
                    chain: body.chain.iter().map(|c| Base64Bytes(c.clone())).collect(),
                    cert_cipher: None,
                    seal_id: None,
                    key_id_dek: None,
                    outer_key_id: None,
                }
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote.get_cert(vault_id, cert_id).await?
            }
        };
        Ok(detail)
    }

    /// Update a top-level certificate (CAS). `dto.key_id` pairs/unpairs the key.
    ///
    /// # Errors
    /// Returns [`ClientError`] on stale version, invalid input, or lock.
    pub async fn update_cert(
        &mut self,
        cert_id: Id,
        dto: UpdateCertDto,
    ) -> Result<CertDetailDto, ClientError> {
        let detail = match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    return Err(ClientError::Unsupported(
                        "cert writes require a direct local client",
                    ));
                }
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let meta = local.update_cert(cert_id, dto).await?;
                let body = local.reveal_cert(cert_id).await?;
                CertDetailDto {
                    cert: cert_summary_from_meta(&meta)?,
                    leaf: Some(Base64Bytes(body.leaf.clone())),
                    chain: body.chain.iter().map(|c| Base64Bytes(c.clone())).collect(),
                    cert_cipher: None,
                    seal_id: None,
                    key_id_dek: None,
                    outer_key_id: None,
                }
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote.update_cert(vault_id, cert_id, &dto).await?
            }
        };
        self.refresh_secrets().await?;
        Ok(detail)
    }

    /// Trash (or hard-purge) a top-level certificate.
    ///
    /// # Errors
    /// Returns [`ClientError`] on stale version or lock.
    pub async fn delete_cert(&mut self, cert_id: Id, purge: bool) -> Result<(), ClientError> {
        match self.mode {
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let meta = local.get_cert_meta(cert_id).await?;
                if purge {
                    local.purge_cert(cert_id, meta.row_version).await?;
                } else {
                    local.trash_cert(cert_id, meta.row_version).await?;
                }
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let expected = self
                    .certs
                    .iter()
                    .find(|c| c.id == cert_id)
                    .map(|c| c.row_version);
                remote
                    .delete_cert(vault_id, cert_id, purge, expected)
                    .await?;
            }
        }
        self.revealed_cert = None;
        self.refresh_secrets().await
    }

    /// Reveal a certificate's public leaf/chain into backend state.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock/missing cert or transport failure.
    pub async fn reveal_cert(&mut self, cert_id: Id) -> Result<CertDetailDto, ClientError> {
        let detail = self.get_cert(cert_id).await?;
        self.revealed_cert = Some(cert_detail_duplicate(&detail));
        Ok(detail)
    }

    /// Pair a certificate to a standalone key via `cert.key_id`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on stale version or lock.
    pub async fn link_cert_key(&mut self, cert_id: Id, key_id: Id) -> Result<(), ClientError> {
        let expected = self
            .certs
            .iter()
            .find(|c| c.id == cert_id)
            .map(|c| c.row_version)
            .ok_or(ClientError::NotFound)?;
        self.update_cert(
            cert_id,
            UpdateCertDto {
                expected_row_version: expected,
                name: None,
                description: None,
                encoding: None,
                fingerprint: None,
                subject: None,
                issuer: None,
                serial: None,
                not_before: None,
                not_after: None,
                key_id: Some(key_id),
                leaf: None,
                chain: None,
                cert_cipher: None,
                seal_id: None,
                key_id_dek: None,
                outer_key_id: None,
                disabled: None,
                expires_at: None,
            },
        )
        .await?;
        Ok(())
    }

    /// Paired key UUID for a certificate, from the cert cache.
    #[must_use]
    pub fn linked_cert_key_id(&self, cert_id: Id) -> Option<Id> {
        self.certs
            .iter()
            .find(|c| c.id == cert_id)
            .and_then(|c| c.key_id)
    }

    // -- Keys ------------------------------------------------------------------

    /// Refresh the top-level key cache for the active vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock/transport failure.
    pub async fn list_keys(&mut self, include_deleted: bool) -> Result<(), ClientError> {
        self.keys = match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    Vec::new()
                } else {
                    let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                    local
                        .list_keys(include_deleted)
                        .await?
                        .iter()
                        .map(key_summary_from_meta)
                        .collect::<Result<Vec<_>, _>>()?
                }
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote.list_keys(vault_id, include_deleted).await?
            }
        };
        Ok(())
    }

    /// Create a top-level key (`vault_key`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid input, FIPS refusal, or lock.
    /// FIPS boundary for top-level key writes: while a FIPS session is active
    /// (local container or daemon), non-FIPS kinds/usages must be refused in
    /// the desktop backend before any local, daemon, or remote transport —
    /// a Remote-mode switch must never bypass the active FIPS session.
    fn fips_guard_key(
        &self,
        kind: Option<CoreKeyKind>,
        usage: Option<KeyUsage>,
        algorithm: Option<&str>,
    ) -> Result<(), ClientError> {
        if !self.has_active_fips_session() {
            return Ok(());
        }
        if usage == Some(KeyUsage::Age) {
            return Err(ClientError::FipsDisallowed(
                "age keys are disallowed in FIPS mode",
            ));
        }
        if kind.is_some_and(|k| !k.is_fips_allowed()) {
            return Err(ClientError::FipsDisallowed(
                "key kind is disallowed in FIPS mode",
            ));
        }
        if let Some(alg) = algorithm {
            let lower = alg.to_ascii_lowercase();
            if lower.contains("ed25519") || lower.contains("x25519") || lower == "age" {
                return Err(ClientError::FipsDisallowed(
                    "key algorithm is disallowed in FIPS mode",
                ));
            }
        }
        Ok(())
    }

    pub async fn create_key(&mut self, dto: CreateKeyDto) -> Result<KeySummaryDto, ClientError> {
        self.fips_guard_key(
            dto.key_kind,
            Some(dto.key_usage),
            Some(dto.algorithm.as_str()),
        )?;
        let summary = match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    return Err(ClientError::Unsupported(
                        "key writes require a direct local client",
                    ));
                }
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let meta = local.create_key(dto).await?;
                key_summary_from_meta(&meta)?
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote.create_key(vault_id, &dto).await?
            }
        };
        self.refresh_secrets().await?;
        Ok(summary)
    }

    /// Generate a fresh key and store it as a top-level `vault_key`.
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`] on non-FIPS algorithm/usage in FIPS mode, or
    /// [`ClientError`] on lock/validation/DB failure.
    pub async fn generate_and_store_key(
        &mut self,
        name: &str,
        key_kind: CoreKeyKind,
        key_usage: KeyUsage,
        comment: &str,
    ) -> Result<KeySummaryDto, ClientError> {
        match self.mode {
            BackendMode::Local => {
                if self.use_daemon && self.daemon_unlocked && self.local.is_none() {
                    return Err(ClientError::Unsupported(
                        "key generation requires a direct local client",
                    ));
                }
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let meta = local
                    .generate_and_store_key(name, key_kind, key_usage, comment)
                    .await?;
                let summary = key_summary_from_meta(&meta)?;
                self.refresh_secrets().await?;
                Ok(summary)
            }
            BackendMode::Remote => {
                let fips = self.has_active_fips_session();
                let comment_owned = comment.to_owned();
                let body = tokio::task::spawn_blocking(move || {
                    vaelguard_seal::generate_key(key_kind, key_usage, &comment_owned, fips)
                })
                .await
                .map_err(|_| ClientError::Io("key generation task failed"))??;
                self.store_generated_key_body(name, body).await
            }
        }
    }

    /// Persist a pre-generated [`KeyBody`] as a top-level key.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, validation, FIPS violation, or transport failure.
    pub async fn store_generated_key_body(
        &mut self,
        name: &str,
        key_body: KeyBody,
    ) -> Result<KeySummaryDto, ClientError> {
        if self.has_active_fips_session() {
            super::validate_key_algorithm_fips(key_body.key_usage, &key_body.algorithm)?;
            if let KeyBodyFormat::Unified(u) = &key_body.format
                && !u.key_kind.is_fips_allowed()
            {
                return Err(ClientError::FipsDisallowed(
                    "non-FIPS key kind is disallowed in FIPS mode",
                ));
            }
        }
        let dto = key_body_to_create_dto(name, &key_body)?;
        self.create_key(dto).await
    }

    /// Fetch one key summary (metadata only; private material needs reveal).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock/missing key or transport failure.
    pub async fn get_key(&mut self, key_id: Id) -> Result<KeySummaryDto, ClientError> {
        match self.mode {
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let meta = local.get_key_meta(key_id).await?;
                key_summary_from_meta(&meta)
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote.get_key(vault_id, key_id).await
            }
        }
    }

    /// Update a top-level key (CAS).
    ///
    /// # Errors
    /// Returns [`ClientError::KeyRevoked`] when replacing private material on
    /// a revoked key, or [`ClientError`] on other failure.
    pub async fn update_key(
        &mut self,
        key_id: Id,
        dto: UpdateKeyDto,
    ) -> Result<KeySummaryDto, ClientError> {
        self.fips_guard_key(dto.key_kind, dto.key_usage, dto.algorithm.as_deref())?;
        let summary = match self.mode {
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let meta = local.update_key(key_id, dto).await?;
                key_summary_from_meta(&meta)?
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote.update_key(vault_id, key_id, &dto).await?
            }
        };
        self.refresh_secrets().await?;
        Ok(summary)
    }

    /// Revoke a top-level key; private reveals fail closed afterwards.
    ///
    /// # Errors
    /// Returns [`ClientError`] on stale version or lock.
    pub async fn revoke_key(&mut self, key_id: Id) -> Result<(), ClientError> {
        self.revealed_key = None;
        match self.mode {
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let meta = local.get_key_meta(key_id).await?;
                local.revoke_key(key_id, meta.row_version).await?;
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let expected = self
                    .keys
                    .iter()
                    .find(|k| k.id == key_id)
                    .map(|k| k.row_version);
                remote.revoke_key(vault_id, key_id, expected).await?;
            }
        }
        self.refresh_secrets().await
    }

    /// Trash (or hard-purge) a top-level key.
    ///
    /// # Errors
    /// Returns [`ClientError`] on stale version or lock.
    pub async fn delete_key(&mut self, key_id: Id, purge: bool) -> Result<(), ClientError> {
        match self.mode {
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let meta = local.get_key_meta(key_id).await?;
                if purge {
                    local.purge_key(key_id, meta.row_version).await?;
                } else {
                    local.trash_key(key_id, meta.row_version).await?;
                }
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let expected = self
                    .keys
                    .iter()
                    .find(|k| k.id == key_id)
                    .map(|k| k.row_version);
                remote.delete_key(vault_id, key_id, purge, expected).await?;
            }
        }
        self.revealed_key = None;
        self.refresh_secrets().await
    }

    /// Reveal a key's private material into backend state (zeroizing/redacted).
    /// Fails closed with [`ClientError::KeyRevoked`] once revoked.
    ///
    /// # Errors
    /// Returns [`ClientError::KeyRevoked`] if revoked, or [`ClientError`] on lock/transport failure.
    pub async fn reveal_key(&mut self, key_id: Id) -> Result<KeyDetailDto, ClientError> {
        let detail = match self.mode {
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let meta = local.get_key_meta(key_id).await?;
                let body = local.reveal_key(key_id).await?;
                KeyDetailDto {
                    key: key_summary_from_meta(&meta)?,
                    private_key: key_body_private_bytes(&body).map(WireSecretBytes::new),
                    private_cipher: None,
                    seal_id: None,
                    key_id_dek: None,
                    outer_key_id: None,
                }
            }
            BackendMode::Remote => {
                let vault_id = self.selected_vault_id.ok_or(ClientError::NotFound)?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                remote.reveal_key(vault_id, key_id).await?
            }
        };
        self.revealed_key = Some(key_detail_duplicate(&detail));
        Ok(detail)
    }

    /// Generate a fresh SSH keypair and store it as an `ssh`-typed secret.
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`] for Ed25519 when FIPS is active, or
    /// [`ClientError`] on lock/validation failure.
    pub async fn create_ssh_key_secret(
        &mut self,
        key: &str,
        alg: SshKeyAlg,
        comment: &str,
        passphrase: Option<&SecretText>,
    ) -> Result<SecretSummaryDto, ClientError> {
        let fips = self.has_active_fips_session();
        if fips && alg == SshKeyAlg::Ed25519 {
            return Err(ClientError::FipsDisallowed(
                "Ed25519 SSH keys are disallowed in FIPS mode",
            ));
        }
        let key_kind = match alg {
            SshKeyAlg::Ed25519 => CoreKeyKind::Ed25519,
            SshKeyAlg::EcdsaNistP256 => CoreKeyKind::EcP256,
            SshKeyAlg::Rsa => {
                return Err(ClientError::InvalidInput(
                    "RSA SSH key generation is not supported; import existing key material",
                ));
            }
        };
        let comment_owned = comment.trim().to_owned();
        let body = tokio::task::spawn_blocking(move || {
            vaelguard_seal::generate_key(key_kind, KeyUsage::Ssh, &comment_owned, fips)
        })
        .await
        .map_err(|_| ClientError::Io("key generation task failed"))??;
        let KeyBodyFormat::Unified(material) = body.format else {
            return Err(ClientError::Unsupported(
                "generated SSH key is not in unified format",
            ));
        };
        let pp_bytes: Option<Zeroizing<Vec<u8>>> = passphrase
            .filter(|p| !p.is_empty())
            .map(|p| Zeroizing::new(p.as_bytes().to_vec()));
        let pem =
            encrypt_openssh_private_key(&material, pp_bytes.as_deref().map(|v| v.as_slice()), fips)
                .map_err(ClientError::from)?;
        let public_line = format_openssh_public_key(&material).map_err(ClientError::from)?;

        let mut fields = vec![SecretFieldDto {
            field_id: None,
            name: "public_key".to_owned(),
            label: Some("Public Key".to_owned()),
            type_hint: FieldTypeHint::SshPublicKey,
            encrypted: false,
            sort_order: 1,
            value: Some(WireSecretText::from_str_slice(&public_line)),
            sealed_value: None,
            seal_id: None,
            key_id: None,
            outer_key_id: None,
        }];
        if let Some(pp) = passphrase.filter(|p| !p.is_empty()) {
            fields.push(SecretFieldDto {
                field_id: None,
                name: "passphrase".to_owned(),
                label: Some("Passphrase".to_owned()),
                type_hint: FieldTypeHint::Password,
                encrypted: true,
                sort_order: 2,
                value: Some(WireSecretText::new(pp.clone())),
                sealed_value: None,
                seal_id: None,
                key_id: None,
                outer_key_id: None,
            });
        }
        self.create_secret_by_key(
            key,
            "ssh",
            SecretBytes::from_slice(pem.as_bytes()),
            None,
            fields,
            Vec::new(),
        )
        .await
    }

    // -- Import / export (Local bundle engine) ----------------------------------

    /// Read a key, certificate, or `.pfx`/`.p12` file (`<= 2 MiB`, `O_NOFOLLOW`) and inspect its
    /// non-secret metadata/encryption status without mutating the database.
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid/symlinked path, oversized file, or malformed input.
    pub async fn inspect_import_file(
        &self,
        file_path: impl AsRef<Path>,
    ) -> Result<ImportFilePreview, ClientError> {
        let p = file_path.as_ref().to_path_buf();
        validate_config_path(&p)?;
        let raw =
            tokio::task::spawn_blocking(move || read_bounded_zeroizing(&p, MAX_CRYPTO_FILE_BYTES))
                .await
                .map_err(|_| ClientError::Io("import file read task failed"))??;
        Self::inspect_import_bytes(raw)
    }

    /// Inspect raw bounded (`<= 2 MiB`) import bytes for format, encryption requirement, and X.509 preview.
    ///
    /// # Errors
    /// Returns [`ClientError`] if empty or exceeding `2 MiB`.
    pub fn inspect_import_bytes(raw: Zeroizing<Vec<u8>>) -> Result<ImportFilePreview, ClientError> {
        if raw.is_empty() {
            return Err(ClientError::InvalidInput("empty import file"));
        }
        if raw.len() > MAX_CRYPTO_FILE_BYTES {
            return Err(ClientError::InvalidInput("file exceeds 2 MiB limit"));
        }
        let trimmed = raw.trim_ascii();
        if trimmed.starts_with(b"-----BEGIN ENCRYPTED PRIVATE KEY-----") {
            return Ok(ImportFilePreview {
                raw_bytes: raw,
                requires_passphrase: true,
                detected_format: "Encrypted PKCS#8 PEM",
                cert_meta: None,
                cert_chain_pems: Vec::new(),
                cert_encoding: None,
            });
        }
        if trimmed.starts_with(b"-----BEGIN PRIVATE KEY-----")
            || trimmed.starts_with(b"-----BEGIN RSA PRIVATE KEY-----")
            || trimmed.starts_with(b"-----BEGIN EC PRIVATE KEY-----")
        {
            return Ok(ImportFilePreview {
                raw_bytes: raw,
                requires_passphrase: false,
                detected_format: "Unencrypted Private Key PEM",
                cert_meta: None,
                cert_chain_pems: Vec::new(),
                cert_encoding: None,
            });
        }
        if trimmed.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----") {
            let encrypted = is_openssh_private_key_encrypted(&raw)?;
            return Ok(ImportFilePreview {
                raw_bytes: raw,
                requires_passphrase: encrypted,
                detected_format: if encrypted {
                    "Encrypted OpenSSH Private Key"
                } else {
                    "Unencrypted OpenSSH Private Key"
                },
                cert_meta: None,
                cert_chain_pems: Vec::new(),
                cert_encoding: None,
            });
        }
        if trimmed.starts_with(b"AGE-SECRET-KEY-1")
            || trimmed.starts_with(b"age-secret-key-1")
            || (trimmed.starts_with(b"#")
                && trimmed
                    .windows(16)
                    .any(|w| w.eq_ignore_ascii_case(b"AGE-SECRET-KEY-1")))
        {
            return Ok(ImportFilePreview {
                raw_bytes: raw,
                requires_passphrase: false,
                detected_format: "age X25519 Identity",
                cert_meta: None,
                cert_chain_pems: Vec::new(),
                cert_encoding: None,
            });
        }
        if is_pfx_der(&raw) {
            return Ok(ImportFilePreview {
                raw_bytes: raw,
                requires_passphrase: true,
                detected_format: "PKCS#12 (.pfx / .p12) Bundle",
                cert_meta: None,
                cert_chain_pems: Vec::new(),
                cert_encoding: None,
            });
        }

        let encoding = detect_cert_encoding(&raw);
        let parsed = parse_cert_metadata(&raw, Some(encoding)).ok();
        let chain_pems = if encoding == CertEncoding::Pem {
            extract_pem_cert_chain(&raw)
                .map(|(_, chain)| {
                    chain
                        .into_iter()
                        .filter_map(|c| {
                            encode_cert_pem_bundle(&c, &[]).ok().map(String::into_bytes)
                        })
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let detected_format = match encoding {
            CertEncoding::Pem => "X.509 Certificate PEM",
            CertEncoding::Der => "X.509 Certificate DER",
            CertEncoding::OpensshCert => "OpenSSH Certificate",
        };
        Ok(ImportFilePreview {
            raw_bytes: raw,
            requires_passphrase: false,
            detected_format,
            cert_meta: parsed,
            cert_chain_pems: chain_pems,
            cert_encoding: Some(encoding),
        })
    }

    /// Format a [`ParsedCertMetadata`] timestamp cleanly as RFC3339 string.
    #[must_use]
    pub fn format_cert_timestamp(ts: Timestamp) -> String {
        format_rfc3339_micros(ts).unwrap_or_default()
    }

    /// Import a key, certificate, or `.pfx`/`.p12` bundle (Local singleton engine,
    /// decrypt-before-mutate). A bundled certificate is paired via `cert.key_id`.
    ///
    /// # Errors
    /// Returns [`ClientError::Unsupported`] in Remote mode, or [`ClientError`] on
    /// passphrase/FIPS/SPKI/DB failure.
    pub async fn import_key_or_cert_bundle(
        &mut self,
        entry_name: &str,
        raw_bytes: &[u8],
        key_usage_hint: Option<KeyUsage>,
        passphrase: Option<SecretText>,
    ) -> Result<ImportBundleOutcome, ClientError> {
        match self.mode {
            BackendMode::Remote => Err(ClientError::Unsupported(
                "key/cert bundle import requires a local vault; use create_cert/create_key remotely",
            )),
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let outcome = local
                    .import_key_or_cert_bundle(entry_name, raw_bytes, key_usage_hint, passphrase)
                    .await?;
                self.refresh_active().await?;
                Ok(outcome)
            }
        }
    }

    /// Read a key/cert/PFX file (`<= 2 MiB`, `O_NOFOLLOW`) and import it atomically (Local).
    ///
    /// # Errors
    /// Returns [`ClientError`] on path/size check failure, decryption failure, FIPS refusal, or DB error.
    pub async fn import_key_or_cert_file(
        &mut self,
        entry_name: &str,
        file_path: impl AsRef<Path>,
        key_usage_hint: Option<KeyUsage>,
        passphrase: Option<SecretText>,
    ) -> Result<ImportBundleOutcome, ClientError> {
        let p = file_path.as_ref().to_path_buf();
        validate_config_path(&p)?;
        let raw =
            tokio::task::spawn_blocking(move || read_bounded_zeroizing(&p, MAX_CRYPTO_FILE_BYTES))
                .await
                .map_err(|_| ClientError::Io("import file read task failed"))??;
        self.import_key_or_cert_bundle(entry_name, &raw, key_usage_hint, passphrase)
            .await
    }

    /// Export a top-level key or certificate (or paired `.pfx`) using the Local
    /// bundle engine with atomic `0600` write. Remote callers reveal then write
    /// through their own export path.
    ///
    /// # Errors
    /// Returns [`ClientError::KeyRevoked`] for private export of a revoked key,
    /// [`ClientError::Unsupported`] in Remote mode, or [`ClientError`] on I/O failure.
    pub async fn export_key_or_cert(
        &self,
        item_id: Id,
        format: KeyOrCertExportFormat,
        passphrase_override: Option<&SecretText>,
        dest_path: impl AsRef<Path>,
    ) -> Result<(), ClientError> {
        let dest = dest_path.as_ref();
        validate_config_path(dest)?;
        match self.mode {
            BackendMode::Remote => Err(ClientError::Unsupported(
                "key/cert export requires a local vault",
            )),
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                local
                    .export_key_or_cert(item_id, format, passphrase_override, dest)
                    .await
            }
        }
    }

    // -- Expiring member-share links (Remote ServerSealed only) -------------------

    /// Gate for link redemption/revocation: the caller must be connected to
    /// a remote server. Unlike creation, redemption needs no selected vault
    /// (the recipient may not have the source vault selected, or may have
    /// no ServerSealed vault selected at all).
    fn require_authenticated_remote(&self) -> Result<(), ClientError> {
        match self.mode {
            BackendMode::Local => Err(ClientError::Unsupported(
                "member shares require a remote server",
            )),
            BackendMode::Remote if self.remote.is_some() => Ok(()),
            BackendMode::Remote => Err(ClientError::AuthFailed),
        }
    }

    fn require_shareable_remote(&self, target_vault_id: Option<Id>) -> Result<(), ClientError> {
        match self.mode {
            BackendMode::Local => Err(ClientError::Unsupported(
                "member shares require a remote server",
            )),
            BackendMode::Remote => {
                // Fail closed: only a known ServerSealed target may proceed.
                // An unknown/missing vault summary must never fall through to
                // the transport (the server also refuses E2EE shares, but the
                // desktop must not rely on that alone).
                let target = target_vault_id.or(self.selected_vault_id);
                let mode = target.and_then(|id| {
                    self.vaults
                        .iter()
                        .chain(self.remote_vaults.iter())
                        .find(|v| v.id == id)
                        .map(|v| v.encryption_mode)
                });
                match mode {
                    Some(EncryptionMode::ServerSealed) => Ok(()),
                    _ => Err(ClientError::Unsupported(
                        "Member shares are supported for Server-encrypted vaults only.",
                    )),
                }
            }
        }
    }

    /// Create an expiring member-share link. The opaque token is returned once
    /// and stored only in zeroizing [`SecretText`] until cleared/locked.
    ///
    /// # Errors
    /// Returns [`ClientError::Unsupported`] in Local mode or on
    /// `ClientE2eeDouble` vaults, or [`ClientError`] on transport failure.
    pub async fn create_member_share(
        &mut self,
        dto: &MemberShareCreateDto,
    ) -> Result<MemberShareToken, ClientError> {
        self.require_shareable_remote(Some(dto.vault_id))?;
        let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
        let created = remote.create_member_share(dto).await?;
        let token = MemberShareToken {
            share_id: created.share_id,
            token: created.token.into_inner(),
            expires_at: created.expires_at.clone(),
        };
        self.last_member_share_token = Some(token.clone_token());
        let _ = self.list_member_shares().await;
        Ok(token)
    }

    /// Revoke a member-share link.
    ///
    /// # Errors
    /// Returns [`ClientError::Unsupported`] in Local mode, or [`ClientError`] on failure.
    pub async fn revoke_member_share(&mut self, share_id: Id) -> Result<(), ClientError> {
        self.require_authenticated_remote()?;
        let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
        remote.revoke_member_share(share_id).await?;
        if self
            .last_member_share_token
            .as_ref()
            .is_some_and(|t| t.share_id == share_id)
        {
            self.last_member_share_token = None;
        }
        let _ = self.list_member_shares().await;
        Ok(())
    }

    /// Redeem a member-share token (submitted in the JSON body, never a GET).
    /// The redeemed projection is stored in redacted zeroizing DTO buffers.
    ///
    /// # Errors
    /// Returns [`ClientError::Unsupported`] in Local mode, or [`ClientError`] on
    /// expiry/revocation/policy failure.
    pub async fn redeem_member_share(
        &mut self,
        token: SecretText,
    ) -> Result<MemberShareRedeemResponseDto, ClientError> {
        self.require_authenticated_remote()?;
        let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
        let resp = remote
            .redeem_member_share(&MemberShareRedeemDto {
                token: WireSecretText::new(token),
            })
            .await?;
        self.redeemed_member_share = Some(redeem_response_duplicate(&resp));
        Ok(resp)
    }

    /// Refresh member-share summaries (never carries tokens/digests).
    ///
    /// # Errors
    /// Returns [`ClientError::Unsupported`] in Local mode, or [`ClientError`] on failure.
    pub async fn list_member_shares(
        &mut self,
    ) -> Result<Vec<vaelguard_client::MemberShareSummaryDto>, ClientError> {
        match self.mode {
            BackendMode::Local => Ok(Vec::new()),
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let shares = remote.list_member_shares().await?;
                self.member_shares = shares.clone();
                Ok(shares)
            }
        }
    }
}

impl MemberShareToken {
    fn clone_token(&self) -> Self {
        Self {
            share_id: self.share_id,
            token: self.token.clone(),
            expires_at: self.expires_at.clone(),
        }
    }
}

// Keep KeyVisibility/UnifiedKeyMaterial referenced for body conversions.
#[allow(dead_code)]
fn _body_anchor(_: KeyVisibility, _: &UnifiedKeyMaterial) {}

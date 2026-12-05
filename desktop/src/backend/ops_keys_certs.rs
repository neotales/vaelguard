//! Unified Key generation, PFX/PEM/OpenSSH/age import & export, X.509 metadata preview,
//! and `SecretLinkKind::Passphrase` linking.

use std::path::Path;

use vaelguard_client::{
    ClientError, ImportBundleOutcome, ImportPassphraseSource, KeyOrCertExportFormat,
    validate_config_path,
};
use vaelguard_core::api::{
    CreateSecretLinkRequestDto, SecretLinkDto, SecretSummaryDto, VaultPayloadDto,
};
use vaelguard_core::{
    CertEncoding, Id, KeyBody, KeyKind as CoreKeyKind, KeyUsage, Payload, SecretBody, SecretBytes,
    SecretLinkKind, SecretText, SshKeyAlg, Timestamp, VaultSecretKind, format_rfc3339_micros,
};
use vaelguard_seal::{
    MAX_CRYPTO_FILE_BYTES, ParsedCertMetadata, detect_cert_encoding, extract_pem_cert_chain,
    is_openssh_private_key_encrypted, is_pfx_der, parse_cert_metadata,
};
use zeroize::Zeroizing;

use super::{BackendMode, DesktopBackend, generate_ssh_key_body, read_bounded_zeroizing};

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

impl DesktopBackend {
    /// Generate a unified keypair or symmetric key via `LocalVaultClient::generate_and_store_key`
    /// (running RSA/EC/Ed25519/X25519 keygen off the UI thread) and optionally create & link a
    /// paired `<title>-secret` passphrase Secret.
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`] on non-FIPS algorithm/usage in FIPS mode, or
    /// [`ClientError`] on lock, validation, or DB error.
    #[allow(clippy::too_many_arguments)]
    pub async fn generate_and_store_key(
        &mut self,
        vault_id: Id,
        folder_id: Option<Id>,
        title: &str,
        key_kind: CoreKeyKind,
        key_usage: KeyUsage,
        comment: &str,
        passphrase: Option<&SecretText>,
        tags: Vec<String>,
        summary: Option<&str>,
    ) -> Result<(SecretSummaryDto, Option<SecretSummaryDto>), ClientError> {
        let (key_sum, pp_sum) = match self.mode {
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                local
                    .generate_and_store_key(
                        vault_id, folder_id, title, key_kind, key_usage, comment, passphrase, tags,
                        summary,
                    )
                    .await?
            }
            BackendMode::Remote => {
                if let Some(pp) = passphrase
                    && pp.is_empty()
                {
                    return Err(ClientError::InvalidInput("passphrase cannot be empty"));
                }
                let fips = self.has_active_fips_session();
                let comment_owned = comment.to_owned();
                let key_body = tokio::task::spawn_blocking(move || {
                    vaelguard_seal::generate_key(key_kind, key_usage, &comment_owned, fips)
                })
                .await
                .map_err(|_| ClientError::Io("key generation task failed"))??;
                return self
                    .store_generated_key_body(
                        vault_id, folder_id, title, key_body, passphrase, tags, summary, None, None,
                    )
                    .await;
            }
        };
        self.selected_vault_id = Some(vault_id);
        self.refresh_active().await?;
        let _ = self.select_secret(vault_id, key_sum.id).await?;
        Ok((key_sum, pp_sum))
    }

    /// Persist a pre-generated [`KeyBody`] (e.g. produced on a background thread) and optionally
    /// create & link a paired `<title>-secret` passphrase Secret or link an existing passphrase Secret.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, validation, FIPS violation, or DB/RPC error.
    #[allow(clippy::too_many_arguments)]
    pub async fn store_generated_key_body(
        &mut self,
        vault_id: Id,
        folder_id: Option<Id>,
        title: &str,
        key_body: KeyBody,
        passphrase: Option<&SecretText>,
        tags: Vec<String>,
        summary: Option<&str>,
        expires_at: Option<Timestamp>,
        existing_passphrase_id: Option<Id>,
    ) -> Result<(SecretSummaryDto, Option<SecretSummaryDto>), ClientError> {
        if let Some(pp) = passphrase
            && pp.is_empty()
        {
            return Err(ClientError::InvalidInput("passphrase cannot be empty"));
        }
        let path = self
            .derive_unique_path(vault_id, folder_id, VaultSecretKind::Key, title)
            .await?;
        let pp_title = format!("{}-secret", title.trim());
        let pp_path = if passphrase.is_some() {
            Some(
                self.derive_unique_path(vault_id, folder_id, VaultSecretKind::Secret, &pp_title)
                    .await?,
            )
        } else {
            None
        };

        let (key_sum, pp_sum) = match self.mode {
            BackendMode::Local => {
                let created = self
                    .create_secret_payload(
                        vault_id,
                        folder_id,
                        path.as_str(),
                        Some(title.trim()),
                        tags,
                        None,
                        expires_at,
                        Payload::Key(key_body),
                        None,
                        None,
                    )
                    .await?;
                let pp_created = if let (Some(pp), Some(pp_path)) = (passphrase, pp_path) {
                    let pp_sum = self
                        .create_secret_payload(
                            vault_id,
                            folder_id,
                            pp_path.as_str(),
                            Some(&pp_title),
                            Vec::new(),
                            None,
                            None,
                            Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(
                                pp.as_bytes(),
                            ))),
                            None,
                            None,
                        )
                        .await?;
                    self.link_passphrase_secret(vault_id, created.id, Some(pp_sum.id))
                        .await?;
                    Some(pp_sum)
                } else {
                    if let Some(pp_id) = existing_passphrase_id {
                        self.link_passphrase_secret(vault_id, created.id, Some(pp_id))
                            .await?;
                    }
                    None
                };
                (created, pp_created)
            }
            BackendMode::Remote => {
                let payload_dto = VaultPayloadDto::from_payload(Payload::Key(key_body))?;
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let created = remote
                    .create_secret(
                        vault_id,
                        &vaelguard_core::api::CreateSecretRequestDto {
                            id: None,
                            version_id: None,
                            secret_kind: VaultSecretKind::Key,
                            path: path.as_str().to_owned(),
                            folder_id,
                            title: Some(title.trim().to_owned()),
                            tags,
                            summary: summary.map(str::to_owned),
                            disabled: false,
                            expires_at: expires_at
                                .map(|ts| format_rfc3339_micros(ts).unwrap_or_default()),
                            payload: Some(payload_dto),
                            inner_ciphertext: None,
                            inner_metadata_cipher: None,
                            dek_id: None,
                            dek_epoch: None,
                            key_meta: None,
                            cert_meta: None,
                            login_index: Vec::new(),
                        },
                    )
                    .await?;
                let pp_created = if let (Some(pp), Some(pp_path)) = (passphrase, pp_path) {
                    let pp_payload =
                        VaultPayloadDto::Secret(vaelguard_core::api::SecretPayloadDto::Opaque {
                            value: vaelguard_core::api::WireSecretBytes::new(
                                vaelguard_core::SecretBytes::from_slice(pp.as_bytes()),
                            ),
                            urls: Vec::new(),
                            notes: vaelguard_core::api::WireSecretText::default(),
                            custom_fields: Vec::new(),
                        });
                    let pp_sum = remote
                        .create_secret(
                            vault_id,
                            &vaelguard_core::api::CreateSecretRequestDto {
                                id: None,
                                version_id: None,
                                secret_kind: VaultSecretKind::Secret,
                                path: pp_path.as_str().to_owned(),
                                folder_id,
                                title: Some(pp_title),
                                tags: Vec::new(),
                                summary: None,
                                disabled: false,
                                expires_at: None,
                                payload: Some(pp_payload),
                                inner_ciphertext: None,
                                inner_metadata_cipher: None,
                                dek_id: None,
                                dek_epoch: None,
                                key_meta: None,
                                cert_meta: None,
                                login_index: Vec::new(),
                            },
                        )
                        .await?;
                    let _ = remote
                        .create_link(
                            vault_id,
                            &CreateSecretLinkRequestDto {
                                link_kind: SecretLinkKind::Passphrase,
                                source_id: created.id,
                                source_kind: VaultSecretKind::Key,
                                target_id: pp_sum.id,
                                target_kind: VaultSecretKind::Secret,
                            },
                        )
                        .await?;
                    Some(pp_sum)
                } else {
                    if let Some(pp_id) = existing_passphrase_id {
                        let _ = remote
                            .create_link(
                                vault_id,
                                &CreateSecretLinkRequestDto {
                                    link_kind: SecretLinkKind::Passphrase,
                                    source_id: created.id,
                                    source_kind: VaultSecretKind::Key,
                                    target_id: pp_id,
                                    target_kind: VaultSecretKind::Secret,
                                },
                            )
                            .await?;
                    }
                    None
                };
                (created, pp_created)
            }
        };
        self.selected_vault_id = Some(vault_id);
        self.refresh_active().await?;
        let _ = self.select_secret(vault_id, key_sum.id).await?;
        Ok((key_sum, pp_sum))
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

    /// Read a key, certificate, or `.pfx`/`.p12` file (`<= 2 MiB`, `O_NOFOLLOW`) and inspect its
    /// non-secret metadata/encryption status without mutating the database.
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid/symlinked path, oversized file (`> 2 MiB`), or malformed input.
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
                            vaelguard_seal::encode_cert_pem_bundle(&c, &[])
                                .ok()
                                .map(String::into_bytes)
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
    pub fn format_cert_timestamp(ts: vaelguard_core::Timestamp) -> String {
        format_rfc3339_micros(ts).unwrap_or_default()
    }

    /// Import a key, certificate, or `.pfx`/`.p12` bundle from raw bytes via
    /// [`vaelguard_client::LocalVaultClient::import_key_or_cert_bundle`] using strict decrypt-before-mutate semantics.
    ///
    /// # Errors
    /// Returns [`ClientError`] on passphrase error, FIPS violation, SPKI mismatch, or DB error.
    #[allow(clippy::too_many_arguments)]
    pub async fn import_key_or_cert_bundle(
        &mut self,
        vault_id: Id,
        folder_id: Option<Id>,
        entry_title: &str,
        raw_bytes: &[u8],
        key_usage_hint: Option<KeyUsage>,
        passphrase_source: ImportPassphraseSource,
        tags: Vec<String>,
        summary: Option<&str>,
    ) -> Result<ImportBundleOutcome, ClientError> {
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        let outcome = local
            .import_key_or_cert_bundle(
                vault_id,
                folder_id,
                entry_title,
                raw_bytes,
                key_usage_hint,
                passphrase_source,
                tags,
                summary,
            )
            .await?;
        self.selected_vault_id = Some(vault_id);
        self.refresh_active().await?;
        if let Some(ref c) = outcome.certificate {
            let _ = self.select_secret(vault_id, c.id).await?;
        } else if let Some(ref k) = outcome.key {
            let _ = self.select_secret(vault_id, k.id).await?;
        }
        Ok(outcome)
    }

    /// Read a key/cert/PFX file (`<= 2 MiB`, `O_NOFOLLOW`) and import it atomically into `vault_id`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on path/size check failure, decryption failure, FIPS refusal, or DB error.
    #[allow(clippy::too_many_arguments)]
    pub async fn import_key_or_cert_file(
        &mut self,
        vault_id: Id,
        folder_id: Option<Id>,
        entry_title: &str,
        file_path: impl AsRef<Path>,
        key_usage_hint: Option<KeyUsage>,
        passphrase_source: ImportPassphraseSource,
        tags: Vec<String>,
        summary: Option<&str>,
    ) -> Result<ImportBundleOutcome, ClientError> {
        let p = file_path.as_ref().to_path_buf();
        validate_config_path(&p)?;
        let raw =
            tokio::task::spawn_blocking(move || read_bounded_zeroizing(&p, MAX_CRYPTO_FILE_BYTES))
                .await
                .map_err(|_| ClientError::Io("import file read task failed"))??;
        self.import_key_or_cert_bundle(
            vault_id,
            folder_id,
            entry_title,
            &raw,
            key_usage_hint,
            passphrase_source,
            tags,
            summary,
        )
        .await
    }

    /// Export a `Key` or `Certificate` (or `CertKey`-paired `.pfx`) to `dest_path` using atomic `0600` write.
    ///
    /// # Errors
    /// Returns [`ClientError`] on revoked key, missing passphrase/link, FIPS violation, or I/O failure.
    pub async fn export_key_or_cert(
        &self,
        vault_id: Id,
        secret_id: Id,
        format: KeyOrCertExportFormat,
        passphrase_override: Option<&SecretText>,
        dest_path: impl AsRef<Path>,
    ) -> Result<(), ClientError> {
        let dest = dest_path.as_ref();
        validate_config_path(dest)?;
        let local = self.local.as_ref().ok_or(ClientError::Locked)?;
        local
            .export_key_or_cert(vault_id, secret_id, format, passphrase_override, dest)
            .await
    }

    /// Set, replace, or clear the `SecretLinkKind::Passphrase` link from a `Key` or `Certificate`
    /// (`source_id`) to a `Secret` item (`target_secret_id`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid target kind, or DB/HTTP failure.
    pub async fn link_passphrase_secret(
        &mut self,
        vault_id: Id,
        source_id: Id,
        target_secret_id: Option<Id>,
    ) -> Result<(), ClientError> {
        match self.mode {
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let existing_links = local.list_links(vault_id, Some(source_id)).await?;
                for l in existing_links {
                    if l.link_kind == SecretLinkKind::Passphrase && l.source_id == source_id {
                        let _ = local
                            .delete_link(
                                vault_id,
                                SecretLinkKind::Passphrase,
                                source_id,
                                l.target_id,
                            )
                            .await?;
                    }
                }
                if let Some(target_id) = target_secret_id {
                    let source_kind = self
                        .lookup_cached_secret_kind(source_id)
                        .unwrap_or(VaultSecretKind::Key);
                    let _ = local
                        .create_link(
                            vault_id,
                            SecretLinkKind::Passphrase,
                            source_id,
                            source_kind,
                            target_id,
                            VaultSecretKind::Secret,
                        )
                        .await?;
                }
            }
            BackendMode::Remote => {
                let source_kind = self
                    .lookup_cached_secret_kind(source_id)
                    .unwrap_or(VaultSecretKind::Key);
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let existing_links = remote.list_links(vault_id, Some(source_id)).await?;
                for l in existing_links {
                    if l.link_kind == SecretLinkKind::Passphrase && l.source_id == source_id {
                        let _ = remote.delete_link(vault_id, &l).await?;
                    }
                }
                if let Some(target_id) = target_secret_id {
                    let _ = remote
                        .create_link(
                            vault_id,
                            &CreateSecretLinkRequestDto {
                                link_kind: SecretLinkKind::Passphrase,
                                source_id,
                                source_kind,
                                target_id,
                                target_kind: VaultSecretKind::Secret,
                            },
                        )
                        .await?;
                }
            }
        }
        self.refresh_active().await?;
        let _ = self.select_secret(vault_id, source_id).await?;
        Ok(())
    }

    /// Link a Certificate (`cert_id`) to a private Key (`key_id`) via `SecretLinkKind::CertKey`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB/HTTP failure.
    pub async fn link_cert_key(
        &mut self,
        vault_id: Id,
        cert_id: Id,
        key_id: Id,
    ) -> Result<(), ClientError> {
        match self.mode {
            BackendMode::Local => {
                let local = self.local.as_ref().ok_or(ClientError::Locked)?;
                let _ = local
                    .create_link(
                        vault_id,
                        SecretLinkKind::CertKey,
                        cert_id,
                        VaultSecretKind::Certificate,
                        key_id,
                        VaultSecretKind::Key,
                    )
                    .await?;
            }
            BackendMode::Remote => {
                let remote = self.remote.as_ref().ok_or(ClientError::AuthFailed)?;
                let _ = remote
                    .create_link(
                        vault_id,
                        &CreateSecretLinkRequestDto {
                            link_kind: SecretLinkKind::CertKey,
                            source_id: cert_id,
                            source_kind: VaultSecretKind::Certificate,
                            target_id: key_id,
                            target_kind: VaultSecretKind::Key,
                        },
                    )
                    .await?;
            }
        }
        self.refresh_active().await?;
        let _ = self.select_secret(vault_id, cert_id).await?;
        Ok(())
    }

    /// Revoke a `Key` entry (disabling future private-material reveals and private/PFX export).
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

    /// Return candidate `Secret` items in the active vault suitable for Passphrase linking.
    #[must_use]
    pub fn passphrase_secret_candidates(&self) -> Vec<&SecretSummaryDto> {
        self.all_vault_secrets
            .iter()
            .filter(|s| {
                s.secret_kind == VaultSecretKind::Secret && !s.disabled && s.deleted_at.is_none()
            })
            .collect()
    }

    /// Return the composite `SecretLinkDto` for a secret's linked passphrase if present.
    #[must_use]
    pub fn linked_passphrase_secret_id(
        &self,
        detail: &vaelguard_core::api::SecretDetailDto,
    ) -> Option<Id> {
        detail
            .links
            .iter()
            .find(|l| l.link_kind == SecretLinkKind::Passphrase && l.source_id == detail.secret.id)
            .map(|l| l.target_id)
    }

    /// Return the linked private Key ID for a Certificate if `SecretLinkKind::CertKey` exists.
    #[must_use]
    pub fn linked_cert_key_id(&self, detail: &vaelguard_core::api::SecretDetailDto) -> Option<Id> {
        detail
            .links
            .iter()
            .find(|l| l.link_kind == SecretLinkKind::CertKey && l.source_id == detail.secret.id)
            .map(|l| l.target_id)
    }

    /// Return all Certificate IDs linked to a private `Key` via `SecretLinkKind::CertKey`.
    #[must_use]
    pub fn linked_key_cert_ids(&self, detail: &vaelguard_core::api::SecretDetailDto) -> Vec<Id> {
        detail
            .links
            .iter()
            .filter(|l| l.link_kind == SecretLinkKind::CertKey && l.target_id == detail.secret.id)
            .map(|l| l.source_id)
            .collect()
    }

    /// Return all Passkeys linked to a Login via `SecretLinkKind::LoginPasskey`.
    #[must_use]
    pub fn linked_login_passkey_ids(
        &self,
        detail: &vaelguard_core::api::SecretDetailDto,
    ) -> Vec<Id> {
        detail
            .links
            .iter()
            .filter(|l| {
                l.link_kind == SecretLinkKind::LoginPasskey && l.source_id == detail.secret.id
            })
            .map(|l| l.target_id)
            .collect()
    }

    /// Return all Login IDs linked to a `Passkey` via `SecretLinkKind::LoginPasskey`.
    #[must_use]
    pub fn linked_passkey_login_ids(
        &self,
        detail: &vaelguard_core::api::SecretDetailDto,
    ) -> Vec<Id> {
        detail
            .links
            .iter()
            .filter(|l| {
                l.link_kind == SecretLinkKind::LoginPasskey && l.target_id == detail.secret.id
            })
            .map(|l| l.source_id)
            .collect()
    }

    /// Avoid unused import warning when `SecretLinkDto` is referenced across submodules.
    #[allow(dead_code)]
    pub(crate) fn _link_type_marker(_: &SecretLinkDto) {}
}

//! Top-level Certs (`vault_cert`) and Keys (`vault_key`) domains.
//!
//! Certs and keys are not secret templates in Mark 2: they carry no custom
//! fields and no group nesting. A certificate optionally pairs to a standalone
//! key via `vault_cert.key_id`. Sealing uses `CertificateBody` (tag 4) /
//! `KeyBody` (tag 5) under `ContextAad::vault_cert` / `vault_key`, identically
//! to `server/src/vault_api/certs_keys.rs` (server-sealed mode).

use std::path::Path;

use vaelguard_core::api::{CreateCertDto, CreateKeyDto, UpdateCertDto, UpdateKeyDto};
use vaelguard_core::{
    CertEncoding, CertificateBody, Id, KeyBody, KeyBodyFormat, KeyKind as CoreKeyKind, KeyUsage,
    KeyVisibility, SecretBytes, SecretText, SshKeyAlg, StoreError, Timestamp, UnifiedKeyMaterial,
    VaultCert, VaultCertMeta, VaultKey, VaultKeyMeta, VaultStore, parse_rfc3339_micros,
    validate_domain_name, validate_uuid_v7,
};
use vaelguard_seal::MAX_CRYPTO_FILE_BYTES;
use zeroize::Zeroizing;

use super::{LocalVaultClient, now_micros, sha256_hex};
use crate::error::ClientError;
use crate::vgdb1_io::write_bytes_atomic_0600;

/// Summary of all items created by [`LocalVaultClient::import_key_or_cert_bundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportBundleOutcome {
    /// Created key metadata, if the bundle included a key.
    pub key: Option<VaultKeyMeta>,
    /// Created certificate metadata, if the bundle included a certificate.
    pub certificate: Option<VaultCertMeta>,
}

/// Target serialization format for [`LocalVaultClient::export_key_or_cert`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyOrCertExportFormat {
    /// Encrypted PKCS#8 `ENCRYPTED PRIVATE KEY` PEM.
    Pkcs8EncryptedPem,
    /// Unencrypted PKCS#8 `PRIVATE KEY` PEM.
    Pkcs8PlainPem,
    /// Encrypted `OPENSSH PRIVATE KEY` PEM (non-FIPS).
    OpenSshEncryptedPem,
    /// Unencrypted `OPENSSH PRIVATE KEY` PEM.
    OpenSshPlainPem,
    /// OpenSSH public key line.
    OpenSshPublicLine,
    /// X.509 `PUBLIC KEY` (SPKI) PEM.
    SpkiPublicPem,
    /// `age` secret identity (non-FIPS).
    AgeIdentity,
    /// `age` public recipient.
    AgeRecipient,
    /// X.509 `CERTIFICATE` PEM (leaf + chain).
    CertPem,
    /// X.509 certificate DER (leaf).
    CertDer,
    /// OpenSSH certificate line.
    OpenSshCertLine,
    /// RFC 7292 PKCS#12 `.pfx` bundle (requires `cert.key_id` + passphrase).
    Pkcs12Pfx,
}

fn invalid(msg: &'static str) -> ClientError {
    ClientError::InvalidInput(msg)
}

fn parse_ts(raw: &str) -> Result<Timestamp, ClientError> {
    parse_rfc3339_micros(raw).map_err(|_| invalid("invalid timestamp"))
}

fn opt_ts(raw: Option<&str>) -> Result<Option<Timestamp>, ClientError> {
    match raw {
        None => Ok(None),
        Some(r) => parse_ts(r).map(Some),
    }
}

fn valid_fingerprint(fp: &str) -> bool {
    fp.len() == 64
        && fp
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn validate_algorithm(algorithm: &str) -> Result<(), ClientError> {
    if algorithm.is_empty()
        || algorithm.len() > 64
        || algorithm.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return Err(invalid("invalid algorithm"));
    }
    Ok(())
}

#[allow(clippy::items_after_statements)]
fn build_private_key_body(
    usage: KeyUsage,
    algorithm: &str,
    private_bytes: &[u8],
    comment: &str,
    fips: bool,
) -> Result<KeyBody, ClientError> {
    if usage != KeyUsage::Ssh {
        return Ok(KeyBody {
            key_usage: usage,
            visibility: KeyVisibility::Private,
            algorithm: algorithm.to_owned(),
            format: KeyBodyFormat::GenericRaw(SecretBytes::from_slice(private_bytes)),
        });
    }
    let material = parse_ssh_private_material(private_bytes, fips)?;
    let line = vaelguard_seal::format_openssh_public_key(&material)?;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;
    let token = line
        .split(' ')
        .filter(|p| !p.is_empty())
        .nth(1)
        .ok_or(ClientError::InvalidInput("invalid key"))?;
    let wire = B64
        .decode(token)
        .map_err(|_| ClientError::InvalidInput("invalid key"))?;
    let mut unified_comment = material.comment.clone();
    if !comment.is_empty() {
        comment.clone_into(&mut unified_comment);
    }
    Ok(KeyBody {
        key_usage: usage,
        visibility: KeyVisibility::Private,
        algorithm: algorithm.to_owned(),
        format: KeyBodyFormat::Unified(UnifiedKeyMaterial {
            key_kind: material.key_kind,
            public_key: Some(wire),
            private_key: material.private_key,
            comment: unified_comment,
        }),
    })
}

fn parse_ssh_private_material(bytes: &[u8], fips: bool) -> Result<UnifiedKeyMaterial, ClientError> {
    let text = String::from_utf8_lossy(bytes);
    if text.contains("BEGIN OPENSSH PRIVATE KEY") {
        return vaelguard_seal::decrypt_openssh_private_key(bytes, None, fips)
            .map_err(|_| invalid("invalid key"));
    }
    if let Ok(material) = (|| {
        let der = vaelguard_seal::decode_plain_private_key_pem(bytes, fips)?;
        vaelguard_seal::unified_key_from_pkcs8_der(&der, KeyUsage::Ssh, "", fips)
    })() {
        return Ok(material);
    }
    vaelguard_seal::unified_key_from_pkcs8_der(bytes, KeyUsage::Ssh, "", fips)
        .map_err(|_| invalid("invalid key"))
}

fn cert_body_to_der(cb: &CertificateBody) -> Result<(Vec<u8>, Vec<Vec<u8>>), ClientError> {
    match cb.encoding {
        CertEncoding::Der => Ok((cb.leaf.clone(), cb.chain.clone())),
        CertEncoding::Pem => {
            let leaf_der = vaelguard_seal::decode_cert_pem_to_der(&cb.leaf)?;
            let mut chain_der = Vec::with_capacity(cb.chain.len());
            for c in &cb.chain {
                chain_der.push(vaelguard_seal::decode_cert_pem_to_der(c)?);
            }
            Ok((leaf_der, chain_der))
        }
        CertEncoding::OpensshCert => Err(invalid(
            "OpenSSH certificate cannot be converted to X.509 DER",
        )),
    }
}

fn extract_unified_for_export(kb: KeyBody) -> Result<UnifiedKeyMaterial, ClientError> {
    match kb.format {
        KeyBodyFormat::Unified(u) => Ok(u),
        KeyBodyFormat::SshParsed {
            alg,
            pub_blob,
            comment,
            private: _,
        } => {
            let key_kind = match alg {
                SshKeyAlg::Ed25519 => CoreKeyKind::Ed25519,
                SshKeyAlg::EcdsaNistP256 => CoreKeyKind::EcP256,
                SshKeyAlg::Rsa => CoreKeyKind::Rsa2048,
            };
            Ok(UnifiedKeyMaterial {
                key_kind,
                public_key: Some(pub_blob),
                private_key: None,
                comment,
            })
        }
        KeyBodyFormat::GenericRaw(_) => Err(invalid(
            "raw key must be stored as unified material for structured export",
        )),
    }
}

fn validate_export_dest_path(path: &Path) -> Result<(), ClientError> {
    let raw = path.as_os_str().as_encoded_bytes();
    if raw.is_empty() || raw.contains(&0) {
        return Err(invalid("invalid export destination path"));
    }
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(invalid("refusing symlink or non-file export destination"));
    }
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(invalid("refusing symlinked export parent directory"));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(ClientError::Io("failed checking export parent directory")),
        }
        cur = dir.parent();
    }
    Ok(())
}

impl LocalVaultClient {
    #[allow(clippy::too_many_arguments)]
    async fn create_cert_from_body(
        &self,
        cert_id: Id,
        name: String,
        description: Option<String>,
        encoding: CertEncoding,
        fingerprint: String,
        subject: String,
        issuer: String,
        serial: String,
        not_before: Timestamp,
        not_after: Timestamp,
        key_id: Option<Id>,
        body: CertificateBody,
        disabled: bool,
        expires_at: Option<Timestamp>,
    ) -> Result<VaultCertMeta, ClientError> {
        let (dek_id, epoch, dek) = self.current_dek().await?;
        let seal_id = Id::now_v7();
        let cipher = self.seal_cert(&dek, dek_id, epoch, cert_id, seal_id, body)?;
        let now = now_micros()?;
        let cert = VaultCert {
            vault_id: self.vault_id,
            id: cert_id,
            name,
            description,
            encoding,
            fingerprint,
            subject,
            issuer,
            serial,
            not_before,
            not_after,
            key_id,
            cert_cipher: cipher,
            seal_id,
            key_id_dek: dek_id,
            outer_key_id: None,
            disabled,
            expires_at,
            deleted_at: None,
            created_at: now,
            updated_at: now,
            row_version: 1,
        };
        cert.validate()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "cert.create",
            Some("cert"),
            Some(cert_id),
            now,
        );
        self.store
            .create_cert(self.scope_id, &cert, Some(audit))
            .await?;
        Ok(cert.meta())
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_key_from_body(
        &self,
        key_id: Id,
        name: String,
        description: Option<String>,
        key_usage: KeyUsage,
        key_kind: Option<CoreKeyKind>,
        visibility: KeyVisibility,
        algorithm: String,
        fingerprint: String,
        public_blob: Option<Vec<u8>>,
        comment: Option<String>,
        body: Option<KeyBody>,
        disabled: bool,
        expires_at: Option<Timestamp>,
    ) -> Result<VaultKeyMeta, ClientError> {
        let (private_cipher, seal_id, key_id_dek) = match body {
            None => (None, None, None),
            Some(kb) => {
                let (dek_id, epoch, dek) = self.current_dek().await?;
                let seal = Id::now_v7();
                let cipher = self.seal_key(&dek, dek_id, epoch, key_id, seal, kb)?;
                (Some(cipher), Some(seal), Some(dek_id))
            }
        };
        let now = now_micros()?;
        let key = VaultKey {
            vault_id: self.vault_id,
            id: key_id,
            name,
            description,
            key_usage,
            key_kind,
            visibility,
            algorithm,
            fingerprint,
            public_blob,
            comment,
            private_cipher,
            seal_id,
            key_id_dek,
            outer_key_id: None,
            revoked_at: None,
            disabled,
            expires_at,
            deleted_at: None,
            created_at: now,
            updated_at: now,
            row_version: 1,
        };
        key.validate()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "key.create",
            Some("key"),
            Some(key_id),
            now,
        );
        self.store
            .create_key(self.scope_id, &key, Some(audit))
            .await?;
        Ok(key.meta())
    }

    // -- Certs ---------------------------------------------------------------------

    /// Create a standalone certificate from a [`CreateCertDto`].
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid name/meta/window, or DB failure.
    pub async fn create_cert(&self, dto: CreateCertDto) -> Result<VaultCertMeta, ClientError> {
        let _ = self.require_mk()?;
        if dto.cert_cipher.is_some() || dto.seal_id.is_some() || dto.key_id_dek.is_some() {
            return Err(invalid("pre-sealed cert cells are not accepted locally"));
        }
        let cert_id = dto.id.unwrap_or_else(Id::now_v7);
        if !validate_uuid_v7(cert_id) {
            return Err(invalid("invalid cert id"));
        }
        validate_domain_name(&dto.name).map_err(|_| invalid("invalid cert name"))?;
        if dto.subject.len() > 512 || dto.issuer.len() > 512 || dto.serial.len() > 128 {
            return Err(invalid("invalid cert metadata"));
        }
        if let Some(fp) = &dto.fingerprint
            && !valid_fingerprint(fp)
        {
            return Err(invalid("invalid fingerprint"));
        }
        let not_before = parse_ts(&dto.not_before)?;
        let not_after = parse_ts(&dto.not_after)?;
        if not_after < not_before {
            return Err(invalid("invalid cert validity window"));
        }
        let expires_at = opt_ts(dto.expires_at.as_deref())?;
        let leaf = dto
            .leaf
            .as_ref()
            .filter(|l| !l.0.is_empty())
            .map(|l| l.0.clone())
            .ok_or(ClientError::InvalidInput("cert leaf required"))?;
        let fingerprint = dto.fingerprint.clone().unwrap_or_else(|| sha256_hex(&leaf));
        let body = CertificateBody {
            encoding: dto.encoding,
            leaf,
            chain: dto.chain.iter().map(|c| c.0.clone()).collect(),
        };
        self.create_cert_from_body(
            cert_id,
            dto.name.clone(),
            dto.description.clone(),
            dto.encoding,
            fingerprint,
            dto.subject.clone(),
            dto.issuer.clone(),
            dto.serial.clone(),
            not_before,
            not_after,
            dto.key_id,
            body,
            dto.disabled,
            expires_at,
        )
        .await
    }

    /// Fetch a certificate including its sealed cell.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn get_cert(&self, cert_id: Id) -> Result<VaultCert, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .get_cert(self.scope_id, self.vault_id, cert_id)
            .await?)
    }

    /// Fetch certificate metadata only.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn get_cert_meta(&self, cert_id: Id) -> Result<VaultCertMeta, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .get_cert_meta(self.scope_id, self.vault_id, cert_id)
            .await?)
    }

    /// List certificate metadata.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn list_certs(
        &self,
        include_deleted: bool,
    ) -> Result<Vec<VaultCertMeta>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .list_certs(self.scope_id, self.vault_id, include_deleted)
            .await?)
    }

    /// Update a certificate from an [`UpdateCertDto`]. `leaf`/`chain` reseal a
    /// fresh cell; omitted fields keep their stored values.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid input, stale version, or DB failure.
    pub async fn update_cert(
        &self,
        cert_id: Id,
        dto: UpdateCertDto,
    ) -> Result<VaultCertMeta, ClientError> {
        let _ = self.require_mk()?;
        if dto.cert_cipher.is_some() || dto.seal_id.is_some() || dto.key_id_dek.is_some() {
            return Err(invalid("pre-sealed cert cells are not accepted locally"));
        }
        let mut cert = self.get_cert(cert_id).await?;
        let expected = dto.expected_row_version;
        if let Some(name) = &dto.name {
            validate_domain_name(name).map_err(|_| invalid("invalid cert name"))?;
            cert.name = name.clone();
        }
        if let Some(d) = &dto.description {
            cert.description = Some(d.clone());
        }
        if let Some(enc) = dto.encoding {
            cert.encoding = enc;
        }
        if let Some(fp) = &dto.fingerprint {
            if !valid_fingerprint(fp) {
                return Err(invalid("invalid fingerprint"));
            }
            cert.fingerprint = fp.clone();
        }
        if let Some(s) = &dto.subject {
            if s.len() > 512 {
                return Err(invalid("invalid cert subject"));
            }
            cert.subject = s.clone();
        }
        if let Some(s) = &dto.issuer {
            if s.len() > 512 {
                return Err(invalid("invalid cert issuer"));
            }
            cert.issuer = s.clone();
        }
        if let Some(s) = &dto.serial {
            if s.len() > 128 {
                return Err(invalid("invalid cert serial"));
            }
            cert.serial = s.clone();
        }
        if let Some(raw) = &dto.not_before {
            cert.not_before = parse_ts(raw)?;
        }
        if let Some(raw) = &dto.not_after {
            cert.not_after = parse_ts(raw)?;
        }
        if let Some(kid) = dto.key_id {
            cert.key_id = Some(kid);
        }
        if let Some(disabled) = dto.disabled {
            cert.disabled = disabled;
        }
        if let Some(raw) = &dto.expires_at {
            cert.expires_at = Some(parse_ts(raw)?);
        }

        if dto.leaf.is_some() || dto.chain.is_some() {
            let mut body = self
                .decrypt_cert(cert_id, &cert.cert_cipher, cert.seal_id, cert.key_id_dek)
                .await?;
            if let Some(leaf) = &dto.leaf {
                if leaf.0.is_empty() {
                    return Err(invalid("cert leaf required"));
                }
                body.leaf = leaf.0.clone();
            }
            if let Some(chain) = &dto.chain {
                body.chain = chain.iter().map(|c| c.0.clone()).collect();
            }
            body.encoding = cert.encoding;
            let (dek_id, epoch, dek) = self.current_dek().await?;
            let seal_id = Id::now_v7();
            cert.cert_cipher = self.seal_cert(&dek, dek_id, epoch, cert_id, seal_id, body)?;
            cert.seal_id = seal_id;
            cert.key_id_dek = dek_id;
            cert.outer_key_id = None;
        }

        let now = now_micros()?;
        cert.updated_at = now;
        cert.validate()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "cert.update",
            Some("cert"),
            Some(cert_id),
            now,
        );
        self.store
            .update_cert(self.scope_id, &cert, expected, Some(audit))
            .await?;
        self.get_cert_meta(cert_id).await
    }

    /// Soft-delete (trash) a certificate. Returns `sync_seq`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, stale version, or DB failure.
    pub async fn trash_cert(
        &self,
        cert_id: Id,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "cert.trash",
            Some("cert"),
            Some(cert_id),
            now,
        );
        Ok(self
            .store
            .trash_cert(
                self.scope_id,
                self.vault_id,
                cert_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Permanently purge a certificate. Returns `sync_seq`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, stale version, or DB failure.
    pub async fn purge_cert(
        &self,
        cert_id: Id,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "cert.purge",
            Some("cert"),
            Some(cert_id),
            now,
        );
        Ok(self
            .store
            .purge_cert(
                self.scope_id,
                self.vault_id,
                cert_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Reveal a certificate body (public leaf + chain).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or seal failure.
    pub async fn reveal_cert(&self, cert_id: Id) -> Result<CertificateBody, ClientError> {
        let cert = self.get_cert(cert_id).await?;
        self.decrypt_cert(cert_id, &cert.cert_cipher, cert.seal_id, cert.key_id_dek)
            .await
    }

    // -- Keys ------------------------------------------------------------------------

    /// Create a standalone key from a [`CreateKeyDto`].
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, invalid input, or DB failure.
    pub async fn create_key(&self, dto: CreateKeyDto) -> Result<VaultKeyMeta, ClientError> {
        let _ = self.require_mk()?;
        if dto.private_cipher.is_some()
            || dto.seal_id.is_some()
            || dto.key_id_dek.is_some()
            || dto.outer_key_id.is_some()
        {
            return Err(invalid("pre-sealed key cells are not accepted locally"));
        }
        let key_id = dto.id.unwrap_or_else(Id::now_v7);
        if !validate_uuid_v7(key_id) {
            return Err(invalid("invalid key id"));
        }
        validate_domain_name(&dto.name).map_err(|_| invalid("invalid key name"))?;
        validate_algorithm(&dto.algorithm)?;
        if dto
            .comment
            .as_deref()
            .is_some_and(|c| c.len() > 256 || c.bytes().any(|b| b < 0x20 || b == 0x7F))
        {
            return Err(invalid("invalid key comment"));
        }
        if let Some(fp) = &dto.fingerprint
            && !valid_fingerprint(fp)
        {
            return Err(invalid("invalid fingerprint"));
        }
        if self.fips_mode
            && (dto.key_usage == KeyUsage::Age
                || dto.key_kind.is_some_and(|k| !k.is_fips_allowed()))
        {
            return Err(ClientError::FipsDisallowed(
                "non-FIPS key kind/usage is disallowed in FIPS mode",
            ));
        }
        if let Some(kind) = dto.key_kind
            && kind
                .validate_for_usage(dto.key_usage, self.fips_mode)
                .is_err()
        {
            return Err(invalid("invalid key kind for usage"));
        }
        let expires_at = opt_ts(dto.expires_at.as_deref())?;
        let is_private = dto.visibility == KeyVisibility::Private;
        let body = if is_private {
            let priv_bytes: &[u8] = dto
                .private_key
                .as_ref()
                .filter(|p| !p.as_secret().is_empty())
                .map(|p| p.as_secret().expose())
                .ok_or(ClientError::InvalidInput("private key material required"))?;
            Some(build_private_key_body(
                dto.key_usage,
                &dto.algorithm,
                priv_bytes,
                dto.comment.as_deref().unwrap_or(""),
                self.fips_mode,
            )?)
        } else {
            if dto.private_key.is_some() {
                return Err(invalid("public key must not carry private material"));
            }
            None
        };
        let public_blob = dto.public_blob.as_ref().map(|b| b.0.clone());
        let fingerprint = dto
            .fingerprint
            .clone()
            .unwrap_or_else(|| match &public_blob {
                Some(blob) => sha256_hex(blob),
                None => "0".repeat(64),
            });
        self.create_key_from_body(
            key_id,
            dto.name.clone(),
            dto.description.clone(),
            dto.key_usage,
            dto.key_kind,
            dto.visibility,
            dto.algorithm.clone(),
            fingerprint,
            public_blob,
            dto.comment.clone(),
            body,
            dto.disabled,
            expires_at,
        )
        .await
    }

    /// Fetch a key including its sealed private cell.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn get_key(&self, key_id: Id) -> Result<VaultKey, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .get_key(self.scope_id, self.vault_id, key_id)
            .await?)
    }

    /// Fetch key metadata only (readable even after revocation).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn get_key_meta(&self, key_id: Id) -> Result<VaultKeyMeta, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .get_key_meta(self.scope_id, self.vault_id, key_id)
            .await?)
    }

    /// List key metadata.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock or DB failure.
    pub async fn list_keys(&self, include_deleted: bool) -> Result<Vec<VaultKeyMeta>, ClientError> {
        let _ = self.require_mk()?;
        Ok(self
            .store
            .list_keys(self.scope_id, self.vault_id, include_deleted)
            .await?)
    }

    /// Update a key from an [`UpdateKeyDto`].
    ///
    /// # Errors
    /// Returns [`ClientError::KeyRevoked`] when replacing private material on
    /// a revoked key, or [`ClientError`] on other validation/DB failure.
    pub async fn update_key(
        &self,
        key_id: Id,
        dto: UpdateKeyDto,
    ) -> Result<VaultKeyMeta, ClientError> {
        let _ = self.require_mk()?;
        if dto.private_cipher.is_some() || dto.seal_id.is_some() || dto.key_id_dek.is_some() {
            return Err(invalid("pre-sealed key cells are not accepted locally"));
        }
        if self.fips_mode
            && (dto.key_usage == Some(KeyUsage::Age)
                || dto.key_kind.is_some_and(|k| !k.is_fips_allowed()))
        {
            return Err(ClientError::FipsDisallowed(
                "non-FIPS key kind/usage is disallowed in FIPS mode",
            ));
        }
        let mut key = self.get_key(key_id).await?;
        let expected = dto.expected_row_version;
        if let Some(name) = &dto.name {
            validate_domain_name(name).map_err(|_| invalid("invalid key name"))?;
            key.name = name.clone();
        }
        if let Some(d) = &dto.description {
            key.description = Some(d.clone());
        }
        if let Some(u) = dto.key_usage {
            key.key_usage = u;
        }
        if let Some(k) = dto.key_kind {
            key.key_kind = Some(k);
        }
        if let Some(a) = &dto.algorithm {
            validate_algorithm(a)?;
            key.algorithm = a.clone();
        }
        if let Some(fp) = &dto.fingerprint {
            if !valid_fingerprint(fp) {
                return Err(invalid("invalid fingerprint"));
            }
            key.fingerprint = fp.clone();
        }
        if let Some(blob) = &dto.public_blob {
            key.public_blob = Some(blob.0.clone());
        }
        if let Some(c) = &dto.comment {
            key.comment = Some(c.clone());
        }
        if let Some(disabled) = dto.disabled {
            key.disabled = disabled;
        }
        if let Some(raw) = &dto.expires_at {
            key.expires_at = Some(parse_ts(raw)?);
        }
        if let Some(vis) = dto.visibility {
            key.visibility = vis;
        }

        if dto.private_key.is_some() {
            if key.revoked_at.is_some() {
                return Err(ClientError::KeyRevoked);
            }
            if key.visibility != KeyVisibility::Private {
                return Err(invalid("private material requires private visibility"));
            }
            let priv_bytes = dto
                .private_key
                .as_ref()
                .filter(|p| !p.as_secret().is_empty())
                .map(|p| p.as_secret().expose())
                .ok_or(ClientError::InvalidInput("private key material required"))?;
            let body = build_private_key_body(
                key.key_usage,
                &key.algorithm,
                priv_bytes,
                key.comment.as_deref().unwrap_or(""),
                self.fips_mode,
            )?;
            let (dek_id, epoch, dek) = self.current_dek().await?;
            let seal_id = Id::now_v7();
            key.private_cipher = Some(self.seal_key(&dek, dek_id, epoch, key_id, seal_id, body)?);
            key.seal_id = Some(seal_id);
            key.key_id_dek = Some(dek_id);
            key.outer_key_id = None;
        } else if key.visibility == KeyVisibility::Public
            && (key.private_cipher.is_some() || key.seal_id.is_some() || key.key_id_dek.is_some())
        {
            return Err(invalid("public key must not carry private material"));
        }

        let now = now_micros()?;
        key.updated_at = now;
        key.validate()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "key.update",
            Some("key"),
            Some(key_id),
            now,
        );
        self.store
            .update_key(self.scope_id, &key, expected, Some(audit))
            .await?;
        self.get_key_meta(key_id).await
    }

    /// Revoke a key; private-material reveals fail closed afterwards.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, stale version, or DB failure.
    pub async fn revoke_key(
        &self,
        key_id: Id,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "key.revoke",
            Some("key"),
            Some(key_id),
            now,
        );
        Ok(self
            .store
            .revoke_key(
                self.scope_id,
                self.vault_id,
                key_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Soft-delete (trash) a key. Returns `sync_seq`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, stale version, or DB failure.
    pub async fn trash_key(
        &self,
        key_id: Id,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "key.trash",
            Some("key"),
            Some(key_id),
            now,
        );
        Ok(self
            .store
            .trash_key(
                self.scope_id,
                self.vault_id,
                key_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Permanently purge a key. Returns `sync_seq`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, stale version, or DB failure.
    pub async fn purge_key(
        &self,
        key_id: Id,
        expected_row_version: u64,
    ) -> Result<u64, ClientError> {
        let _ = self.require_mk()?;
        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "key.purge",
            Some("key"),
            Some(key_id),
            now,
        );
        Ok(self
            .store
            .purge_key(
                self.scope_id,
                self.vault_id,
                key_id,
                expected_row_version,
                now,
                Some(audit),
            )
            .await?)
    }

    /// Reveal a key body. Fails closed with [`ClientError::KeyRevoked`] once
    /// `revoked_at` is set (for private keys).
    ///
    /// # Errors
    /// Returns [`ClientError::KeyRevoked`] if revoked, or [`ClientError`] on lock/seal failure.
    pub async fn reveal_key(&self, key_id: Id) -> Result<KeyBody, ClientError> {
        // Check metadata first: the store may refuse `get_key` for revoked
        // private material, but revocation must surface as `KeyRevoked`.
        let meta = self.get_key_meta(key_id).await?;
        if meta.visibility == KeyVisibility::Private && meta.revoked_at.is_some() {
            return Err(ClientError::KeyRevoked);
        }
        let key = self.get_key(key_id).await?;
        if key.visibility == KeyVisibility::Private {
            if key.revoked_at.is_some() {
                return Err(ClientError::KeyRevoked);
            }
            let cipher = key.private_cipher.as_deref().ok_or(ClientError::NotFound)?;
            let seal_id = key.seal_id.ok_or(ClientError::NotFound)?;
            let dek_id = key.key_id_dek.ok_or(ClientError::NotFound)?;
            return self.decrypt_key(key_id, cipher, seal_id, dek_id).await;
        }
        Ok(KeyBody {
            key_usage: key.key_usage,
            visibility: KeyVisibility::Public,
            algorithm: key.algorithm.clone(),
            format: KeyBodyFormat::GenericRaw(SecretBytes::from_slice(
                key.public_blob.as_deref().unwrap_or(&[]),
            )),
        })
    }

    /// Generate a fresh key and store it as a top-level `vault_key`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on lock, FIPS refusal, invalid name, or DB failure.
    pub async fn generate_and_store_key(
        &self,
        name: &str,
        key_kind: CoreKeyKind,
        key_usage: KeyUsage,
        comment: &str,
    ) -> Result<VaultKeyMeta, ClientError> {
        let _ = self.require_mk()?;
        validate_domain_name(name).map_err(|_| invalid("invalid key name"))?;
        let comment_owned = comment.to_owned();
        let fips = self.fips_mode;
        let body = tokio::task::spawn_blocking(move || {
            vaelguard_seal::generate_key(key_kind, key_usage, &comment_owned, fips)
        })
        .await
        .map_err(|_| ClientError::Io("key generation task failed"))??;
        let (public_blob, fingerprint) = match &body.format {
            KeyBodyFormat::Unified(u) => (
                u.public_key.clone(),
                u.public_key
                    .as_deref()
                    .map_or_else(|| "0".repeat(64), sha256_hex),
            ),
            _ => (None, "0".repeat(64)),
        };
        let key_id = Id::now_v7();
        self.create_key_from_body(
            key_id,
            name.to_owned(),
            None,
            key_usage,
            Some(key_kind),
            KeyVisibility::Private,
            body.algorithm.clone(),
            fingerprint,
            public_blob,
            Some(comment.to_owned()),
            Some(body),
            false,
            None,
        )
        .await
    }

    /// Import a key, certificate, or PKCS#12 bundle into the top-level
    /// domains with decrypt-before-mutate semantics: all parsing/decryption
    /// and SPKI pairing checks complete before any row is written. A bundled
    /// certificate is linked to its key via `vault_cert.key_id` (no
    /// `vault_secret_links` are used in Mark 2).
    ///
    /// # Errors
    /// Returns [`ClientError::PassphraseRequired`] for encrypted input
    /// without `passphrase`, or [`ClientError`] on parse/FIPS/SPKI/DB failure.
    #[allow(clippy::too_many_lines, clippy::items_after_statements)]
    pub async fn import_key_or_cert_bundle(
        &self,
        entry_name: &str,
        raw_bytes: &[u8],
        key_usage_hint: Option<KeyUsage>,
        passphrase: Option<SecretText>,
    ) -> Result<ImportBundleOutcome, ClientError> {
        let _ = self.require_mk()?;
        if raw_bytes.is_empty() {
            return Err(invalid("empty import input"));
        }
        if raw_bytes.len() > MAX_CRYPTO_FILE_BYTES {
            return Err(ClientError::Seal(vaelguard_seal::SealError::Oversized));
        }
        validate_domain_name(entry_name).map_err(|_| invalid("invalid entry name"))?;
        let fips = self.fips_mode;
        let trimmed = raw_bytes.trim_ascii();

        struct ParsedKey {
            usage: KeyUsage,
            unified: UnifiedKeyMaterial,
        }
        struct ParsedCert {
            body: CertificateBody,
            meta: vaelguard_seal::ParsedCertMetadata,
        }
        let mut parsed_key: Option<ParsedKey> = None;
        let mut parsed_cert: Option<ParsedCert> = None;

        let resolve_pp = |passphrase: &Option<SecretText>| -> Result<SecretText, ClientError> {
            match passphrase {
                Some(pp) if !pp.is_empty() => Ok(SecretText::new(pp.as_str())),
                _ => Err(ClientError::PassphraseRequired),
            }
        };

        if trimmed.starts_with(b"-----BEGIN ENCRYPTED PRIVATE KEY-----") {
            let pp = resolve_pp(&passphrase)?;
            let raw_copy = raw_bytes.to_vec();
            let pp_bytes = Zeroizing::new(pp.as_bytes().to_vec());
            let mut unified = tokio::task::spawn_blocking(move || {
                let der = vaelguard_seal::decrypt_pkcs8_encrypted_pem(&raw_copy, &pp_bytes, fips)?;
                let initial = key_usage_hint.unwrap_or(KeyUsage::Pgp);
                vaelguard_seal::unified_key_from_pkcs8_der(&der, initial, "", fips)
            })
            .await
            .map_err(|_| ClientError::Io("PKCS#8 decrypt task failed"))??;
            let usage = key_usage_hint.unwrap_or(if unified.key_kind == CoreKeyKind::X25519 {
                KeyUsage::Pgp
            } else {
                KeyUsage::Tls
            });
            if key_usage_hint.is_none() {
                vaelguard_seal::convert_unified_public_key_for_usage(&mut unified, usage, fips)?;
            }
            parsed_key = Some(ParsedKey { usage, unified });
        } else if trimmed.starts_with(b"-----BEGIN PRIVATE KEY-----")
            || trimmed.starts_with(b"-----BEGIN RSA PRIVATE KEY-----")
            || trimmed.starts_with(b"-----BEGIN EC PRIVATE KEY-----")
        {
            if passphrase.is_some() {
                return Err(invalid("file is not passphrase-protected"));
            }
            let der = vaelguard_seal::decode_plain_private_key_pem(raw_bytes, fips)?;
            let mut unified = vaelguard_seal::unified_key_from_pkcs8_der(
                &der,
                key_usage_hint.unwrap_or(KeyUsage::Pgp),
                "",
                fips,
            )?;
            let usage = key_usage_hint.unwrap_or(if unified.key_kind == CoreKeyKind::X25519 {
                KeyUsage::Pgp
            } else {
                KeyUsage::Tls
            });
            if key_usage_hint.is_none() {
                vaelguard_seal::convert_unified_public_key_for_usage(&mut unified, usage, fips)?;
            }
            parsed_key = Some(ParsedKey { usage, unified });
        } else if trimmed.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----") {
            let encrypted = vaelguard_seal::is_openssh_private_key_encrypted(raw_bytes)?;
            let mut unified = if encrypted {
                let pp = resolve_pp(&passphrase)?;
                let raw_copy = raw_bytes.to_vec();
                let pp_bytes = Zeroizing::new(pp.as_bytes().to_vec());
                tokio::task::spawn_blocking(move || {
                    vaelguard_seal::decrypt_openssh_private_key(&raw_copy, Some(&pp_bytes), fips)
                })
                .await
                .map_err(|_| ClientError::Io("OpenSSH decrypt task failed"))??
            } else {
                if passphrase.is_some() {
                    return Err(invalid("file is not passphrase-protected"));
                }
                vaelguard_seal::decrypt_openssh_private_key(raw_bytes, None, fips)?
            };
            let usage = key_usage_hint.unwrap_or(KeyUsage::Ssh);
            vaelguard_seal::convert_unified_public_key_for_usage(&mut unified, usage, fips)?;
            parsed_key = Some(ParsedKey { usage, unified });
        } else if trimmed.starts_with(b"AGE-SECRET-KEY-1")
            || trimmed.starts_with(b"age-secret-key-1")
        {
            if passphrase.is_some() {
                return Err(invalid("file is not passphrase-protected"));
            }
            let unified = vaelguard_seal::parse_age_secret_key(raw_bytes, fips)?;
            let usage = key_usage_hint.unwrap_or(KeyUsage::Age);
            unified
                .key_kind
                .validate_for_usage(usage, fips)
                .map_err(|_| invalid("incompatible key usage for age key"))?;
            parsed_key = Some(ParsedKey { usage, unified });
        } else if vaelguard_seal::is_pfx_der(raw_bytes) {
            let pp = resolve_pp(&passphrase)?;
            let raw_copy = raw_bytes.to_vec();
            let pp_bytes = Zeroizing::new(pp.as_bytes().to_vec());
            let pfx = tokio::task::spawn_blocking(move || {
                vaelguard_seal::open_pfx(&raw_copy, &pp_bytes, fips)
            })
            .await
            .map_err(|_| ClientError::Io("PFX decrypt task failed"))??;
            if pfx.leaf_cert_der.is_none() && pfx.private_key_der.is_none() {
                return Err(ClientError::Seal(vaelguard_seal::SealError::Corrupt));
            }
            if pfx.chain_certs_der.len() > 16 {
                return Err(invalid("certificate chain exceeds 16 certs"));
            }
            if let (Some(leaf_der), Some(priv_der)) =
                (pfx.leaf_cert_der.as_deref(), pfx.private_key_der.as_ref())
            {
                let spki =
                    vaelguard_seal::extract_leaf_spki_der(leaf_der, Some(CertEncoding::Der))?;
                if !vaelguard_seal::spki_matches_private_key_der(&spki, priv_der)? {
                    return Err(invalid("certificate and private key SPKI mismatch"));
                }
            }
            if let Some(priv_der) = &pfx.private_key_der {
                let usage = key_usage_hint.unwrap_or(KeyUsage::Tls);
                let unified =
                    vaelguard_seal::unified_key_from_pkcs8_der(priv_der, usage, "", fips)?;
                parsed_key = Some(ParsedKey { usage, unified });
            }
            if let Some(leaf_der) = &pfx.leaf_cert_der {
                let meta = vaelguard_seal::parse_cert_metadata(leaf_der, Some(CertEncoding::Der))?;
                parsed_cert = Some(ParsedCert {
                    body: CertificateBody {
                        encoding: CertEncoding::Der,
                        leaf: leaf_der.clone(),
                        chain: pfx.chain_certs_der.clone(),
                    },
                    meta,
                });
            }
        } else {
            if passphrase.is_some() {
                return Err(invalid("file is not passphrase-protected"));
            }
            let encoding = vaelguard_seal::detect_cert_encoding(raw_bytes);
            let meta = vaelguard_seal::parse_cert_metadata(raw_bytes, Some(encoding))?;
            let body = match encoding {
                CertEncoding::Pem => {
                    let (leaf, chain) = vaelguard_seal::extract_pem_cert_chain(raw_bytes)?;
                    CertificateBody {
                        encoding: CertEncoding::Pem,
                        leaf: vaelguard_seal::encode_cert_pem_bundle(&leaf, &[])?.into_bytes(),
                        chain: chain
                            .iter()
                            .map(|c| {
                                vaelguard_seal::encode_cert_pem_bundle(c, &[])
                                    .map(String::into_bytes)
                            })
                            .collect::<Result<Vec<_>, _>>()?,
                    }
                }
                CertEncoding::Der => CertificateBody {
                    encoding: CertEncoding::Der,
                    leaf: raw_bytes.to_vec(),
                    chain: Vec::new(),
                },
                CertEncoding::OpensshCert => CertificateBody {
                    encoding: CertEncoding::OpensshCert,
                    leaf: trimmed.to_vec(),
                    chain: Vec::new(),
                },
            };
            parsed_cert = Some(ParsedCert { body, meta });
        }

        // All decryption/parsing succeeded; now write rows (key first so the
        // cert FK `vault_cert.key_id -> vault_key` is satisfied).
        let has_both = parsed_key.is_some() && parsed_cert.is_some();
        let mut key_meta: Option<VaultKeyMeta> = None;
        if let Some(parsed) = &parsed_key {
            let key_name = if has_both {
                format!("{entry_name}-key")
            } else {
                entry_name.to_owned()
            };
            validate_domain_name(&key_name).map_err(|_| invalid("invalid key name"))?;
            let fingerprint = parsed
                .unified
                .public_key
                .as_deref()
                .map_or_else(|| "0".repeat(64), sha256_hex);
            let kind = parsed.unified.key_kind;
            let body = KeyBody {
                key_usage: parsed.usage,
                visibility: KeyVisibility::Private,
                algorithm: kind.as_str().to_owned(),
                format: KeyBodyFormat::Unified(UnifiedKeyMaterial {
                    key_kind: kind,
                    public_key: parsed.unified.public_key.clone(),
                    private_key: parsed
                        .unified
                        .private_key
                        .as_ref()
                        .map(|pk| SecretBytes::from_slice(pk.expose())),
                    comment: parsed.unified.comment.clone(),
                }),
            };
            key_meta = Some(
                self.create_key_from_body(
                    Id::now_v7(),
                    key_name,
                    None,
                    parsed.usage,
                    Some(parsed.unified.key_kind),
                    KeyVisibility::Private,
                    parsed.unified.key_kind.as_str().to_owned(),
                    fingerprint,
                    parsed.unified.public_key.clone(),
                    Some(parsed.unified.comment.clone()),
                    Some(body),
                    false,
                    None,
                )
                .await?,
            );
        }

        let mut cert_meta: Option<VaultCertMeta> = None;
        if let Some(parsed) = parsed_cert {
            let cert_id = Id::now_v7();
            let encoding = parsed.body.encoding;
            let meta = parsed.meta;
            cert_meta = Some(
                self.create_cert_from_body(
                    cert_id,
                    entry_name.to_owned(),
                    None,
                    encoding,
                    meta.fingerprint.clone(),
                    meta.subject.clone(),
                    meta.issuer.clone(),
                    meta.serial.clone(),
                    meta.not_before,
                    meta.not_after,
                    key_meta.as_ref().map(|k| k.id),
                    parsed.body,
                    false,
                    None,
                )
                .await?,
            );
        }

        Ok(ImportBundleOutcome {
            key: key_meta,
            certificate: cert_meta,
        })
    }

    /// Export a top-level key or certificate (or a `cert.key_id`-paired
    /// certificate+key as PKCS#12) to `dest_path` via atomic `0600` write.
    ///
    /// # Errors
    /// Returns [`ClientError::KeyRevoked`] for private export of a revoked
    /// key, [`ClientError::PassphraseRequired`] for encrypted export without
    /// a passphrase, [`ClientError::FipsDisallowed`] in FIPS mode, or
    /// [`ClientError`] on other failure.
    #[allow(clippy::too_many_lines)]
    pub async fn export_key_or_cert(
        &self,
        item_id: Id,
        format: KeyOrCertExportFormat,
        passphrase_override: Option<&SecretText>,
        dest_path: &Path,
    ) -> Result<(), ClientError> {
        let _ = self.require_mk()?;
        validate_export_dest_path(dest_path)?;

        let is_private_export = matches!(
            format,
            KeyOrCertExportFormat::Pkcs8EncryptedPem
                | KeyOrCertExportFormat::Pkcs8PlainPem
                | KeyOrCertExportFormat::OpenSshEncryptedPem
                | KeyOrCertExportFormat::OpenSshPlainPem
                | KeyOrCertExportFormat::AgeIdentity
                | KeyOrCertExportFormat::Pkcs12Pfx
        );
        if self.fips_mode && format == KeyOrCertExportFormat::OpenSshEncryptedPem {
            return Err(ClientError::FipsDisallowed(
                "bcrypt-pbkdf encrypted OpenSSH export is disallowed in FIPS mode",
            ));
        }
        if self.fips_mode
            && matches!(
                format,
                KeyOrCertExportFormat::AgeIdentity | KeyOrCertExportFormat::AgeRecipient
            )
        {
            return Err(ClientError::FipsDisallowed(
                "age keys are disallowed in FIPS mode",
            ));
        }

        // Resolve as cert first, then key (ids are unique per domain table).
        let cert_row = match self
            .store
            .get_cert(self.scope_id, self.vault_id, item_id)
            .await
        {
            Ok(c) => Some(c),
            Err(StoreError::NotFound) => None,
            Err(e) => return Err(ClientError::Store(e)),
        };

        let output: Zeroizing<Vec<u8>> = if let Some(cert) = cert_row {
            if cert.deleted_at.is_some() {
                return Err(ClientError::Conflict);
            }
            match format {
                KeyOrCertExportFormat::Pkcs12Pfx => {
                    let linked_key_id = cert.key_id.ok_or(ClientError::InvalidInput(
                        "certificate has no paired key (key_id) for PFX export",
                    ))?;
                    let linked_meta = self.get_key_meta(linked_key_id).await?;
                    if linked_meta.revoked_at.is_some() {
                        return Err(ClientError::KeyRevoked);
                    }
                    let pp = passphrase_override
                        .filter(|p| !p.is_empty())
                        .ok_or(ClientError::PassphraseRequired)?;
                    let cb = self.reveal_cert(item_id).await?;
                    let (leaf_der, chain_der) = cert_body_to_der(&cb)?;
                    let kb = self.reveal_key(linked_key_id).await?;
                    let unified = extract_unified_for_export(kb)?;
                    let priv_der = unified
                        .private_key
                        .as_ref()
                        .ok_or(ClientError::InvalidInput("linked key has no private key"))?;
                    if unified.key_kind.is_symmetric() || linked_meta.key_usage == KeyUsage::Age {
                        return Err(invalid("key algorithm is not compatible with PKCS#12"));
                    }
                    if self.fips_mode
                        && (!unified.key_kind.is_fips_allowed()
                            || linked_meta.key_usage == KeyUsage::Age)
                    {
                        return Err(ClientError::FipsDisallowed(
                            "key algorithm is disallowed in FIPS mode",
                        ));
                    }
                    let fips = self.fips_mode;
                    let priv_copy = Zeroizing::new(priv_der.expose().to_vec());
                    let pp_bytes = Zeroizing::new(pp.as_bytes().to_vec());
                    tokio::task::spawn_blocking(move || {
                        vaelguard_seal::create_pfx(
                            &priv_copy, &leaf_der, &chain_der, &pp_bytes, fips,
                        )
                    })
                    .await
                    .map_err(|_| ClientError::Io("PFX export task failed"))??
                }
                KeyOrCertExportFormat::CertPem
                | KeyOrCertExportFormat::CertDer
                | KeyOrCertExportFormat::OpenSshCertLine => {
                    let cb = self.reveal_cert(item_id).await?;
                    match format {
                        KeyOrCertExportFormat::CertPem => match cb.encoding {
                            CertEncoding::Pem => {
                                let mut out = cb.leaf.clone();
                                for c in &cb.chain {
                                    if !out.ends_with(b"\n") {
                                        out.push(b'\n');
                                    }
                                    out.extend_from_slice(c);
                                }
                                Zeroizing::new(out)
                            }
                            CertEncoding::Der => Zeroizing::new(
                                vaelguard_seal::encode_cert_pem_bundle(&cb.leaf, &cb.chain)?
                                    .into_bytes(),
                            ),
                            CertEncoding::OpensshCert => {
                                return Err(invalid(
                                    "OpenSSH certificate cannot be exported as X.509 PEM",
                                ));
                            }
                        },
                        KeyOrCertExportFormat::CertDer => match cb.encoding {
                            CertEncoding::Der => Zeroizing::new(cb.leaf.clone()),
                            CertEncoding::Pem => {
                                Zeroizing::new(vaelguard_seal::decode_cert_pem_to_der(&cb.leaf)?)
                            }
                            CertEncoding::OpensshCert => {
                                return Err(invalid(
                                    "OpenSSH certificate cannot be exported as X.509 DER",
                                ));
                            }
                        },
                        KeyOrCertExportFormat::OpenSshCertLine => {
                            if cb.encoding != CertEncoding::OpensshCert {
                                return Err(invalid(
                                    "X.509 certificate cannot be exported as OpenSSH cert line",
                                ));
                            }
                            Zeroizing::new(cb.leaf.clone())
                        }
                        _ => unreachable!(),
                    }
                }
                _ => {
                    return Err(invalid("key export format requires a key item"));
                }
            }
        } else {
            // Key path.
            let meta = self.get_key_meta(item_id).await?;
            if meta.deleted_at.is_some() {
                return Err(ClientError::Conflict);
            }
            if is_private_export && meta.revoked_at.is_some() {
                return Err(ClientError::KeyRevoked);
            }
            match format {
                KeyOrCertExportFormat::CertPem
                | KeyOrCertExportFormat::CertDer
                | KeyOrCertExportFormat::OpenSshCertLine
                | KeyOrCertExportFormat::Pkcs12Pfx => {
                    return Err(invalid(
                        "certificate export format requires a certificate item",
                    ));
                }
                KeyOrCertExportFormat::OpenSshPublicLine
                | KeyOrCertExportFormat::SpkiPublicPem
                | KeyOrCertExportFormat::AgeRecipient => {
                    let unified = if meta.revoked_at.is_some() {
                        UnifiedKeyMaterial {
                            key_kind: meta.key_kind.ok_or(ClientError::InvalidInput(
                                "revoked key lacks key_kind metadata",
                            ))?,
                            public_key: meta.public_blob.clone(),
                            private_key: None,
                            comment: meta.comment.clone().unwrap_or_default(),
                        }
                    } else {
                        let kb = self.reveal_key(item_id).await?;
                        extract_unified_for_export(kb)?
                    };
                    if self.fips_mode
                        && (!unified.key_kind.is_fips_allowed() || meta.key_usage == KeyUsage::Age)
                    {
                        // AgeRecipient in FIPS already refused above; other
                        // non-FIPS kinds (Ed25519/X25519) must fail closed.
                        if meta.key_usage == KeyUsage::Age
                            || matches!(
                                unified.key_kind,
                                CoreKeyKind::Ed25519 | CoreKeyKind::X25519
                            )
                        {
                            return Err(ClientError::FipsDisallowed(
                                "key algorithm is disallowed in FIPS mode",
                            ));
                        }
                    }
                    match format {
                        KeyOrCertExportFormat::OpenSshPublicLine => {
                            let line = vaelguard_seal::format_openssh_public_key(&unified)?;
                            Zeroizing::new(format!("{line}\n").into_bytes())
                        }
                        KeyOrCertExportFormat::SpkiPublicPem => Zeroizing::new(
                            vaelguard_seal::encode_spki_public_pem(&unified)?.into_bytes(),
                        ),
                        KeyOrCertExportFormat::AgeRecipient => {
                            if meta.key_usage != KeyUsage::Age
                                && unified.key_kind != CoreKeyKind::X25519
                            {
                                return Err(invalid("AgeRecipient requires an X25519/age key"));
                            }
                            let pub_bytes = unified
                                .public_key
                                .as_deref()
                                .ok_or(ClientError::InvalidInput("key has no public recipient"))?;
                            let text = std::str::from_utf8(pub_bytes)
                                .map_err(|_| invalid("non-UTF8 age recipient"))?;
                            if !text.starts_with("age1") {
                                return Err(invalid("key public blob is not an age1 recipient"));
                            }
                            Zeroizing::new(format!("{text}\n").into_bytes())
                        }
                        _ => unreachable!(),
                    }
                }
                KeyOrCertExportFormat::Pkcs8EncryptedPem
                | KeyOrCertExportFormat::Pkcs8PlainPem
                | KeyOrCertExportFormat::OpenSshEncryptedPem
                | KeyOrCertExportFormat::OpenSshPlainPem
                | KeyOrCertExportFormat::AgeIdentity => {
                    let kb = self.reveal_key(item_id).await?;
                    let key_usage = kb.key_usage;
                    let unified = extract_unified_for_export(kb)?;
                    let priv_bytes =
                        unified
                            .private_key
                            .as_ref()
                            .ok_or(ClientError::InvalidInput(
                                "public-only key has no private key",
                            ))?;
                    if self.fips_mode
                        && (!unified.key_kind.is_fips_allowed() || key_usage == KeyUsage::Age)
                    {
                        return Err(ClientError::FipsDisallowed(
                            "key algorithm is disallowed in FIPS mode",
                        ));
                    }
                    match format {
                        KeyOrCertExportFormat::AgeIdentity => {
                            if key_usage != KeyUsage::Age {
                                return Err(invalid("AgeIdentity requires KeyUsage::Age"));
                            }
                            let mut out = Zeroizing::new(priv_bytes.expose().to_vec());
                            out.push(b'\n');
                            out
                        }
                        KeyOrCertExportFormat::Pkcs8PlainPem => {
                            if key_usage == KeyUsage::Age || unified.key_kind.is_symmetric() {
                                return Err(invalid("key cannot be exported as PKCS#8 PEM"));
                            }
                            let pem = vaelguard_seal::encode_pkcs8_plain_pem(
                                priv_bytes.expose(),
                                self.fips_mode,
                            )?;
                            Zeroizing::new(pem.as_bytes().to_vec())
                        }
                        KeyOrCertExportFormat::Pkcs8EncryptedPem => {
                            if key_usage == KeyUsage::Age || unified.key_kind.is_symmetric() {
                                return Err(invalid(
                                    "key cannot be exported as encrypted PKCS#8 PEM",
                                ));
                            }
                            let pp = passphrase_override
                                .filter(|p| !p.is_empty())
                                .ok_or(ClientError::PassphraseRequired)?;
                            let fips = self.fips_mode;
                            let priv_copy = Zeroizing::new(priv_bytes.expose().to_vec());
                            let pp_bytes = Zeroizing::new(pp.as_bytes().to_vec());
                            let pem = tokio::task::spawn_blocking(move || {
                                vaelguard_seal::encrypt_pkcs8_pem(&priv_copy, &pp_bytes, fips)
                            })
                            .await
                            .map_err(|_| ClientError::Io("PKCS#8 export task failed"))??;
                            Zeroizing::new(pem.as_bytes().to_vec())
                        }
                        KeyOrCertExportFormat::OpenSshPlainPem => {
                            let pem = vaelguard_seal::encrypt_openssh_private_key(
                                &unified,
                                None,
                                self.fips_mode,
                            )?;
                            Zeroizing::new(pem.as_bytes().to_vec())
                        }
                        KeyOrCertExportFormat::OpenSshEncryptedPem => {
                            let pp = passphrase_override
                                .filter(|p| !p.is_empty())
                                .ok_or(ClientError::PassphraseRequired)?;
                            let fips = self.fips_mode;
                            let pp_bytes = Zeroizing::new(pp.as_bytes().to_vec());
                            let pem = tokio::task::spawn_blocking(move || {
                                vaelguard_seal::encrypt_openssh_private_key(
                                    &unified,
                                    Some(&pp_bytes),
                                    fips,
                                )
                            })
                            .await
                            .map_err(|_| ClientError::Io("OpenSSH export task failed"))??;
                            Zeroizing::new(pem.as_bytes().to_vec())
                        }
                        _ => unreachable!(),
                    }
                }
            }
        };

        let dest_owned = dest_path.to_path_buf();
        tokio::task::spawn_blocking(move || write_bytes_atomic_0600(&dest_owned, &output))
            .await
            .map_err(|_| ClientError::Io("export file write task failed"))??;

        let now = now_micros()?;
        let audit = self.make_audit(
            Some(self.vault_id),
            "key.export",
            Some("key_or_cert"),
            Some(item_id),
            now,
        );
        self.store.append_audit(audit).await?;
        Ok(())
    }
}

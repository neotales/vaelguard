//! Lifecycle: `init*` bootstrap, `unlock*`, `seal_plaintext_vgdb*`, lock-slot management.
//!
//! Bootstrap materializes exactly one `vault_scope` (`InstanceFlavor::User`),
//! one `vault` (`EncryptionMode::ServerSealed`, slug `default`), one initial
//! inner `VaultKeyEpoch`, one `LocalMk` `VaultKeySlot` wrapping a fresh DEK,
//! and one `vault_local_unlock_slot` wrapping `local_mk` — inside one store
//! transaction (plus the sealed `VGDB1\0` container write for encrypted mode).

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use std::collections::{HashMap, HashSet};

use vaelguard_core::{
    ActorKind, AuditOutcome, EncryptionMode, FieldStorage, FieldTypeHint, Id, InstanceFlavor,
    KeyBody, KeyBodyFormat, KeyBytes, KeyEpochLayer, KeyStatus, KeyUsage, LocalFactorKind,
    PrincipalKind, ScopeStatus, SlotLayer, SshKeyAlg, StoreError, StoreFormat, TotpAlg, Vault,
    VaultAuditInput, VaultKeyEpoch, VaultKeyMeta, VaultKeySlot, VaultKind, VaultLocalUnlockSlot,
    VaultScope, VaultSlug, VaultStore, WrappedDekBody,
};
use vaelguard_seal::{
    CipherId, ContextAad, DEFAULT_FIPS_PBKDF2_ITERATIONS, FactorManifest, HeaderExt, KeyKind,
    KeyMaterial, LocalFactorDescriptor, LocalFactorInput, LocalPasswordParams, OpenLimits,
    OtpAuthUri, OtpKind, SealConfig, SealError, VGDB1_FLAG_FIPS_MODE, VgEnvelope, Vgdb1CipherSuite,
    Vgdb1KdfPolicy, Vgdb1SealParams, combine_factors_and_seal_local_mk,
    combine_factors_and_seal_local_mk_fips, open_vgdb1_container, seal_local_mk_with_manifest_fips,
    unlock_local_mk, validate_slot_label, validate_totp_alg_fips,
};
use vaelguard_store::sqlite::{
    BatchPersistGuard, LocalSqliteBootstrap, OpenOptions, RamSqlitePool, SqliteVaultStore,
    VaultSqlitePool, Vgdb1Persister, bootstrap_local_singleton, open_with_options, open_with_pool,
    verify_store_integrity_and_audit,
};
use vaelguard_store::{DekEpochReseal, MAX_DEK_RESEAL_BATCH};
use zeroize::Zeroizing;

use super::{
    InitVgdbOptions, LocalVaultClient, VgdbContainerMode, ensure_existing_regular_vgdb, now_micros,
    to_owned_factors,
};
use crate::error::ClientError;
use crate::vgdb1_io::{
    DetectedContainer, Vgdb1DiskPersister, build_vgdb1_slots_from_rows,
    ensure_no_symlinks_on_vgdb_path, read_vgdb1_bytes_locked, remove_sqlite_wal_shm_sidecars,
    sniff_container_format, validate_vgdb_file_path, write_sealed_vgdb1_locked,
};

const DEFAULT_VAULT_SLUG: &str = "default";

fn local_open_options(litestream_managed: bool) -> OpenOptions {
    OpenOptions {
        store_format: StoreFormat::LocalSqlite,
        litestream_managed,
        ..OpenOptions::default()
    }
}

async fn seal_local_mk_blocking(
    db_id: [u8; 16],
    slot_id: Id,
    local_mk: KeyBytes,
    factors: Vec<super::OwnedLocalFactor>,
    password_params: LocalPasswordParams,
    fips: bool,
    fips_iterations: u32,
) -> Result<(Vec<u8>, Vec<u8>), ClientError> {
    tokio::task::spawn_blocking(move || {
        let borrowed: Vec<LocalFactorInput<'_>> = factors
            .iter()
            .map(super::OwnedLocalFactor::as_input)
            .collect();
        if fips {
            combine_factors_and_seal_local_mk_fips(
                &db_id,
                slot_id,
                1,
                &local_mk,
                &borrowed,
                fips_iterations,
            )
        } else {
            combine_factors_and_seal_local_mk(
                &db_id,
                slot_id,
                1,
                &local_mk,
                &borrowed,
                password_params,
                CipherId::XChaCha20Poly1305,
            )
        }
    })
    .await
    .map_err(|_| ClientError::Io("local mk seal task failed"))?
    .map_err(ClientError::from)
}

async fn unlock_slot_blocking(
    db_id: [u8; 16],
    slot_id: Id,
    manifest: Vec<u8>,
    wrapped: Vec<u8>,
    factors: Vec<super::OwnedLocalFactor>,
    limits: OpenLimits,
) -> Result<KeyBytes, ClientError> {
    tokio::task::spawn_blocking(move || {
        let borrowed: Vec<LocalFactorInput<'_>> = factors
            .iter()
            .map(super::OwnedLocalFactor::as_input)
            .collect();
        unlock_local_mk(&db_id, slot_id, 1, &manifest, &wrapped, &borrowed, &limits)
    })
    .await
    .map_err(|_| ClientError::Io("local mk unlock task failed"))?
    .map_err(|e| match e {
        vaelguard_seal::SealError::FipsDisallowed(msg) => ClientError::FipsDisallowed(msg),
        _ => ClientError::AuthFailed,
    })
}

fn wrap_dek_blocking(
    scope_id: Id,
    vault_id: Id,
    key_slot_id: Id,
    dek_id: Id,
    local_mk: &KeyBytes,
    dek: &KeyBytes,
    fips: bool,
) -> Result<Vec<u8>, ClientError> {
    let aad = ContextAad::key_slot(
        scope_id,
        vault_id,
        SlotLayer::VaultDek,
        key_slot_id,
        dek_id,
        1,
        PrincipalKind::LocalMk,
        scope_id,
        None,
    )?;
    let body = WrappedDekBody {
        dek: KeyBytes::new(*dek.expose()),
    }
    .encode();
    let config = if fips {
        vaelguard_seal::SealConfig::symmetric_fips()
    } else {
        vaelguard_seal::SealConfig::symmetric_default()
    };
    let ext = HeaderExt {
        dek_id: Some(dek_id),
        dek_epoch: Some(1),
        slot_id: Some(key_slot_id),
        ..HeaderExt::default()
    };
    Ok(VgEnvelope::seal(
        &config,
        KeyMaterial::Symmetric(local_mk),
        &ext,
        &aad,
        body.expose(),
    )?)
}

fn fips_disallowed(msg: &'static str) -> ClientError {
    ClientError::FipsDisallowed(msg)
}

fn validate_otp_field_fips(text: &str, hotp: bool) -> Result<(), ClientError> {
    if text.starts_with("otpauth://") {
        let uri = OtpAuthUri::parse_with_fips(text, true).map_err(|err| match err {
            SealError::FipsDisallowed(msg) => ClientError::FipsDisallowed(msg),
            _ => ClientError::InvalidInput("invalid otp field"),
        })?;
        if hotp && uri.kind != OtpKind::Hotp {
            return Err(ClientError::InvalidInput("otp field kind mismatch"));
        }
        if !hotp && uri.kind != OtpKind::Totp {
            return Err(ClientError::InvalidInput("otp field kind mismatch"));
        }
        validate_totp_alg_fips(TotpAlg::from(uri.alg), true).map_err(ClientError::from)
    } else if hotp {
        Err(ClientError::InvalidInput(
            "hotp field is not an otpauth uri",
        ))
    } else {
        // Bare TOTP secrets default to SHA-1 in `compute_secret_totp`.
        validate_totp_alg_fips(TotpAlg::Sha1, true).map_err(ClientError::from)
    }
}

fn passkey_text_is_non_fips(text: &str) -> bool {
    fn walk(value: &serde_json::Value) -> bool {
        match value {
            serde_json::Value::Object(map) => map.iter().any(|(key, val)| {
                if key.to_ascii_lowercase().contains("alg") {
                    match val {
                        serde_json::Value::String(s) => {
                            let lower = s.to_ascii_lowercase();
                            lower.contains("ed25519")
                                || lower.contains("eddsa")
                                || lower.contains("ed448")
                        }
                        serde_json::Value::Number(n) => n.as_i64() == Some(-8),
                        _ => walk(val),
                    }
                } else {
                    walk(val)
                }
            }),
            serde_json::Value::Array(items) => items.iter().any(walk),
            _ => false,
        }
    }
    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(text)
        && walk(&parsed)
    {
        return true;
    }
    let lower = text.to_ascii_lowercase();
    lower.contains("ed25519") || lower.contains("eddsa")
}

pub(crate) fn validate_field_text_fips(hint: FieldTypeHint, text: &str) -> Result<(), ClientError> {
    match hint {
        FieldTypeHint::Totp => validate_otp_field_fips(text, false),
        FieldTypeHint::Hotp => validate_otp_field_fips(text, true),
        FieldTypeHint::Passkey => {
            if passkey_text_is_non_fips(text) {
                Err(fips_disallowed(
                    "non-FIPS passkey algorithm is disallowed in FIPS mode",
                ))
            } else {
                Ok(())
            }
        }
        FieldTypeHint::SshPublicKey => {
            let algorithm = text.split_whitespace().next().unwrap_or_default();
            if algorithm.contains("ed25519") || algorithm.contains("sk-") {
                return Err(fips_disallowed(
                    "non-FIPS SSH public key algorithm is disallowed in FIPS mode",
                ));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn validate_ssh_secret_value_fips(
    value: &[u8],
    passphrase: Option<&str>,
) -> Result<(), ClientError> {
    vaelguard_seal::derive_openssh_public_key_line(value, passphrase.map(str::as_bytes), None, true)
        .map(|_| ())
        .map_err(|err| match err {
            SealError::FipsDisallowed(msg) => ClientError::FipsDisallowed(msg),
            _ => ClientError::InvalidInput("invalid ssh key material"),
        })
}

fn validate_key_meta_fips(meta: &VaultKeyMeta) -> Result<(), ClientError> {
    if meta.key_usage == KeyUsage::Age {
        return Err(fips_disallowed("age keys are disallowed in FIPS mode"));
    }
    if let Some(kind) = meta.key_kind
        && !kind.is_fips_allowed()
    {
        return Err(fips_disallowed(
            "non-FIPS key kind is disallowed in FIPS mode",
        ));
    }
    let algorithm = meta.algorithm.to_ascii_lowercase();
    if algorithm.contains("25519") || algorithm.contains("eddsa") || algorithm.contains("1024") {
        return Err(fips_disallowed(
            "non-FIPS key algorithm is disallowed in FIPS mode",
        ));
    }
    Ok(())
}

fn validate_key_body_fips(body: &KeyBody, meta: &VaultKeyMeta) -> Result<(), ClientError> {
    if body.key_usage == KeyUsage::Age {
        return Err(fips_disallowed("age keys are disallowed in FIPS mode"));
    }
    match &body.format {
        KeyBodyFormat::Unified(material) => {
            if !material.key_kind.is_fips_allowed() {
                return Err(fips_disallowed(
                    "non-FIPS key kind is disallowed in FIPS mode",
                ));
            }
        }
        KeyBodyFormat::SshParsed { alg, .. } => {
            if matches!(alg, SshKeyAlg::Ed25519) {
                return Err(fips_disallowed("Ed25519 keys are disallowed in FIPS mode"));
            }
        }
        KeyBodyFormat::GenericRaw(_) => {}
    }
    let _ = meta;
    Ok(())
}

async fn cached_dek(
    client: &LocalVaultClient,
    cache: &mut HashMap<Id, (u32, KeyBytes)>,
    key_id: Id,
) -> Result<(u32, KeyBytes), ClientError> {
    if let Some((epoch, dek)) = cache.get(&key_id) {
        return Ok((*epoch, KeyBytes::new(*dek.expose())));
    }
    let found = client.dek_for_key(key_id).await?;
    cache.insert(key_id, (found.0, KeyBytes::new(*found.1.expose())));
    Ok(found)
}

fn push_replacement(
    seen: &mut HashSet<Id>,
    replacements: &mut Vec<DekEpochReseal>,
    seal_id: Id,
    cipher: Vec<u8>,
    key_id: Id,
) {
    if seen.insert(seal_id) {
        replacements.push(DekEpochReseal {
            seal_id,
            cipher,
            key_id,
            outer_key_id: None,
        });
    }
}

async fn reseal_unlock_slot_blocking(
    db_id: [u8; 16],
    slot_id: Id,
    local_mk: KeyBytes,
    manifest: FactorManifest,
    factors: Vec<super::OwnedLocalFactor>,
) -> Result<(Vec<u8>, Vec<u8>), ClientError> {
    tokio::task::spawn_blocking(move || {
        let borrowed: Vec<LocalFactorInput<'_>> = factors
            .iter()
            .map(super::OwnedLocalFactor::as_input)
            .collect();
        seal_local_mk_with_manifest_fips(&db_id, slot_id, 1, &local_mk, &manifest, &borrowed)
    })
    .await
    .map_err(|_| ClientError::Io("local mk reseal task failed"))?
    .map_err(ClientError::from)
}

async fn verify_unlock_slot_factors_blocking(
    db_id: [u8; 16],
    slot_id: Id,
    manifest: Vec<u8>,
    wrapped: Vec<u8>,
    factors: Vec<super::OwnedLocalFactor>,
) -> Result<KeyBytes, ClientError> {
    tokio::task::spawn_blocking(move || {
        let borrowed: Vec<LocalFactorInput<'_>> = factors
            .iter()
            .map(super::OwnedLocalFactor::as_input)
            .collect();
        unlock_local_mk(
            &db_id,
            slot_id,
            1,
            &manifest,
            &wrapped,
            &borrowed,
            &OpenLimits::standard(),
        )
    })
    .await
    .map_err(|_| ClientError::Io("local mk verify task failed"))?
    .map_err(|_| ClientError::AuthFailed)
}

fn read_plain_sqlite_bytes_blocking(path: &Path) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    let mut f = crate::config::open_regular_nofollow_readonly(path)?;
    let meta = f
        .metadata()
        .map_err(|_| ClientError::Io("failed stating plaintext .vgdb"))?;
    if meta.len() < 100 || meta.len() > vaelguard_seal::MAX_VGDB1_PLAINTEXT_BYTES {
        return Err(ClientError::InvalidInput(
            "plaintext .vgdb size out of bounds",
        ));
    }
    let len_usize = usize::try_from(meta.len())
        .map_err(|_| ClientError::InvalidInput("plaintext .vgdb size overflow"))?;
    let mut buf = Zeroizing::new(Vec::with_capacity(len_usize + 1));
    std::io::Read::by_ref(&mut f)
        .take(vaelguard_seal::MAX_VGDB1_PLAINTEXT_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| ClientError::Io("failed reading plaintext .vgdb"))?;
    if buf.len() as u64 > vaelguard_seal::MAX_VGDB1_PLAINTEXT_BYTES {
        return Err(ClientError::InvalidInput(
            "plaintext .vgdb exceeds 256 MiB limit",
        ));
    }
    if buf.len() >= 100 && (buf[18] == 2 || buf[19] == 2) {
        buf[18] = 1;
        buf[19] = 1;
    }
    Ok(buf)
}

/// Sibling SQLite `-wal` sidecar path for `path`.
fn wal_sibling_path(path: &Path) -> PathBuf {
    let os_bytes = path.as_os_str().as_encoded_bytes();
    match std::str::from_utf8(os_bytes) {
        Ok(base) => PathBuf::from(format!("{base}-wal")),
        Err(_) => PathBuf::from(format!("{}-wal", path.display())),
    }
}

fn fips_temp_copy_path(path_ref: &Path) -> Result<PathBuf, ClientError> {
    let parent = path_ref
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name =
        path_ref
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(ClientError::InvalidInput(
                "invalid vault database file name",
            ))?;
    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes).map_err(|_| ClientError::Io("rng failure"))?;
    let mut suffix = String::with_capacity(16);
    for b in rand_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut suffix, "{b:02x}");
    }
    Ok(parent.join(format!(".{file_name}.fips-tmp-{suffix}")))
}

/// Pre-validate every sealed cell for FIPS legality and reseal all inner
/// envelopes (secrets, fields, attachments, versions, certs, keys), the
/// `LocalMk` DEK slots, and the active unlock slots under FIPS configs.
///
/// All computation happens in memory first; store mutations are applied
/// only after every cell has been validated and resealed, and the caller
/// writes the on-disk container only after this returns `Ok`. A failure
/// therefore leaves the plaintext file byte-identical (fail closed, no
/// partial conversion).
async fn reseal_ram_client_to_fips(
    client: &mut LocalVaultClient,
    factors: &[LocalFactorInput<'_>],
) -> Result<(), ClientError> {
    // Confine legacy pre-upgrade non-FIPS reads strictly to this RAM
    // upgrade phase: start with `fips_mode = false` so pre-upgrade
    // (standard/XChaCha20-Poly1305) DEK slots and cells can be opened
    // exactly once for resealing, and restore `fips_mode = true`
    // immediately on return — including on error — so no resealed
    // writes or post-upgrade reads ever run under standard limits.
    // Inside the legacy phase, `fips_mode` is flipped back to `true`
    // before every FIPS reseal/write and to `false` only for the next
    // legacy read.
    client.fips_mode = false;
    let result = reseal_ram_client_to_fips_legacy(client, factors).await;
    client.fips_mode = true;
    result
}

#[allow(clippy::too_many_lines)]
async fn reseal_ram_client_to_fips_legacy(
    client: &mut LocalVaultClient,
    factors: &[LocalFactorInput<'_>],
) -> Result<(), ClientError> {
    let scope_id = client.scope_id;
    let vault_id = client.vault_id;
    let db_id = client.db_id;
    let local_mk = KeyBytes::new(*client.require_mk()?.expose());
    let now = now_micros()?;
    // Legacy pre-upgrade phase (see wrapper): non-FIPS reads below run
    // with `fips_mode = false`; every reseal/write restores `true`.
    client.fips_mode = false;

    let mut replacements: Vec<DekEpochReseal> = Vec::new();
    let mut seen: HashSet<Id> = HashSet::new();
    let mut dek_cache: HashMap<Id, (u32, KeyBytes)> = HashMap::new();

    // -- Secrets (live, trashed, and every historical version) -------------
    let secrets = client.list_secrets(true).await?;
    for secret in &secrets {
        if secret.value_outer_key_id.is_some() || secret.notes_outer_key_id.is_some() {
            return Err(fips_disallowed(
                "outer-sealed secret cells cannot be resealed locally",
            ));
        }
        let fields = client.list_secret_fields(secret.id).await?;
        client.fips_mode = false;
        let passphrase = match fields.iter().find(|f| f.field_key.as_str() == "passphrase") {
            Some(field) => Some(client.field_text(secret.id, field).await?),
            None => None,
        };
        let value_plain = client
            .decrypt_value(
                secret.id,
                &secret.value_cipher,
                secret.value_seal_id,
                secret.value_key_id,
            )
            .await?;
        if secret.secret_type == "ssh" {
            validate_ssh_secret_value_fips(
                value_plain.expose(),
                passphrase.as_ref().map(vaelguard_core::SecretText::as_str),
            )?;
        }
        {
            client.fips_mode = false;
            let (epoch, dek) = cached_dek(client, &mut dek_cache, secret.value_key_id).await?;
            client.fips_mode = true;
            let cipher = client.seal_value(
                &dek,
                secret.value_key_id,
                epoch,
                secret.id,
                secret.value_seal_id,
                value_plain.expose(),
            )?;
            push_replacement(
                &mut seen,
                &mut replacements,
                secret.value_seal_id,
                cipher,
                secret.value_key_id,
            );
        }
        if let (Some(notes_cipher), Some(notes_seal_id), Some(notes_key_id)) = (
            &secret.notes_cipher,
            secret.notes_seal_id,
            secret.notes_key_id,
        ) {
            client.fips_mode = false;
            let notes = client
                .decrypt_notes(secret.id, notes_cipher, notes_seal_id, notes_key_id)
                .await?;
            let (epoch, dek) = cached_dek(client, &mut dek_cache, notes_key_id).await?;
            client.fips_mode = true;
            let cipher = client.seal_notes(
                &dek,
                notes_key_id,
                epoch,
                secret.id,
                notes_seal_id,
                notes.as_str(),
            )?;
            push_replacement(
                &mut seen,
                &mut replacements,
                notes_seal_id,
                cipher,
                notes_key_id,
            );
        }
        for field in &fields {
            match field.storage {
                FieldStorage::Sealed => {
                    let cipher_in = field.sealed_value.as_deref().ok_or(ClientError::NotFound)?;
                    let seal_id = field.seal_id.ok_or(ClientError::NotFound)?;
                    let key_id = field.key_id.ok_or(ClientError::NotFound)?;
                    if field.outer_key_id.is_some() {
                        return Err(fips_disallowed(
                            "outer-sealed field cells cannot be resealed locally",
                        ));
                    }
                    client.fips_mode = false;
                    let text = client
                        .decrypt_field_text(secret.id, field.field_id, cipher_in, seal_id, key_id)
                        .await?;
                    validate_field_text_fips(field.type_hint, text.as_str())?;
                    let (epoch, dek) = cached_dek(client, &mut dek_cache, key_id).await?;
                    client.fips_mode = true;
                    let cipher = client.seal_field(
                        &dek,
                        key_id,
                        epoch,
                        secret.id,
                        field.field_id,
                        seal_id,
                        text.as_str(),
                    )?;
                    push_replacement(&mut seen, &mut replacements, seal_id, cipher, key_id);
                }
                FieldStorage::Plain => {
                    if let Some(plain) = &field.plain_value {
                        validate_field_text_fips(field.type_hint, plain)?;
                    }
                }
            }
        }
        // Historical versions of this secret.
        let version_metas = client.list_secret_versions(secret.id).await?;
        for meta in &version_metas {
            let version = client
                .get_secret_version(secret.id, meta.row_version)
                .await?;
            if version.value_outer_key_id.is_some() || version.notes_outer_key_id.is_some() {
                return Err(fips_disallowed(
                    "outer-sealed secret cells cannot be resealed locally",
                ));
            }
            let v_fields = client
                .store
                .list_secret_version_fields(scope_id, vault_id, secret.id, meta.row_version)
                .await?;
            client.fips_mode = false;
            let v_passphrase = match v_fields
                .iter()
                .find(|f| f.field_key.as_str() == "passphrase")
            {
                Some(field) if field.storage == FieldStorage::Sealed => {
                    let c = field.sealed_value.as_deref().ok_or(ClientError::NotFound)?;
                    let s = field.seal_id.ok_or(ClientError::NotFound)?;
                    let k = field.key_id.ok_or(ClientError::NotFound)?;
                    Some(
                        client
                            .decrypt_field_text(secret.id, field.field_id, c, s, k)
                            .await?,
                    )
                }
                Some(field) => field
                    .plain_value
                    .clone()
                    .map(vaelguard_core::SecretText::new),
                None => passphrase.clone(),
            };
            client.fips_mode = false;
            let v_value = client
                .decrypt_value(
                    secret.id,
                    &version.value_cipher,
                    version.value_seal_id,
                    version.value_key_id,
                )
                .await?;
            if version.secret_type == "ssh" {
                validate_ssh_secret_value_fips(
                    v_value.expose(),
                    v_passphrase
                        .as_ref()
                        .map(vaelguard_core::SecretText::as_str),
                )?;
            }
            if !seen.contains(&version.value_seal_id) {
                let (epoch, dek) = cached_dek(client, &mut dek_cache, version.value_key_id).await?;
                client.fips_mode = true;
                let cipher = client.seal_value(
                    &dek,
                    version.value_key_id,
                    epoch,
                    secret.id,
                    version.value_seal_id,
                    v_value.expose(),
                )?;
                push_replacement(
                    &mut seen,
                    &mut replacements,
                    version.value_seal_id,
                    cipher,
                    version.value_key_id,
                );
            }
            if let (Some(nc), Some(ns), Some(nk)) = (
                &version.notes_cipher,
                version.notes_seal_id,
                version.notes_key_id,
            ) && !seen.contains(&ns)
            {
                client.fips_mode = false;
                let notes = client.decrypt_notes(secret.id, nc, ns, nk).await?;
                let (epoch, dek) = cached_dek(client, &mut dek_cache, nk).await?;
                client.fips_mode = true;
                let cipher = client.seal_notes(&dek, nk, epoch, secret.id, ns, notes.as_str())?;
                push_replacement(&mut seen, &mut replacements, ns, cipher, nk);
            }
            for field in &v_fields {
                match field.storage {
                    FieldStorage::Sealed => {
                        let Some(seal_id) = field.seal_id else {
                            continue;
                        };
                        let Some(key_id) = field.key_id else { continue };
                        if field.outer_key_id.is_some() {
                            return Err(fips_disallowed(
                                "outer-sealed field cells cannot be resealed locally",
                            ));
                        }
                        if seen.contains(&seal_id) {
                            continue;
                        }
                        let cipher_in =
                            field.sealed_value.as_deref().ok_or(ClientError::NotFound)?;
                        client.fips_mode = false;
                        let text = client
                            .decrypt_field_text(
                                secret.id,
                                field.field_id,
                                cipher_in,
                                seal_id,
                                key_id,
                            )
                            .await?;
                        validate_field_text_fips(field.type_hint, text.as_str())?;
                        let (epoch, dek) = cached_dek(client, &mut dek_cache, key_id).await?;
                        client.fips_mode = true;
                        let cipher = client.seal_field(
                            &dek,
                            key_id,
                            epoch,
                            secret.id,
                            field.field_id,
                            seal_id,
                            text.as_str(),
                        )?;
                        push_replacement(&mut seen, &mut replacements, seal_id, cipher, key_id);
                    }
                    FieldStorage::Plain => {
                        if let Some(plain) = &field.plain_value {
                            validate_field_text_fips(field.type_hint, plain)?;
                        }
                    }
                }
            }
        }
        // Live attachments (historical-only blobs are covered below).
        let attachments = client.list_secret_attachments(secret.id).await?;
        for meta in &attachments {
            if seen.contains(&meta.seal_id) {
                continue;
            }
            let att = client
                .get_secret_attachment(secret.id, meta.attachment_id)
                .await?;
            client.fips_mode = false;
            let (epoch, dek) = cached_dek(client, &mut dek_cache, att.blob.key_id).await?;
            client.fips_mode = false;
            let plain = client
                .decrypt_attachment(
                    secret.id,
                    att.meta.attachment_id,
                    &att.blob.ciphertext,
                    att.meta.seal_id,
                    att.blob.key_id,
                )
                .await?;
            client.fips_mode = true;
            let cipher = client.seal_attachment(
                &dek,
                att.blob.key_id,
                epoch,
                secret.id,
                att.meta.attachment_id,
                att.meta.seal_id,
                plain.expose(),
            )?;
            push_replacement(
                &mut seen,
                &mut replacements,
                att.meta.seal_id,
                cipher,
                att.blob.key_id,
            );
        }
    }
    // Every attachment blob row, including historical-only references.
    let blobs = client
        .store
        .list_all_attachment_blobs(scope_id, vault_id)
        .await?;
    for blob in &blobs {
        if blob.outer_key_id.is_some() {
            return Err(fips_disallowed(
                "outer-sealed attachment cells cannot be resealed locally",
            ));
        }
        if seen.contains(&blob.seal_id) {
            continue;
        }
        client.fips_mode = false;
        let (epoch, dek) = cached_dek(client, &mut dek_cache, blob.key_id).await?;
        client.fips_mode = false;
        let plain = client
            .decrypt_attachment(
                blob.secret_id,
                blob.attachment_id,
                &blob.ciphertext,
                blob.seal_id,
                blob.key_id,
            )
            .await?;
        client.fips_mode = true;
        let cipher = client.seal_attachment(
            &dek,
            blob.key_id,
            epoch,
            blob.secret_id,
            blob.attachment_id,
            blob.seal_id,
            plain.expose(),
        )?;
        push_replacement(
            &mut seen,
            &mut replacements,
            blob.seal_id,
            cipher,
            blob.key_id,
        );
    }

    // -- Standalone certs ----------------------------------------------------
    let cert_metas = client.list_certs(true).await?;
    for meta in &cert_metas {
        let cert = client.get_cert(meta.id).await?;
        if cert.outer_key_id.is_some() {
            return Err(fips_disallowed(
                "outer-sealed cert cells cannot be resealed locally",
            ));
        }
        if seen.contains(&cert.seal_id) {
            continue;
        }
        client.fips_mode = false;
        let body = client
            .decrypt_cert(cert.id, &cert.cert_cipher, cert.seal_id, cert.key_id_dek)
            .await?;
        let (epoch, dek) = cached_dek(client, &mut dek_cache, cert.key_id_dek).await?;
        client.fips_mode = true;
        let cipher = client.seal_cert(&dek, cert.key_id_dek, epoch, cert.id, cert.seal_id, body)?;
        push_replacement(
            &mut seen,
            &mut replacements,
            cert.seal_id,
            cipher,
            cert.key_id_dek,
        );
    }

    // -- Standalone keys (including revoked keys via the raw loader) -------
    let key_metas = client.list_keys(true).await?;
    for meta in &key_metas {
        validate_key_meta_fips(meta)?;
        let row = client
            .store
            .load_key_raw_for_reseal(scope_id, vault_id, meta.id)
            .await?;
        if row.outer_key_id.is_some() {
            return Err(fips_disallowed(
                "outer-sealed key cells cannot be resealed locally",
            ));
        }
        if let (Some(cipher_in), Some(seal_id), Some(key_dek)) =
            (&row.private_cipher, row.seal_id, row.key_id_dek)
        {
            if seen.contains(&seal_id) {
                continue;
            }
            client.fips_mode = false;
            let body = client
                .decrypt_key(row.id, cipher_in, seal_id, key_dek)
                .await?;
            validate_key_body_fips(&body, meta)?;
            let (epoch, dek) = cached_dek(client, &mut dek_cache, key_dek).await?;
            client.fips_mode = true;
            let cipher = client.seal_key(&dek, key_dek, epoch, row.id, seal_id, body)?;
            push_replacement(&mut seen, &mut replacements, seal_id, cipher, key_dek);
        }
    }

    // -- DEK key slots (LocalMk-wrapped inner DEKs) -------------------------
    let key_slots = client.store.list_key_slots(scope_id, vault_id).await?;
    let mut dek_slot_updates: Vec<(Id, u64, Vec<u8>)> = Vec::new();
    for slot in &key_slots {
        if slot.principal_kind != PrincipalKind::LocalMk || slot.layer != KeyEpochLayer::Inner {
            return Err(fips_disallowed(
                "non-LocalMk key slots cannot be resealed locally",
            ));
        }
        let epoch = u32::try_from(slot.epoch)
            .map_err(|_| ClientError::InvalidInput("key epoch overflow"))?;
        let aad = ContextAad::key_slot(
            scope_id,
            vault_id,
            SlotLayer::VaultDek,
            slot.id,
            slot.key_id,
            epoch,
            slot.principal_kind,
            slot.principal_id,
            slot.recipient_key_id,
        )?;
        // Legacy pre-upgrade DEK slot: the only standard-limits open in
        // this phase, confined to `fips_mode = false` before resealing.
        client.fips_mode = false;
        let (_hdr, dek_body) = VgEnvelope::open(
            KeyMaterial::Symmetric(&local_mk),
            KeyKind::SymmetricKey,
            &OpenLimits::standard(),
            &aad,
            &slot.wrapped_key,
        )?;
        let ext = HeaderExt {
            dek_id: Some(slot.key_id),
            dek_epoch: Some(epoch),
            slot_id: Some(slot.id),
            ..HeaderExt::default()
        };
        client.fips_mode = true;
        let cipher = VgEnvelope::seal(
            &SealConfig::symmetric_fips(),
            KeyMaterial::Symmetric(&local_mk),
            &ext,
            &aad,
            dek_body.expose(),
        )?;
        dek_slot_updates.push((slot.id, slot.row_version, cipher));
    }

    // -- Unlock slots ---------------------------------------------------------
    let unlock_slots = client.store.list_local_unlock_slots().await?;
    let mut unlock_updates: Vec<(Id, u64, Vec<u8>, Vec<u8>)> = Vec::new();
    for slot in &unlock_slots {
        if slot.status != KeyStatus::Active {
            continue;
        }
        let wrapped = slot
            .wrapped_local_mk
            .clone()
            .ok_or(ClientError::Store(StoreError::Corrupt))?;
        // Legacy pre-upgrade unlock slot: standard-limits manifest
        // decode/verify only, confined to `fips_mode = false`.
        client.fips_mode = false;
        let old_manifest = FactorManifest::decode(&slot.factor_manifest, &OpenLimits::standard())
            .map_err(|err| match err {
            SealError::FipsDisallowed(msg) => ClientError::FipsDisallowed(msg),
            _ => ClientError::InvalidInput("invalid unlock slot manifest"),
        })?;
        if old_manifest.descriptors.len() != factors.len()
            || old_manifest
                .descriptors
                .iter()
                .zip(factors.iter())
                .any(|(desc, factor)| desc.kind() != factor.kind())
        {
            return Err(fips_disallowed(
                "unlock slot factors were not supplied for FIPS reseal",
            ));
        }
        // The supplied factors must actually unlock this slot to the known
        // `local_mk`; otherwise resealing would silently corrupt the slot.
        let verified = verify_unlock_slot_factors_blocking(
            db_id,
            slot.id,
            slot.factor_manifest.clone(),
            wrapped.clone(),
            to_owned_factors(factors),
        )
        .await?;
        if verified.expose() != local_mk.expose() {
            return Err(fips_disallowed(
                "unlock slot factors were not supplied for FIPS reseal",
            ));
        }
        let mut new_descriptors = Vec::with_capacity(old_manifest.descriptors.len());
        for desc in &old_manifest.descriptors {
            new_descriptors.push(match desc {
                LocalFactorDescriptor::Password { salt, .. } => {
                    LocalFactorDescriptor::PasswordPbkdf2 {
                        iterations: DEFAULT_FIPS_PBKDF2_ITERATIONS,
                        salt: *salt,
                    }
                }
                LocalFactorDescriptor::KeyFile { salt } => {
                    LocalFactorDescriptor::KeyFileSha256 { salt: *salt }
                }
                LocalFactorDescriptor::YubiKeyChallenge { .. } => {
                    return Err(fips_disallowed(
                        "YubiKey HMAC-SHA1 factor is disallowed in FIPS mode",
                    ));
                }
                other => other.clone(),
            });
        }
        let new_manifest = FactorManifest {
            descriptors: new_descriptors,
        };
        new_manifest
            .validate_for_limits(&OpenLimits::fips())
            .map_err(ClientError::from)?;
        client.fips_mode = true;
        let (manifest_bytes, wrapped_new) = reseal_unlock_slot_blocking(
            db_id,
            slot.id,
            KeyBytes::new(*local_mk.expose()),
            new_manifest,
            to_owned_factors(factors),
        )
        .await?;
        FactorManifest::decode(&manifest_bytes, &OpenLimits::fips()).map_err(ClientError::from)?;
        unlock_updates.push((slot.id, slot.row_version, manifest_bytes, wrapped_new));
    }

    // -- Apply (RAM store only; the on-disk file is untouched until the
    // caller atomically writes the sealed container) -------------------------
    client.fips_mode = true;
    let mut grouped: HashMap<Id, Vec<DekEpochReseal>> = HashMap::new();
    for replacement in replacements {
        grouped
            .entry(replacement.key_id)
            .or_default()
            .push(replacement);
    }
    for (old_key_id, group) in &grouped {
        for chunk in group.chunks(MAX_DEK_RESEAL_BATCH) {
            client
                .store
                .apply_dek_epoch_reseal_batch(scope_id, vault_id, *old_key_id, chunk, now, None)
                .await?;
        }
    }
    for (slot_id, expected_row_version, cipher) in &dek_slot_updates {
        client
            .store
            .reseal_key_slot_wrapped(vault_id, *slot_id, *expected_row_version, cipher, now)
            .await?;
    }
    for (slot_id, expected_row_version, manifest_bytes, wrapped_new) in &unlock_updates {
        client
            .store
            .reseal_local_unlock_slot(
                *slot_id,
                *expected_row_version,
                manifest_bytes,
                wrapped_new,
                now,
            )
            .await?;
    }
    client.fips_mode = true;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn bootstrap_singleton(
    store: &SqliteVaultStore<VaultSqlitePool>,
    is_disk: bool,
    litestream_managed: bool,
    scope_id: Id,
    vault_id: Id,
    dek_id: Id,
    key_slot_id: Id,
    wrapped_dek: Vec<u8>,
    now: vaelguard_core::Timestamp,
) -> Result<(), ClientError> {
    let bootstrap = LocalSqliteBootstrap {
        scope: VaultScope {
            id: scope_id,
            flavor: InstanceFlavor::User,
            status: ScopeStatus::Active,
            created_at: now,
            updated_at: now,
            row_version: 1,
        },
        vault: Vault {
            id: vault_id,
            scope_id,
            slug: VaultSlug::parse(DEFAULT_VAULT_SLUG)
                .map_err(|_| ClientError::InvalidInput("invalid default vault slug"))?,
            name: "Default".to_owned(),
            description: None,
            vault_kind: VaultKind::Personal,
            encryption_mode: EncryptionMode::ServerSealed,
            current_inner_key_id: dek_id,
            current_outer_key_id: None,
            rekey_required: false,
            sync_seq: 0,
            created_at: now,
            updated_at: now,
            deleted_at: None,
            row_version: 1,
        },
        epochs: vec![VaultKeyEpoch {
            vault_id,
            id: dek_id,
            layer: KeyEpochLayer::Inner,
            epoch: 1,
            created_at: now,
            retired_at: None,
        }],
        slots: vec![VaultKeySlot {
            vault_id,
            id: key_slot_id,
            key_id: dek_id,
            layer: KeyEpochLayer::Inner,
            epoch: 1,
            principal_kind: PrincipalKind::LocalMk,
            principal_id: scope_id,
            recipient_key_id: None,
            wrapped_key: wrapped_dek,
            status: KeyStatus::Active,
            expires_at: None,
            created_at: now,
            updated_at: now,
            revoked_at: None,
            row_version: 1,
        }],
    };
    Ok(
        bootstrap_local_singleton(store.provider(), is_disk, litestream_managed, &bootstrap)
            .await?,
    )
}

fn init_audit(
    scope_id: Id,
    vault_id: Id,
    slot_id: Id,
    now: vaelguard_core::Timestamp,
) -> VaultAuditInput {
    VaultAuditInput {
        id: Id::now_v7(),
        scope_id: Some(scope_id),
        vault_id: Some(vault_id),
        actor_kind: ActorKind::User,
        actor_id: Some(scope_id),
        token_id: None,
        action: "local.init".to_owned(),
        subject_kind: Some("local_unlock_slot".to_owned()),
        subject_id: Some(slot_id),
        outcome: AuditOutcome::Ok,
        ip: None,
        user_agent: None,
        detail_code: None,
        created_at: now,
    }
}

impl LocalVaultClient {
    /// Initialize a brand-new local singleton vault at `path` with an initial
    /// composite unlock slot (`1..=8` AND-combined factors).
    ///
    /// Defaults to whole-file `VGDB1` encryption for disk paths (or
    /// [`VgdbContainerMode::PlainSqlite`] when `litestream_managed` or `:memory:`).
    ///
    /// # Errors
    /// Returns [`ClientError::Conflict`] if a vault already exists there.
    pub async fn init(
        path: impl AsRef<Path>,
        slot_label: &str,
        factors: &[LocalFactorInput<'_>],
        password_params: LocalPasswordParams,
        litestream_managed: bool,
    ) -> Result<Self, ClientError> {
        let path_ref = path.as_ref();
        let container = if litestream_managed || path_ref == Path::new(":memory:") {
            VgdbContainerMode::PlainSqlite
        } else {
            VgdbContainerMode::Vgdb1Default
        };
        Self::init_with_options(
            path_ref,
            slot_label,
            factors,
            password_params,
            InitVgdbOptions {
                container,
                litestream_managed,
                ..InitVgdbOptions::default()
            },
        )
        .await
    }

    /// Initialize with explicit [`InitVgdbOptions`].
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid options, FIPS violations, conflict, or DB failure.
    pub async fn init_with_options(
        path: impl AsRef<Path>,
        slot_label: &str,
        factors: &[LocalFactorInput<'_>],
        password_params: LocalPasswordParams,
        options: InitVgdbOptions,
    ) -> Result<Self, ClientError> {
        Self::init_internal(path.as_ref(), slot_label, factors, password_params, options).await
    }

    /// Initialize a brand-new `.vgdb` (alias of [`Self::init`]; the singleton
    /// vault is always created by bootstrap in Mark 2).
    ///
    /// # Errors
    /// Returns [`ClientError::Conflict`] if a vault already exists there.
    pub async fn init_vgdb(
        path: impl AsRef<Path>,
        slot_label: &str,
        factors: &[LocalFactorInput<'_>],
        password_params: LocalPasswordParams,
        litestream_managed: bool,
    ) -> Result<Self, ClientError> {
        Self::init(
            path,
            slot_label,
            factors,
            password_params,
            litestream_managed,
        )
        .await
    }

    /// Initialize a brand-new `.vgdb` with explicit [`InitVgdbOptions`].
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid options, FIPS violations, conflict, or DB failure.
    pub async fn init_vgdb_with_options(
        path: impl AsRef<Path>,
        slot_label: &str,
        factors: &[LocalFactorInput<'_>],
        password_params: LocalPasswordParams,
        options: InitVgdbOptions,
    ) -> Result<Self, ClientError> {
        Self::init_internal(path.as_ref(), slot_label, factors, password_params, options).await
    }

    #[allow(clippy::too_many_lines)]
    async fn init_internal(
        path_ref: &Path,
        slot_label: &str,
        factors: &[LocalFactorInput<'_>],
        password_params: LocalPasswordParams,
        options: InitVgdbOptions,
    ) -> Result<Self, ClientError> {
        let slot_label = slot_label.trim();
        validate_slot_label(slot_label)
            .map_err(|_| ClientError::InvalidInput("invalid unlock slot label"))?;

        let is_fips = options.container == VgdbContainerMode::Vgdb1Fips;
        if options.litestream_managed && options.container != VgdbContainerMode::PlainSqlite {
            if is_fips {
                return Err(ClientError::FipsDisallowed(
                    "litestream is disallowed in FIPS mode",
                ));
            }
            return Err(ClientError::InvalidInput(
                "litestream requires --plain-sqlite container mode",
            ));
        }
        if path_ref == Path::new(":memory:") && options.container != VgdbContainerMode::PlainSqlite
        {
            return Err(ClientError::InvalidInput(
                "VGDB1 encrypted container requires a filesystem path",
            ));
        }

        let cipher_suite = match options.container {
            VgdbContainerMode::Vgdb1Default => options
                .cipher_suite
                .unwrap_or(Vgdb1CipherSuite::XChaCha20Poly1305),
            VgdbContainerMode::Vgdb1Fips => {
                let suite = options
                    .cipher_suite
                    .unwrap_or(Vgdb1CipherSuite::Aes256CtrHmacSha256);
                if !suite.is_fips_approved() {
                    return Err(ClientError::FipsDisallowed(
                        "XChaCha20-Poly1305 is disallowed in FIPS mode",
                    ));
                }
                suite
            }
            VgdbContainerMode::PlainSqlite => Vgdb1CipherSuite::XChaCha20Poly1305,
        };

        let local_mk = super::random_key()?;
        let dek = super::random_key()?;
        let scope_id = Id::now_v7();
        let vault_id = Id::now_v7();
        let dek_id = Id::now_v7();
        let key_slot_id = Id::now_v7();
        let slot_id = Id::now_v7();
        let db_id = *slot_id.as_bytes();
        let now = now_micros()?;

        // Seal `local_mk` and wrap the DEK before touching any on-disk state.
        let owned = to_owned_factors(factors);
        let mk_for_seal = KeyBytes::new(*local_mk.expose());
        let fips_iters = options.fips_pbkdf2_iterations;
        let (factor_manifest, wrapped_local_mk) = seal_local_mk_blocking(
            db_id,
            slot_id,
            mk_for_seal,
            owned,
            password_params,
            is_fips,
            fips_iters,
        )
        .await?;
        let wrapped_dek = wrap_dek_blocking(
            scope_id,
            vault_id,
            key_slot_id,
            dek_id,
            &local_mk,
            &dek,
            is_fips,
        )?;

        let unlock_slot = VaultLocalUnlockSlot {
            id: slot_id,
            slot_label: slot_label.to_owned(),
            factor_manifest,
            wrapped_local_mk: Some(wrapped_local_mk),
            status: KeyStatus::Active,
            created_at: now,
            updated_at: now,
            revoked_at: None,
            row_version: 1,
        };
        let audit = init_audit(scope_id, vault_id, slot_id, now);

        if options.container == VgdbContainerMode::PlainSqlite {
            let is_disk = path_ref != Path::new(":memory:");
            let existed_before = is_disk && std::fs::symlink_metadata(path_ref).is_ok();
            let file_store =
                open_with_options(path_ref, local_open_options(options.litestream_managed)).await?;
            let store = SqliteVaultStore::with_options(
                VaultSqlitePool::File(file_store.provider().clone()),
                StoreFormat::LocalSqlite,
                is_disk,
                options.litestream_managed,
            );
            let init_res: Result<(), ClientError> = async {
                if !store.list_scopes().await?.is_empty() {
                    return Err(ClientError::Conflict);
                }
                bootstrap_singleton(
                    &store,
                    is_disk,
                    options.litestream_managed,
                    scope_id,
                    vault_id,
                    dek_id,
                    key_slot_id,
                    wrapped_dek,
                    now,
                )
                .await?;
                store.create_local_unlock_slot(&unlock_slot).await?;
                store.append_audit(audit).await?;
                Ok(())
            }
            .await;
            if let Err(err) = init_res {
                drop(store);
                if !existed_before && is_disk {
                    let _ = std::fs::remove_file(path_ref);
                    remove_sqlite_wal_shm_sidecars(path_ref);
                }
                return Err(err);
            }
            return Ok(Self::from_parts(
                store,
                scope_id,
                vault_id,
                db_id,
                slot_id,
                local_mk,
                false,
                VgdbContainerMode::PlainSqlite,
                None,
                path_ref.to_path_buf(),
                None,
            ));
        }

        validate_vgdb_file_path(path_ref)?;
        ensure_no_symlinks_on_vgdb_path(path_ref)?;
        if std::fs::symlink_metadata(path_ref).is_ok() {
            return Err(ClientError::Conflict);
        }

        let ram_pool = RamSqlitePool::open_ram_new().await?;
        let store = open_with_pool(
            VaultSqlitePool::RamEncrypted(Arc::clone(&ram_pool)),
            local_open_options(false),
            false,
        )
        .await?;
        ram_pool.roundtrip_for_nocopy().await?;

        let flags = if is_fips { VGDB1_FLAG_FIPS_MODE } else { 0 };
        let kdf_policy = if is_fips {
            Vgdb1KdfPolicy::Fips
        } else {
            Vgdb1KdfPolicy::Standard
        };
        let persister = Arc::new(Vgdb1DiskPersister::new(
            path_ref.to_path_buf(),
            db_id,
            flags,
            cipher_suite,
            kdf_policy,
            options.chunk_size,
            KeyBytes::new(*local_mk.expose()),
            0,
        )?);

        let batch = ram_pool.begin_batch()?;
        let client = Self::from_parts(
            store,
            scope_id,
            vault_id,
            db_id,
            slot_id,
            local_mk,
            is_fips,
            options.container,
            Some(Arc::clone(&persister)),
            path_ref.to_path_buf(),
            Some(Arc::clone(&ram_pool)),
        );

        let bootstrap_res: Result<(), ClientError> = async {
            bootstrap_singleton(
                &client.store,
                false,
                false,
                scope_id,
                vault_id,
                dek_id,
                key_slot_id,
                wrapped_dek,
                now,
            )
            .await?;
            client.store.create_local_unlock_slot(&unlock_slot).await?;
            client.store.append_audit(audit).await?;
            Ok(())
        }
        .await;
        if let Err(err) = bootstrap_res {
            ram_pool.close_and_zeroize();
            return Err(err);
        }

        ram_pool.set_persister(Some(persister));
        batch.finish().await?;
        Ok(client)
    }

    /// Open and unlock an existing local database using `factors`.
    ///
    /// # Errors
    /// Returns [`ClientError::AuthFailed`] if no matching slot unlocks,
    /// [`ClientError::Store`] with `StoreModeMismatch`/`CorruptSchema` on
    /// remote/pre-Mark-2 databases, or [`ClientError`] on other DB failure.
    pub async fn unlock(
        path: impl AsRef<Path>,
        slot_id: Option<Id>,
        factors: &[LocalFactorInput<'_>],
        litestream_managed: bool,
    ) -> Result<Self, ClientError> {
        Self::unlock_with_options(path, slot_id, factors, litestream_managed, false).await
    }

    /// Open and unlock with optional strict `require_fips` enforcement.
    ///
    /// # Errors
    /// Returns [`ClientError::FipsDisallowed`], [`ClientError::AuthFailed`], or [`ClientError`].
    #[allow(clippy::too_many_lines)]
    pub async fn unlock_with_options(
        path: impl AsRef<Path>,
        slot_id: Option<Id>,
        factors: &[LocalFactorInput<'_>],
        litestream_managed: bool,
        require_fips: bool,
    ) -> Result<Self, ClientError> {
        if require_fips
            && factors
                .iter()
                .any(|f| f.kind() == LocalFactorKind::YubiKeyChallenge)
        {
            return Err(ClientError::FipsDisallowed(
                "YubiKey HMAC-SHA1 factor is disallowed in FIPS mode",
            ));
        }
        let path_ref = path.as_ref();
        if path_ref == Path::new(":memory:") {
            if require_fips {
                return Err(ClientError::FipsDisallowed(
                    "in-memory plaintext SQLite is disallowed in FIPS mode",
                ));
            }
            return Self::unlock_plain_sqlite(path_ref, slot_id, factors, litestream_managed).await;
        }
        ensure_existing_regular_vgdb(path_ref)?;

        match sniff_container_format(path_ref)? {
            DetectedContainer::PlainSqlite => {
                if require_fips {
                    return Err(ClientError::FipsDisallowed(
                        "plaintext SQLite vault is disallowed in FIPS mode",
                    ));
                }
                Self::unlock_plain_sqlite(path_ref, slot_id, factors, litestream_managed).await
            }
            DetectedContainer::Vgdb1 => {
                if litestream_managed {
                    return Err(ClientError::InvalidInput(
                        "litestream is incompatible with VGDB1 encrypted containers",
                    ));
                }
                let owned_path = path_ref.to_path_buf();
                let (header, container_bytes) =
                    tokio::task::spawn_blocking(move || read_vgdb1_bytes_locked(&owned_path))
                        .await
                        .map_err(|_| ClientError::Io("VGDB1 read task failed"))??;

                if require_fips && !header.fips_mode() {
                    return Err(ClientError::FipsDisallowed(
                        "non-FIPS VGDB1 container refused under --fips",
                    ));
                }
                let limits = if header.fips_mode() || header.kdf_policy == Vgdb1KdfPolicy::Fips {
                    OpenLimits::fips()
                } else {
                    OpenLimits::standard()
                };

                let (matched_slot_id, mk) = if let Some(target_id) = slot_id {
                    let slot = header
                        .unlock_slots
                        .iter()
                        .find(|s| s.slot_id == target_id)
                        .ok_or(ClientError::NotFound)?;
                    let manifest = slot.factor_manifest.clone();
                    let wrapped = slot.wrapped_local_mk.clone();
                    let mk = unlock_slot_blocking(
                        header.db_id,
                        slot.slot_id,
                        manifest,
                        wrapped,
                        to_owned_factors(factors),
                        limits,
                    )
                    .await?;
                    (slot.slot_id, mk)
                } else {
                    let mut kdf_trials = 0usize;
                    let mut unlocked: Option<(Id, KeyBytes)> = None;
                    for slot in &header.unlock_slots {
                        let Ok(manifest) = FactorManifest::decode(&slot.factor_manifest, &limits)
                        else {
                            continue;
                        };
                        if manifest.descriptors.len() != factors.len()
                            || !manifest
                                .descriptors
                                .iter()
                                .zip(factors.iter())
                                .all(|(d, f)| d.kind() == f.kind())
                        {
                            continue;
                        }
                        kdf_trials += 1;
                        if kdf_trials > super::MAX_UNPINNED_KDF_TRIALS {
                            break;
                        }
                        if let Ok(mk) = unlock_slot_blocking(
                            header.db_id,
                            slot.slot_id,
                            slot.factor_manifest.clone(),
                            slot.wrapped_local_mk.clone(),
                            to_owned_factors(factors),
                            limits,
                        )
                        .await
                        {
                            unlocked = Some((slot.slot_id, mk));
                            break;
                        }
                    }
                    unlocked.ok_or(ClientError::AuthFailed)?
                };

                Self::open_unlocked_vgdb1(
                    path_ref,
                    header,
                    container_bytes,
                    matched_slot_id,
                    mk,
                    require_fips,
                )
                .await
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn unlock_plain_sqlite(
        path_ref: &Path,
        slot_id: Option<Id>,
        factors: &[LocalFactorInput<'_>],
        litestream_managed: bool,
    ) -> Result<Self, ClientError> {
        let file_store =
            open_with_options(path_ref, local_open_options(litestream_managed)).await?;
        let is_disk = path_ref != Path::new(":memory:");
        let store = SqliteVaultStore::with_options(
            VaultSqlitePool::File(file_store.provider().clone()),
            StoreFormat::LocalSqlite,
            is_disk,
            litestream_managed,
        );

        let (scope_id, vault_id) = Self::scope_and_vault_of(&store).await?;
        let slots = store.list_local_unlock_slots().await?;
        let root_slot = slots
            .iter()
            .min_by_key(|s| (s.created_at, s.id))
            .ok_or(ClientError::NotFound)?;
        let db_id = *root_slot.id.as_bytes();
        let limits = OpenLimits::default();

        if let Some(target_id) = slot_id {
            let slot = slots
                .iter()
                .find(|s| s.id == target_id && s.status == KeyStatus::Active)
                .ok_or(ClientError::NotFound)?;
            let wrapped = slot
                .wrapped_local_mk
                .clone()
                .ok_or(ClientError::Store(StoreError::Corrupt))?;
            let mk = unlock_slot_blocking(
                db_id,
                slot.id,
                slot.factor_manifest.clone(),
                wrapped,
                to_owned_factors(factors),
                limits,
            )
            .await?;
            return Ok(Self::from_parts(
                store,
                scope_id,
                vault_id,
                db_id,
                slot.id,
                mk,
                false,
                VgdbContainerMode::PlainSqlite,
                None,
                path_ref.to_path_buf(),
                None,
            ));
        }

        let mut kdf_trials = 0usize;
        for slot in &slots {
            if slot.status != KeyStatus::Active {
                continue;
            }
            let Some(wrapped) = slot.wrapped_local_mk.clone() else {
                continue;
            };
            let Ok(manifest) = FactorManifest::decode(&slot.factor_manifest, &limits) else {
                continue;
            };
            if manifest.descriptors.len() != factors.len()
                || !manifest
                    .descriptors
                    .iter()
                    .zip(factors.iter())
                    .all(|(d, f)| d.kind() == f.kind())
            {
                continue;
            }
            kdf_trials += 1;
            if kdf_trials > super::MAX_UNPINNED_KDF_TRIALS {
                break;
            }
            if let Ok(mk) = unlock_slot_blocking(
                db_id,
                slot.id,
                slot.factor_manifest.clone(),
                wrapped,
                to_owned_factors(factors),
                limits,
            )
            .await
            {
                return Ok(Self::from_parts(
                    store,
                    scope_id,
                    vault_id,
                    db_id,
                    slot.id,
                    mk,
                    false,
                    VgdbContainerMode::PlainSqlite,
                    None,
                    path_ref.to_path_buf(),
                    None,
                ));
            }
        }
        Err(ClientError::AuthFailed)
    }

    /// Open an already-unlocked `VGDB1` container (RAM pool + persister) by
    /// `local_mk` — used by provider-based unlock after header-slot resolution.
    pub(crate) async fn open_unlocked_vgdb1(
        path_ref: &Path,
        header: vaelguard_seal::Vgdb1Header,
        container_bytes: Zeroizing<Vec<u8>>,
        matched_slot_id: Id,
        local_mk: KeyBytes,
        require_fips: bool,
    ) -> Result<Self, ClientError> {
        let mk_for_open = KeyBytes::new(*local_mk.expose());
        let (_opened_header, sqlite_bytes) = tokio::task::spawn_blocking(move || {
            open_vgdb1_container(&container_bytes, &mk_for_open, require_fips)
        })
        .await
        .map_err(|_| ClientError::Io("VGDB1 decrypt task failed"))??;

        let ram_pool = RamSqlitePool::open_ram_from_bytes(sqlite_bytes).await?;
        let store = open_with_pool(
            VaultSqlitePool::RamEncrypted(Arc::clone(&ram_pool)),
            local_open_options(false),
            false,
        )
        .await?;

        verify_store_integrity_and_audit(store.provider(), false, false).await?;

        let (scope_id, vault_id) = Self::scope_and_vault_of(&store).await?;
        let db_slots = store.list_local_unlock_slots().await?;
        let (_, canonical_slots) = build_vgdb1_slots_from_rows(
            &db_slots,
            &header
                .unlock_slots
                .iter()
                .flat_map(|s| s.factor_hints.iter().map(move |h| (s.slot_id, h.clone())))
                .collect::<Vec<_>>(),
            Some(header.db_id),
            header.fips_mode(),
            header.kdf_policy,
        )?;
        if canonical_slots != header.unlock_slots {
            ram_pool.close_and_zeroize();
            return Err(ClientError::Store(StoreError::Corrupt));
        }

        let persister = Arc::new(Vgdb1DiskPersister::new(
            path_ref.to_path_buf(),
            header.db_id,
            header.flags,
            header.cipher_suite,
            header.kdf_policy,
            header.chunk_size,
            KeyBytes::new(*local_mk.expose()),
            header.generation,
        )?);
        persister.seed_hints_from_header(&header);
        let mode = if header.fips_mode() {
            VgdbContainerMode::Vgdb1Fips
        } else {
            VgdbContainerMode::Vgdb1Default
        };
        ram_pool.set_persister(Some(persister.clone() as Arc<dyn Vgdb1Persister>));

        Ok(Self::from_parts(
            store,
            scope_id,
            vault_id,
            header.db_id,
            matched_slot_id,
            local_mk,
            header.fips_mode(),
            mode,
            Some(persister),
            path_ref.to_path_buf(),
            Some(ram_pool),
        ))
    }

    /// Upgrade a plaintext SQLite `.vgdb` at `path` into a whole-file encrypted
    /// `VGDB1` container atomically.
    ///
    /// # Errors
    /// Returns [`ClientError::Conflict`] if already `VGDB1`.
    pub async fn seal_plaintext_vgdb(
        path: impl AsRef<Path>,
        factors: &[LocalFactorInput<'_>],
        fips_mode: bool,
    ) -> Result<Self, ClientError> {
        Self::seal_plaintext_vgdb_with_options(
            path,
            None,
            factors,
            fips_mode,
            None,
            LocalPasswordParams::default(),
        )
        .await
    }

    /// Upgrade with explicit `slot_id` and optional cipher-suite override.
    ///
    /// # Errors
    /// Returns [`ClientError`] on conflict, FIPS violations, auth failure, or I/O error.
    #[allow(clippy::too_many_lines)]
    pub async fn seal_plaintext_vgdb_with_options(
        path: impl AsRef<Path>,
        slot_id: Option<Id>,
        factors: &[LocalFactorInput<'_>],
        fips_mode: bool,
        cipher_suite: Option<Vgdb1CipherSuite>,
        _password_params: LocalPasswordParams,
    ) -> Result<Self, ClientError> {
        let path_ref = path.as_ref();
        validate_vgdb_file_path(path_ref)?;
        ensure_existing_regular_vgdb(path_ref)?;

        match sniff_container_format(path_ref)? {
            DetectedContainer::Vgdb1 => return Err(ClientError::Conflict),
            DetectedContainer::PlainSqlite => {}
        }

        let target_suite = if fips_mode {
            let s = cipher_suite.unwrap_or(Vgdb1CipherSuite::Aes256CtrHmacSha256);
            if !s.is_fips_approved() {
                return Err(ClientError::FipsDisallowed(
                    "XChaCha20-Poly1305 is disallowed in FIPS mode",
                ));
            }
            if factors
                .iter()
                .any(|f| f.kind() == LocalFactorKind::YubiKeyChallenge)
            {
                return Err(ClientError::FipsDisallowed(
                    "YubiKey HMAC-SHA1 factor is disallowed in FIPS mode",
                ));
            }
            s
        } else {
            cipher_suite.unwrap_or(Vgdb1CipherSuite::XChaCha20Poly1305)
        };

        let (mut ram_client, ram_pool, unlocked_slot_id, db_id, vault_id) = if fips_mode {
            // Copy-first path: copy the main file plus any pending WAL
            // sidecar to a temp file and open only the copy with
            // SQLite. The original file is only read, so a FIPS
            // pre-validation refusal leaves it byte-identical.
            let temp_path = fips_temp_copy_path(path_ref)?;
            let copy_result: Result<Zeroizing<Vec<u8>>, ClientError> = async {
                let src_main = path_ref.to_path_buf();
                let dst_main = temp_path.clone();
                let src_wal = wal_sibling_path(path_ref);
                let dst_wal = wal_sibling_path(&temp_path);
                tokio::task::spawn_blocking(move || -> Result<(), ClientError> {
                    std::fs::copy(&src_main, &dst_main)
                        .map_err(|_| ClientError::Io("failed copying plaintext .vgdb"))?;
                    if std::fs::metadata(&src_wal).is_ok() {
                        std::fs::copy(&src_wal, &dst_wal)
                            .map_err(|_| ClientError::Io("failed copying plaintext .vgdb wal"))?;
                    }
                    Ok(())
                })
                .await
                .map_err(|_| ClientError::Io("plaintext copy task failed"))??;
                let mut copy_client =
                    Self::unlock_plain_sqlite(&temp_path, slot_id, factors, false).await?;
                verify_store_integrity_and_audit(copy_client.store.provider(), true, false).await?;
                copy_client.store.checkpoint_truncate().await?;
                copy_client.lock();
                drop(copy_client);
                let owned = temp_path.clone();
                let bytes =
                    tokio::task::spawn_blocking(move || read_plain_sqlite_bytes_blocking(&owned))
                        .await
                        .map_err(|_| ClientError::Io("plaintext read task failed"))??;
                Ok(bytes)
            }
            .await;
            let _ = std::fs::remove_file(&temp_path);
            remove_sqlite_wal_shm_sidecars(&temp_path);
            let sqlite_bytes = copy_result?;
            let ram_pool = RamSqlitePool::open_ram_from_bytes(sqlite_bytes).await?;
            let store = open_with_pool(
                VaultSqlitePool::RamEncrypted(Arc::clone(&ram_pool)),
                local_open_options(false),
                false,
            )
            .await?;
            verify_store_integrity_and_audit(store.provider(), false, false).await?;
            let (scope_id, vault_id) = Self::scope_and_vault_of(&store).await?;
            let slots = store.list_local_unlock_slots().await?;
            let root_slot = slots
                .iter()
                .min_by_key(|s| (s.created_at, s.id))
                .ok_or(ClientError::NotFound)?;
            let db_id = *root_slot.id.as_bytes();
            let limits = OpenLimits::default();
            let (matched_slot_id, mk) = if let Some(target_id) = slot_id {
                let slot = slots
                    .iter()
                    .find(|s| s.id == target_id && s.status == KeyStatus::Active)
                    .ok_or(ClientError::NotFound)?;
                let wrapped = slot
                    .wrapped_local_mk
                    .clone()
                    .ok_or(ClientError::Store(StoreError::Corrupt))?;
                let mk = unlock_slot_blocking(
                    db_id,
                    slot.id,
                    slot.factor_manifest.clone(),
                    wrapped,
                    to_owned_factors(factors),
                    limits,
                )
                .await?;
                (slot.id, mk)
            } else {
                let mut kdf_trials = 0usize;
                let mut unlocked: Option<(Id, KeyBytes)> = None;
                for slot in &slots {
                    if slot.status != KeyStatus::Active {
                        continue;
                    }
                    let Some(wrapped) = slot.wrapped_local_mk.clone() else {
                        continue;
                    };
                    let Ok(manifest) = FactorManifest::decode(&slot.factor_manifest, &limits)
                    else {
                        continue;
                    };
                    if manifest.descriptors.len() != factors.len()
                        || !manifest
                            .descriptors
                            .iter()
                            .zip(factors.iter())
                            .all(|(d, f)| d.kind() == f.kind())
                    {
                        continue;
                    }
                    kdf_trials += 1;
                    if kdf_trials > super::MAX_UNPINNED_KDF_TRIALS {
                        break;
                    }
                    if let Ok(mk) = unlock_slot_blocking(
                        db_id,
                        slot.id,
                        slot.factor_manifest.clone(),
                        wrapped,
                        to_owned_factors(factors),
                        limits,
                    )
                    .await
                    {
                        unlocked = Some((slot.id, mk));
                        break;
                    }
                }
                unlocked.ok_or(ClientError::AuthFailed)?
            };
            let client = Self::from_parts(
                store,
                scope_id,
                vault_id,
                db_id,
                matched_slot_id,
                mk,
                true,
                VgdbContainerMode::Vgdb1Fips,
                None,
                path_ref.to_path_buf(),
                Some(Arc::clone(&ram_pool)),
            );
            (client, ram_pool, Some(matched_slot_id), db_id, vault_id)
        } else {
            let mut plain_client =
                Self::unlock_plain_sqlite(path_ref, slot_id, factors, false).await?;
            verify_store_integrity_and_audit(plain_client.store.provider(), true, false).await?;

            let db_id = plain_client.db_id;
            let scope_id = plain_client.scope_id;
            let vault_id = plain_client.vault_id;
            let unlocked_slot_id = plain_client.slot_id;
            let local_mk = KeyBytes::new(*plain_client.require_mk()?.expose());

            // With pending WAL frames, snapshot via `VACUUM INTO` a temp
            // copy (FIPS) so no checkpoint is forced on the source; in
            // standard mode, checkpoint as before.
            let read_path: PathBuf = if fips_mode {
                let temp_path = fips_temp_copy_path(path_ref)?;
                let backup_res = plain_client.store.backup_to(&temp_path).await;
                plain_client.lock();
                drop(plain_client);
                backup_res?;
                temp_path
            } else {
                plain_client.store.checkpoint_truncate().await?;
                plain_client.lock();
                drop(plain_client);
                path_ref.to_path_buf()
            };

            let owned_path = read_path.clone();
            let sqlite_bytes =
                tokio::task::spawn_blocking(move || read_plain_sqlite_bytes_blocking(&owned_path))
                    .await
                    .map_err(|_| ClientError::Io("plaintext read task failed"))??;
            if fips_mode {
                let _ = std::fs::remove_file(&read_path);
                remove_sqlite_wal_shm_sidecars(&read_path);
            }

            let ram_pool = RamSqlitePool::open_ram_from_bytes(sqlite_bytes).await?;
            let store = open_with_pool(
                VaultSqlitePool::RamEncrypted(Arc::clone(&ram_pool)),
                local_open_options(false),
                false,
            )
            .await?;

            let client = Self::from_parts(
                store,
                scope_id,
                vault_id,
                db_id,
                unlocked_slot_id.unwrap_or(Id::nil()),
                KeyBytes::new(*local_mk.expose()),
                fips_mode,
                if fips_mode {
                    VgdbContainerMode::Vgdb1Fips
                } else {
                    VgdbContainerMode::Vgdb1Default
                },
                None,
                path_ref.to_path_buf(),
                Some(Arc::clone(&ram_pool)),
            );
            (client, ram_pool, unlocked_slot_id, db_id, vault_id)
        };
        ram_client.slot_id = unlocked_slot_id;
        let local_mk = KeyBytes::new(*ram_client.require_mk()?.expose());

        if fips_mode {
            // Pre-validate and reseal every inner envelope under FIPS in the
            // RAM copy only. On failure the plaintext file on disk is left
            // untouched (fail closed, no partial conversion).
            reseal_ram_client_to_fips(&mut ram_client, factors).await?;
        }

        let now = now_micros()?;
        let audit = ram_client.make_audit(
            Some(vault_id),
            "local.seal",
            Some("local_unlock_slot"),
            unlocked_slot_id,
            now,
        );
        ram_client.store.append_audit(audit).await?;

        let snapshot = ram_pool.snapshot_full().await?;
        let flags = if fips_mode { VGDB1_FLAG_FIPS_MODE } else { 0 };
        let kdf_policy = if fips_mode {
            Vgdb1KdfPolicy::Fips
        } else {
            Vgdb1KdfPolicy::Standard
        };
        let (_, unlock_slots) =
            build_vgdb1_slots_from_rows(&snapshot.slots, &[], Some(db_id), fips_mode, kdf_policy)?;

        let seal_params = Vgdb1SealParams {
            flags,
            cipher_suite: target_suite,
            kdf_policy,
            chunk_size: vaelguard_seal::DEFAULT_VGDB1_CHUNK_SIZE,
            db_id,
            generation: 1,
            unlock_slots,
        };
        let owned_dest = path_ref.to_path_buf();
        let mk_for_write = KeyBytes::new(*local_mk.expose());
        tokio::task::spawn_blocking(move || {
            write_sealed_vgdb1_locked(
                &owned_dest,
                &seal_params,
                &mk_for_write,
                &snapshot.sqlite_bytes,
                true,
                true,
            )?;
            remove_sqlite_wal_shm_sidecars(&owned_dest);
            Ok::<(), ClientError>(())
        })
        .await
        .map_err(|_| ClientError::Io("VGDB1 seal write task failed"))??;

        let persister = Arc::new(Vgdb1DiskPersister::new(
            path_ref.to_path_buf(),
            db_id,
            flags,
            target_suite,
            kdf_policy,
            vaelguard_seal::DEFAULT_VGDB1_CHUNK_SIZE,
            KeyBytes::new(*local_mk.expose()),
            1,
        )?);
        ram_pool.set_persister(Some(persister.clone() as Arc<dyn Vgdb1Persister>));
        ram_client.persister = Some(persister);
        Ok(ram_client)
    }

    /// Begin a scoped batch persistence guard for `VGDB1` containers
    /// (`Ok(None)` on plaintext pools).
    ///
    /// # Errors
    /// Returns [`ClientError`] if the RAM pool is tainted or closed.
    pub fn begin_batch(&self) -> Result<Option<BatchPersistGuard>, ClientError> {
        match &self.ram_pool {
            Some(ram) => Ok(Some(ram.begin_batch()?)),
            None => Ok(None),
        }
    }

    /// Add an additional composite unlock slot for the existing `local_mk`.
    ///
    /// # Errors
    /// Returns [`ClientError::Locked`] if locked, or [`ClientError`] on sealing/DB error.
    pub async fn add_unlock_slot(
        &self,
        slot_label: &str,
        factors: &[LocalFactorInput<'_>],
        password_params: LocalPasswordParams,
    ) -> Result<VaultLocalUnlockSlot, ClientError> {
        let mk = self.require_mk()?;
        let label = slot_label.trim();
        validate_slot_label(label)
            .map_err(|_| ClientError::InvalidInput("invalid unlock slot label"))?;
        let existing = self.store.list_local_unlock_slots().await?;
        if self.container_mode.is_encrypted_vgdb1()
            && existing
                .iter()
                .filter(|s| s.status == KeyStatus::Active)
                .count()
                >= vaelguard_seal::MAX_VGDB1_SLOTS
        {
            return Err(ClientError::InvalidInput(
                "maximum 64 active VGDB1 unlock slots reached",
            ));
        }
        let mut now = now_micros()?;
        if let Some(max_ts) = existing.iter().map(|s| s.created_at).max()
            && now <= max_ts
        {
            now = vaelguard_core::floor_micros(max_ts + time::Duration::microseconds(1))?;
        }
        let slot_id = Id::now_v7();
        let (factor_manifest, wrapped_local_mk) = seal_local_mk_blocking(
            self.db_id,
            slot_id,
            KeyBytes::new(*mk.expose()),
            to_owned_factors(factors),
            password_params,
            self.fips_mode,
            vaelguard_seal::DEFAULT_FIPS_PBKDF2_ITERATIONS,
        )
        .await?;
        let slot = VaultLocalUnlockSlot {
            id: slot_id,
            slot_label: label.to_owned(),
            factor_manifest,
            wrapped_local_mk: Some(wrapped_local_mk),
            status: KeyStatus::Active,
            created_at: now,
            updated_at: now,
            revoked_at: None,
            row_version: 1,
        };
        self.store.create_local_unlock_slot(&slot).await?;
        Ok(slot)
    }

    /// List all local unlock slots (active and revoked).
    ///
    /// # Errors
    /// Returns [`ClientError::Store`] on DB error.
    pub async fn list_unlock_slots(&self) -> Result<Vec<VaultLocalUnlockSlot>, ClientError> {
        Ok(self.store.list_local_unlock_slots().await?)
    }

    /// Revoke a local unlock slot (no-lockout guard in the store).
    ///
    /// # Errors
    /// Returns [`ClientError`] on lockout refusal, conflict, or DB error.
    pub async fn revoke_unlock_slot(
        &self,
        slot_id: Id,
        expected_row_version: u64,
    ) -> Result<(), ClientError> {
        let _ = self.require_mk()?;
        let now = now_micros()?;
        self.store
            .revoke_local_unlock_slot(slot_id, expected_row_version, now)
            .await?;
        Ok(())
    }
}

/// Path currently locked by this module's helpers (retained for cfg-gated uses).
#[allow(dead_code)]
fn _pathbuf_anchor(_: PathBuf) {}

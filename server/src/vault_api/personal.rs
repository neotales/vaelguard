//! Idempotent default Personal vault + sample login for each human user.
//!
//! A `vault.bootstrap_personal` audit row is the only "already provisioned" marker.
//! Deleting the vault later must not resurrect it, and a locked KEK is a no-op.

use std::collections::HashMap;

use vaelguard_core::{
    ActorKind, AuditOutcome, CreateSecretRequest, EncryptionMode, GrantEffect, GrantPrincipalKind,
    GrantScopeKind, Id, KeyBytes, KeyEpochLayer, PathSegment, SecretAddressWrite, SecretBytes,
    SecretText, StoreError, Timestamp, Vault, VaultAuditInput, VaultCapability, VaultGrant,
    VaultKeyEpoch, VaultKind, VaultSecret, VaultSecretTag, VaultSlug, VaultStore, Vgpm2Codec,
    Vgpm2Payload, floor_micros, slot_for_optional, validate_plaintext_url,
};
use vaelguard_seal::ContextAad;

use crate::vault_state::VaultServerState;

use super::secrets::{current_inner, seal_inner};
use super::vaults::{make_server_kek_slot, random_32};

const BOOTSTRAP_ACTION: &str = "vault.bootstrap_personal";
const SAMPLE_LEAF: &str = "Sample Login";
const SAMPLE_NOTES: &str =
    "Welcome to Vaelguard. This is a sample login entry \u{2014} edit or delete it anytime.";
const SAMPLE_PASSWORD: &[u8] = b"sample-password-replace-me";
const AUDIT_PAGE: usize = 4096;

/// Ensure `principal_id` has a default Personal vault and one root sample login.
///
/// Returns `Ok(())` immediately when the server KEK is locked, or when a prior
/// `vault.bootstrap_personal` audit row already names this principal (even if
/// that vault was later deleted). Concurrent callers are serialized on
/// [`VaultServerState::personal_vault_lock`].
///
/// # Errors
/// Returns [`StoreError`] when slug selection, sealing, or persistence fails.
pub(crate) async fn ensure_default_personal_vault(
    state: &VaultServerState,
    principal_id: Id,
) -> Result<(), StoreError> {
    let _guard = state.personal_vault_lock.lock().await;
    let Some((kek_id, kek)) = active_kek(state).await else {
        return Ok(());
    };
    if already_bootstrapped(state, principal_id).await? {
        return Ok(());
    }
    let now = floor_micros(Timestamp::now_utc()).map_err(|_| StoreError::Invalid)?;
    let vault = create_personal_vault(state, principal_id, &kek_id, &kek, now).await?;
    create_owner_grant(state, principal_id, vault.id, now).await?;
    create_sample_login(state, principal_id, &vault, &kek, now).await?;
    append_bootstrap_audit(state, principal_id, vault.id, now).await?;
    Ok(())
}

async fn active_kek(state: &VaultServerState) -> Option<(String, KeyBytes)> {
    let guard = state.lock_key.read().await;
    let active = guard.as_ref()?;
    Some((active.kek_id.clone(), KeyBytes::new(*active.kek.expose())))
}

async fn already_bootstrapped(
    state: &VaultServerState,
    principal_id: Id,
) -> Result<bool, StoreError> {
    let mut after_seq = 0u64;
    loop {
        let page = state
            .vault_store
            .list_audit(state.scope_id, None, after_seq, AUDIT_PAGE)
            .await?;
        if page.is_empty() {
            return Ok(false);
        }
        let last_seq = page.last().map_or(after_seq, |row| row.chain_seq);
        for row in &page {
            if row.action == BOOTSTRAP_ACTION
                && row.subject_id == Some(principal_id)
                && row.scope_id == Some(state.scope_id)
            {
                return Ok(true);
            }
        }
        if page.len() < AUDIT_PAGE || last_seq <= after_seq {
            return Ok(false);
        }
        after_seq = last_seq;
    }
}

fn slug_candidates(principal_id: Id) -> Vec<String> {
    let rendered = principal_id.to_string();
    let prefix = &rendered[..8];
    let mut out = vec!["personal".to_owned(), format!("personal-{prefix}")];
    for n in 2..=8 {
        out.push(format!("personal-{prefix}-{n}"));
    }
    out
}

async fn create_personal_vault(
    state: &VaultServerState,
    principal_id: Id,
    kek_id: &str,
    kek: &KeyBytes,
    now: Timestamp,
) -> Result<Vault, StoreError> {
    let live = state.vault_store.list_vaults(state.scope_id).await?;
    let taken: std::collections::HashSet<String> = live
        .into_iter()
        .map(|v| v.slug.as_str().to_owned())
        .collect();
    for raw in slug_candidates(principal_id) {
        if taken.contains(&raw) {
            continue;
        }
        let Ok(slug) = VaultSlug::parse(&raw) else {
            continue;
        };
        match insert_personal_vault(state, slug, kek_id, kek, now).await {
            Ok(vault) => return Ok(vault),
            Err(StoreError::Conflict) => {}
            Err(err) => return Err(err),
        }
    }
    Err(StoreError::Conflict)
}

async fn insert_personal_vault(
    state: &VaultServerState,
    slug: VaultSlug,
    kek_id: &str,
    kek: &KeyBytes,
    now: Timestamp,
) -> Result<Vault, StoreError> {
    let vault_id = Id::now_v7();
    let inner_key_id = Id::now_v7();
    let inner_dek = random_32().map_err(|_| StoreError::Store)?;
    let epoch = VaultKeyEpoch {
        vault_id,
        id: inner_key_id,
        layer: KeyEpochLayer::Inner,
        epoch: 1,
        created_at: now,
        retired_at: None,
    };
    let slot = make_server_kek_slot(
        state.scope_id,
        vault_id,
        KeyEpochLayer::Inner,
        inner_key_id,
        1,
        &inner_dek,
        kek_id,
        kek,
        now,
    )
    .map_err(|_| StoreError::Store)?;
    let vault = Vault {
        id: vault_id,
        scope_id: state.scope_id,
        slug,
        name: "Personal".to_owned(),
        description: Some("Default personal vault".to_owned()),
        vault_kind: VaultKind::Personal,
        encryption_mode: EncryptionMode::ServerSealed,
        current_inner_key_id: inner_key_id,
        current_outer_key_id: None,
        rekey_required: false,
        sync_seq: 0,
        created_at: now,
        updated_at: now,
        deleted_at: None,
        row_version: 1,
    };
    state
        .vault_store
        .create_vault(&vault, &[epoch], &[slot], None)
        .await?;
    Ok(vault)
}

async fn create_owner_grant(
    state: &VaultServerState,
    principal_id: Id,
    vault_id: Id,
    now: Timestamp,
) -> Result<(), StoreError> {
    let grant = VaultGrant {
        scope_id: state.scope_id,
        vault_id,
        id: Id::now_v7(),
        grant_scope: GrantScopeKind::Vault,
        group_id: None,
        secret_id: None,
        principal_kind: GrantPrincipalKind::User,
        principal_id,
        effect: GrantEffect::Allow,
        permissions: VaultCapability::ALL.to_vec(),
        expires_at: None,
        granted_by_kind: ActorKind::System,
        granted_by_id: Some(principal_id),
        created_at: now,
        updated_at: now,
        revoked_at: None,
        row_version: 1,
    };
    state
        .vault_store
        .create_grant(state.scope_id, &grant, None)
        .await?;
    Ok(())
}

async fn create_sample_login(
    state: &VaultServerState,
    principal_id: Id,
    vault: &Vault,
    kek: &KeyBytes,
    now: Timestamp,
) -> Result<(), StoreError> {
    let secret_id = Id::now_v7();
    let leaf_key = PathSegment::parse(SAMPLE_LEAF).map_err(|_| StoreError::Invalid)?;
    let mut cache = HashMap::new();
    let (key_id, epoch, dek) = current_inner(state, state.scope_id, vault, kek, &mut cache)
        .await
        .map_err(|_| StoreError::Store)?;
    let value_plain = SecretBytes::from_slice(SAMPLE_PASSWORD);
    let encoded_value =
        Vgpm2Codec::encode(&Vgpm2Payload::Value(value_plain)).map_err(|_| StoreError::Invalid)?;
    let value_seal_id = Id::now_v7();
    let value_aad = ContextAad::secret_value(
        state.scope_id,
        vault.id,
        secret_id,
        value_seal_id,
        key_id,
        epoch,
    )
    .map_err(|_| StoreError::Invalid)?;
    let value_cipher = seal_inner(&dek, key_id, epoch, &value_aad, encoded_value.expose())
        .map_err(|_| StoreError::Store)?;

    let notes = SecretText::new(SAMPLE_NOTES);
    let encoded_notes =
        Vgpm2Codec::encode(&Vgpm2Payload::Notes(notes)).map_err(|_| StoreError::Invalid)?;
    let notes_seal_id = Id::now_v7();
    let notes_aad = ContextAad::secret_notes(
        state.scope_id,
        vault.id,
        secret_id,
        notes_seal_id,
        key_id,
        epoch,
    )
    .map_err(|_| StoreError::Invalid)?;
    let notes_cipher = seal_inner(&dek, key_id, epoch, &notes_aad, encoded_notes.expose())
        .map_err(|_| StoreError::Store)?;

    let url = "https://example.com".to_owned();
    let url_origin = validate_plaintext_url(&url).map_err(|_| StoreError::Invalid)?;
    let secret = VaultSecret {
        id: secret_id,
        vault_id: vault.id,
        group_id: None,
        group_slot: slot_for_optional(None),
        leaf_key: leaf_key.clone(),
        secret_type: "login".to_owned(),
        template_revision: 1,
        url: Some(url),
        url_origin,
        username: Some("demo@example.com".to_owned()),
        sort_order: 0,
        icon_id: None,
        row_version: 1,
        created_at: now,
        updated_at: now,
        deleted_at: None,
        expires_at: None,
        disabled: false,
        created_by_kind: ActorKind::System,
        created_by_id: Some(principal_id),
        updated_by_kind: ActorKind::System,
        updated_by_id: Some(principal_id),
        value_cipher,
        value_seal_id,
        value_key_id: key_id,
        value_outer_key_id: None,
        notes_cipher: Some(notes_cipher),
        notes_seal_id: Some(notes_seal_id),
        notes_key_id: Some(key_id),
        notes_outer_key_id: None,
    };
    secret.validate()?;
    let tag = VaultSecretTag::new(vault.id, secret_id, "example", "true")?;
    state
        .vault_store
        .create_secret(CreateSecretRequest {
            scope_id: state.scope_id,
            secret,
            address: SecretAddressWrite::ByGroup {
                group_id: None,
                leaf_key,
            },
            fields: Vec::new(),
            tags: vec![tag],
            audit: None,
        })
        .await?;
    Ok(())
}

async fn append_bootstrap_audit(
    state: &VaultServerState,
    principal_id: Id,
    vault_id: Id,
    now: Timestamp,
) -> Result<(), StoreError> {
    let audit = VaultAuditInput {
        id: Id::now_v7(),
        scope_id: Some(state.scope_id),
        vault_id: Some(vault_id),
        actor_kind: ActorKind::System,
        actor_id: Some(principal_id),
        token_id: None,
        action: BOOTSTRAP_ACTION.to_owned(),
        subject_kind: Some("user".to_owned()),
        subject_id: Some(principal_id),
        outcome: AuditOutcome::Ok,
        ip: None,
        user_agent: None,
        detail_code: None,
        created_at: now,
    };
    audit.validate()?;
    state.vault_store.append_audit(audit).await?;
    Ok(())
}

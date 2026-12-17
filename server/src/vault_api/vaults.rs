//! Vault CRUD handlers and server KEK / vault DEK wrapping helpers (Mark 2).

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use vaelguard_access::{AccessKind, AccessRequest, EmptyPolicy};
use vaelguard_core::api::{CreateVaultDto, ListVaultsResponseDto, UpdateVaultDto, VaultDto};
use vaelguard_core::{
    ActorKind, AuditOutcome, EncryptionMode, GrantEffect, GrantPrincipalKind, GrantScopeKind, Id,
    InstanceFlavor, KeyBytes, KeyEpochLayer, KeyStatus, PrincipalKind, SlotLayer, Timestamp, Vault,
    VaultCapability, VaultGrant, VaultKeyEpoch, VaultKeySlot, VaultKind, VaultSlug, VaultStore,
    WrappedDekBody, validate_uuid_v7,
};
use vaelguard_seal::{
    ContextAad, CustodyPolicy, HeaderExt, KeyKind, KeyMaterial, OpenLimits, SealConfig, SlotIntent,
    VgEnvelope,
};
use zeroize::Zeroizing;

use crate::vault_auth::CallerContext;
use crate::vault_query::parse_row_version_query;
use crate::vault_state::VaultServerState;

use super::{
    authorize_vault, fail, fmt_ts, is_vault_owner, make_audit_input, map_store_error, not_found,
    now_micros, parse_json_bytes, require_scope, resolve_expected_row_version,
    resolve_if_match_row_version,
};

pub(super) fn vault_to_dto(v: &Vault) -> Result<VaultDto, Response> {
    Ok(VaultDto {
        id: v.id,
        scope_id: v.scope_id,
        slug: v.slug.as_str().to_owned(),
        name: v.name.clone(),
        description: v.description.clone(),
        vault_kind: v.vault_kind,
        encryption_mode: v.encryption_mode,
        current_inner_key_id: v.current_inner_key_id,
        current_outer_key_id: v.current_outer_key_id,
        rekey_required: v.rekey_required,
        sync_seq: v.sync_seq,
        created_at: fmt_ts(v.created_at)?,
        updated_at: fmt_ts(v.updated_at)?,
        deleted_at: match v.deleted_at {
            Some(ts) => Some(fmt_ts(ts)?),
            None => None,
        },
        row_version: v.row_version,
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn make_server_kek_slot(
    scope_id: Id,
    vault_id: Id,
    layer: KeyEpochLayer,
    dek_id: Id,
    dek_epoch: u64,
    dek: &KeyBytes,
    kek_id: &str,
    server_kek: &KeyBytes,
    now: Timestamp,
) -> Result<VaultKeySlot, Response> {
    let slot_id = Id::now_v7();
    let epoch_u32 = u32::try_from(dek_epoch)
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let body = WrappedDekBody {
        dek: KeyBytes::new(*dek.expose()),
    }
    .encode();
    let ext = HeaderExt {
        kek_id: Some(kek_id.to_owned()),
        dek_id: Some(dek_id),
        dek_epoch: Some(epoch_u32),
        slot_id: Some(slot_id),
        ..HeaderExt::default()
    };
    let aad = ContextAad::key_slot(
        scope_id,
        vault_id,
        SlotLayer::from_epoch_layer(layer),
        slot_id,
        dek_id,
        epoch_u32,
        PrincipalKind::ServerKek,
        scope_id,
        None,
    )
    .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let wrapped = VgEnvelope::seal(
        &SealConfig::symmetric_default(),
        KeyMaterial::Symmetric(server_kek),
        &ext,
        &aad,
        body.expose(),
    )
    .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;

    Ok(VaultKeySlot {
        vault_id,
        id: slot_id,
        key_id: dek_id,
        layer,
        epoch: dek_epoch,
        principal_kind: PrincipalKind::ServerKek,
        principal_id: scope_id,
        recipient_key_id: None,
        wrapped_key: wrapped,
        status: KeyStatus::Active,
        expires_at: None,
        created_at: now,
        updated_at: now,
        revoked_at: None,
        row_version: 1,
    })
}

#[allow(dead_code)]
pub(super) async fn unwrap_vault_server_key_with_id(
    state: &VaultServerState,
    vault: &Vault,
    server_kek: &KeyBytes,
    slot_layer: SlotLayer,
    target_epoch: u32,
) -> Result<(Id, KeyBytes), Response> {
    let slots = state
        .vault_store
        .list_key_slots(state.scope_id, vault.id)
        .await
        .map_err(map_store_error)?;
    let slot = slots
        .into_iter()
        .find(|s| {
            SlotLayer::from_epoch_layer(s.layer) == slot_layer
                && s.principal_kind == PrincipalKind::ServerKek
                && s.epoch == u64::from(target_epoch)
                && s.revoked_at.is_none()
        })
        .ok_or_else(|| fail(StatusCode::INTERNAL_SERVER_ERROR, "missing_server_slot"))?;
    let aad = ContextAad::key_slot(
        state.scope_id,
        slot.vault_id,
        SlotLayer::from_epoch_layer(slot.layer),
        slot.id,
        slot.key_id,
        target_epoch,
        slot.principal_kind,
        slot.principal_id,
        slot.recipient_key_id,
    )
    .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let (_hdr, pt) = VgEnvelope::open(
        KeyMaterial::Symmetric(server_kek),
        KeyKind::SymmetricKey,
        &OpenLimits::standard(),
        &aad,
        &slot.wrapped_key,
    )
    .map_err(|_| fail(StatusCode::FORBIDDEN, "unlock_key_mismatch"))?;
    match WrappedDekBody::decode(pt.expose()) {
        Ok(w) => Ok((slot.key_id, w.dek)),
        _ => Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt_key_slot")),
    }
}

#[allow(dead_code)]
pub(super) async fn unwrap_vault_server_key(
    state: &VaultServerState,
    vault: &Vault,
    server_kek: &KeyBytes,
    slot_layer: SlotLayer,
    target_epoch: u32,
) -> Result<KeyBytes, Response> {
    unwrap_vault_server_key_with_id(state, vault, server_kek, slot_layer, target_epoch)
        .await
        .map(|(_, key)| key)
}

pub(super) fn random_32() -> Result<KeyBytes, Response> {
    let mut raw = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *raw)
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "rng_failure"))?;
    Ok(KeyBytes::from_zeroizing(raw))
}

fn validate_custody(scope_id: Id, vault_id: Id) -> Result<(), Response> {
    // Core permits no OrgEscrowQuorum slots (Locked Decision 4).
    let policy = vaelguard_seal::CoreCustodyPolicy;
    policy
        .validate_slot_intent(scope_id, vault_id, SlotIntent::ServerKek)
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_key_slot"))?;
    if !SlotIntent::ServerKek.is_core_permitted() {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_key_slot"));
    }
    Ok(())
}

async fn secret_key_string(
    state: &VaultServerState,
    secret: &vaelguard_core::VaultSecret,
) -> String {
    match super::authz::secret_key_for(state, secret).await {
        Some(k) => k.as_str().to_owned(),
        None => secret.leaf_key.as_str().to_owned(),
    }
}

#[allow(clippy::too_many_lines)]
pub(super) async fn list_vaults(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    if let Err(resp) = state.require_unlocked_kek().await {
        return resp;
    }
    if caller.principal_kind == ActorKind::User
        && let Err(err) = super::ensure_default_personal_vault(&state, caller.user_id).await
    {
        return map_store_error(err);
    }
    let vaults = match state.vault_store.list_vaults(caller.scope_id).await {
        Ok(v) => v,
        Err(err) => return map_store_error(err),
    };

    let mut out = Vec::new();
    for vault in vaults {
        let mut visible = is_vault_owner(&vault, &caller);
        if !visible {
            match super::common::has_effective_capability(
                &state,
                &caller,
                &vault,
                None,
                None,
                VaultCapability::ReadMetadata,
                match now_micros() {
                    Ok(t) => t,
                    Err(resp) => return resp,
                },
            )
            .await
            {
                Ok(v) => visible = v,
                Err(resp) => return resp,
            }
        }
        if !visible {
            let entries = match state
                .vault_store
                .list_secrets(caller.scope_id, vault.id, false)
                .await
            {
                Ok(entries) => entries,
                Err(err) => return map_store_error(err),
            };
            for entry in entries {
                let key = secret_key_string(&state, &entry).await;
                match super::authz::entry_allowed(
                    &state,
                    &caller,
                    &vault,
                    (entry.id, &key, AccessKind::Secret),
                    entry.group_id,
                    VaultCapability::ReadMetadata,
                )
                .await
                {
                    Ok((true, _)) => {
                        visible = true;
                        break;
                    }
                    Ok((false, _)) => {}
                    Err(resp) => return resp,
                }
            }
        }
        if visible {
            match vault_to_dto(&vault) {
                Ok(dto) => out.push(dto),
                Err(r) => return r,
            }
        }
    }
    Json(ListVaultsResponseDto { vaults: out }).into_response()
}

async fn load_live_vault(
    state: &VaultServerState,
    caller: &CallerContext,
    vault_id: Id,
) -> Result<Vault, Response> {
    match state.vault_store.get_vault(caller.scope_id, vault_id).await {
        Ok(v) if v.deleted_at.is_none() => Ok(v),
        Ok(_) | Err(vaelguard_core::StoreError::NotFound) => Err(not_found()),
        Err(err) => Err(map_store_error(err)),
    }
}

pub(super) async fn get_vault(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:read") {
        return resp;
    }
    if let Err(resp) = state.require_unlocked_kek().await {
        return resp;
    }
    let vault = match load_live_vault(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        None,
        None,
        VaultCapability::ReadMetadata,
        "vault.get",
    )
    .await
    {
        return if is_vault_owner(&vault, &caller) {
            resp
        } else {
            not_found()
        };
    }
    match vault_to_dto(&vault) {
        Ok(dto) => Json(dto).into_response(),
        Err(r) => r,
    }
}

#[allow(clippy::too_many_lines)]
pub(super) async fn update_vault(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    headers: HeaderMap,
    Path(vault_id): Path<Id>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:write") {
        return resp;
    }
    if let Err(resp) = state.require_unlocked_kek().await {
        return resp;
    }
    let req: UpdateVaultDto = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let vault = match load_live_vault(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        None,
        None,
        VaultCapability::ManageVault,
        "vault.update",
    )
    .await
    {
        return resp;
    }
    if req
        .encryption_mode
        .is_some_and(|mode| mode != vault.encryption_mode)
    {
        return fail(StatusCode::CONFLICT, "encryption_mode_immutable");
    }
    let expected = match resolve_if_match_row_version(
        &headers,
        Some(req.expected_row_version),
        vault.row_version,
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };
    let mut updated = vault.clone();
    if let Some(slug) = &req.slug {
        updated.slug = match VaultSlug::parse(slug) {
            Ok(s) => s,
            Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid_slug"),
        };
    }
    if let Some(name) = &req.name {
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.len() > 128 {
            return fail(StatusCode::BAD_REQUEST, "invalid_name");
        }
        updated.name = trimmed.to_owned();
    }
    if let Some(description) = &req.description {
        if description.len() > 512 {
            return fail(StatusCode::BAD_REQUEST, "invalid_description");
        }
        updated.description = Some(description.clone());
    }
    if let Some(kind) = req.vault_kind {
        updated.vault_kind = kind;
    }
    if let Some(mode) = req.encryption_mode {
        updated.encryption_mode = mode;
    }
    if let Some(rekey) = req.rekey_required {
        updated.rekey_required = rekey;
    }
    updated.updated_at = now;
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "vault.update",
        Some("vault"),
        Some(vault_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    if let Err(err) = state
        .vault_store
        .update_vault(&updated, expected, Some(audit))
        .await
    {
        return map_store_error(err);
    }
    match state.vault_store.get_vault(caller.scope_id, vault_id).await {
        Ok(v) => match vault_to_dto(&v) {
            Ok(dto) => Json(dto).into_response(),
            Err(r) => r,
        },
        Err(err) => map_store_error(err),
    }
}

#[allow(clippy::too_many_lines)]
pub(super) async fn create_vault(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:write") {
        return resp;
    }
    let kek_lease = state.lock_key.read().await;
    let Some(active_kek) = kek_lease.as_ref() else {
        return fail(StatusCode::SERVICE_UNAVAILABLE, "vault_locked");
    };
    let kek_id = active_kek.kek_id.clone();
    let server_kek = KeyBytes::new(*active_kek.kek.expose());
    let req: CreateVaultDto = match parse_json_bytes(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let Ok(slug) = VaultSlug::parse(&req.slug) else {
        return fail(StatusCode::BAD_REQUEST, "invalid_slug");
    };
    let trimmed_name = req.name.trim();
    if trimmed_name.is_empty() || trimmed_name.len() > 128 {
        return fail(StatusCode::BAD_REQUEST, "invalid_name");
    }
    if req.description.as_deref().is_some_and(|d| d.len() > 512) {
        return fail(StatusCode::BAD_REQUEST, "invalid_description");
    }

    let vault_kind = req.vault_kind.unwrap_or(VaultKind::Personal);
    let encryption_mode = req.encryption_mode.unwrap_or(EncryptionMode::ServerSealed);
    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };
    let vault_id = req.id.unwrap_or_else(Id::now_v7);
    if !validate_uuid_v7(vault_id) {
        return fail(StatusCode::BAD_REQUEST, "invalid_vault_id");
    }
    if let Err(resp) = validate_custody(caller.scope_id, vault_id) {
        return resp;
    }
    let request = AccessRequest {
        targets: vec![
            format!("vault:{vault_id}"),
            format!("slug:{}", slug.as_str()),
        ],
        entry_id: None,
        path: None,
        kind: AccessKind::Secret,
        capability: vaelguard_access::AccessCapability::Write,
        ..AccessRequest::default()
    };
    let decision = match super::authz::require_access(
        &state,
        &caller,
        &request,
        EmptyPolicy::DeferToLegacyGrant,
    )
    .await
    {
        Ok(decision) => decision,
        Err(resp) => return resp,
    };
    if state.instance_flavor == InstanceFlavor::User && vault_kind == VaultKind::Shared {
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }
    if decision.defer_legacy
        && match vault_kind {
            VaultKind::Personal => false,
            VaultKind::Shared => !caller.is_admin,
            VaultKind::Service => {
                !caller.is_admin && caller.principal_kind != ActorKind::ServiceAccount
            }
        }
    {
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }

    let mut epochs = Vec::new();
    let mut slots = Vec::new();
    let inner_key_id;
    let mut outer_key_id = None;
    if encryption_mode == EncryptionMode::ServerSealed {
        if !req.initial_slots.is_empty() || req.current_inner_key_id.is_some() {
            return fail(StatusCode::BAD_REQUEST, "invalid_input");
        }
        inner_key_id = Id::now_v7();
        let inner_dek = match random_32() {
            Ok(k) => k,
            Err(r) => return r,
        };
        epochs.push(VaultKeyEpoch {
            vault_id,
            id: inner_key_id,
            layer: KeyEpochLayer::Inner,
            epoch: 1,
            created_at: now,
            retired_at: None,
        });
        let inner_slot = match make_server_kek_slot(
            caller.scope_id,
            vault_id,
            KeyEpochLayer::Inner,
            inner_key_id,
            1,
            &inner_dek,
            &kek_id,
            &server_kek,
            now,
        ) {
            Ok(slot) => slot,
            Err(resp) => return resp,
        };
        slots.push(inner_slot);
    } else {
        let Some(client_inner_id) = req.current_inner_key_id else {
            return fail(StatusCode::BAD_REQUEST, "invalid_input");
        };
        if !validate_uuid_v7(client_inner_id)
            || req.initial_slots.is_empty()
            || req.initial_slots.len() > 32
        {
            return fail(StatusCode::BAD_REQUEST, "invalid_input");
        }
        inner_key_id = client_inner_id;
        epochs.push(VaultKeyEpoch {
            vault_id,
            id: inner_key_id,
            layer: KeyEpochLayer::Inner,
            epoch: 1,
            created_at: now,
            retired_at: None,
        });
        let policy = vaelguard_seal::CoreCustodyPolicy;
        for client_slot in req.initial_slots {
            let slot_id = client_slot.id.unwrap_or_else(Id::now_v7);
            if !validate_uuid_v7(slot_id) || client_slot.wrapped_key.0.len() < 62 {
                return fail(StatusCode::BAD_REQUEST, "invalid_key_slot");
            }
            let (intent, recipient_required) = match client_slot.principal_kind {
                PrincipalKind::User | PrincipalKind::ServiceAccount => {
                    (SlotIntent::UserPrincipal, true)
                }
                PrincipalKind::Recovery => (SlotIntent::UserPassphrase, false),
                PrincipalKind::ServerKek
                | PrincipalKind::LocalMk
                | PrincipalKind::OrgEscrow
                | PrincipalKind::System => return fail(StatusCode::FORBIDDEN, "invalid_key_slot"),
            };
            if client_slot.recipient_key_id.is_some() != recipient_required {
                return fail(StatusCode::BAD_REQUEST, "invalid_key_slot");
            }
            if policy
                .validate_slot_intent(caller.scope_id, vault_id, intent)
                .is_err()
                || !intent.is_core_permitted()
            {
                return fail(StatusCode::BAD_REQUEST, "invalid_key_slot");
            }
            // Pre-validate the untrusted VG01 header (bounds/magic/KDF sanity)
            // before persisting an opaque client slot. The server never opens
            // client slots, and the wrapping kind is recipient-dependent
            // (X25519 recipient, passphrase, or symmetric), so accept a header
            // that parses under any envelope key kind.
            let header_ok = [KeyKind::SymmetricKey, KeyKind::Passphrase, KeyKind::X25519]
                .iter()
                .any(|kind| {
                    vaelguard_seal::parse_header(
                        &client_slot.wrapped_key.0,
                        *kind,
                        &OpenLimits::standard(),
                    )
                    .is_ok()
                });
            if !header_ok {
                return fail(StatusCode::BAD_REQUEST, "invalid_key_slot");
            }
            slots.push(VaultKeySlot {
                vault_id,
                id: slot_id,
                key_id: inner_key_id,
                layer: KeyEpochLayer::Inner,
                epoch: 1,
                principal_kind: client_slot.principal_kind,
                principal_id: client_slot.principal_id,
                recipient_key_id: client_slot.recipient_key_id,
                wrapped_key: client_slot.wrapped_key.0,
                status: KeyStatus::Active,
                expires_at: None,
                created_at: now,
                updated_at: now,
                revoked_at: None,
                row_version: 1,
            });
        }
    }
    if encryption_mode == EncryptionMode::ClientE2eeDouble {
        let outer_id = Id::now_v7();
        let outer_dek = match random_32() {
            Ok(k) => k,
            Err(r) => return r,
        };
        let outer_slot = match make_server_kek_slot(
            caller.scope_id,
            vault_id,
            KeyEpochLayer::Outer,
            outer_id,
            1,
            &outer_dek,
            &kek_id,
            &server_kek,
            now,
        ) {
            Ok(s) => s,
            Err(r) => return r,
        };
        epochs.push(VaultKeyEpoch {
            vault_id,
            id: outer_id,
            layer: KeyEpochLayer::Outer,
            epoch: 1,
            created_at: now,
            retired_at: None,
        });
        slots.push(outer_slot);
        outer_key_id = Some(outer_id);
    }

    let vault = Vault {
        id: vault_id,
        scope_id: caller.scope_id,
        slug,
        name: trimmed_name.to_owned(),
        description: req.description,
        vault_kind,
        encryption_mode,
        current_inner_key_id: inner_key_id,
        current_outer_key_id: outer_key_id,
        rekey_required: false,
        sync_seq: 0,
        created_at: now,
        updated_at: now,
        deleted_at: None,
        row_version: 1,
    };

    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "vault.create",
        Some("vault"),
        Some(vault_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    if let Err(err) = state
        .vault_store
        .create_vault(&vault, &epochs, &slots, Some(audit))
        .await
    {
        return map_store_error(err);
    }
    if decision.defer_legacy && !caller.is_admin && vault_kind == VaultKind::Personal {
        let grant = VaultGrant {
            scope_id: caller.scope_id,
            vault_id,
            id: Id::now_v7(),
            grant_scope: GrantScopeKind::Vault,
            group_id: None,
            secret_id: None,
            principal_kind: match caller.principal_kind {
                ActorKind::User => GrantPrincipalKind::User,
                ActorKind::ServiceAccount => GrantPrincipalKind::ServiceAccount,
                ActorKind::System | ActorKind::Anonymous => {
                    return fail(StatusCode::FORBIDDEN, "forbidden");
                }
            },
            principal_id: caller.user_id,
            effect: GrantEffect::Allow,
            permissions: VaultCapability::ALL.to_vec(),
            expires_at: None,
            granted_by_kind: caller.principal_kind,
            granted_by_id: Some(caller.user_id),
            created_at: now,
            updated_at: now,
            revoked_at: None,
            row_version: 1,
        };
        if let Err(err) = state
            .vault_store
            .create_grant(caller.scope_id, &grant, None)
            .await
        {
            return map_store_error(err);
        }
    }

    match vault_to_dto(&vault) {
        Ok(dto) => (StatusCode::CREATED, Json(dto)).into_response(),
        Err(r) => r,
    }
}

pub(super) async fn delete_vault(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(vault_id): Path<Id>,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_scope(&caller, "vault:delete") {
        return resp;
    }
    if let Err(resp) = state.require_unlocked_kek().await {
        return resp;
    }
    let Ok(query_ver) = parse_row_version_query(raw_query.as_deref().unwrap_or("")) else {
        return fail(StatusCode::BAD_REQUEST, "invalid_query");
    };
    let vault = match load_live_vault(&state, &caller, vault_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(resp) = authorize_vault(
        &state,
        &caller,
        &vault,
        None,
        None,
        VaultCapability::ManageVault,
        "vault.delete",
    )
    .await
    {
        return resp;
    }
    let expected_row_version =
        match resolve_expected_row_version(&headers, query_ver, &body, vault.row_version) {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let now = match now_micros() {
        Ok(t) => t,
        Err(r) => return r,
    };
    let audit = make_audit_input(
        &caller,
        Some(vault_id),
        "vault.delete",
        Some("vault"),
        Some(vault_id),
        AuditOutcome::Ok,
        None,
        now,
    );
    match state
        .vault_store
        .trash_vault(
            caller.scope_id,
            vault_id,
            expected_row_version,
            now,
            Some(audit),
        )
        .await
    {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => map_store_error(err),
    }
}

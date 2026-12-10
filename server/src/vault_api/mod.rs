//! `/api/v1/**` Vault, Identity, API Key, Role, System Lock/Unlock, Sync, and Audit HTTP handlers.

#![allow(unused_imports, clippy::result_large_err)]

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Extension, Path, RawQuery, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use neotales_dbapi::{DbType, Parameter, QueryOptions, TxOptions, Value};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use sha2::{Digest, Sha256};
use time::Duration;
use vaelguard_core::api::{
    ApiKeyMetaDto, AssignMemberRoleRequestDto, AuditEntryDto, Base64Bytes, CertMetaDto,
    CertMetaInputDto, ChangeLogEntryDto, CreateApiKeyRequestDto, CreateApiKeyResponseDto,
    CreateFolderRequestDto, CreateGrantRequestDto, CreateSecretLinkRequestDto,
    CreateSecretRequestDto, CreateVaultRequestDto, FolderDto, GrantDto, KeyMetaDto,
    KeyMetaInputDto, ListApiKeysResponseDto, ListAuditResponseDto, ListChangesResponseDto,
    ListFoldersResponseDto, ListGrantsResponseDto, ListItemsResponseDto, ListLinksResponseDto,
    ListMembersResponseDto, ListRolesResponseDto, ListSecretVersionsResponseDto,
    ListVaultsResponseDto, LoginIndexInputDto, MeResponseDto, MemberDto, ParentIdPatch,
    RevealSecretRequestDto, RevealSecretResponseDto, RoleDto, RowVersionRequestDto,
    SecretDetailDto, SecretLinkDto, SecretSummaryDto, SecretVersionMetaDto, SyncSeqResponseDto,
    UnlockRequestDto, UpdateFolderRequestDto, UpdateSecretRequestDto, VaultDto, VaultPayloadDto,
    WireSecretText,
};
use vaelguard_core::{
    ActorKind, AuditOutcome, CascadeItemPathUpdate, CreateSecretRequest, EncryptionMode,
    EvalGrantRequest, FolderLabelBody, GrantEffect, GrantPrincipalKind, GrantScopeKind, Id,
    KeyBody, KeyBodyFormat, KeyBytes, KeyKind as CoreKeyKind, KeyStatus, KeyUsage, KeyVisibility,
    LoginMatchKind, MAX_FOLDER_DEPTH, Payload, PayloadCodec, PrincipalKind,
    PutSecretVersionRequest, SecretBody, SecretLinkKind, SecretMetadataBody, SecretText, SlotLayer,
    StoreError, Timestamp, UpdateFolderCascadeRequest, Vault, VaultAudit, VaultAuditInput,
    VaultCapability, VaultCertMeta, VaultFolder, VaultGrant, VaultKeyMeta, VaultKeySlot, VaultKind,
    VaultLoginIndex, VaultOwnerKind, VaultPath, VaultSecret, VaultSecretKind, VaultSecretLink,
    VaultSecretVersion, VaultSlug, derive_canonical_path, floor_micros, format_rfc3339_micros,
    parse_rfc3339_micros, public_blob_has_private_markers, slugify_segment, validate_icon_id,
    validate_uuid_v7,
};
use vaelguard_seal::{
    ContextAad, HeaderExt, KeyKind, KeyMaterial, OpenLimits, SealConfig, VgEnvelope,
    parse_cert_metadata,
};
use vaelguard_store::SqlDialect;
use vaelx_auth::{ApiKeys, Auth, Policy, token_digest};
use vaelx_auth_core::{AuthError, AuthStore as _, MembershipStatus};
use zeroize::Zeroizing;

use crate::audit::VaelxAuditHook;

use crate::vault_auth::{API_KEY_PREFIX, CallerContext, vault_auth_middleware};
use crate::vault_query::{
    ItemsQueryFilter, VersionSelector, parse_audit_query, parse_changes_query,
    parse_delete_secret_query, parse_items_query, parse_optional_secret_id_query,
    parse_row_version_query, parse_version_selector,
};
use crate::vault_state::{DEFAULT_KEK_ID, UnlockError, VaultServerState, decode_key_hex};

mod agent;
mod audit_sync;
pub mod authz;
mod common;
mod folders;
mod identity;
mod items;
mod jit;
mod kdbx_transfer;
mod links_grants;
mod pki;
mod policies;
mod remote_items;
mod system;
mod vaults;
mod wrap;

use agent::{
    create_agent_token, delete_agent_policy, delete_agent_token, list_agent_policies,
    list_agent_tokens, list_backends, post_vg_resolve, upsert_agent_policy,
};
use audit_sync::{list_audit, list_changes, verify_audit_chain};
use common::{
    authorize_vault, fail, fmt_ts, has_effective_capability, id_param, is_role_owner,
    is_vault_owner, make_audit_input, map_auth_error, map_store_error, now_micros,
    parse_json_bytes, parse_optional_row_version, pre_authorize_vault_or_scoped, read_id_col,
    read_opt_id_col, record_denied_audit, require_scope, resolve_expected_row_version, text_param,
};
use folders::{create_folder, delete_folder, get_cached_key, list_folders, update_folder};
use identity::{
    assign_member_role, create_api_key, delete_api_key, deny_with_audit, get_me, list_api_keys,
    list_members, list_roles, remove_member_role,
};
use items::{
    create_typed_secret, delete_typed_secret, get_typed_secret, get_typed_secret_version,
    link_to_dto, list_items, list_typed_secret_versions, list_typed_secrets, restore_typed_secret,
    restore_typed_secret_version, reveal_typed_secret, reveal_typed_secret_version,
    revoke_typed_key_secret, update_typed_secret,
};
pub use jit::validate_jit_http_json;
pub use links_grants::parse_composite_link_id;
use links_grants::{create_grant, create_link, delete_grant, delete_link, list_grants, list_links};
pub use pki::validate_pki_http_json;
pub use remote_items::validate_upload_json;
use system::{
    get_system_status, post_system_lock, post_system_quorum_init, post_system_quorum_reset,
    post_system_quorum_share, post_system_rotate_kek, post_system_unlock,
};
use vaults::{
    create_vault, delete_vault, list_vaults, unwrap_vault_server_key,
    unwrap_vault_server_key_with_id,
};

/// Maximum JSON request body size across `/api/v1/**` (`256 KiB`).
pub(super) const MAX_API_BODY_BYTES: usize = 256 * 1024;

/// Allowed API key scopes accepted by `POST /api/v1/api-keys`.
pub(super) const ALLOWED_API_KEY_SCOPES: [&str; 8] = [
    "vault:read",
    "vault:reveal",
    "vault:write",
    "vault:delete",
    "vault:admin",
    "audit:read",
    "keys:manage",
    "*",
];

async fn require_unlocked_middleware(
    State(state): State<VaultServerState>,
    request: Request,
    next: Next,
) -> Response {
    if state.is_locked().await {
        return fail(StatusCode::SERVICE_UNAVAILABLE, "vault_locked");
    }
    state.touch_activity();
    next.run(request).await
}

async fn require_system_admin_middleware(
    State(state): State<VaultServerState>,
    request: Request,
    next: Next,
) -> Response {
    let Some(caller) = request.extensions().get::<CallerContext>().cloned() else {
        return fail(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    if let Err(resp) = require_scope(&caller, "vault:admin") {
        return resp;
    }
    if !caller.is_admin {
        let path = request.uri().path();
        let action = if path.ends_with("/lock") {
            "system.lock"
        } else if path.ends_with("/rotate-kek") {
            "system.rotate_kek"
        } else if path.contains("/quorum/") {
            "system.quorum"
        } else {
            "system.unlock"
        };
        if let Err(resp) = record_denied_audit(
            &state,
            &caller,
            None,
            action,
            Some("server_kek"),
            None,
            "admin_required",
        )
        .await
        {
            return resp;
        }
        return fail(StatusCode::FORBIDDEN, "forbidden");
    }
    next.run(request).await
}

async fn require_standalone_identity(request: Request, next: Next) -> Response {
    if request
        .extensions()
        .get::<CallerContext>()
        .is_none_or(|c| c.auth_source != crate::vault_auth::AuthSource::Standalone)
    {
        return fail(StatusCode::FORBIDDEN, "auth_mode_disabled");
    }
    next.run(request).await
}

/// Typed resource URL segment mappings mounted under `/api/v1/vaults/{vault}/...`.
const TYPED_RESOURCE_PREFIXES: [(&str, VaultSecretKind); 6] = [
    ("secrets", VaultSecretKind::Secret),
    ("certs", VaultSecretKind::Certificate),
    ("certificates", VaultSecretKind::Certificate),
    ("keys", VaultSecretKind::Key),
    ("logins", VaultSecretKind::Login),
    ("notes", VaultSecretKind::Note),
];

fn mount_typed_routes(mut router: Router<VaultServerState>) -> Router<VaultServerState> {
    for (prefix, kind) in TYPED_RESOURCE_PREFIXES {
        router = router
            .route(
                &format!("/vaults/{{vault_id}}/{prefix}"),
                get(move |s, c, Path(v), q| list_typed_secrets(s, c, v, kind, q))
                    .post(move |s, c, Path(v), b| create_typed_secret(s, c, v, kind, b)),
            )
            .route(
                &format!("/vaults/{{vault_id}}/{prefix}/{{name_or_id}}"),
                get(move |s, c, Path((v, n))| get_typed_secret(s, c, v, kind, n))
                    .put(move |s, c, Path((v, n)), b| update_typed_secret(s, c, v, kind, n, b))
                    .delete(move |s, c, Path((v, n)), q, h, b| {
                        delete_typed_secret(s, c, v, kind, n, q, h, b)
                    }),
            )
            .route(
                &format!("/vaults/{{vault_id}}/{prefix}/{{name_or_id}}/reveal"),
                post(move |s, c, Path((v, n)), b| reveal_typed_secret(s, c, v, kind, n, b)),
            )
            .route(
                &format!("/vaults/{{vault_id}}/{prefix}/{{name_or_id}}/versions"),
                get(move |s, c, Path((v, n))| list_typed_secret_versions(s, c, v, kind, n)),
            )
            .route(
                &format!("/vaults/{{vault_id}}/{prefix}/{{name_or_id}}/restore"),
                post(move |s, c, Path((v, n)), b| restore_typed_secret(s, c, v, kind, n, b)),
            )
            .route(
                &format!("/vaults/{{vault_id}}/{prefix}/{{name_or_id}}/{{version}}"),
                get(move |s, c, Path((v, n, ver))| get_typed_secret_version(s, c, v, kind, n, ver)),
            )
            .route(
                &format!("/vaults/{{vault_id}}/{prefix}/{{name_or_id}}/{{version}}/reveal"),
                post(move |s, c, Path((v, n, ver))| {
                    reveal_typed_secret_version(s, c, v, kind, n, ver)
                }),
            )
            .route(
                &format!("/vaults/{{vault_id}}/{prefix}/{{name_or_id}}/{{version}}/restore"),
                post(move |s, c, Path((v, n, ver)), b| {
                    restore_typed_secret_version(s, c, v, kind, n, ver, b)
                }),
            );
        if kind == VaultSecretKind::Key {
            router = router.route(
                &format!("/vaults/{{vault_id}}/{prefix}/{{name_or_id}}/revoke"),
                post(move |s, c, Path((v, n)), b| revoke_typed_key_secret(s, c, v, n, b)),
            );
        }
    }
    router
}

/// Build the `/api/v1` router protected by dual-channel auth, body limit, and `no-store`.
pub fn vault_api_router(state: VaultServerState) -> Router {
    let vaults_router = Router::new()
        .route("/vaults", get(list_vaults).post(create_vault))
        .route("/vaults/{vault_id}", delete(delete_vault))
        .route(
            "/vaults/{vault_id}/folders",
            get(list_folders).post(create_folder),
        )
        .route(
            "/vaults/{vault_id}/folders/{folder_id}",
            put(update_folder).delete(delete_folder),
        )
        .route("/vaults/{vault_id}/items", get(list_items))
        .route(
            "/vaults/{vault_id}/links",
            get(list_links).post(create_link),
        )
        .route("/vaults/{vault_id}/links/{link_id}", delete(delete_link))
        .route(
            "/vaults/{vault_id}/grants",
            get(list_grants).post(create_grant),
        )
        .route("/vaults/{vault_id}/grants/{grant_id}", delete(delete_grant))
        .route(
            "/vaults/{vault_id}/agent-policies",
            get(list_agent_policies).post(upsert_agent_policy),
        )
        .route(
            "/vaults/{vault_id}/agent-policies/{policy_id}",
            delete(delete_agent_policy),
        )
        .route(
            "/vaults/{vault_id}/agent-tokens",
            get(list_agent_tokens).post(create_agent_token),
        )
        .route(
            "/vaults/{vault_id}/agent-tokens/{token_id}",
            delete(delete_agent_token),
        )
        .route("/vaults/{vault_id}/changes", get(list_changes));

    let vaults_router = mount_typed_routes(vaults_router)
        .merge(policies::router())
        .merge(pki::router())
        .merge(jit::router())
        .merge(remote_items::search_router())
        .merge(wrap::router())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_unlocked_middleware,
        ));

    let system_admin_router = Router::new()
        .route("/system/unlock", post(post_system_unlock))
        .route("/system/lock", post(post_system_lock))
        .route("/system/rotate-kek", post(post_system_rotate_kek))
        .route("/system/quorum/init", post(post_system_quorum_init))
        .route("/system/quorum/share", post(post_system_quorum_share))
        .route("/system/quorum/reset", post(post_system_quorum_reset))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_system_admin_middleware,
        ));

    let identity = Router::new()
        // Identity, API keys, roles, members
        .route("/api-keys", get(list_api_keys).post(create_api_key))
        .route("/api-keys/{id}", delete(delete_api_key))
        .route("/roles", get(list_roles))
        .route("/members", get(list_members))
        .route("/members/{user_id}/roles", post(assign_member_role))
        .route("/members/{user_id}/roles/{role}", delete(remove_member_role))
        // TOTP MFA and Pure-Rust Passkeys
        .route("/mfa/enroll", post(crate::mfa_passkey::post_mfa_enroll))
        .route("/mfa/confirm", post(crate::mfa_passkey::post_mfa_confirm))
        .route("/mfa/recovery", post(crate::mfa_passkey::post_mfa_recovery))
        .route("/passkeys", get(crate::mfa_passkey::get_list_passkeys))
        .route("/passkeys/{credential_id}", delete(crate::mfa_passkey::delete_passkey))
        .route(
            "/passkeys/register/begin",
            post(crate::mfa_passkey::post_passkey_register_begin),
        )
        .route(
            "/passkeys/register/finish",
            post(crate::mfa_passkey::post_passkey_register_finish),
        )
        .route_layer(middleware::from_fn(require_standalone_identity));
    let authed = Router::new()
        .route("/me", get(get_me))
        .merge(identity)
        .merge(remote_items::router())
        .merge(kdbx_transfer::router())
        // External vg:// backends and canonical resolver
        .route("/backends", get(list_backends))
        .route("/vg/resolve", post(post_vg_resolve))
        // System status (accessible to authenticated vault:read users) and admin lock/unlock
        .route("/system/status", get(get_system_status))
        .route("/audit", get(list_audit))
        .route("/audit/verify", get(verify_audit_chain))
        .merge(system_admin_router)
        .merge(vaults_router)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            vault_auth_middleware,
        ))
        .layer(DefaultBodyLimit::max(MAX_API_BODY_BYTES))
        .with_state(state);

    Router::new().nest("/api/v1", authed)
}

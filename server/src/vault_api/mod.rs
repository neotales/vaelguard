//! `/api/v1/**` Vault, Identity, API Key, Role, System Lock/Unlock, Sync, and Audit HTTP handlers.
//!
//! Phase 3A mounts the Wave-1 modules; Phase 3B-1 adds the Mark 2 secret,
//! field/attachment/version, cert/key, and template modules; Phase 3B-2 adds
//! member shares/grants, `vg://` resolve/search/agent/backend routes, and the
//! Mark 2 KDBX transfer endpoints.

#![allow(unused_imports, clippy::result_large_err)]

use axum::Json;
use axum::Router;
use axum::extract::{DefaultBodyLimit, Extension, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use serde_json::json;

use crate::vault_auth::{CallerContext, vault_auth_middleware};
use crate::vault_state::VaultServerState;
#[allow(unused_imports)]
use common::{
    authorize_vault, check_if_match, eval_grant_request, fail, fmt_ts, get_cached_key,
    has_effective_capability, id_param, is_role_owner, is_vault_owner, make_audit_input,
    map_auth_error, map_store_error, not_found, now_micros, parse_json_bytes,
    parse_optional_row_version, precondition_failed, read_id_col, read_opt_id_col,
    record_denied_audit, require_scope, resolve_expected_row_version, resolve_if_match_row_version,
    secret_reply, text_param,
};

mod audit_sync;
pub mod authz;
mod certs_keys;
mod common;
mod fields_attachments;
mod groups;
mod identity;
mod jit;
mod kdbx_transfer;
mod member_shares;
mod personal;
mod pki;
mod policies;
mod remote_items;
mod resolve_search;
mod secrets;
mod system;
mod templates;
mod vaults;
mod wrap;

pub use crate::vault_query::parse_composite_link_id;
pub use jit::validate_jit_http_json;
pub(crate) use personal::ensure_default_personal_vault;
pub use pki::validate_pki_http_json;
pub use remote_items::validate_upload_json;

use audit_sync::{list_audit, list_changes, verify_audit_chain};
use identity::{
    add_vault_member_group_member, assign_member_role, create_api_key, create_vault_member,
    create_vault_member_group, delete_api_key, delete_vault_member, delete_vault_member_group,
    get_capabilities, get_me, list_api_keys, list_members, list_roles, list_vault_member_groups,
    list_vault_members, remove_member_role, remove_vault_member_group_member, update_vault_member,
    update_vault_member_group,
};
use system::{
    get_system_status, post_system_lock, post_system_quorum_init, post_system_quorum_reset,
    post_system_quorum_share, post_system_rotate_kek, post_system_unlock,
};
use vaults::{create_vault, delete_vault, get_vault, list_vaults, update_vault};

/// Maximum JSON request body size across `/api/v1/**` (`256 KiB`).
pub(super) const MAX_API_BODY_BYTES: usize = 256 * 1024;

/// Allowed API key scopes accepted by `POST /api/v1/api-keys`.
pub(super) const ALLOWED_API_KEY_SCOPES: [&str; 9] = [
    "vault:read",
    "vault:reveal",
    "vault:write",
    "vault:delete",
    "vault:admin",
    "vault:ssh-sign",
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
    let is_admin = caller.is_admin
        || matches!(
            caller.member_role,
            Some(vaelguard_core::MemberRole::Owner | vaelguard_core::MemberRole::Admin)
        );
    if !is_admin {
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

/// Build the `/api/v1` router protected by dual-channel auth, body limit, and `no-store`.
pub fn vault_api_router(state: VaultServerState) -> Router {
    let vaults_router = Router::new()
        .route("/vaults", get(list_vaults).post(create_vault))
        .route(
            "/vaults/{vault_id}",
            get(get_vault).patch(update_vault).delete(delete_vault),
        )
        .route("/vaults/{vault_id}/changes", get(list_changes))
        .merge(groups::router())
        .merge(secrets::router())
        .merge(fields_attachments::router())
        .merge(certs_keys::router())
        .merge(templates::router())
        .merge(policies::router())
        .merge(pki::router())
        .merge(jit::router())
        .merge(wrap::router())
        .merge(remote_items::router())
        .merge(member_shares::router())
        .merge(resolve_search::router())
        .merge(kdbx_transfer::router())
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
        .route("/api-keys", get(list_api_keys).post(create_api_key))
        .route("/api-keys/{id}", delete(delete_api_key))
        .route("/roles", get(list_roles))
        .route("/members", get(list_members))
        .route("/members/{user_id}/roles", post(assign_member_role))
        .route(
            "/members/{user_id}/roles/{role}",
            delete(remove_member_role),
        )
        .route(
            "/vault-members",
            get(list_vault_members).post(create_vault_member),
        )
        .route(
            "/vault-members/{principal_id}",
            patch(update_vault_member).delete(delete_vault_member),
        )
        .route(
            "/vault-member-groups",
            get(list_vault_member_groups).post(create_vault_member_group),
        )
        .route(
            "/vault-member-groups/{group_id}",
            patch(update_vault_member_group).delete(delete_vault_member_group),
        )
        .route(
            "/vault-member-groups/{group_id}/members/{principal_id}",
            post(add_vault_member_group_member).delete(remove_vault_member_group_member),
        )
        .route("/mfa/enroll", post(crate::mfa_passkey::post_mfa_enroll))
        .route("/mfa/confirm", post(crate::mfa_passkey::post_mfa_confirm))
        .route("/mfa/recovery", post(crate::mfa_passkey::post_mfa_recovery))
        .route("/passkeys", get(crate::mfa_passkey::get_list_passkeys))
        .route(
            "/passkeys/{credential_id}",
            delete(crate::mfa_passkey::delete_passkey),
        )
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
        // Capabilities must work even when the vault KEK is locked: mounted on
        // `authed`, outside `require_unlocked_middleware`.
        .route("/capabilities", get(get_capabilities))
        .merge(identity)
        .route("/system/status", get(get_system_status))
        .route("/audit", get(list_audit))
        .route("/audit/verify", get(verify_audit_chain))
        .merge(system_admin_router)
        .merge(vaults_router)
        // `POST /vg/resolve` sits outside `require_unlocked_middleware` so
        // non-KDBX remote mounts resolve while locked; native/DB-KDBX paths
        // check `require_unlocked_kek` in-handler.
        .merge(resolve_search::resolve_router())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            vault_auth_middleware,
        ))
        .layer(DefaultBodyLimit::max(MAX_API_BODY_BYTES))
        .with_state(state);

    Router::new().nest("/api/v1", authed)
}

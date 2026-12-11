//! Pure-Rust TOTP MFA (`vaelx-auth` `mfa`), Ed25519 passkey challenge-response authentication
//! (zero OpenSSL, backed by `AuthStore` passkey ceremonies), and pluggable proof/email delivery.

#![allow(clippy::result_large_err)]

use std::fmt::Write as _;
use std::sync::Arc;

use async_trait::async_trait;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, Path, Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use laravel::container::Inject;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use time::Duration;
use vaelguard_core::api::WireSecretText;
use vaelguard_core::{AuditOutcome, Id, VaultAuditInput, floor_micros};
use vaelx_auth::Policy;
use vaelx_auth_core::{
    AuditEvent, AuthError, AuthStore as _, MembershipStatus, PasskeyRecord, Session, Timestamp,
};
use vaelx_laravel_auth::VaelAuth;
use zeroize::Zeroizing;

use crate::auth::{DigestKey, normalized_email};
use crate::vault_auth::CallerContext;
use crate::vault_state::VaultServerState;

/// Key identifier stored alongside AES-256-GCM encrypted TOTP secrets in `auth_mfa`.
pub const MFA_KEY_ID: &str = "auth-mfa-v1";

/// Maximum age of an uncommitted passkey registration or login challenge (`5 minutes`).
const PASSKEY_CHALLENGE_TTL: Duration = Duration::minutes(5);

/// Maximum body size for MFA / passkey endpoints (`64 KiB`).
const MAX_MFA_BODY_BYTES: usize = 64 * 1024;

/// Purpose of an outbound account-lifecycle proof delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofPurpose {
    /// Tenant invitation acceptance link/token.
    Invitation,
    /// Email verification link/token.
    EmailVerify,
    /// Password reset link/token.
    PasswordReset,
}

/// Non-loggable proof delivery payload handed to a configured [`ProofDelivery`] callback.
pub struct ProofDeliveryEvent {
    /// Purpose of the issued proof.
    pub purpose: ProofPurpose,
    /// Recipient normalized email address.
    pub recipient_email: String,
    /// Single-use proof token (redacted in `Debug`, wiped on drop).
    pub proof_token: Zeroizing<String>,
    /// Expiry timestamp of the proof token.
    pub expires_at: Timestamp,
}

impl std::fmt::Debug for ProofDeliveryEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProofDeliveryEvent")
            .field("purpose", &self.purpose)
            .field("recipient_email", &self.recipient_email)
            .field("proof_token", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Pluggable delivery sink for email verification, invitations, and password resets.
///
/// Proof tokens are NEVER returned in HTTP responses and NEVER logged.
#[async_trait]
pub trait ProofDelivery: Send + Sync {
    /// Deliver `event` to its recipient (e.g. via SMTP or an outbound mail provider).
    async fn deliver(&self, event: ProofDeliveryEvent) -> Result<(), String>;
}

/// Derive a domain-separated 32-byte key for encrypting TOTP secrets at rest in `auth_mfa`.
#[must_use]
pub fn derive_mfa_key(digest_key: &DigestKey) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(b"vaelguard-mfa-kek-v1\0");
    hasher.update(digest_key.as_bytes());
    Zeroizing::new(hasher.finalize().into())
}

/// Compute the canonical signing payload for pure-Rust Ed25519 passkey ceremonies:
/// `SHA-256("vaelguard-passkey-v1\0" || rp_id || "\0" || kind || "\0" || sign_count_be || challenge_bytes)`.
#[must_use]
pub fn passkey_signing_digest(
    rp_id: &str,
    kind: &str,
    challenge: &[u8],
    sign_count: i64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"vaelguard-passkey-v1\0");
    hasher.update(rp_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(kind.as_bytes());
    hasher.update([0u8]);
    hasher.update(sign_count.to_be_bytes());
    hasher.update(challenge);
    hasher.finalize().into()
}

/// Encode raw bytes into unpadded RFC 4648 base32 (for standard `otpauth://totp/...` URIs).
fn base32_encode(bytes: &[u8]) -> Zeroizing<String> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = Zeroizing::new(String::with_capacity((bytes.len() * 8).div_ceil(5)));
    let mut buffer = 0u32;
    let mut bits = 0u8;
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1F) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1F) as usize;
        out.push(ALPHABET[idx] as char);
    }
    out
}

fn fail_json(status: StatusCode, code: &'static str) -> Response {
    (status, Json(json!({ "error": code }))).into_response()
}

fn random_32_bytes() -> Result<[u8; 32], Response> {
    let mut out = [0u8; 32];
    getrandom::fill(&mut out)
        .map_err(|_| fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    Ok(out)
}

fn format_session_cookie(state: &VaultServerState, token: &str) -> String {
    let secure = if state.cookie_secure { "; Secure" } else { "" };
    format!(
        "{}={token}; Path=/; HttpOnly; SameSite=Lax{secure}",
        state.session_cookie_name()
    )
}

fn format_rotated_csrf_cookie(state: &VaultServerState) -> Result<String, Response> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw)
        .map_err(|_| fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let mut hex = String::with_capacity(32);
    for b in raw {
        let _ = write!(hex, "{b:02x}");
    }
    let secure = if state.cookie_secure { "; Secure" } else { "" };
    Ok(format!(
        "{}={hex}; Path=/; SameSite=Lax{secure}",
        state.csrf_cookie_name()
    ))
}

fn verify_origin_and_csrf_headers(
    state: &VaultServerState,
    request: &Request,
) -> Result<(), Response> {
    let mut origin_headers = request.headers().get_all(header::ORIGIN).iter();
    let origin = match (origin_headers.next(), origin_headers.next()) {
        (Some(v), None) => v
            .to_str()
            .map_err(|_| fail_json(StatusCode::FORBIDDEN, "origin"))?,
        _ => return Err(fail_json(StatusCode::FORBIDDEN, "origin")),
    };
    if !state
        .allowed_origins
        .iter()
        .any(|allowed| crate::auth::origin_matches(allowed, origin) && allowed == origin)
    {
        return Err(fail_json(StatusCode::FORBIDDEN, "origin"));
    }
    let cookie_csrf = crate::auth::cookie(request, state.csrf_cookie_name())
        .ok_or_else(|| fail_json(StatusCode::FORBIDDEN, "csrf"))?;
    let mut csrf_headers = request.headers().get_all("x-csrf-token").iter();
    let header_csrf = match (csrf_headers.next(), csrf_headers.next()) {
        (Some(v), None) => v
            .to_str()
            .map_err(|_| fail_json(StatusCode::FORBIDDEN, "csrf"))?,
        _ => return Err(fail_json(StatusCode::FORBIDDEN, "csrf")),
    };
    if cookie_csrf.is_empty()
        || !crate::auth::constant_time_eq(cookie_csrf.as_bytes(), header_csrf.as_bytes())
    {
        return Err(fail_json(StatusCode::FORBIDDEN, "csrf"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Authenticated `/api/v1/mfa/**` endpoints
// ---------------------------------------------------------------------------

/// `POST /api/v1/mfa/enroll` — enroll a new TOTP factor for the authenticated caller.
pub(crate) async fn post_mfa_enroll(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
) -> Response {
    let mfa_key = derive_mfa_key(&state.digest_key);
    let engine = vaelx_auth::Auth::new(
        &state.auth_store,
        *state.digest_key.as_bytes(),
        Policy::default(),
    );
    let secret = match engine
        .enroll_totp(caller.user_id, MFA_KEY_ID, &mfa_key)
        .await
    {
        Ok(s) => s,
        Err(AuthError::Conflict) => return fail_json(StatusCode::CONFLICT, "mfa_already_enrolled"),
        Err(_) => return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    };
    let raw = match URL_SAFE_NO_PAD.decode(secret.expose().as_bytes()) {
        Ok(b) => Zeroizing::new(b),
        Err(_) => return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    };
    let secret_b32 = base32_encode(&raw);
    let otpauth_uri = Zeroizing::new(format!(
        "otpauth://totp/Vaelguard:{}?secret={}&issuer=Vaelguard&algorithm=SHA1&digits=6&period=30",
        caller.user_id,
        secret_b32.as_str()
    ));

    if let Ok(now) = floor_micros(Timestamp::now_utc()) {
        let _ = state
            .vault_store
            .append_audit(VaultAuditInput {
                id: Id::now_v7(),
                tenant_id: Some(caller.tenant_id),
                vault_id: None,
                actor_kind: caller.principal_kind,
                actor_id: Some(caller.user_id),
                token_id: caller.token_id,
                action: "auth.mfa.enroll".to_owned(),
                subject_kind: Some("user".to_owned()),
                subject_id: Some(caller.user_id),
                outcome: AuditOutcome::Ok,
                ip: caller.ip.clone(),
                user_agent: caller.user_agent.clone(),
                detail_code: None,
                created_at: now,
            })
            .await;
    }

    Json(json!({
        "key_id": MFA_KEY_ID,
        "secret_base64url": secret.expose(),
        "secret_base32": secret_b32.as_str(),
        "otpauth_uri": otpauth_uri.as_str(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct MfaConfirmRequest {
    code: WireSecretText,
}

/// `POST /api/v1/mfa/confirm` — confirm TOTP enrollment with a valid 6-digit code.
pub(crate) async fn post_mfa_confirm(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    body: Bytes,
) -> Response {
    let Ok(req) = serde_json::from_slice::<MfaConfirmRequest>(&body) else {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_json");
    };
    let mfa_key = derive_mfa_key(&state.digest_key);
    let engine = vaelx_auth::Auth::new(
        &state.auth_store,
        *state.digest_key.as_bytes(),
        Policy::default(),
    );
    let now = Timestamp::now_utc();
    match engine
        .confirm_totp(
            caller.user_id,
            MFA_KEY_ID,
            &mfa_key,
            req.code.as_secret().as_str().trim(),
            now,
        )
        .await
    {
        Ok(()) => {
            if let Ok(ts) = floor_micros(now) {
                let _ = state
                    .vault_store
                    .append_audit(VaultAuditInput {
                        id: Id::now_v7(),
                        tenant_id: Some(caller.tenant_id),
                        vault_id: None,
                        actor_kind: caller.principal_kind,
                        actor_id: Some(caller.user_id),
                        token_id: caller.token_id,
                        action: "auth.mfa.confirm".to_owned(),
                        subject_kind: Some("user".to_owned()),
                        subject_id: Some(caller.user_id),
                        outcome: AuditOutcome::Ok,
                        ip: caller.ip.clone(),
                        user_agent: caller.user_agent.clone(),
                        detail_code: None,
                        created_at: ts,
                    })
                    .await;
            }
            Json(json!({ "mfa_enabled": true })).into_response()
        }
        Err(AuthError::Unauthorized | AuthError::NotFound) => {
            fail_json(StatusCode::UNAUTHORIZED, "invalid_mfa_code")
        }
        Err(_) => fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    }
}

/// `POST /api/v1/mfa/recovery` — issue a single-use MFA recovery code for an enabled factor.
pub(crate) async fn post_mfa_recovery(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
) -> Response {
    let engine = vaelx_auth::Auth::new(
        &state.auth_store,
        *state.digest_key.as_bytes(),
        Policy::default(),
    );
    match engine.issue_recovery_code(caller.user_id).await {
        Ok(code) => Json(json!({ "recovery_code": code.expose() })).into_response(),
        Err(AuthError::Unauthorized | AuthError::NotFound) => {
            fail_json(StatusCode::FORBIDDEN, "mfa_not_enabled")
        }
        Err(_) => fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    }
}

// ---------------------------------------------------------------------------
// Root `POST /mfa/verify` (completes `202 Accepted` pending MFA sign-in)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct MfaVerifyRequest {
    token: WireSecretText,
    code: WireSecretText,
}

/// `POST /mfa/verify` — complete a pending MFA login with a 6-digit TOTP or recovery code.
pub(crate) async fn post_root_mfa_verify(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    request: Request,
) -> Response {
    if let Err(resp) = verify_origin_and_csrf_headers(&state, &request) {
        return resp;
    }
    let Ok(bytes) = axum::body::to_bytes(request.into_body(), MAX_MFA_BODY_BYTES).await else {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Ok(req) = serde_json::from_slice::<MfaVerifyRequest>(&bytes) else {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_json");
    };

    let mfa_key = derive_mfa_key(&state.digest_key);
    let engine = vael_auth.engine();
    let now = Timestamp::now_utc();
    let issued = match engine
        .finish_mfa(
            req.token.as_secret().as_str().trim(),
            req.code.as_secret().as_str().trim(),
            MFA_KEY_ID,
            &mfa_key,
            now,
        )
        .await
    {
        Ok(i) => i,
        Err(AuthError::Unauthorized | AuthError::NotFound) => {
            return fail_json(StatusCode::UNAUTHORIZED, "invalid_mfa_code");
        }
        Err(_) => return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    };

    let token = issued.token().expose();
    let Ok(session) = engine.resolve_session(token, now).await else {
        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };
    // Enforce configured tenant and active membership before returning a session cookie;
    // immediately revoke the session if the account is suspended, revoked, or wrong tenant.
    let active_member = session.tenant_id == state.tenant_id
        && matches!(
            engine.membership(state.tenant_id, session.user_id).await,
            Ok(m) if m.status == MembershipStatus::Active
        );
    if !active_member {
        let _ = engine.sign_out(token, now).await;
        return fail_json(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "user_id": session.user_id.to_string(),
            "tenant_id": session.tenant_id.to_string(),
            "expires_at": session.expires_at.unix_timestamp(),
        })),
    )
        .into_response();
    if let Ok(hdr) = format_session_cookie(&state, token).parse() {
        resp.headers_mut().append(header::SET_COOKIE, hdr);
    }
    if state.auth_settings.mode.vaelspire_enabled() {
        let stale_cookie = format!(
            "{}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{}",
            state.vaelspire_session_cookie_name(),
            if state.cookie_secure { "; Secure" } else { "" }
        );
        if let Ok(hdr) = stale_cookie.parse() {
            resp.headers_mut().append(header::SET_COOKIE, hdr);
        }
    }
    if let Ok(csrf) = format_rotated_csrf_cookie(&state)
        && let Ok(hdr) = csrf.parse()
    {
        resp.headers_mut().append(header::SET_COOKIE, hdr);
    }
    resp
}

// ---------------------------------------------------------------------------
// Pure-Rust Ed25519 Passkey Registration & Login (zero OpenSSL)
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct PasskeyCeremonyState {
    rp_id: String,
    user_id: Id,
}

#[derive(Serialize, Deserialize)]
struct StoredEd25519Passkey {
    alg: String,
    label: String,
    public_key_b64: String,
}

#[derive(Deserialize)]
struct PasskeyRegisterBeginRequest {
    rp_id: Option<String>,
}

/// `POST /api/v1/passkeys/register/begin` — start a single-use Ed25519 passkey registration.
pub(crate) async fn post_passkey_register_begin(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    body: Bytes,
) -> Response {
    let rp_id = if body.is_empty() {
        "localhost".to_owned()
    } else {
        match serde_json::from_slice::<PasskeyRegisterBeginRequest>(&body) {
            Ok(req) => req.rp_id.unwrap_or_else(|| "localhost".to_owned()),
            Err(_) => return fail_json(StatusCode::BAD_REQUEST, "invalid_json"),
        }
    };
    if rp_id.is_empty() || rp_id.len() > 255 || rp_id.chars().any(char::is_control) {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_rp_id");
    }

    let challenge = match random_32_bytes() {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Ok(ceremony) = serde_json::to_string(&PasskeyCeremonyState {
        rp_id: rp_id.clone(),
        user_id: caller.user_id,
    }) else {
        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };
    let expires = Timestamp::now_utc() + PASSKEY_CHALLENGE_TTL;
    if state
        .auth_store
        .save_passkey_ceremony(caller.user_id, "register", &challenge, &ceremony, expires)
        .await
        .is_err()
    {
        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    }

    Json(json!({
        "rp_id": rp_id,
        "challenge": URL_SAFE_NO_PAD.encode(challenge),
        "expires_at": expires.unix_timestamp(),
        "alg": "Ed25519",
    }))
    .into_response()
}

#[derive(Deserialize)]
struct PasskeyRegisterFinishRequest {
    challenge: String,
    credential_id: String,
    public_key_b64: String,
    signature_b64: String,
    label: Option<String>,
}

/// `POST /api/v1/passkeys/register/finish` — verify Ed25519 challenge signature and store passkey.
#[allow(clippy::too_many_lines)]
pub(crate) async fn post_passkey_register_finish(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    body: Bytes,
) -> Response {
    let Ok(req) = serde_json::from_slice::<PasskeyRegisterFinishRequest>(&body) else {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_json");
    };
    let Ok(challenge) = URL_SAFE_NO_PAD.decode(req.challenge.as_bytes()) else {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_challenge");
    };
    let Ok(cred_id) = URL_SAFE_NO_PAD.decode(req.credential_id.as_bytes()) else {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_credential_id");
    };
    if cred_id.is_empty() || cred_id.len() > 256 {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_credential_id");
    }
    let Ok(pk_bytes) = URL_SAFE_NO_PAD.decode(req.public_key_b64.as_bytes()) else {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_public_key");
    };
    let Ok(pk_arr): Result<[u8; 32], _> = pk_bytes.try_into() else {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_public_key");
    };
    let Ok(verifying_key) = VerifyingKey::from_bytes(&pk_arr) else {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_public_key");
    };
    let Ok(sig_bytes) = URL_SAFE_NO_PAD.decode(req.signature_b64.as_bytes()) else {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_signature");
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_signature");
    };
    let signature = Signature::from_bytes(&sig_arr);

    let now = Timestamp::now_utc();
    let (ceremony_user, ceremony_json) = match state
        .auth_store
        .load_passkey_ceremony("register", &challenge, now)
        .await
    {
        Ok(pair) => pair,
        Err(AuthError::Unauthorized | AuthError::NotFound) => {
            return fail_json(StatusCode::UNAUTHORIZED, "invalid_or_expired_ceremony");
        }
        Err(_) => return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    };
    if ceremony_user != caller.user_id {
        return fail_json(StatusCode::FORBIDDEN, "forbidden");
    }
    let Ok(ceremony) = serde_json::from_str::<PasskeyCeremonyState>(&ceremony_json) else {
        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };

    let digest = passkey_signing_digest(&ceremony.rp_id, "register", &challenge, 0);
    if verifying_key.verify(&digest, &signature).is_err() {
        return fail_json(StatusCode::UNAUTHORIZED, "invalid_passkey_signature");
    }

    let label = req
        .label
        .unwrap_or_else(|| "Security Key".to_owned())
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect::<String>();
    let stored = StoredEd25519Passkey {
        alg: "Ed25519".to_owned(),
        label: label.clone(),
        public_key_b64: req.public_key_b64,
    };
    let Ok(public_key) = serde_json::to_vec(&stored) else {
        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };
    let record = PasskeyRecord {
        credential_id: cred_id,
        public_key,
        sign_count: 0,
    };
    let audit = AuditEvent {
        id: Id::now_v7(),
        tenant_id: Some(caller.tenant_id),
        actor_id: Some(caller.user_id),
        action: "auth.passkey.registered".to_owned(),
        outcome: "ok".to_owned(),
        fields: Vec::new(),
    };
    match state
        .auth_store
        .complete_passkey_registration(
            caller.user_id,
            "register",
            &challenge,
            &record,
            Some(audit),
            now,
        )
        .await
    {
        Ok(()) => (
            StatusCode::CREATED,
            Json(json!({
                "credential_id": req.credential_id,
                "label": label,
                "alg": "Ed25519",
            })),
        )
            .into_response(),
        Err(AuthError::Conflict) => fail_json(StatusCode::CONFLICT, "credential_exists"),
        Err(AuthError::Unauthorized) => {
            fail_json(StatusCode::UNAUTHORIZED, "invalid_or_expired_ceremony")
        }
        Err(_) => fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    }
}

/// `GET /api/v1/passkeys` — list registered passkey metadata for the authenticated caller.
pub(crate) async fn get_list_passkeys(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
) -> Response {
    let Ok(rows) = state.auth_store.list_passkeys(caller.user_id).await else {
        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };
    let items: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|p| {
            let meta = serde_json::from_slice::<StoredEd25519Passkey>(&p.public_key).ok();
            json!({
                "credential_id": URL_SAFE_NO_PAD.encode(&p.credential_id),
                "label": meta.as_ref().map_or("Passkey", |m| m.label.as_str()),
                "alg": meta.as_ref().map_or("unknown", |m| m.alg.as_str()),
                "sign_count": p.sign_count,
            })
        })
        .collect();
    Json(json!({ "passkeys": items })).into_response()
}

/// Delete a passkey belonging to the authenticated standalone user.
pub(crate) async fn delete_passkey(
    State(state): State<VaultServerState>,
    Extension(caller): Extension<CallerContext>,
    Path(encoded): Path<String>,
) -> Response {
    if caller.auth_source != crate::vault_auth::AuthSource::Standalone
        || caller.channel != vaelguard_core::api::AuthChannelKind::Session
        || caller.principal_kind != vaelguard_core::ActorKind::User
    {
        return fail_json(StatusCode::FORBIDDEN, "forbidden");
    }
    if encoded.is_empty() || encoded.len() > 342 {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_credential_id");
    }
    let Ok(credential_id) = URL_SAFE_NO_PAD.decode(encoded.as_bytes()) else {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_credential_id");
    };
    if credential_id.is_empty() || credential_id.len() > 256 {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_credential_id");
    }
    let _guard = state.passkey_lock.lock().await;
    let Ok(mut conn) = state.auth_pool.acquire_async().await else {
        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };
    let Ok(mut tx) = conn.begin_async(neotales_dbapi::TxOptions::default()).await else {
        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };
    let result = tx
        .execute_async(
            "DELETE FROM auth_passkey WHERE user_id = ?1 AND credential_id = ?2",
            neotales_dbapi::QueryOptions::new()
                .indexed([])
                .bind(vaelguard_store::params::id(caller.user_id))
                .bind(vaelguard_store::params::bytes(&credential_id)),
        )
        .await;
    match result {
        Ok(0) => {
            let _ = tx.rollback_async().await;
            fail_json(StatusCode::NOT_FOUND, "not_found")
        }
        Ok(1) => {
            let now = Timestamp::now_utc();
            let created = match state.auth_dialect {
                vaelguard_store::SqlDialect::Sqlite
                | vaelguard_store::SqlDialect::LibSql
                | vaelguard_store::SqlDialect::D1 => {
                    let format = time::macros::format_description!(
                        "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:9]Z"
                    );
                    let Ok(value) = now.format(format) else {
                        let _ = tx.rollback_async().await;
                        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                    };
                    vaelguard_store::params::text(&value)
                }
                _ => {
                    let Ok(value) = i64::try_from(now.unix_timestamp_nanos() / 1_000) else {
                        let _ = tx.rollback_async().await;
                        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                    };
                    vaelguard_store::params::i64_p(value)
                }
            };
            let audit = tx.execute_async(
                "INSERT INTO auth_audit(id,tenant_id,actor_id,action,outcome,ip,user_agent,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                neotales_dbapi::QueryOptions::new().indexed([])
                    .bind(vaelguard_store::params::id(Id::now_v7()))
                    .bind(vaelguard_store::params::id(caller.tenant_id))
                    .bind(vaelguard_store::params::id(caller.user_id))
                    .bind(vaelguard_store::params::text("auth.passkey.deleted"))
                    .bind(vaelguard_store::params::text("ok"))
                    .bind(vaelguard_store::params::opt_text(caller.ip.as_deref()))
                    .bind(vaelguard_store::params::opt_text(caller.user_agent.as_deref()))
                    .bind(created),
            ).await;
            if !matches!(audit, Ok(1)) {
                let _ = tx.rollback_async().await;
                return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
            }
            if tx.commit_async().await.is_err() {
                return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
            }
            StatusCode::NO_CONTENT.into_response()
        }
        _ => {
            let _ = tx.rollback_async().await;
            fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        }
    }
}

#[derive(Deserialize)]
struct PasskeyLoginBeginRequest {
    email: String,
    rp_id: Option<String>,
}

/// `POST /passkeys/login/begin` — start an Ed25519 passkey login ceremony for `email`.
pub(crate) async fn post_root_passkey_login_begin(
    state: Inject<VaultServerState>,
    request: Request,
) -> Response {
    if let Err(resp) = verify_origin_and_csrf_headers(&state, &request) {
        return resp;
    }
    let Ok(bytes) = axum::body::to_bytes(request.into_body(), MAX_MFA_BODY_BYTES).await else {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Ok(req) = serde_json::from_slice::<PasskeyLoginBeginRequest>(&bytes) else {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_json");
    };
    let Ok(email) = normalized_email(&req.email) else {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_email");
    };
    let rp_id = req.rp_id.unwrap_or_else(|| "localhost".to_owned());
    let Ok(user) = state.auth_store.find_user(state.tenant_id, &email).await else {
        return fail_json(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    // Require active tenant membership BEFORE revealing registered credential IDs or saving a challenge.
    let engine = vaelx_auth::Auth::new(
        &state.auth_store,
        *state.digest_key.as_bytes(),
        Policy::default(),
    );
    match engine.membership(state.tenant_id, user.id).await {
        Ok(m) if m.status == MembershipStatus::Active => {}
        _ => return fail_json(StatusCode::UNAUTHORIZED, "unauthorized"),
    }
    let Ok(passkeys) = state.auth_store.list_passkeys(user.id).await else {
        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };
    if passkeys.is_empty() {
        return fail_json(StatusCode::UNAUTHORIZED, "unauthorized");
    }

    let challenge = match random_32_bytes() {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Ok(ceremony) = serde_json::to_string(&PasskeyCeremonyState {
        rp_id: rp_id.clone(),
        user_id: user.id,
    }) else {
        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };
    let expires = Timestamp::now_utc() + PASSKEY_CHALLENGE_TTL;
    if state
        .auth_store
        .save_passkey_ceremony(user.id, "login", &challenge, &ceremony, expires)
        .await
        .is_err()
    {
        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    }

    let allow_credentials: Vec<String> = passkeys
        .iter()
        .map(|p| URL_SAFE_NO_PAD.encode(&p.credential_id))
        .collect();
    Json(json!({
        "rp_id": rp_id,
        "challenge": URL_SAFE_NO_PAD.encode(challenge),
        "allow_credentials": allow_credentials,
        "expires_at": expires.unix_timestamp(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct PasskeyLoginFinishRequest {
    challenge: String,
    credential_id: String,
    signature_b64: String,
    sign_count: i64,
}

/// `POST /passkeys/login/finish` — verify passkey assertion & monotonic sign counter and issue session.
#[allow(clippy::too_many_lines)]
pub(crate) async fn post_root_passkey_login_finish(
    state: Inject<VaultServerState>,
    vael_auth: Inject<VaelAuth>,
    request: Request,
) -> Response {
    if let Err(resp) = verify_origin_and_csrf_headers(&state, &request) {
        return resp;
    }
    let Ok(bytes) = axum::body::to_bytes(request.into_body(), MAX_MFA_BODY_BYTES).await else {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Ok(req) = serde_json::from_slice::<PasskeyLoginFinishRequest>(&bytes) else {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_json");
    };
    let Ok(challenge) = URL_SAFE_NO_PAD.decode(req.challenge.as_bytes()) else {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_challenge");
    };
    let Ok(cred_id) = URL_SAFE_NO_PAD.decode(req.credential_id.as_bytes()) else {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_credential_id");
    };
    let Ok(sig_bytes) = URL_SAFE_NO_PAD.decode(req.signature_b64.as_bytes()) else {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_signature");
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_signature");
    };
    let signature = Signature::from_bytes(&sig_arr);

    // Serialize passkey counter verification & completion to prevent concurrent ceremony races.
    let _passkey_guard = state.passkey_lock.lock().await;

    let now = Timestamp::now_utc();
    let (user_id, ceremony_json) = match state
        .auth_store
        .load_passkey_ceremony("login", &challenge, now)
        .await
    {
        Ok(pair) => pair,
        Err(AuthError::Unauthorized | AuthError::NotFound) => {
            return fail_json(StatusCode::UNAUTHORIZED, "invalid_or_expired_ceremony");
        }
        Err(_) => return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    };
    let Ok(ceremony) = serde_json::from_str::<PasskeyCeremonyState>(&ceremony_json) else {
        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };
    if ceremony.user_id != user_id {
        return fail_json(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let engine = vael_auth.engine();
    match engine.membership(state.tenant_id, user_id).await {
        Ok(m) if m.status == MembershipStatus::Active => {}
        _ => return fail_json(StatusCode::UNAUTHORIZED, "unauthorized"),
    }

    let Ok(passkeys) = state.auth_store.list_passkeys(user_id).await else {
        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };
    let Some(mut matched) = passkeys.into_iter().find(|p| p.credential_id == cred_id) else {
        return fail_json(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    // Enforce strictly monotonic sign_count (replay protection) covered by the Ed25519 signature.
    if req.sign_count <= matched.sign_count {
        return fail_json(StatusCode::UNAUTHORIZED, "passkey_replay_detected");
    }
    let Ok(stored) = serde_json::from_slice::<StoredEd25519Passkey>(&matched.public_key) else {
        return fail_json(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let Ok(pk_bytes) = URL_SAFE_NO_PAD.decode(stored.public_key_b64.as_bytes()) else {
        return fail_json(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let Ok(pk_arr): Result<[u8; 32], _> = pk_bytes.try_into() else {
        return fail_json(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let Ok(verifying_key) = VerifyingKey::from_bytes(&pk_arr) else {
        return fail_json(StatusCode::UNAUTHORIZED, "unauthorized");
    };

    let digest = passkey_signing_digest(&ceremony.rp_id, "login", &challenge, req.sign_count);
    if verifying_key.verify(&digest, &signature).is_err() {
        return fail_json(StatusCode::UNAUTHORIZED, "invalid_passkey_signature");
    }

    // Generate a fresh random session token and bind it transactionally to ceremony completion.
    let raw_tok = match random_32_bytes() {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let session_token = Zeroizing::new(URL_SAFE_NO_PAD.encode(raw_tok));
    let (digest_bytes, _) = engine.session_digest(session_token.as_str());
    let mut versioned_digest = Vec::with_capacity(33);
    versioned_digest.push(1u8);
    versioned_digest.extend_from_slice(&digest_bytes);

    let policy = Policy::default();
    let session = Session {
        id: Id::now_v7(),
        user_id,
        tenant_id: state.tenant_id,
        token_digest: versioned_digest,
        expires_at: now + policy.session_ttl,
    };
    matched.sign_count = req.sign_count;
    let audit = AuditEvent {
        id: Id::now_v7(),
        tenant_id: Some(state.tenant_id),
        actor_id: Some(user_id),
        action: "auth.passkey.login".to_owned(),
        outcome: "ok".to_owned(),
        fields: Vec::new(),
    };
    match state
        .auth_store
        .complete_passkey_login("login", &challenge, &session, &matched, Some(audit), now)
        .await
    {
        Ok(()) => {}
        Err(AuthError::Unauthorized) => {
            return fail_json(StatusCode::UNAUTHORIZED, "invalid_or_expired_ceremony");
        }
        Err(_) => return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    }

    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "user_id": session.user_id.to_string(),
            "tenant_id": session.tenant_id.to_string(),
            "expires_at": session.expires_at.unix_timestamp(),
        })),
    )
        .into_response();
    if let Ok(hdr) = format_session_cookie(&state, session_token.as_str()).parse() {
        resp.headers_mut().append(header::SET_COOKIE, hdr);
    }
    if state.auth_settings.mode.vaelspire_enabled() {
        let stale_cookie = format!(
            "{}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{}",
            state.vaelspire_session_cookie_name(),
            if state.cookie_secure { "; Secure" } else { "" }
        );
        if let Ok(hdr) = stale_cookie.parse() {
            resp.headers_mut().append(header::SET_COOKIE, hdr);
        }
    }
    if let Ok(csrf) = format_rotated_csrf_cookie(&state)
        && let Ok(hdr) = csrf.parse()
    {
        resp.headers_mut().append(header::SET_COOKIE, hdr);
    }
    resp
}

/// Optional proof-delivery hook container for [`crate::Settings`].
#[derive(Clone)]
pub struct SharedProofDelivery(pub Arc<dyn ProofDelivery>);

impl std::fmt::Debug for SharedProofDelivery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedProofDelivery([configured])")
    }
}

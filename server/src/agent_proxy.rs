//! SSRF-hardened, anti-exfiltration Agent Credential-Injection HTTP Proxy
//! (`POST /api/v1/agent/proxy`).
//!
//! Security invariants:
//! - Authenticates using a scoped `vgc_*` agent token (NOT a human session or admin API key).
//! - Atomically verifies & consumes the `vgc_*` token via
//!   [`vaelguard_core::VaultStore::verify_and_consume_agent_token_batch`] under
//!   [`vaelguard_core::AgentCapability::UseSecret`] (which NEVER implies `ReadSecret`!).
//! - Fails closed when `agent_proxy.enabled == false` or `agent_proxy.allowed_hosts` is empty.
//! - Rejects non-HTTPS targets (outside test-only loopback opt-in), embedded userinfo,
//!   hop-by-hop / CRLF-injected headers, and DNS resolutions to private, loopback, link-local,
//!   cloud-metadata (`169.254.169.254`), multicast, unspecified, or IPv4-mapped private IPs.
//! - Pins the validated resolved [`SocketAddr`] directly into `reqwest::ClientBuilder::resolve`
//!   with `redirect::Policy::none()` to prevent DNS-rebinding TOCTOU and 302 credential leaks.
//! - Scrubs any exact occurrence of injected secrets (`len >= 6`) from upstream response bodies
//!   and headers before returning to the agent.

#![allow(clippy::result_large_err)]

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use axum::Json;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use url::Url;
use vaelguard_core::{
    ActorKind, AgentCapability, AgentTokenConsumeRequest, AuditOutcome, CanonicalSelector,
    EncryptionMode, FieldKey, FieldStorage, Id, KeyBytes, PrincipalKind, SecretTemplateManifest,
    SlotLayer, StoreError, Timestamp, Vault, VaultAuditInput, VaultSecret, VgSelector, Vgpm2Codec,
    Vgpm2Payload, WrappedDekBody, builtin_templates, floor_micros, resolve_selector, vgpm2_tag,
};
use vaelguard_seal::{ContextAad, KeyKind, KeyMaterial, OpenLimits, VgEnvelope};
use zeroize::Zeroizing;

use crate::vault_state::VaultServerState;

/// Maximum JSON request body accepted by `POST /api/v1/agent/proxy` (`256 KiB`).
pub const MAX_AGENT_PROXY_BODY_BYTES: usize = 256 * 1024;

/// Maximum number of credential header injections per single proxy call.
pub const MAX_PROXY_INJECTIONS: usize = 8;

/// Replacement marker substituted whenever an upstream echoes back an injected secret value.
pub const REDACTED_MARKER: &str = "[REDACTED_BY_VAELGUARD_PROXY]";

/// One secret-to-header injection directive inside [`AgentProxyRequest`].
#[derive(Debug, Clone, Deserialize)]
pub struct ProxyHeaderInjection {
    /// Outbound HTTP header name (e.g. `"authorization"`, `"x-api-key"`).
    pub header_name: String,
    /// Optional literal prefix prepended to the secret value (e.g. `"Bearer "`).
    #[serde(default)]
    pub prefix: Option<String>,
    /// Target secret UUID inside `vault_id`.
    pub secret_id: Id,
    /// Optional field name within the secret payload (e.g. `"password"`, `"token"`).
    #[serde(default)]
    pub field: Option<String>,
}

/// Wire payload accepted by `POST /api/v1/agent/proxy`.
#[derive(Debug, Clone, Deserialize)]
pub struct AgentProxyRequest {
    /// Target vault UUID holding the secrets to inject.
    pub vault_id: Id,
    /// Outbound HTTP method (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`).
    pub method: String,
    /// Target upstream URL (must match server `agent_proxy.allowed_hosts` and HTTPS policy).
    pub url: String,
    /// Non-secret outbound HTTP headers supplied by the agent.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Optional UTF-8 request body.
    #[serde(default)]
    pub body: Option<String>,
    /// One or more secret-to-header injections resolved server-side.
    pub injections: Vec<ProxyHeaderInjection>,
}

/// Validated, parsed proxy target ready for DNS check and upstream dispatch.
#[derive(Debug, Clone)]
pub struct ValidatedProxyTarget {
    /// Parsed canonical URL.
    pub url: Url,
    /// Lowercase hostname.
    pub host: String,
    /// Explicit or scheme-default port.
    pub port: u16,
    /// Validated HTTP method.
    pub method: Method,
}

fn fail_json(status: StatusCode, code: &'static str) -> Response {
    let mut response = (status, Json(json!({ "error": code }))).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Returns `true` if `ip` is loopback, private, link-local, metadata, unspecified, or multicast.
#[must_use]
pub fn is_forbidden_upstream_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_documentation()
                // Shared CGNAT 100.64.0.0/10 (RFC 6598)
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64)
        }
        IpAddr::V6(v6) => {
            // Reject ALL IPv4-mapped IPv6 addresses unconditionally to prevent IPv4/IPv6 filter confusion.
            if v6.to_ipv4_mapped().is_some() {
                return true;
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Unique local fc00::/7
                || (seg0 & 0xFE00) == 0xFC00
                // Link-local fe80::/10
                || (seg0 & 0xFFC0) == 0xFE80
        }
    }
}

fn is_forbidden_header_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.is_empty()
        || lower.len() > 128
        || matches!(
            lower.as_str(),
            "host"
                | "connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
                | "content-length"
                | "x-forwarded-for"
                | "x-forwarded-host"
                | "x-forwarded-proto"
                | "forwarded"
        )
}

fn has_header_ctl(value: &str) -> bool {
    value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7F)
}

/// Pure, fuzzable parser and structural validator for [`AgentProxyRequest`].
///
/// # Errors
/// Returns a static error code if the JSON is invalid, exceeds injection limits, or carries
/// forbidden/malformed headers.
pub fn parse_agent_proxy_request(bytes: &[u8]) -> Result<AgentProxyRequest, &'static str> {
    if bytes.is_empty() || bytes.len() > MAX_AGENT_PROXY_BODY_BYTES {
        return Err("invalid_request_size");
    }
    let req: AgentProxyRequest = serde_json::from_slice(bytes).map_err(|_| "invalid_json")?;
    if req.injections.is_empty() || req.injections.len() > MAX_PROXY_INJECTIONS {
        return Err("invalid_injections");
    }
    if req.headers.len() > 32 {
        return Err("too_many_headers");
    }
    for (k, v) in &req.headers {
        if is_forbidden_header_name(k)
            || HeaderName::from_bytes(k.as_bytes()).is_err()
            || has_header_ctl(v)
            || v.len() > 8192
        {
            return Err("invalid_header");
        }
    }
    for inj in &req.injections {
        if is_forbidden_header_name(&inj.header_name)
            || HeaderName::from_bytes(inj.header_name.as_bytes()).is_err()
        {
            return Err("invalid_injection_header");
        }
        if let Some(prefix) = &inj.prefix
            && (has_header_ctl(prefix) || prefix.len() > 64)
        {
            return Err("invalid_injection_prefix");
        }
        if let Some(field) = &inj.field
            && (field.is_empty() || field.len() > 128 || has_header_ctl(field))
        {
            return Err("invalid_injection_field");
        }
    }
    Ok(req)
}

/// Pure, fuzzable validator for upstream proxy target URL, HTTP method, and host allowlist.
///
/// # Errors
/// Returns a static error code when scheme, host, method, or allowlist checks fail.
pub fn validate_proxy_target_url(
    method_raw: &str,
    url_raw: &str,
    allowed_hosts: &[String],
    allow_loopback_http_for_test: bool,
) -> Result<ValidatedProxyTarget, &'static str> {
    let method = match method_raw.trim().to_ascii_uppercase().as_str() {
        "GET" => Method::GET,
        "POST" => Method::POST,
        "PUT" => Method::PUT,
        "PATCH" => Method::PATCH,
        "DELETE" => Method::DELETE,
        "HEAD" => Method::HEAD,
        _ => return Err("unsupported_method"),
    };
    if url_raw.len() > 4096 || has_header_ctl(url_raw) {
        return Err("invalid_url");
    }
    let parsed = Url::parse(url_raw).map_err(|_| "invalid_url")?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("url_userinfo_forbidden");
    }
    let host = parsed
        .host_str()
        .ok_or("missing_host")?
        .trim()
        .to_ascii_lowercase();
    if host.is_empty() {
        return Err("missing_host");
    }
    let is_loopback_host = matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]" | "::1");
    match parsed.scheme() {
        "https" => {}
        "http" if allow_loopback_http_for_test && is_loopback_host => {}
        _ => return Err("https_required"),
    }
    if allowed_hosts.is_empty()
        || !allowed_hosts
            .iter()
            .any(|h| h.trim().eq_ignore_ascii_case(&host))
    {
        return Err("host_not_allowed");
    }
    let port = parsed.port_or_known_default().ok_or("invalid_port")?;
    Ok(ValidatedProxyTarget {
        url: parsed,
        host,
        port,
        method,
    })
}

/// Scrub any exact occurrences of non-empty injected secrets from UTF-8 text.
#[must_use]
pub fn scrub_secrets_from_text(input: &str, secrets: &[Zeroizing<String>]) -> String {
    let mut out = input.to_owned();
    for secret in secrets {
        let needle = secret.as_str();
        if !needle.is_empty() && out.contains(needle) {
            out = out.replace(needle, REDACTED_MARKER);
        }
    }
    out
}

fn is_allowed_response_header(name: &str) -> bool {
    matches!(
        name,
        "content-type"
            | "content-length"
            | "date"
            | "etag"
            | "cache-control"
            | "x-request-id"
            | "x-ratelimit-limit"
            | "x-ratelimit-remaining"
            | "retry-after"
    )
}

fn extract_agent_token(headers: &HeaderMap) -> Option<Zeroizing<String>> {
    let from_auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        });
    let from_hdr = headers.get("x-agent-token").and_then(|v| v.to_str().ok());
    let raw = match (from_auth, from_hdr) {
        (Some(a), None) => a.trim(),
        (None, Some(b)) => b.trim(),
        _ => return None,
    };
    if !raw.starts_with("vgc_")
        || raw.len() < 24
        || raw.len() > 256
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    Some(Zeroizing::new(raw.to_owned()))
}

pub(crate) fn extract_secret_field_value(
    payload: &Vgpm2Payload,
    field: Option<&str>,
) -> Result<Zeroizing<String>, &'static str> {
    let bytes_to_str = |b: &[u8]| -> Result<Zeroizing<String>, &'static str> {
        let s = std::str::from_utf8(b).map_err(|_| "non_utf8_secret")?;
        Ok(Zeroizing::new(s.to_owned()))
    };
    match payload {
        Vgpm2Payload::Value(bytes) => match field {
            None | Some("value") => bytes_to_str(bytes.expose()),
            Some(_) => Err("field_not_found"),
        },
        Vgpm2Payload::Notes(text) => match field {
            None | Some("notes" | "body") => bytes_to_str(text.as_bytes()),
            Some(_) => Err("field_not_found"),
        },
        Vgpm2Payload::Field(text) => bytes_to_str(text.as_bytes()),
        Vgpm2Payload::Certificate(_) | Vgpm2Payload::Key(_) => Err("unsupported_secret_payload"),
    }
}

/// One pre-resolved injection plan (selector resolved against the pinned template
/// BEFORE the agent token is consumed).
struct InjectionPlan {
    secret: VaultSecret,
    canonical: CanonicalSelector,
}

async fn epoch_for(state: &VaultServerState, vault_id: Id, key_id: Id) -> Result<u32, Response> {
    let epoch = state
        .vault_store
        .get_key_epoch(state.scope_id, vault_id, key_id)
        .await
        .map_err(|_| fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?
        .epoch;
    u32::try_from(epoch).map_err(|_| fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))
}

async fn dek_for(
    state: &VaultServerState,
    vault: &Vault,
    server_kek: &KeyBytes,
    cache: &mut HashMap<Id, KeyBytes>,
    key_id: Id,
) -> Result<KeyBytes, Response> {
    if let Some(cached) = cache.get(&key_id) {
        return Ok(KeyBytes::new(*cached.expose()));
    }
    let slots = state
        .vault_store
        .list_key_slots(state.scope_id, vault.id)
        .await
        .map_err(|_| fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let slot = slots
        .into_iter()
        .find(|s| {
            s.layer == vaelguard_core::KeyEpochLayer::Inner
                && s.key_id == key_id
                && s.principal_kind == PrincipalKind::ServerKek
                && s.revoked_at.is_none()
        })
        .ok_or_else(|| fail_json(StatusCode::UNPROCESSABLE_ENTITY, "secret_not_server_sealed"))?;
    let epoch = epoch_for(state, vault.id, key_id).await?;
    let aad = ContextAad::key_slot(
        state.scope_id,
        vault.id,
        SlotLayer::VaultDek,
        slot.id,
        slot.key_id,
        epoch,
        slot.principal_kind,
        slot.principal_id,
        slot.recipient_key_id,
    )
    .map_err(|_| fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let (_, pt) = VgEnvelope::open(
        KeyMaterial::Symmetric(server_kek),
        KeyKind::SymmetricKey,
        &OpenLimits::standard(),
        &aad,
        &slot.wrapped_key,
    )
    .map_err(|_| fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let dek = WrappedDekBody::decode(pt.expose())
        .map_err(|_| fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?
        .dek;
    cache.insert(key_id, KeyBytes::new(*dek.expose()));
    Ok(dek)
}

fn open_text(
    dek: &KeyBytes,
    aad: &ContextAad,
    cipher: &[u8],
    expected_tag: u8,
) -> Result<Zeroizing<String>, Response> {
    let (_, pt) = VgEnvelope::open(
        KeyMaterial::Symmetric(dek),
        KeyKind::SymmetricKey,
        &OpenLimits::standard(),
        aad,
        cipher,
    )
    .map_err(|_| fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    let payload = Vgpm2Codec::decode_expected(pt.expose(), expected_tag)
        .map_err(|_| fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    extract_secret_field_value(&payload, None)
        .map_err(|_| fail_json(StatusCode::BAD_REQUEST, "field_not_found"))
}

/// `POST /api/v1/agent/proxy` — agent credential-injection outbound HTTP proxy.
#[allow(clippy::too_many_lines)]
#[allow(clippy::manual_let_else)]
pub async fn post_agent_http_proxy(
    State(state): State<VaultServerState>,
    request: Request,
) -> Response {
    if !state.agent_proxy.enabled {
        return fail_json(StatusCode::FORBIDDEN, "agent_proxy_disabled");
    }

    let headers = request.headers().clone();
    let connect_info = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .copied();
    let Ok(body) = axum::body::to_bytes(request.into_body(), MAX_AGENT_PROXY_BODY_BYTES).await
    else {
        return fail_json(StatusCode::BAD_REQUEST, "invalid_request_size");
    };

    let Some(raw_token) = extract_agent_token(&headers) else {
        return fail_json(StatusCode::UNAUTHORIZED, "missing_or_invalid_agent_token");
    };
    let token_prefix = raw_token.as_str()[..16].to_owned();
    let token_digest: [u8; 32] = Sha256::digest(raw_token.as_bytes()).into();
    let token_hash = KeyBytes::new(token_digest);

    let req = match parse_agent_proxy_request(&body) {
        Ok(r) => r,
        Err(code) => return fail_json(StatusCode::BAD_REQUEST, code),
    };
    let target = match validate_proxy_target_url(
        &req.method,
        &req.url,
        &state.agent_proxy.allowed_hosts,
        state.agent_proxy.allow_loopback_http_for_test,
    ) {
        Ok(t) => t,
        Err(code) => {
            let status = if code == "host_not_allowed" || code == "https_required" {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::BAD_REQUEST
            };
            return fail_json(status, code);
        }
    };

    // 1. Resolve DNS once and reject any private/loopback/link-local/metadata IP BEFORE connect.
    let resolved_addrs: Vec<SocketAddr> =
        match tokio::net::lookup_host((target.host.as_str(), target.port)).await {
            Ok(iter) => iter.collect(),
            Err(_) => return fail_json(StatusCode::BAD_GATEWAY, "dns_resolution_failed"),
        };
    if resolved_addrs.is_empty() {
        return fail_json(StatusCode::BAD_GATEWAY, "dns_resolution_failed");
    }
    let mut pinned_addr = None;
    for addr in resolved_addrs {
        let is_test_loopback =
            state.agent_proxy.allow_loopback_http_for_test && addr.ip().is_loopback();
        if is_forbidden_upstream_ip(addr.ip()) && !is_test_loopback {
            return fail_json(StatusCode::FORBIDDEN, "upstream_ip_forbidden");
        }
        if pinned_addr.is_none() {
            pinned_addr = Some(addr);
        }
    }
    let Some(validated_addr) = pinned_addr else {
        return fail_json(StatusCode::FORBIDDEN, "upstream_ip_forbidden");
    };

    // 2. Require unlocked server KEK.
    let (_, server_kek) = match state.require_unlocked_kek().await {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    state.touch_activity();

    let Ok(now) = floor_micros(Timestamp::now_utc()) else {
        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };
    let peer_ip = connect_info.map(|ConnectInfo(addr)| {
        state
            .trusted_proxies
            .resolve_client_ip(addr.ip(), &headers)
            .to_string()
    });
    let canonical_cmd = format!(
        "/vaelguard/http-proxy/{}/{}",
        target.method.as_str().to_ascii_lowercase(),
        target.host
    );

    // 2b. Resolve every injection's selector against the secret's pinned template
    // BEFORE consuming the agent token (aliases canonicalize first).
    // 3. Atomically verify and consume the vgc_* token for EVERY injected secret (`UseSecret`).
    let vault = match state
        .vault_store
        .get_vault(state.scope_id, req.vault_id)
        .await
    {
        Ok(v) if v.deleted_at.is_none() => v,
        Ok(_) | Err(StoreError::NotFound) => return fail_json(StatusCode::NOT_FOUND, "not_found"),
        Err(_) => return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    };
    if vault.encryption_mode != EncryptionMode::ServerSealed {
        return fail_json(StatusCode::UNPROCESSABLE_ENTITY, "secret_not_server_sealed");
    }

    let mut plans: Vec<InjectionPlan> = Vec::with_capacity(req.injections.len());
    for inj in &req.injections {
        let secret = match state
            .vault_store
            .get_secret(state.scope_id, req.vault_id, inj.secret_id)
            .await
        {
            Ok(s) if s.deleted_at.is_none() => s,
            Ok(_) | Err(StoreError::NotFound) => {
                return fail_json(StatusCode::NOT_FOUND, "secret_not_found");
            }
            Err(_) => return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        };
        if secret.value_outer_key_id.is_some() {
            return fail_json(StatusCode::UNPROCESSABLE_ENTITY, "secret_not_server_sealed");
        }
        let template: SecretTemplateManifest = match state
            .vault_store
            .get_template(&secret.secret_type, secret.template_revision)
            .await
        {
            Ok(t) => t,
            Err(StoreError::NotFound) => match builtin_templates().into_iter().find(|t| {
                t.secret_type == secret.secret_type && t.revision == secret.template_revision
            }) {
                Some(t) => t,
                None => return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
            },
            Err(_) => return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        };
        let fields = state
            .vault_store
            .list_secret_fields(state.scope_id, req.vault_id, secret.id)
            .await
            .map_err(|_| fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"));
        let fields = match fields {
            Ok(f) => f,
            Err(resp) => return resp,
        };
        let custom_keys: Vec<FieldKey> = fields.iter().map(|f| f.field_key.clone()).collect();
        let selector = match inj.field.as_deref() {
            None => None,
            Some(raw) => match VgSelector::parse(raw) {
                Ok(s) => Some(s),
                Err(_) => return fail_json(StatusCode::BAD_REQUEST, "field_not_found"),
            },
        };
        let Ok(canonical) = resolve_selector(&template, selector.as_ref(), &custom_keys) else {
            return fail_json(StatusCode::BAD_REQUEST, "field_not_found");
        };
        if matches!(canonical, CanonicalSelector::Attachment(_)) {
            return fail_json(StatusCode::BAD_REQUEST, "unsupported_selector");
        }
        plans.push(InjectionPlan { secret, canonical });
    }

    let consume_reqs: Vec<AgentTokenConsumeRequest> = req
        .injections
        .iter()
        .zip(&plans)
        .map(|(inj, plan)| AgentTokenConsumeRequest {
            scope_id: state.scope_id,
            vault_id: req.vault_id,
            secret_id: inj.secret_id,
            token_prefix: token_prefix.clone(),
            presented_token_hash: KeyBytes::new(*token_hash.expose()),
            capability: AgentCapability::UseSecret,
            field_name: Some(plan.canonical.to_string()),
            command: Some(canonical_cmd.clone()),
            now,
        })
        .collect();

    let consumed = match state
        .vault_store
        .verify_and_consume_agent_token_batch(&consume_reqs)
        .await
    {
        Ok(res) => res,
        Err(StoreError::Denied | StoreError::NotFound | StoreError::Revoked) => {
            let _ = state
                .vault_store
                .append_audit(VaultAuditInput {
                    id: Id::now_v7(),
                    scope_id: Some(state.scope_id),
                    vault_id: Some(req.vault_id),
                    actor_kind: ActorKind::ServiceAccount,
                    actor_id: None,
                    token_id: None,
                    action: "agent.proxy.http".to_owned(),
                    subject_kind: Some("http_proxy".to_owned()),
                    subject_id: None,
                    outcome: AuditOutcome::Denied,
                    ip: peer_ip.clone(),
                    user_agent: None,
                    detail_code: Some(format!("host={}", target.host)),
                    created_at: now,
                })
                .await;
            return fail_json(StatusCode::FORBIDDEN, "agent_policy_denied");
        }
        Err(_) => return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    };

    // 4. Decrypt each authorized secret server-side in `Zeroizing` buffers.
    let mut dek_cache: HashMap<Id, KeyBytes> = HashMap::new();
    let mut injected_headers: Vec<(HeaderName, Zeroizing<String>)> =
        Vec::with_capacity(req.injections.len());
    let mut secret_values: Vec<Zeroizing<String>> = Vec::with_capacity(req.injections.len());

    for (inj, plan) in req.injections.iter().zip(&plans) {
        let secret = &plan.secret;
        let secret_val: Zeroizing<String> = match &plan.canonical {
            CanonicalSelector::Value => {
                let dek = match dek_for(
                    &state,
                    &vault,
                    &server_kek,
                    &mut dek_cache,
                    secret.value_key_id,
                )
                .await
                {
                    Ok(d) => d,
                    Err(resp) => return resp,
                };
                let epoch = match epoch_for(&state, vault.id, secret.value_key_id).await {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
                let Ok(aad) = ContextAad::secret_value(
                    state.scope_id,
                    vault.id,
                    secret.id,
                    secret.value_seal_id,
                    secret.value_key_id,
                    epoch,
                ) else {
                    return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                };
                match open_text(&dek, &aad, &secret.value_cipher, vgpm2_tag::VALUE) {
                    Ok(v) => v,
                    Err(resp) => return resp,
                }
            }
            CanonicalSelector::Notes => {
                let (Some(cipher), Some(seal_id), Some(key_id)) = (
                    &secret.notes_cipher,
                    secret.notes_seal_id,
                    secret.notes_key_id,
                ) else {
                    return fail_json(StatusCode::BAD_REQUEST, "field_not_found");
                };
                let dek = match dek_for(&state, &vault, &server_kek, &mut dek_cache, key_id).await {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
                let epoch = match epoch_for(&state, vault.id, key_id).await {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
                let Ok(aad) = ContextAad::secret_notes(
                    state.scope_id,
                    vault.id,
                    secret.id,
                    seal_id,
                    key_id,
                    epoch,
                ) else {
                    return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                };
                match open_text(&dek, &aad, cipher, vgpm2_tag::NOTES) {
                    Ok(v) => v,
                    Err(resp) => return resp,
                }
            }
            CanonicalSelector::Username => match &secret.username {
                Some(u) => Zeroizing::new(u.clone()),
                None => return fail_json(StatusCode::BAD_REQUEST, "field_not_found"),
            },
            CanonicalSelector::Url => match &secret.url {
                Some(u) => Zeroizing::new(u.clone()),
                None => return fail_json(StatusCode::BAD_REQUEST, "field_not_found"),
            },
            CanonicalSelector::CustomField(field_key) => {
                let Ok(fields) = state
                    .vault_store
                    .list_secret_fields(state.scope_id, req.vault_id, secret.id)
                    .await
                else {
                    return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                };
                let Some(field) = fields.iter().find(|f| &f.field_key == field_key) else {
                    return fail_json(StatusCode::BAD_REQUEST, "field_not_found");
                };
                if field.storage == FieldStorage::Plain {
                    match &field.plain_value {
                        Some(v) => Zeroizing::new(v.clone()),
                        None => return fail_json(StatusCode::BAD_REQUEST, "field_not_found"),
                    }
                } else {
                    let (Some(cipher), Some(seal_id), Some(key_id)) =
                        (&field.sealed_value, field.seal_id, field.key_id)
                    else {
                        return fail_json(StatusCode::BAD_REQUEST, "field_not_found");
                    };
                    if field.outer_key_id.is_some() {
                        return fail_json(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "secret_not_server_sealed",
                        );
                    }
                    let dek =
                        match dek_for(&state, &vault, &server_kek, &mut dek_cache, key_id).await {
                            Ok(v) => v,
                            Err(resp) => return resp,
                        };
                    let epoch = match epoch_for(&state, vault.id, key_id).await {
                        Ok(v) => v,
                        Err(resp) => return resp,
                    };
                    let Ok(aad) = ContextAad::secret_field(
                        state.scope_id,
                        vault.id,
                        secret.id,
                        field.field_id,
                        seal_id,
                        key_id,
                        epoch,
                    ) else {
                        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
                    };
                    match open_text(&dek, &aad, cipher, vgpm2_tag::FIELD) {
                        Ok(v) => v,
                        Err(resp) => return resp,
                    }
                }
            }
            CanonicalSelector::Attachment(_) => {
                return fail_json(StatusCode::BAD_REQUEST, "unsupported_selector");
            }
        };
        if has_header_ctl(secret_val.as_str()) {
            return fail_json(StatusCode::BAD_REQUEST, "secret_not_header_safe");
        }
        let mut combined = Zeroizing::new(String::new());
        if let Some(prefix) = &inj.prefix {
            combined.push_str(prefix);
        }
        combined.push_str(secret_val.as_str());
        let Ok(hdr_name) = HeaderName::from_bytes(inj.header_name.as_bytes()) else {
            return fail_json(StatusCode::BAD_REQUEST, "invalid_injection_header");
        };
        injected_headers.push((hdr_name, combined));
        secret_values.push(secret_val);
    }

    // 5. Build pinned, zero-redirect, no-proxy `reqwest` client and execute upstream call.
    // Workspace intentionally standardizes on the `ring` rustls provider (no OpenSSL / aws-lc-rs).
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let timeout = Duration::from_secs(state.agent_proxy.timeout_secs.clamp(1, 60));
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .resolve(&target.host, validated_addr)
        .build()
    else {
        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
    };

    let mut req_builder = client.request(target.method.clone(), target.url.clone());
    for (k, v) in &req.headers {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            req_builder = req_builder.header(hn, hv);
        }
    }
    for (hn, hv_secret) in &injected_headers {
        if let Ok(hv) = HeaderValue::from_str(hv_secret.as_str()) {
            req_builder = req_builder.header(hn.clone(), hv);
        } else {
            return fail_json(StatusCode::BAD_REQUEST, "secret_not_header_safe");
        }
    }
    if let Some(body_str) = req.body {
        req_builder = req_builder.body(body_str);
    }

    let Ok(upstream_resp) = req_builder.send().await else {
        return fail_json(StatusCode::BAD_GATEWAY, "upstream_request_failed");
    };

    let upstream_status = upstream_resp.status().as_u16();
    let mut scrubbed_headers = BTreeMap::new();
    for (k, v) in upstream_resp.headers() {
        let name = k.as_str().to_ascii_lowercase();
        if !is_allowed_response_header(&name) {
            continue;
        }
        if let Ok(val_str) = v.to_str() {
            scrubbed_headers.insert(name, scrub_secrets_from_text(val_str, &secret_values));
        }
    }

    let max_bytes = state
        .agent_proxy
        .max_response_bytes
        .clamp(1024, 4 * 1024 * 1024);
    let raw_bytes = match upstream_resp.bytes().await {
        Ok(b) if b.len() <= max_bytes => b,
        Ok(_) => return fail_json(StatusCode::BAD_GATEWAY, "upstream_response_too_large"),
        Err(_) => return fail_json(StatusCode::BAD_GATEWAY, "upstream_read_failed"),
    };
    let raw_text = String::from_utf8_lossy(&raw_bytes);
    let scrubbed_body = scrub_secrets_from_text(&raw_text, &secret_values);

    let _ = state
        .vault_store
        .append_audit(VaultAuditInput {
            id: Id::now_v7(),
            scope_id: Some(state.scope_id),
            vault_id: Some(req.vault_id),
            actor_kind: ActorKind::ServiceAccount,
            actor_id: None,
            token_id: Some(consumed.token.id),
            action: "agent.proxy.http".to_owned(),
            subject_kind: Some("http_proxy".to_owned()),
            subject_id: Some(consumed.token.id),
            outcome: AuditOutcome::Ok,
            ip: peer_ip,
            user_agent: None,
            detail_code: Some(format!("host={} status={upstream_status}", target.host)),
            created_at: now,
        })
        .await;

    let mut response = Json(json!({
        "status": upstream_status,
        "headers": scrubbed_headers,
        "body": scrubbed_body,
        "token_uses_remaining": consumed.token.max_uses.map(|m| m.saturating_sub(consumed.token.used_count)),
    }))
    .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn forbidden_upstream_ips_cover_loopback_private_metadata_and_mapped() {
        assert!(is_forbidden_upstream_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(is_forbidden_upstream_ip(IpAddr::V4(Ipv4Addr::new(
            169, 254, 169, 254
        ))));
        assert!(is_forbidden_upstream_ip(IpAddr::V4(Ipv4Addr::new(
            10, 0, 0, 1
        ))));
        assert!(is_forbidden_upstream_ip(IpAddr::V4(Ipv4Addr::new(
            172, 16, 0, 1
        ))));
        assert!(is_forbidden_upstream_ip(IpAddr::V4(Ipv4Addr::new(
            192, 168, 1, 1
        ))));
        assert!(is_forbidden_upstream_ip(IpAddr::V4(Ipv4Addr::new(
            100, 64, 0, 1
        ))));
        assert!(is_forbidden_upstream_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(is_forbidden_upstream_ip(IpAddr::V6(
            Ipv4Addr::new(169, 254, 169, 254).to_ipv6_mapped()
        )));
        assert!(!is_forbidden_upstream_ip(IpAddr::V4(Ipv4Addr::new(
            93, 184, 216, 34
        ))));
    }

    #[test]
    fn scrub_redacts_echoed_secrets() {
        let secrets = vec![Zeroizing::new("super-secret-api-token".to_owned())];
        let scrubbed = scrub_secrets_from_text("echo: super-secret-api-token ok", &secrets);
        assert_eq!(scrubbed, format!("echo: {REDACTED_MARKER} ok"));
    }

    #[test]
    fn proxy_url_validation_fails_closed() {
        let allowed = vec!["api.example.com".to_owned()];
        assert!(
            validate_proxy_target_url("GET", "https://api.example.com/v1", &allowed, false).is_ok()
        );
        assert_eq!(
            validate_proxy_target_url("GET", "http://api.example.com/v1", &allowed, false)
                .unwrap_err(),
            "https_required"
        );
        assert_eq!(
            validate_proxy_target_url("GET", "https://evil.example.com/v1", &allowed, false)
                .unwrap_err(),
            "host_not_allowed"
        );
        assert_eq!(
            validate_proxy_target_url(
                "GET",
                "https://user:pass@api.example.com/v1",
                &allowed,
                false
            )
            .unwrap_err(),
            "url_userinfo_forbidden"
        );
        assert_eq!(
            validate_proxy_target_url("CONNECT", "https://api.example.com/v1", &allowed, false)
                .unwrap_err(),
            "unsupported_method"
        );
    }
}

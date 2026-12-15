//! Vaelspire resource-server authentication. No inbound identity headers are trusted.
//!
//! JWT verification is local, but authorization claims and revocation are checked live
//! on every request. Network failure never falls back to cached authorization or builtin auth.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ring::signature;
use serde::{
    Deserialize, Serialize,
    de::{MapAccess, Visitor},
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::sync::Mutex;
use url::Url;
use vaelguard_core::{ActorKind, Id};
use zeroize::Zeroizing;

use crate::config::AuthSettings;
use crate::vault_auth::{AuthSource, CallerContext};

/// Maximum accepted token, JSON document, or identity-header size.
pub const MAX_DOCUMENT_BYTES: usize = 256 * 1024;
/// Maximum credential token size accepted by OAuth parsers.
pub const MAX_TOKEN_BYTES: usize = 16 * 1024;
const NETWORK_TIMEOUT: Duration = Duration::from_secs(5);
const REFRESH_INTERVAL: Duration = Duration::from_secs(5);

/// OAuth token response with bearer material zeroized on drop.
pub struct OidcTokenResponse {
    /// Zeroizing provider access credential.
    pub access_token: Zeroizing<String>,
    /// Optional signed `OpenID` identity token.
    pub id_token: Option<Zeroizing<String>>,
    /// Provider-reported access-token lifetime.
    pub expires_in: Option<u64>,
}

impl fmt::Debug for OidcTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcTokenResponse")
            .field("access_token", &"[redacted]")
            .field("id_token", &self.id_token.as_ref().map(|_| "[redacted]"))
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

/// Strictly parsed OAuth callback parameters.
#[derive(Default, PartialEq, Eq)]
pub struct OidcCallbackQuery {
    /// Authorization code.
    pub code: Option<Zeroizing<String>>,
    /// CSRF state.
    pub state: Option<Zeroizing<String>>,
    /// Provider error code.
    pub error: Option<String>,
}

impl fmt::Debug for OidcCallbackQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcCallbackQuery")
            .field("code", &self.code.as_ref().map(|_| "[redacted]"))
            .field("state", &self.state.as_ref().map(|_| "[redacted]"))
            .field("error", &self.error.as_ref().map(|_| "[redacted]"))
            .finish()
    }
}

/// Server-side one-use authorization transaction; all verifier material is zeroized on drop.
pub struct OidcTransaction {
    /// Expected callback state.
    pub state: Zeroizing<String>,
    /// Expected ID-token nonce.
    pub nonce: Zeroizing<String>,
    /// PKCE verifier.
    pub code_verifier: Zeroizing<String>,
    /// Exact callback URI used in exchange.
    pub redirect_uri: String,
    /// Expiry as Unix seconds.
    pub expires_at: i64,
}

impl fmt::Debug for OidcTransaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcTransaction")
            .field("state", &"[redacted]")
            .field("nonce", &"[redacted]")
            .field("code_verifier", &"[redacted]")
            .field("redirect_uri", &self.redirect_uri)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Server-side browser session; the provider credential never reaches the browser.
pub struct VaelspireSession {
    /// Zeroizing provider access credential.
    pub access_token: Zeroizing<String>,
    /// Expiry as Unix seconds.
    pub expires_at: i64,
}

impl fmt::Debug for VaelspireSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaelspireSession")
            .field("access_token", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

struct RawOidcTokenResponse {
    access_token: Zeroizing<String>,
    id_token: Option<Zeroizing<String>>,
    expires_in: Option<u64>,
}

impl<'de> Deserialize<'de> for RawOidcTokenResponse {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TokenVisitor;
        impl<'de> Visitor<'de> for TokenVisitor {
            type Value = RawOidcTokenResponse;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an OAuth token response object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut keys = HashSet::new();
                let (mut access_token, mut id_token, mut expires_in) = (None, None, None);
                while let Some(key) = map.next_key::<String>()? {
                    if keys.len() == 64 || !keys.insert(key.clone()) {
                        return Err(serde::de::Error::custom(
                            "duplicate or excessive OAuth fields",
                        ));
                    }
                    match key.as_str() {
                        "access_token" => {
                            access_token = Some(map.next_value::<Zeroizing<String>>()?);
                        }
                        "id_token" => {
                            id_token = Some(map.next_value::<Option<Zeroizing<String>>>()?);
                        }
                        "expires_in" => expires_in = Some(map.next_value::<Option<u64>>()?),
                        _ => {
                            map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(RawOidcTokenResponse {
                    access_token: access_token
                        .ok_or_else(|| serde::de::Error::missing_field("access_token"))?,
                    id_token: id_token.flatten(),
                    expires_in: expires_in.flatten(),
                })
            }
        }
        deserializer.deserialize_map(TokenVisitor)
    }
}

struct JsonCounter(usize);
impl io::Write for JsonCounter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_add(bytes.len())
            .ok_or_else(|| io::Error::other("length overflow"))?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn zeroizing_json<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>, AuthFailure> {
    let mut counter = JsonCounter(0);
    serde_json::to_writer(&mut counter, value).map_err(|_| AuthFailure)?;
    let mut body = Zeroizing::new(Vec::with_capacity(counter.0));
    serde_json::to_writer(&mut *body, value).map_err(|_| AuthFailure)?;
    Ok(body)
}

#[derive(Serialize)]
struct TokenExchangeRequest<'a> {
    grant_type: &'static str,
    code: &'a str,
    redirect_uri: &'a str,
    client_id: &'a str,
    code_verifier: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<&'a str>,
}

#[derive(Serialize)]
struct RevokeRequest<'a> {
    token: &'a str,
    client_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<&'a str>,
}

/// Parse a bounded untrusted OAuth token response.
///
/// # Errors
/// Rejects malformed JSON, invalid types, empty access tokens, and oversized values.
#[allow(clippy::missing_errors_doc)]
pub fn parse_oidc_token_response(bytes: &[u8]) -> Result<OidcTokenResponse, AuthFailure> {
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(AuthFailure);
    }
    let parsed: RawOidcTokenResponse = serde_json::from_slice(bytes).map_err(|_| AuthFailure)?;
    let valid_token = |token: &str| {
        !token.is_empty()
            && token.len() <= MAX_TOKEN_BYTES
            && token.bytes().all(|b| (0x21..=0x7e).contains(&b))
    };
    if !valid_token(&parsed.access_token)
        || parsed
            .id_token
            .as_deref()
            .is_some_and(|token| !valid_token(token))
    {
        return Err(AuthFailure);
    }
    if parsed.expires_in == Some(0) {
        return Err(AuthFailure);
    }
    Ok(OidcTokenResponse {
        access_token: parsed.access_token,
        id_token: parsed.id_token,
        expires_in: parsed.expires_in,
    })
}

/// Parse bounded callback values and reject duplicate parameters and unknown input.
///
/// # Errors
/// Rejects missing, malformed, duplicated, non-ASCII, or oversized input.
#[allow(clippy::missing_errors_doc)]
pub fn parse_oidc_callback_query(query: Option<&str>) -> Result<OidcCallbackQuery, AuthFailure> {
    let Some(query) = query else {
        return Err(AuthFailure);
    };
    if query.len() > 8192 || !query.is_ascii() {
        return Err(AuthFailure);
    }
    let mut out = OidcCallbackQuery::default();
    let mut seen = std::collections::HashSet::new();
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if !seen.insert(key.to_string()) || seen.len() > 3 {
            return Err(AuthFailure);
        }
        if value.is_empty()
            || value.len() > 2048
            || !value.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            return Err(AuthFailure);
        }
        match key.as_ref() {
            "code" => out.code = Some(Zeroizing::new(value.into_owned())),
            "state" => out.state = Some(Zeroizing::new(value.into_owned())),
            "error" => out.error = Some(value.into_owned()),
            _ => return Err(AuthFailure),
        }
    }
    Ok(out)
}

/// Sanitized authentication failure. Never includes credentials or upstream error bodies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthFailure;

/// Recursive delegation identity, bounded to five actors by the claims parser.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct Actor {
    /// External actor subject.
    pub sub: String,
    /// Optional presenting client.
    pub client_id: Option<String>,
    /// Prior delegating actor.
    pub act: Option<Box<Actor>>,
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: String,
    crit: Option<Value>,
    b64: Option<bool>,
}

/// Claims accepted from signed JWTs or authenticated live identity responses.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Claims {
    /// Exact external subject; never substituted with email.
    pub sub: String,
    /// External tenant identifier.
    pub tenant_id: Option<String>,
    /// Alternate organization identifier.
    pub org: Option<String>,
    /// Optional normalized email (not an identity key).
    pub email: Option<String>,
    /// Current roles.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Current group names.
    #[serde(default)]
    pub groups: Vec<String>,
    /// Workload classification.
    pub is_bot: Option<bool>,
    /// Account classification.
    pub account_kind: Option<String>,
    /// Delegating actor.
    pub act: Option<Actor>,
    /// Token issuer.
    pub iss: Option<String>,
    /// String or array audience.
    pub aud: Option<Value>,
    /// Expiration in Unix seconds.
    pub exp: Option<i64>,
    /// Issued-at time.
    pub iat: Option<i64>,
    /// `OpenID` nonce claim.
    pub nonce: Option<String>,
    /// Not-before in Unix seconds.
    pub nbf: Option<i64>,
    /// Space-delimited access scopes.
    pub scope: Option<String>,
    /// Explicit token type, when supplied.
    pub token_use: Option<String>,
    /// Confirmation binding: unsupported bound tokens fail closed.
    pub cnf: Option<Value>,
}

#[derive(Debug, Clone, Deserialize)]
struct Jwk {
    kid: String,
    kty: String,
    alg: Option<String>,
    crv: Option<String>,
    x: Option<String>,
    y: Option<String>,
    n: Option<String>,
    e: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    key_ops: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

fn valid_label(s: &str) -> bool {
    !s.is_empty() && s.len() <= 1024 && !s.chars().any(char::is_control)
}

/// Parse bounded untrusted claims, including delegation and authorization lists.
///
/// # Errors
/// Rejects malformed, oversized, ambiguous or excessively nested claims.
pub fn parse_claims(bytes: &[u8]) -> Result<Claims, AuthFailure> {
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(AuthFailure);
    }
    let mut c: Claims = serde_json::from_slice(bytes).map_err(|_| AuthFailure)?;
    if !valid_label(&c.sub)
        || c.roles.len() > 256
        || c.groups.len() > 256
        || c.roles.iter().chain(&c.groups).any(|s| !valid_label(s))
        || c.tenant_id.iter().chain(&c.org).any(|s| !valid_label(s))
        || c.tenant_id
            .as_ref()
            .zip(c.org.as_ref())
            .is_some_and(|(a, b)| a != b)
    {
        return Err(AuthFailure);
    }
    let mut actor = c.act.as_ref();
    let mut depth = 0;
    while let Some(a) = actor {
        depth += 1;
        if depth > 5 || !valid_label(&a.sub) {
            return Err(AuthFailure);
        }
        actor = a.act.as_deref();
    }
    c.roles.sort();
    c.roles.dedup();
    c.groups.sort();
    c.groups.dedup();
    Ok(c)
}

fn parse_header(bytes: &[u8]) -> Result<Header, AuthFailure> {
    if bytes.len() > 4096 {
        return Err(AuthFailure);
    }
    let h: Header = serde_json::from_slice(bytes).map_err(|_| AuthFailure)?;
    if !matches!(h.alg.as_str(), "ES384" | "ES256" | "EdDSA" | "RS256")
        || !valid_label(&h.kid)
        || h.crit.is_some()
        || h.b64.is_some()
    {
        return Err(AuthFailure);
    }
    Ok(h)
}

fn parse_jwks(bytes: &[u8]) -> Result<Vec<Jwk>, AuthFailure> {
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(AuthFailure);
    }
    let set: Jwks = serde_json::from_slice(bytes).map_err(|_| AuthFailure)?;
    if set.keys.is_empty() || set.keys.len() > 64 {
        return Err(AuthFailure);
    }
    let mut kids = std::collections::HashSet::new();
    for key in &set.keys {
        if !valid_label(&key.kid) || !kids.insert(&key.kid) {
            return Err(AuthFailure);
        }
    }
    Ok(set.keys)
}

fn header_text<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, AuthFailure> {
    let mut values = headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (None, _) => Ok(None),
        (Some(v), None) => v.to_str().map(Some).map_err(|_| AuthFailure),
        _ => Err(AuthFailure),
    }
}

/// Parse identity headers returned directly by a configured, authenticated Vaelspire endpoint.
/// Never call this on inbound request headers.
///
/// # Errors
/// Rejects missing identity, public-skip responses, duplicate headers and oversized claims.
pub fn parse_forward_auth_headers(headers: &HeaderMap) -> Result<Claims, AuthFailure> {
    if headers
        .iter()
        .map(|(k, v)| k.as_str().len() + v.as_bytes().len())
        .sum::<usize>()
        > MAX_DOCUMENT_BYTES
    {
        return Err(AuthFailure);
    }
    if !matches!(
        header_text(headers, "x-vaelspire-auth-method")?,
        Some("session" | "api_key" | "oidc_jwt" | "agent_jwt")
    ) || header_text(headers, "x-vaelspire-token-binding")?.is_some_and(|s| !s.is_empty())
    {
        return Err(AuthFailure);
    }
    let list = |name| -> Result<Vec<String>, AuthFailure> {
        Ok(header_text(headers, name)?
            .unwrap_or("")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect())
    };
    let mut bot = match header_text(headers, "x-vaelspire-is-bot")? {
        Some("true") => Some(true),
        Some("false") => Some(false),
        None | Some("") => None,
        _ => return Err(AuthFailure),
    };
    if header_text(headers, "x-vaelspire-auth-method")? == Some("agent_jwt") {
        bot = Some(true);
    }
    let actor = header_text(headers, "x-vaelspire-actor")?
        .filter(|s| !s.is_empty())
        .map(|sub| json!({"sub":sub}));
    let bytes = serde_json::to_vec(&json!({
        "sub": header_text(headers, "x-vaelspire-user-id")?.ok_or(AuthFailure)?,
        "tenant_id": header_text(headers, "x-vaelspire-tenant-id")?.ok_or(AuthFailure)?,
        "email": header_text(headers, "x-vaelspire-email")?,
        "roles": list("x-vaelspire-roles")?,
        "groups": list("x-vaelspire-groups")?,
        "is_bot": bot,
        "account_kind": header_text(headers, "x-vaelspire-account-kind")?,
        "act":actor,
    }))
    .map_err(|_| AuthFailure)?;
    parse_claims(&bytes)
}

/// Exercise the exact JWT header, claims, JWKS and response-header parsers without network I/O.
pub fn fuzz_parsers(bytes: &[u8], headers: &HeaderMap) {
    let _ = parse_header(bytes);
    let _ = parse_claims(bytes);
    let _ = parse_jwks(bytes);
    let _ = parse_forward_auth_headers(headers);
    if let Ok(text) = std::str::from_utf8(bytes) {
        let _ = split_jwt(text);
        let _ = is_session_token(text);
    }
}

fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            !crate::is_forbidden_upstream_ip(ip)
                && a != 0
                && a < 224
                && !(a == 192 && b == 0)
                && !(a == 198 && matches!(b, 18 | 19))
                // Deprecated 6to4/6a44 relay block (IANA special-purpose registry).
                && !(a == 192 && b == 88 && c == 99)
        }
        // Only global unicast; exclude special transition, documentation and reserved ranges.
        IpAddr::V6(v) => {
            let s = v.segments();
            s[0] & 0xe000 == 0x2000
                && s[0] != 0x2002
                // RFC 9637 documentation prefix 3fff::/20.
                && !(s[0] == 0x3fff && s[1] & 0xf000 == 0)
                && !(s[0] == 0x2001 && (s[1] < 0x0200 || s[1] == 0x0db8))
        }
    }
}

fn trusted_cidrs(s: &AuthSettings) -> Result<Vec<crate::CidrNet>, &'static str> {
    s.vaelspire_trusted_cidrs
        .iter()
        .map(|raw| {
            let net = crate::CidrNet::parse(raw).map_err(|_| "invalid Vaelspire trusted CIDR")?;
            if raw
                .trim()
                .split_once('/')
                .is_some_and(|(_, prefix)| prefix.parse::<u8>().is_ok_and(|length| length == 0))
            {
                return Err("Vaelspire trusted CIDR must not have a zero prefix");
            }
            Ok(net)
        })
        .collect()
}

fn allowed_ip(ip: IpAddr, trusted: &[crate::CidrNet]) -> bool {
    let normalized = match ip {
        IpAddr::V6(v) => v.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    };
    let link_local = match normalized {
        IpAddr::V4(v) => v.is_link_local(),
        IpAddr::V6(v) => v.segments()[0] & 0xffc0 == 0xfe80,
    };
    !link_local && (public_ip(ip) || trusted.iter().any(|net| net.contains(ip)))
}

fn allowed_addresses(
    addrs: &[SocketAddr],
    host: &str,
    allow_loopback: bool,
    trusted: &[crate::CidrNet],
) -> bool {
    !addrs.is_empty()
        && addrs.len() <= 16
        && addrs.iter().all(|a| {
            allowed_ip(a.ip(), trusted)
                || (allow_loopback
                    && host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
                    && a.ip().is_loopback())
        })
}

/// Validate an operator-configured endpoint, without resolving DNS.
///
/// # Errors
/// Rejects credentials, query/fragment data, private literals and insecure non-loopback URLs.
pub fn validate_url(raw: &str, allow_loopback: bool) -> Result<Url, &'static str> {
    validate_url_with_cidrs(raw, allow_loopback, &[])
}

fn validate_url_with_cidrs(
    raw: &str,
    allow_loopback: bool,
    trusted: &[crate::CidrNet],
) -> Result<Url, &'static str> {
    let u = Url::parse(raw).map_err(|_| "invalid Vaelspire URL")?;
    if raw.len() > 4096
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
        || u.host().is_none()
    {
        return Err("Vaelspire URLs must not contain credentials, query or fragment");
    }
    let literal = match u.host() {
        Some(url::Host::Ipv4(v)) => Some(IpAddr::V4(v)),
        Some(url::Host::Ipv6(v)) => Some(IpAddr::V6(v)),
        _ => None,
    };
    let local = allow_loopback && literal.is_some_and(|ip| ip.is_loopback());
    if u.scheme() != "https" && !(u.scheme() == "http" && local) {
        return Err("Vaelspire requires HTTPS (or explicitly enabled numeric loopback HTTP)");
    }
    if literal.is_some_and(|ip| !allowed_ip(ip, trusted)) && !local {
        return Err("Vaelspire address is not public");
    }
    Ok(u)
}

/// Validate external authentication settings before opening stores or binding a listener.
///
/// # Errors
/// Returns only static, credential-free configuration errors.
pub fn validate_settings(s: &AuthSettings) -> Result<(), &'static str> {
    let trusted = trusted_cidrs(s)?;
    if s.vaelspire_admin_org
        .as_deref()
        .is_some_and(|org| !valid_label(org))
    {
        return Err("Vaelspire administrator org must be nonempty and valid");
    }
    for raw in [
        &s.vaelspire_url,
        &s.vaelspire_issuer,
        &s.vaelspire_jwks_url,
        &s.vaelspire_userinfo_url,
        &s.vaelspire_forward_auth_url,
        &s.vaelspire_token_url,
        &s.vaelspire_revoke_url,
    ]
    .into_iter()
    .flatten()
    {
        validate_url_with_cidrs(raw, s.vaelspire_allow_loopback_http, &trusted)?;
    }
    if let Some(raw) = &s.vaelspire_redirect_uri {
        let url = Url::parse(raw).map_err(|_| "invalid Vaelspire redirect URI")?;
        let loopback_host = matches!(
            url.host_str(),
            Some("localhost" | "127.0.0.1" | "::1" | "[::1]")
        );
        if url.query().is_some()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.host_str().is_none_or(str::is_empty)
            || (url.scheme() != "https"
                && !(url.scheme() == "http" && s.vaelspire_allow_loopback_http && loopback_host))
        {
            if url.query().is_some()
                || url.fragment().is_some()
                || !url.username().is_empty()
                || url.password().is_some()
            {
                return Err(
                    "Vaelspire redirect URI must not contain credentials, query or fragment",
                );
            }
            return Err("Vaelspire redirect URI must use https or loopback http");
        }
    }
    if let Some(scopes) = &s.vaelspire_scopes
        && (scopes.len() > 256
            || scopes.is_empty()
            || !scopes.is_ascii()
            || scopes.split(' ').any(|scope| {
                scope.is_empty()
                    || scope.bytes().any(|b| {
                        !b.is_ascii_alphanumeric() && !matches!(b, b':' | b'.' | b'_' | b'-')
                    })
            })
            || !scopes.split(' ').any(|scope| scope == "openid"))
    {
        return Err("Vaelspire scopes must be bounded ASCII tokens including openid");
    }
    if s.mode.vaelspire_enabled() {
        if s.vaelspire_url.as_deref().is_none_or(str::is_empty)
            || s.vaelspire_issuer.as_deref().is_none_or(str::is_empty)
            || s.vaelspire_audience.as_deref().is_none_or(str::is_empty)
        {
            return Err("Vaelspire URL, issuer and audience are required");
        }
        if !(1..=86400).contains(&s.vaelspire_jwks_cache_secs) {
            return Err("Vaelspire JWKS TTL must be 1..=86400");
        }
    }
    Ok(())
}

fn endpoint(s: &AuthSettings, custom: Option<&str>, path: &str) -> String {
    custom.map_or_else(
        || {
            format!(
                "{}{path}",
                s.vaelspire_url
                    .as_deref()
                    .unwrap_or("")
                    .trim_end_matches('/')
            )
        },
        str::to_owned,
    )
}

/// Public authentication-mode discovery document. Contains no credentials.
#[must_use]
pub fn mode_document(s: &AuthSettings) -> Value {
    let enabled = s.mode.vaelspire_enabled();
    json!({
        "mode":s.mode,
        "standalone_enabled":s.mode.standalone_enabled(),
        "vaelspire_enabled":enabled,
        "vaelspire_url":s.vaelspire_url,
        "vaelspire_issuer":s.vaelspire_issuer,
        "vaelspire_client_id":s.vaelspire_client_id,
        "authorize_url":enabled.then(|| endpoint(s,None,"/oauth2/authorize")),
        "device_authorization_url":enabled.then(|| endpoint(s,None,"/oauth2/device_authorization")),
    })
}

#[derive(Debug, Default)]
struct Cache {
    keys: Vec<Jwk>,
    fetched: Option<Instant>,
    attempted: Option<Instant>,
}

/// External verifier with a serialized, bounded JWKS refresh cache.
pub struct VaelspireAuth {
    settings: AuthSettings,
    client_secret: Option<Zeroizing<String>>,
    trusted_cidrs: Vec<crate::CidrNet>,
    cache: Mutex<Cache>,
}

impl fmt::Debug for VaelspireAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaelspireAuth")
            .field("settings", &self.settings)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[redacted]"),
            )
            .field("trusted_cidrs", &self.trusted_cidrs)
            .field("cache", &"[state]")
            .finish()
    }
}

impl VaelspireAuth {
    /// Construct without network I/O; errors contain no configuration values.
    ///
    /// # Errors
    /// Rejects invalid provider settings.
    pub fn new(settings: AuthSettings) -> Result<Self, &'static str> {
        Self::new_with_client_secret(settings, None)
    }

    /// Construct with an optional confidential OAuth client secret held only in zeroizing memory.
    /// An empty secret is normalized to `None` (public-client mode).
    ///
    /// # Errors
    /// Rejects invalid provider configuration.
    #[allow(clippy::missing_errors_doc)]
    pub fn new_with_client_secret(
        settings: AuthSettings,
        client_secret: Option<Zeroizing<String>>,
    ) -> Result<Self, &'static str> {
        validate_settings(&settings)?;
        let trusted_cidrs = trusted_cidrs(&settings)?;
        let client_secret = client_secret.filter(|secret| !secret.is_empty());
        Ok(Self {
            settings,
            client_secret,
            trusted_cidrs,
            cache: Mutex::new(Cache::default()),
        })
    }

    /// Build an authorization URL using the validated provider settings.
    ///
    /// # Errors
    /// Rejects invalid provider settings or callback inputs.
    #[allow(clippy::missing_errors_doc)]
    pub fn authorize_redirect_url(
        &self,
        redirect_uri: &str,
        state: &str,
        nonce: &str,
        code_challenge: &str,
    ) -> Result<String, AuthFailure> {
        let mut url = Url::parse(&endpoint(&self.settings, None, "/oauth2/authorize"))
            .map_err(|_| AuthFailure)?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair(
                "client_id",
                self.settings
                    .vaelspire_client_id
                    .as_deref()
                    .ok_or(AuthFailure)?,
            )
            .append_pair("redirect_uri", redirect_uri)
            .append_pair(
                "scope",
                self.settings
                    .vaelspire_scopes
                    .as_deref()
                    .unwrap_or("openid email profile"),
            )
            .append_pair("state", state)
            .append_pair("nonce", nonce)
            .append_pair("code_challenge", code_challenge)
            .append_pair("code_challenge_method", "S256");
        Ok(url.into())
    }

    /// Verify a signed `OpenID` ID token and bind it to the authorization transaction.
    ///
    /// # Errors
    /// Rejects signature, issuer, audience, time, subject, and nonce mismatches.
    #[allow(clippy::missing_errors_doc)]
    pub async fn verify_id_token(
        &self,
        token: &str,
        expected_nonce: &str,
        expected_sub: &str,
    ) -> Result<(), AuthFailure> {
        let (header, payload, signature, input) = split_jwt(token)?;
        let key = self.key(&header.kid).await?;
        verify_signature(&header, &key, input.as_bytes(), &signature)?;
        let claims = parse_claims(&payload)?;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        if claims.iss.as_deref() != self.settings.vaelspire_issuer.as_deref()
            || self
                .settings
                .vaelspire_issuer
                .as_deref()
                .is_none_or(str::is_empty)
            || self
                .settings
                .vaelspire_client_id
                .as_deref()
                .is_none_or(str::is_empty)
            || expected_nonce.is_empty()
            || claims.aud.as_ref().is_none_or(|aud| {
                !audience_matches(
                    aud,
                    self.settings.vaelspire_client_id.as_deref().unwrap_or(""),
                )
            })
            || claims.exp.is_none_or(|exp| exp <= now.saturating_sub(30))
            || claims.nbf.is_some_and(|nbf| nbf > now.saturating_add(30))
            || claims.iat.is_none_or(|iat| iat > now.saturating_add(30))
            || claims.sub != expected_sub
            || expected_sub.is_empty()
            || claims.cnf.is_some()
            || claims.token_use.as_deref().is_some_and(|u| u != "id")
            || claims.is_bot == Some(true)
            || claims.act.is_some()
            || claims.account_kind.as_deref().is_some_and(|k| k != "human")
            || claims.nonce.as_deref().is_none_or(|nonce| {
                !crate::auth::constant_time_eq(nonce.as_bytes(), expected_nonce.as_bytes())
            })
        {
            return Err(AuthFailure);
        }
        Ok(())
    }

    /// Exchange an authorization code through the same DNS-pinned, proxy-free outbound policy.
    ///
    /// # Errors
    /// Rejects transport errors and invalid provider token responses.
    #[allow(clippy::missing_errors_doc)]
    pub async fn exchange_authorization_code(
        &self,
        code: &str,
        redirect_uri: &str,
        code_verifier: &str,
    ) -> Result<OidcTokenResponse, AuthFailure> {
        let url = endpoint(
            &self.settings,
            self.settings.vaelspire_token_url.as_deref(),
            "/oauth2/token",
        );
        let body = zeroizing_json(&TokenExchangeRequest {
            grant_type: "authorization_code",
            code,
            redirect_uri,
            client_id: self
                .settings
                .vaelspire_client_id
                .as_deref()
                .ok_or(AuthFailure)?,
            code_verifier,
            client_secret: self.client_secret.as_deref().map(String::as_str),
        })?;
        let response = self.post_json(&url, body).await?;
        parse_oidc_token_response(&bounded_body(response).await?)
    }

    /// Best-effort provider revocation. Network and provider failures are intentionally ignored.
    pub async fn revoke_token_best_effort(&self, token: &str) {
        let url = endpoint(
            &self.settings,
            self.settings.vaelspire_revoke_url.as_deref(),
            "/oauth2/revoke",
        );
        let Ok(body) = zeroizing_json(&RevokeRequest {
            token,
            client_id: self.settings.vaelspire_client_id.as_deref().unwrap_or(""),
            client_secret: self.client_secret.as_deref().map(String::as_str),
        }) else {
            return;
        };
        let _ = self.post_json(&url, body).await;
    }

    async fn outbound_client(&self, raw: &str) -> Result<(Url, reqwest::Client), AuthFailure> {
        let url = validate_url_with_cidrs(
            raw,
            self.settings.vaelspire_allow_loopback_http,
            &self.trusted_cidrs,
        )
        .map_err(|_| AuthFailure)?;
        let host = url.host_str().ok_or(AuthFailure)?.trim_matches(['[', ']']);
        let port = url.port_or_known_default().ok_or(AuthFailure)?;
        let addrs: Vec<SocketAddr> =
            tokio::time::timeout(NETWORK_TIMEOUT, tokio::net::lookup_host((host, port)))
                .await
                .map_err(|_| AuthFailure)?
                .map_err(|_| AuthFailure)?
                .take(17)
                .collect();
        if !allowed_addresses(
            &addrs,
            host,
            self.settings.vaelspire_allow_loopback_http,
            &self.trusted_cidrs,
        ) {
            return Err(AuthFailure);
        }
        // Pin the checked DNS result; ambient proxies and redirects remain disabled.
        #[allow(deprecated)]
        let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| AuthFailure)?
        .with_root_certificates(rustls::RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        ))
        .with_no_client_auth();
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(2))
            .timeout(NETWORK_TIMEOUT)
            .resolve_to_addrs(host, &addrs)
            .build()
            .map_err(|_| AuthFailure)?;
        Ok((url, client))
    }

    async fn post_json(
        &self,
        raw: &str,
        body: Zeroizing<Vec<u8>>,
    ) -> Result<reqwest::Response, AuthFailure> {
        let (url, client) = self.outbound_client(raw).await?;
        let owned_body = reqwest::Body::wrap_stream(futures_util::stream::once(async move {
            Ok::<_, std::io::Error>(bytes::Bytes::from_owner(body))
        }));
        let response = client
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(owned_body)
            .send()
            .await
            .map_err(|_| AuthFailure)?;
        if !response.status().is_success() {
            return Err(AuthFailure);
        }
        Ok(response)
    }

    async fn request(
        &self,
        raw: &str,
        token: Option<&str>,
    ) -> Result<reqwest::Response, AuthFailure> {
        let (url, client) = self.outbound_client(raw).await?;
        let mut request = client.get(url);
        if let Some(t) = token {
            // Native sessions are 32 random bytes encoded as unpadded base64url.
            // Select exactly one outbound channel; never retry a denial in another channel.
            if self.settings.vaelspire_forward_auth_url.as_deref() == Some(raw)
                && is_session_token(t)
            {
                request = request.header(
                    "cookie",
                    format!("neotales.session={t}; __Host-neotales.session={t}"),
                );
            } else {
                request = request.bearer_auth(t);
            }
        }
        let response = request.send().await.map_err(|_| AuthFailure)?;
        if !response.status().is_success() {
            return Err(AuthFailure);
        }
        Ok(response)
    }

    async fn key(&self, kid: &str) -> Result<Jwk, AuthFailure> {
        let mut c = tokio::time::timeout(NETWORK_TIMEOUT, self.cache.lock())
            .await
            .map_err(|_| AuthFailure)?;
        let fresh = c.fetched.is_some_and(|at| {
            at.elapsed() < Duration::from_secs(self.settings.vaelspire_jwks_cache_secs)
        });
        if fresh && let Some(key) = c.keys.iter().find(|k| k.kid == kid) {
            return Ok(key.clone());
        }
        if c.attempted
            .is_some_and(|at| at.elapsed() < REFRESH_INTERVAL)
        {
            return Err(AuthFailure);
        }
        c.attempted = Some(Instant::now());
        let url = endpoint(
            &self.settings,
            self.settings.vaelspire_jwks_url.as_deref(),
            "/.well-known/jwks.json",
        );
        let bytes = bounded_body(self.request(&url, None).await?).await?;
        c.keys = parse_jwks(&bytes)?;
        c.fetched = Some(Instant::now());
        c.keys
            .iter()
            .find(|k| k.kid == kid)
            .cloned()
            .ok_or(AuthFailure)
    }

    /// Verify credentials and obtain current authorization; no stale identity fallback.
    ///
    /// # Errors
    /// Any signature, claim, network, revocation or identity-binding failure rejects authentication.
    pub async fn authenticate(&self, token: &str) -> Result<Claims, AuthFailure> {
        if token.is_empty() || token.len() > MAX_TOKEN_BYTES {
            return Err(AuthFailure);
        }
        if token.contains('.') {
            let (header, payload, sig, input) = split_jwt(token)?;
            let key = self.key(&header.kid).await?;
            verify_signature(&header, &key, input.as_bytes(), &sig)?;
            let signed = parse_claims(&payload)?;
            validate_registered(&signed, &self.settings)?;
            let url = endpoint(
                &self.settings,
                self.settings.vaelspire_userinfo_url.as_deref(),
                "/oauth2/userinfo",
            );
            let body = bounded_body(self.request(&url, Some(token)).await?).await?;
            let mut live = parse_claims(&body)?;
            if live.sub != signed.sub
                || live.tenant_id != signed.tenant_id
                || live.org != signed.org
                || live
                    .iss
                    .as_ref()
                    .is_some_and(|iss| Some(iss) != signed.iss.as_ref())
                || live.aud.as_ref().is_some_and(|aud| {
                    !audience_matches(
                        aud,
                        self.settings.vaelspire_audience.as_deref().unwrap_or(""),
                    )
                })
            {
                return Err(AuthFailure);
            }
            live.is_bot = match (signed.is_bot, live.is_bot) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (Some(false), _) | (_, Some(false)) => Some(false),
                _ => None,
            };
            live.act = signed.act.or(live.act);
            live.scope = signed.scope;
            if signed.account_kind.as_deref().is_some_and(|k| k != "human") {
                live.account_kind = signed.account_kind;
            }
            return Ok(live);
        }
        // Session/opaque credentials require explicit operator configuration of forward-auth.
        // There is deliberately no fallback here after a failed JWT verification.
        let url = self
            .settings
            .vaelspire_forward_auth_url
            .as_deref()
            .ok_or(AuthFailure)?;
        let response = self.request(url, Some(token)).await?;
        let claims = parse_forward_auth_headers(response.headers())?;
        let _ = bounded_body(response).await?;
        Ok(claims)
    }

    /// Map external identity into the local vault tenant without joining local auth tables.
    #[must_use]
    pub fn caller(&self, c: &Claims, local_tenant: Id) -> CallerContext {
        let issuer = self.settings.vaelspire_issuer.as_deref().unwrap_or("");
        let asserted_org = c
            .tenant_id
            .as_deref()
            .or(c.org.as_deref())
            .filter(|org| valid_label(org));
        let org = asserted_org.unwrap_or("");
        let roles: Vec<String> = c
            .roles
            .iter()
            .filter(|role| {
                role.split_once(':')
                    .is_none_or(|(app, _)| self.settings.vaelspire_app_slug.as_deref() == Some(app))
            })
            .cloned()
            .collect();
        let is_bot = c.is_bot.unwrap_or(false)
            || c.act.is_some()
            || c.account_kind.as_deref().is_some_and(|k| k != "human");
        // Delegated/workload identities never inherit human administrator privileges.
        let is_admin = !is_bot
            && c.is_bot == Some(false)
            && c.account_kind.as_deref() == Some("human")
            && asserted_org.is_some()
            && self
                .settings
                .vaelspire_admin_org
                .as_deref()
                .filter(|org| valid_label(org))
                == asserted_org
            && (roles
                .iter()
                .any(|r| self.settings.vaelspire_admin_roles.contains(r))
                || c.groups
                    .iter()
                    .any(|g| self.settings.vaelspire_admin_groups.contains(g)));
        CallerContext {
            tenant_id: local_tenant,
            // Placeholder: vault_auth overwrites with the resolved scope_id.
            scope_id: local_tenant,
            member_role: None,
            member_state: None,
            user_id: external_id(issuer, org, "user", &c.sub),
            principal_kind: if is_bot {
                ActorKind::ServiceAccount
            } else {
                ActorKind::User
            },
            roles,
            groups: c.groups.clone(),
            group_ids: c
                .groups
                .iter()
                .map(|g| external_id(issuer, org, "group", g))
                .collect(),
            auth_source: AuthSource::Vaelspire,
            email: c.email.clone(),
            external_org: Some(org.to_owned()),
            actor: c.act.clone(),
            token_id: None,
            scopes: c
                .scope
                .as_ref()
                .map(|s| s.split_whitespace().map(str::to_owned).collect()),
            is_admin,
            channel: vaelguard_core::api::AuthChannelKind::ApiKey,
            ip: None,
            user_agent: None,
            otel: None,
        }
    }
}

async fn bounded_body(mut response: reqwest::Response) -> Result<Zeroizing<Vec<u8>>, AuthFailure> {
    if response
        .content_length()
        .is_some_and(|n| n > MAX_DOCUMENT_BYTES as u64)
    {
        return Err(AuthFailure);
    }
    let mut out = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(|_| AuthFailure)? {
        if chunk.len() > MAX_DOCUMENT_BYTES.saturating_sub(out.len()) {
            return Err(AuthFailure);
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

type ParsedJwt<'a> = (Header, Zeroizing<Vec<u8>>, Vec<u8>, &'a str);

fn split_jwt(token: &str) -> Result<ParsedJwt<'_>, AuthFailure> {
    if token.len() > MAX_TOKEN_BYTES {
        return Err(AuthFailure);
    }
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(AuthFailure);
    };
    let h = parse_header(&B64.decode(h).map_err(|_| AuthFailure)?)?;
    let payload = Zeroizing::new(B64.decode(p).map_err(|_| AuthFailure)?);
    let sig = B64.decode(s).map_err(|_| AuthFailure)?;
    let input = token.rsplit_once('.').ok_or(AuthFailure)?.0;
    Ok((h, payload, sig, input))
}

fn component(s: Option<&str>) -> Result<Vec<u8>, AuthFailure> {
    B64.decode(s.ok_or(AuthFailure)?).map_err(|_| AuthFailure)
}

fn is_session_token(token: &str) -> bool {
    token.len() == 43 && B64.decode(token).is_ok_and(|v| v.len() == 32)
}

fn verify_signature(h: &Header, k: &Jwk, input: &[u8], sig: &[u8]) -> Result<(), AuthFailure> {
    if k.alg.as_ref().is_some_and(|a| a != &h.alg)
        || k.usage.as_deref().is_some_and(|u| u != "sig")
        || k.key_ops
            .as_ref()
            .is_some_and(|ops| !ops.iter().any(|op| op == "verify"))
    {
        return Err(AuthFailure);
    }
    let (algorithm, public): (&dyn signature::VerificationAlgorithm, Vec<u8>) = match h.alg.as_str()
    {
        "ES384" | "ES256" if k.kty == "EC" => {
            let (curve, len, alg): (_, _, &dyn signature::VerificationAlgorithm) =
                if h.alg == "ES384" {
                    ("P-384", 48, &signature::ECDSA_P384_SHA384_FIXED)
                } else {
                    ("P-256", 32, &signature::ECDSA_P256_SHA256_FIXED)
                };
            if k.crv.as_deref() != Some(curve) {
                return Err(AuthFailure);
            }
            let x = component(k.x.as_deref())?;
            let y = component(k.y.as_deref())?;
            if x.len() != len || y.len() != len {
                return Err(AuthFailure);
            }
            let mut point = vec![4];
            point.extend(x);
            point.extend(y);
            (alg, point)
        }
        "EdDSA" if k.kty == "OKP" && k.crv.as_deref() == Some("Ed25519") => {
            (&signature::ED25519, component(k.x.as_deref())?)
        }
        "RS256" if k.kty == "RSA" => {
            return signature::RsaPublicKeyComponents {
                n: component(k.n.as_deref())?,
                e: component(k.e.as_deref())?,
            }
            .verify(&signature::RSA_PKCS1_2048_8192_SHA256, input, sig)
            .map_err(|_| AuthFailure);
        }
        _ => return Err(AuthFailure),
    };
    signature::UnparsedPublicKey::new(algorithm, public)
        .verify(input, sig)
        .map_err(|_| AuthFailure)
}

fn audience_matches(aud: &Value, expected: &str) -> bool {
    match aud {
        Value::String(a) => a == expected,
        Value::Array(values) => {
            !values.is_empty()
                && values.iter().all(Value::is_string)
                && values.iter().any(|v| v.as_str() == Some(expected))
        }
        _ => false,
    }
}

fn validate_registered(c: &Claims, s: &AuthSettings) -> Result<(), AuthFailure> {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    // Bounded skew; missing expiration/issuer/audience never defaults to valid.
    if c.iss.as_ref() != s.vaelspire_issuer.as_ref()
        || c.aud
            .as_ref()
            .is_none_or(|a| !audience_matches(a, s.vaelspire_audience.as_deref().unwrap_or("")))
        || c.exp.is_none_or(|exp| exp <= now.saturating_sub(30))
        || c.nbf.is_some_and(|nbf| nbf > now.saturating_add(30))
        || c.token_use.as_deref().is_some_and(|u| u != "access")
        || c.cnf.is_some()
    {
        return Err(AuthFailure);
    }
    Ok(())
}

/// Stable `UUIDv8` namespace for external users/groups. Length-prefixes prevent tuple ambiguity.
#[must_use]
pub fn external_id(issuer: &str, org: &str, kind: &str, subject: &str) -> Id {
    let mut hash = Sha256::new();
    hash.update(b"vaelguard.vaelspire.identity.v1\0");
    for part in [issuer, org, kind, subject] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    let digest = hash.finalize();
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Id::from_bytes(bytes)
}

#[cfg(test)]
mod network_tests {
    use super::*;

    #[test]
    fn oidc_response_and_callback_parsers_reject_ambiguous_input() {
        let tokens = parse_oidc_token_response(
            br#"{"access_token":"opaque","id_token":"jwt","expires_in":60}"#,
        )
        .unwrap();
        assert_eq!(tokens.access_token.as_str(), "opaque");
        assert_eq!(tokens.expires_in, Some(60));
        assert!(parse_oidc_token_response(
            br#"{"access_token":"a","token_type":"Bearer","scope":"openid email profile","refresh_token":"rt-1"}"#
        ).is_ok());
        assert!(parse_oidc_token_response(br#"{"access_token":"a","foo":1,"foo":2}"#).is_err());
        assert!(parse_oidc_token_response(br#"{"access_token":"","expires_in":"60"}"#).is_err());
        assert!(parse_oidc_token_response(br#"{"access_token":"a","access_token":"b"}"#).is_err());
        assert!(parse_oidc_token_response(br#"{"access_token":"x","id_token":false}"#).is_err());
        assert!(parse_oidc_token_response(br#"{"access_token":"bad token"}"#).is_err());
        assert!(parse_oidc_token_response(br#"{"access_token":"a","expires_in":0}"#).is_err());
        let secret_response = parse_oidc_token_response(
            br#"{"access_token":"access-secret","id_token":"id-secret"}"#,
        )
        .unwrap();
        let debug = format!("{secret_response:?}");
        assert!(!debug.contains("access-secret"));
        assert!(!debug.contains("id-secret"));
        let callback = parse_oidc_callback_query(Some("code=c&state=s")).unwrap();
        assert_eq!(
            callback.code.as_ref().map(|value| value.as_str()),
            Some("c")
        );
        assert!(parse_oidc_callback_query(Some("code=c&state=s&extra=x")).is_err());
        let callback =
            parse_oidc_callback_query(Some("code=code-secret&state=state-secret")).unwrap();
        let debug = format!("{callback:?}");
        assert!(!debug.contains("code-secret"));
        assert!(!debug.contains("state-secret"));
        assert!(parse_oidc_callback_query(Some("code=a&code=b&state=s")).is_err());
        assert!(parse_oidc_callback_query(Some("state=s&error=x&error=y")).is_err());
        assert!(parse_oidc_callback_query(Some("code=&state=s")).is_err());

        let callback = parse_oidc_callback_query(Some("error=provider-secret")).unwrap();
        assert!(!format!("{callback:?}").contains("provider-secret"));
        let transaction = OidcTransaction {
            state: Zeroizing::new("state-secret".into()),
            nonce: Zeroizing::new("nonce-secret".into()),
            code_verifier: Zeroizing::new("verifier-secret".into()),
            redirect_uri: "https://example.test/callback".into(),
            expires_at: 1,
        };
        let session = VaelspireSession {
            access_token: Zeroizing::new("session-secret".into()),
            expires_at: 1,
        };
        assert!(!format!("{transaction:?}").contains("state-secret"));
        assert!(!format!("{session:?}").contains("session-secret"));
        let auth = VaelspireAuth::new_with_client_secret(
            AuthSettings::default(),
            Some(Zeroizing::new("client-secret".into())),
        )
        .unwrap();
        assert!(!format!("{auth:?}").contains("client-secret"));
    }

    #[test]
    fn every_resolved_address_must_be_allowed() {
        let trusted = [crate::CidrNet::parse("100.64.0.0/10").unwrap()];
        let public = "8.8.8.8:443".parse().unwrap();
        let tailnet = "100.64.0.1:443".parse().unwrap();
        let private = "10.0.0.1:443".parse().unwrap();
        assert!(allowed_addresses(
            &[public, tailnet],
            "example.com",
            false,
            &trusted
        ));
        assert!(!allowed_addresses(
            &[public, private],
            "example.com",
            false,
            &trusted
        ));
        assert!(!allowed_addresses(
            &[tailnet, private],
            "example.com",
            false,
            &trusted
        ));
    }
}

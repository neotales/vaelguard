//! Bounded HTTPS exchanges and pure-Rust AWS Signature Version 4.
use crate::lease::hex;
use crate::{JitCredential, JitError, JitLease, SecretText, TargetConfig, TargetProvider};
use async_trait::async_trait;
use hmac::{Hmac, KeyInit, Mac};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, time::Duration};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use zeroize::Zeroizing;

/// Hard cap on success and error response bodies.
pub const MAX_CLOUD_BODY_BYTES: usize = 256 * 1024;
const SECOND: i128 = 1_000_000_000;
/// Outbound POST, with secret-bearing headers/body deliberately redacted.
pub struct CloudHttpRequest {
    /// Derived HTTPS provider endpoint.
    pub url: String,
    /// Header values may carry credentials.
    pub headers: BTreeMap<String, SecretText>,
    /// Zeroizing encoded request.
    pub body: Zeroizing<Vec<u8>>,
}
impl std::fmt::Debug for CloudHttpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudHttpRequest")
            .field("endpoint", &"[redacted]")
            .field("headers", &"[redacted]")
            .field("body", &"[redacted]")
            .finish_non_exhaustive()
    }
}
/// Transport response. Raw bodies never appear in errors or diagnostics.
pub struct CloudHttpResponse {
    /// HTTP status.
    pub status: u16,
    /// Bounded zeroizing response bytes.
    pub body: Zeroizing<Vec<u8>>,
}
impl std::fmt::Debug for CloudHttpResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudHttpResponse")
            .field("status", &self.status)
            .field("body", &"[redacted]")
            .finish()
    }
}
/// Mockable network boundary.
#[async_trait]
pub trait CloudTokenExchanger: Send + Sync {
    /// Send one POST without redirects, retries or provider-body errors.
    ///
    /// # Errors
    /// Returns category-only transport/configuration failures.
    async fn send(&self, req: CloudHttpRequest) -> Result<CloudHttpResponse, JitError>;
}
/// Production HTTPS transport using an explicitly selected ring/rustls backend.
pub struct ReqwestTokenExchanger {
    client: reqwest::Client,
    allow_http_loopback: bool,
}
impl ReqwestTokenExchanger {
    /// Build a no-proxy, no-redirect, ten-second HTTPS client.
    /// The loopback flag is code-only and must never come from target JSON.
    ///
    /// # Errors
    /// Returns a category-only TLS/client initialization failure.
    pub fn new(allow_http_loopback: bool) -> Result<Self, JitError> {
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        // Required by this crate's explicit pure-Rust ring backend contract.
        #[allow(deprecated)]
        let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| JitError::Unavailable)?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(10))
            .https_only(!allow_http_loopback)
            .build()
            .map_err(|_| JitError::Unavailable)?;
        Ok(Self {
            client,
            allow_http_loopback,
        })
    }
}
/// Validate a derived outbound URL. Production permits only known cloud hosts,
/// HTTPS, the default port, and no userinfo/query/fragment.
///
/// # Errors
/// Rejects non-provider hosts and non-HTTPS URLs except explicit loopback tests.
pub fn validate_cloud_url(url: &str, allow_http_loopback: bool) -> Result<url::Url, JitError> {
    let u = url::Url::parse(url).map_err(|_| JitError::InvalidConfig)?;
    if url.len() > 2048
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
    {
        return Err(JitError::InvalidConfig);
    }
    let host = u.host_str().ok_or(JitError::InvalidConfig)?;
    if allow_http_loopback
        && u.scheme() == "http"
        && u.host().is_some_and(|h| match h {
            url::Host::Ipv4(ip) => ip.is_loopback(),
            url::Host::Ipv6(ip) => ip.is_loopback(),
            url::Host::Domain(_) => false,
        })
    {
        return Ok(u);
    }
    let sts = host
        .strip_prefix("sts.")
        .and_then(|s| s.strip_suffix(".amazonaws.com"))
        .is_some_and(crate::types::valid_region);
    if u.scheme() != "https"
        || u.port().is_some()
        || !(sts
            || matches!(
                host,
                "iamcredentials.googleapis.com" | "login.microsoftonline.com"
            ))
    {
        return Err(JitError::InvalidConfig);
    }
    let valid_path = if sts {
        u.path() == "/"
    } else if host == "iamcredentials.googleapis.com" {
        u.path()
            .strip_prefix("/v1/projects/-/serviceAccounts/")
            .and_then(|p| p.strip_suffix(":generateAccessToken"))
            .is_some_and(crate::types::valid_service_account)
    } else {
        u.path()
            .strip_prefix('/')
            .and_then(|p| p.strip_suffix("/oauth2/v2.0/token"))
            .is_some_and(crate::types::uuid_text)
    };
    if !valid_path {
        return Err(JitError::InvalidConfig);
    }
    Ok(u)
}
#[async_trait]
impl CloudTokenExchanger for ReqwestTokenExchanger {
    async fn send(&self, req: CloudHttpRequest) -> Result<CloudHttpResponse, JitError> {
        let url = validate_cloud_url(&req.url, self.allow_http_loopback)?;
        if req.body.len() > MAX_CLOUD_BODY_BYTES
            || req
                .headers
                .iter()
                .any(|(name, value)| name.len() > 128 || value.expose().len() > 16_384)
            || req.headers.len() > 16
        {
            return Err(JitError::InvalidConfig);
        }
        let mut authority_count = 0;
        for (name, value) in &req.headers {
            if name.eq_ignore_ascii_case("host") {
                authority_count += 1;
                // A manually supplied authority must match the validated URL.
                if Some(value.expose()) != url.host_str() || url.port().is_some() {
                    return Err(JitError::InvalidConfig);
                }
            }
            if name.starts_with(':') {
                return Err(JitError::InvalidConfig);
            }
        }
        if authority_count > 1 {
            return Err(JitError::InvalidConfig);
        }
        let mut builder = self.client.post(url);
        for (name, value) in &req.headers {
            let mut header = reqwest::header::HeaderValue::from_str(value.expose())
                .map_err(|_| JitError::MissingCredential)?;
            header.set_sensitive(true);
            builder = builder.header(name, header);
        }
        let mut response = builder
            .body(req.body.to_vec())
            .send()
            .await
            .map_err(|_| JitError::Unavailable)?;
        if response
            .content_length()
            .is_some_and(|n| n > MAX_CLOUD_BODY_BYTES as u64)
        {
            return Err(JitError::InvalidResponse);
        }
        let status = response.status().as_u16();
        let mut body = Zeroizing::new(Vec::new());
        while let Some(chunk) = response.chunk().await.map_err(|_| JitError::Unavailable)? {
            if chunk.len() > MAX_CLOUD_BODY_BYTES.saturating_sub(body.len()) {
                return Err(JitError::InvalidResponse);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(CloudHttpResponse { status, body })
    }
}
/// AWS source credentials, normally loaded from the process environment per call.
pub struct AwsCredentials {
    /// Source access key.
    pub access_key_id: SecretText,
    /// Source signing key.
    pub secret_access_key: SecretText,
    /// Optional source session token.
    pub session_token: Option<SecretText>,
}
impl std::fmt::Debug for AwsCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AwsCredentials([redacted])")
    }
}
impl AwsCredentials {
    /// Read standard AWS environment credentials now, not at configuration time.
    ///
    /// # Errors
    /// Missing credentials fail closed; no CLI, IMDS, or shell is invoked.
    pub fn from_env() -> Result<Self, JitError> {
        Ok(Self {
            access_key_id: read_env("AWS_ACCESS_KEY_ID")?,
            secret_access_key: read_env("AWS_SECRET_ACCESS_KEY")?,
            session_token: match std::env::var("AWS_SESSION_TOKEN") {
                Ok(s) => Some(checked_secret(SecretText::new(Zeroizing::new(s)))?),
                Err(std::env::VarError::NotPresent) => None,
                Err(_) => return Err(JitError::MissingCredential),
            },
        })
    }
}
fn read_env(name: &str) -> Result<SecretText, JitError> {
    checked_secret(SecretText::new(Zeroizing::new(
        std::env::var(name).map_err(|_| JitError::MissingCredential)?,
    )))
}
fn checked_secret(value: SecretText) -> Result<SecretText, JitError> {
    if value.expose().is_empty()
        || value.expose().len() > 16_384
        || value.expose().chars().any(char::is_control)
    {
        return Err(JitError::MissingCredential);
    }
    Ok(value)
}
fn secret(s: String) -> SecretText {
    SecretText::new(Zeroizing::new(s))
}
fn headers(content_type: &str) -> BTreeMap<String, SecretText> {
    BTreeMap::from([("content-type".into(), secret(content_type.into()))])
}
fn form(pairs: &[(&str, &str)]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(
        url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs.iter().copied())
            .finish()
            .into_bytes(),
    )
}
fn expiry(now: u64, ttl: u64) -> Result<u64, JitError> {
    now.checked_add(ttl).ok_or(JitError::InvalidTtl)
}
fn response_body(r: &CloudHttpResponse) -> Result<&[u8], JitError> {
    if !(200..300).contains(&r.status) {
        return Err(JitError::Unavailable);
    }
    if r.body.len() > MAX_CLOUD_BODY_BYTES {
        return Err(JitError::InvalidResponse);
    }
    Ok(&r.body)
}
/// Trusted wall clock, injectable for deterministic offline exchange tests.
pub trait CloudClock: Send + Sync {
    /// Unix nanoseconds sampled at response receipt.
    ///
    /// # Errors
    /// Returns a category-only clock failure.
    fn unix_time_nanos(&self) -> Result<i128, JitError>;
}
/// Production wall clock. Relative OAuth lifetimes must use receipt time.
pub struct SystemCloudClock;
impl CloudClock for SystemCloudClock {
    fn unix_time_nanos(&self) -> Result<i128, JitError> {
        Ok(OffsetDateTime::now_utc().unix_timestamp_nanos())
    }
}
/// Provider drivers with injected HTTP transport and trusted clock.
pub struct CloudDriver<E, C = SystemCloudClock> {
    exchanger: E,
    clock: C,
}
impl<E: CloudTokenExchanger> CloudDriver<E, SystemCloudClock> {
    /// Inject a mock or production exchanger.
    #[must_use]
    pub fn new(exchanger: E) -> Self {
        Self {
            exchanger,
            clock: SystemCloudClock,
        }
    }
}
impl<E: CloudTokenExchanger, C: CloudClock> CloudDriver<E, C> {
    /// Inject a trusted full-precision wall clock, normally only for testing.
    #[must_use]
    pub fn with_clock(exchanger: E, clock: C) -> Self {
        Self { exchanger, clock }
    }
    /// Issue using environment credentials read at call time.
    ///
    /// # Errors
    /// Rejects scope widening, lifetime widening, invalid config or upstream errors.
    pub async fn issue(
        &self,
        target: &TargetConfig,
        scopes: &[String],
        ttl: u64,
        now: u64,
    ) -> Result<JitCredential, JitError> {
        match target.provider() {
            TargetProvider::AwsSts(_) => {
                self.issue_aws(target, ttl, now, &AwsCredentials::from_env()?)
                    .await
            }
            TargetProvider::GcpIam(c) => {
                self.issue_gcp(target, scopes, ttl, now, &read_env(&c.bearer_env)?)
                    .await
            }
            TargetProvider::AzureOidc(c) => {
                self.issue_azure(target, scopes, ttl, now, &read_env(&c.credential_env)?)
                    .await
            }
            _ => Err(JitError::InvalidConfig),
        }
    }
    /// Exchange AWS `AssumeRole` with explicit source credentials (also mockable).
    ///
    /// # Errors
    /// Refuses lifetimes under STS's 900-second floor rather than widening them.
    pub async fn issue_aws(
        &self,
        target: &TargetConfig,
        ttl: u64,
        now: u64,
        credentials: &AwsCredentials,
    ) -> Result<JitCredential, JitError> {
        let TargetProvider::AwsSts(c) = target.provider() else {
            return Err(JitError::InvalidConfig);
        };
        let ttl = target.clamp_ttl(ttl)?;
        let duration = ttl.to_string();
        let mut pairs = vec![
            ("Action", "AssumeRole"),
            ("Version", "2011-06-15"),
            ("RoleArn", c.role_arn.as_str()),
            (
                "RoleSessionName",
                c.session_name.as_deref().unwrap_or("vaelguard-jit"),
            ),
            ("DurationSeconds", duration.as_str()),
        ];
        if let Some(policy) = &c.session_policy {
            pairs.push(("Policy", policy));
        }
        let body = form(&pairs);
        let host = format!("sts.{}.amazonaws.com", c.region);
        let mut request = CloudHttpRequest {
            url: format!("https://{host}/"),
            headers: headers("application/x-www-form-urlencoded"),
            body,
        };
        sign_aws(&mut request, &host, &c.region, now, credentials)?;
        let response = self.exchanger.send(request).await?;
        parse_aws_response(response_body(&response)?, now, expiry(now, ttl)?)
    }
    /// Exchange GCP IAM scopes, requiring an exact subset of the target allowlist.
    ///
    /// # Errors
    /// Invalid scopes, bearer, provider response or lifetime.
    pub async fn issue_gcp(
        &self,
        target: &TargetConfig,
        scopes: &[String],
        ttl: u64,
        now: u64,
        bearer: &SecretText,
    ) -> Result<JitCredential, JitError> {
        let TargetProvider::GcpIam(c) = target.provider() else {
            return Err(JitError::InvalidConfig);
        };
        let selected = subset(scopes, &c.scopes)?;
        let ttl = target.clamp_ttl(ttl)?;
        let mut request = CloudHttpRequest {
            url: format!(
                "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{}:generateAccessToken",
                c.service_account
            ),
            headers: headers("application/json"),
            body: Zeroizing::new(
                serde_json::to_vec(
                    &serde_json::json!({"scope": selected, "lifetime": format!("{ttl}s")}),
                )
                .map_err(|_| JitError::InvalidConfig)?,
            ),
        };
        request.headers.insert(
            "authorization".into(),
            secret(format!("Bearer {}", bearer.expose())),
        );
        let response = self.exchanger.send(request).await?;
        parse_gcp_response(response_body(&response)?, now, expiry(now, ttl)?)
    }
    /// Exchange an Azure client secret or workload assertion.
    ///
    /// # Errors
    /// Invalid scopes, exchange failures, or provider lifetime beyond the request.
    pub async fn issue_azure(
        &self,
        target: &TargetConfig,
        scopes: &[String],
        ttl: u64,
        now: u64,
        credential: &SecretText,
    ) -> Result<JitCredential, JitError> {
        let TargetProvider::AzureOidc(c) = target.provider() else {
            return Err(JitError::InvalidConfig);
        };
        let selected = subset(scopes, &c.scopes)?.join(" ");
        let ttl = target.clamp_ttl(ttl)?;
        let mut pairs = vec![
            ("grant_type", "client_credentials"),
            ("client_id", c.client_id.as_str()),
            ("scope", selected.as_str()),
        ];
        if c.federated {
            pairs.push((
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ));
            pairs.push(("client_assertion", credential.expose()));
        } else {
            pairs.push(("client_secret", credential.expose()));
        }
        let request = CloudHttpRequest {
            url: format!(
                "https://{}/{}/oauth2/v2.0/token",
                c.authority_host, c.tenant
            ),
            headers: headers("application/x-www-form-urlencoded"),
            body: form(&pairs),
        };
        let response = self.exchanger.send(request).await?;
        // The ceiling remains anchored to the original request. Sample actual
        // receipt time, including scheduling delay before this future started.
        let receipt = self.clock.unix_time_nanos()?.max(i128::from(now) * SECOND);
        let received_at = u64::try_from(
            receipt
                .checked_add(SECOND - 1)
                .ok_or(JitError::InvalidResponse)?
                / SECOND,
        )
        .map_err(|_| JitError::InvalidResponse)?;
        parse_azure_response(response_body(&response)?, received_at, expiry(now, ttl)?)
    }
    /// Stateless provider sessions cannot be individually revoked. Record the
    /// logical marker; consumers must stop using it and wait for provider expiry.
    pub fn revoke(&self, lease: &mut JitLease) {
        lease.revoke_logically();
    }
}
fn subset<'a>(requested: &'a [String], allowed: &'a [String]) -> Result<&'a [String], JitError> {
    let selected = if requested.is_empty() {
        allowed
    } else {
        requested
    };
    if selected.len() > 32
        || selected.iter().any(|s| !allowed.contains(s))
        || selected
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != selected.len()
    {
        return Err(JitError::PolicyDenied);
    }
    Ok(selected)
}
fn hmac(key: &[u8], message: &[u8]) -> Result<Zeroizing<Vec<u8>>, JitError> {
    let mut h = Hmac::<Sha256>::new_from_slice(key).map_err(|_| JitError::Crypto)?;
    h.update(message);
    Ok(Zeroizing::new(h.finalize().into_bytes().to_vec()))
}
fn sign_aws(
    request: &mut CloudHttpRequest,
    host: &str,
    region: &str,
    now: u64,
    credentials: &AwsCredentials,
) -> Result<(), JitError> {
    let date =
        OffsetDateTime::from_unix_timestamp(i64::try_from(now).map_err(|_| JitError::InvalidTtl)?)
            .map_err(|_| JitError::InvalidTtl)?;
    let stamp = date
        .format(time::macros::format_description!(
            "[year][month][day]T[hour][minute][second]Z"
        ))
        .map_err(|_| JitError::InvalidTtl)?;
    let day = &stamp[..8];
    request.headers.insert("host".into(), secret(host.into()));
    request
        .headers
        .insert("x-amz-date".into(), secret(stamp.clone()));
    if let Some(token) = &credentials.session_token {
        request
            .headers
            .insert("x-amz-security-token".into(), secret(token.expose().into()));
    }
    // Reject whitespace/control characters to keep signed and transmitted header
    // values identical, and prevent malformed credential scopes.
    if !crate::types::ascii_name(credentials.access_key_id.expose(), 1, 128, b"")
        || credentials.secret_access_key.expose().is_empty()
        || request.headers.values().any(|v| {
            v.expose()
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        })
    {
        return Err(JitError::MissingCredential);
    }
    let signed_headers = request
        .headers
        .keys()
        .cloned()
        .collect::<Vec<_>>()
        .join(";");
    let mut canonical_headers = Zeroizing::new(String::new());
    for (key, value) in &request.headers {
        canonical_headers.push_str(key);
        canonical_headers.push(':');
        canonical_headers.push_str(value.expose());
        canonical_headers.push('\n');
    }
    let canonical = Zeroizing::new(format!(
        "POST\n/\n\n{}\n{signed_headers}\n{}",
        canonical_headers.as_str(),
        hex(&Sha256::digest(&request.body))
    ));
    let scope = format!("{day}/{region}/sts/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
        hex(&Sha256::digest(canonical.as_bytes()))
    );
    let prefix = Zeroizing::new(format!("AWS4{}", credentials.secret_access_key.expose()));
    let day_key = hmac(prefix.as_bytes(), day.as_bytes())?;
    let region_key = hmac(&day_key, region.as_bytes())?;
    let service_key = hmac(&region_key, b"sts")?;
    let signing_key = hmac(&service_key, b"aws4_request")?;
    let signature = hmac(&signing_key, string_to_sign.as_bytes())?;
    request.headers.insert(
        "authorization".into(),
        secret(format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={}",
            credentials.access_key_id.expose(),
            hex(&signature)
        )),
    );
    Ok(())
}
fn bounded(bytes: &[u8]) -> Result<(), JitError> {
    if bytes.len() > MAX_CLOUD_BODY_BYTES {
        Err(JitError::InvalidResponse)
    } else {
        Ok(())
    }
}
fn parsed_expiry(s: &str, now: u64, ceiling: u64) -> Result<u64, JitError> {
    let nanos = OffsetDateTime::parse(s, &Rfc3339)
        .map_err(|_| JitError::InvalidResponse)?
        .unix_timestamp_nanos();
    if nanos <= i128::from(now) * SECOND || nanos > i128::from(ceiling) * SECOND {
        return Err(JitError::InvalidResponse);
    }
    // Round accepted fractional expiry upward for non-secret lease metadata.
    u64::try_from((nanos + SECOND - 1) / SECOND).map_err(|_| JitError::InvalidResponse)
}
fn check_expiry(end: u64, now: u64, ceiling: u64) -> Result<u64, JitError> {
    if end <= now || end > ceiling {
        Err(JitError::InvalidResponse)
    } else {
        Ok(end)
    }
}
fn valid_token(token: &SecretText) -> Result<(), JitError> {
    if token.expose().is_empty()
        || token.expose().len() > 64 * 1024
        || token.expose().chars().any(char::is_control)
    {
        return Err(JitError::InvalidResponse);
    }
    Ok(())
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct AwsFields {
    access_key_id: SecretText,
    secret_access_key: SecretText,
    session_token: SecretText,
    expiration: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct AwsJson {
    credentials: AwsFields,
}
/// Parse bounded STS XML or JSON, rejecting expired or overlong sessions.
///
/// # Errors
/// Malformed/oversized response, missing credentials, or invalid lifetime.
pub fn parse_aws_response(bytes: &[u8], now: u64, ceiling: u64) -> Result<JitCredential, JitError> {
    bounded(bytes)?;
    let fields = if bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{') {
        serde_json::from_slice::<AwsJson>(bytes)
            .map_err(|_| JitError::InvalidResponse)?
            .credentials
    } else {
        parse_aws_xml(bytes)?
    };
    valid_token(&fields.access_key_id)?;
    valid_token(&fields.secret_access_key)?;
    valid_token(&fields.session_token)?;
    let expires_at = parsed_expiry(&fields.expiration, now, ceiling)?;
    let mut result = JitCredential::token(fields.session_token, expires_at);
    result.access_key_id = Some(fields.access_key_id);
    result.secret_access_key = Some(fields.secret_access_key);
    result.session_token = result.secret.take();
    Ok(result)
}
fn parse_aws_xml(bytes: &[u8]) -> Result<AwsFields, JitError> {
    use quick_xml::{Reader, events::Event};
    let mut reader = Reader::from_reader(bytes);
    let mut stack: Vec<Vec<u8>> = Vec::new();
    let mut fields: BTreeMap<Vec<u8>, SecretText> = BTreeMap::new();
    let mut root_seen = false;
    loop {
        match reader.read_event().map_err(|_| JitError::InvalidResponse)? {
            Event::Start(e) => {
                if stack.len() >= 16 {
                    return Err(JitError::InvalidResponse);
                }
                if stack.is_empty() {
                    if root_seen || e.local_name().as_ref() != "AssumeRoleResponse" {
                        return Err(JitError::InvalidResponse);
                    }
                    root_seen = true;
                }
                stack.push(e.local_name().as_ref().as_bytes().to_vec());
            }
            Event::Text(e) => {
                if stack.len() == 4
                    && stack[0] == b"AssumeRoleResponse"
                    && stack[1] == b"AssumeRoleResult"
                    && stack[2] == b"Credentials"
                {
                    let name = stack[3].clone();
                    if matches!(
                        name.as_slice(),
                        b"AccessKeyId" | b"SecretAccessKey" | b"SessionToken" | b"Expiration"
                    ) {
                        let value = quick_xml::escape::unescape(e.as_ref())
                            .map_err(|_| JitError::InvalidResponse)?;
                        if fields.insert(name, secret(value.into_owned())).is_some() {
                            return Err(JitError::InvalidResponse);
                        }
                    }
                } else if stack.is_empty() && !e.as_ref().bytes().all(|b| b.is_ascii_whitespace()) {
                    return Err(JitError::InvalidResponse);
                }
            }
            Event::End(_) => {
                stack.pop().ok_or(JitError::InvalidResponse)?;
            }
            Event::Eof => break,
            Event::Decl(_) | Event::Comment(_) => {}
            Event::Empty(_) if !stack.is_empty() => {}
            // No DTD, entity expansion, CDATA, or processing instructions.
            _ => return Err(JitError::InvalidResponse),
        }
    }
    if !stack.is_empty() {
        return Err(JitError::InvalidResponse);
    }
    let mut take = |name: &[u8]| fields.remove(name).ok_or(JitError::InvalidResponse);
    Ok(AwsFields {
        access_key_id: take(b"AccessKeyId")?,
        secret_access_key: take(b"SecretAccessKey")?,
        session_token: take(b"SessionToken")?,
        expiration: take(b"Expiration")?.expose().into(),
    })
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GcpResponse {
    access_token: SecretText,
    expire_time: String,
}
/// Parse bounded IAM Credentials JSON.
///
/// # Errors
/// Malformed/oversized response or invalid credential/lifetime.
pub fn parse_gcp_response(bytes: &[u8], now: u64, ceiling: u64) -> Result<JitCredential, JitError> {
    bounded(bytes)?;
    let response: GcpResponse =
        serde_json::from_slice(bytes).map_err(|_| JitError::InvalidResponse)?;
    valid_token(&response.access_token)?;
    let expires_at = parsed_expiry(&response.expire_time, now, ceiling)?;
    Ok(JitCredential::token(response.access_token, expires_at))
}
#[derive(Deserialize)]
struct AzureResponse {
    access_token: SecretText,
    expires_in: u64,
    token_type: String,
}
/// Parse bounded OAuth JSON; `now` is response receipt time rounded upward.
/// Only bearer tokens with bounded lifetimes qualify.
///
/// # Errors
/// Malformed/oversized response or invalid credential/lifetime.
pub fn parse_azure_response(
    bytes: &[u8],
    now: u64,
    ceiling: u64,
) -> Result<JitCredential, JitError> {
    bounded(bytes)?;
    let response: AzureResponse =
        serde_json::from_slice(bytes).map_err(|_| JitError::InvalidResponse)?;
    valid_token(&response.access_token)?;
    if !response.token_type.eq_ignore_ascii_case("bearer") {
        return Err(JitError::InvalidResponse);
    }
    let end = now
        .checked_add(response.expires_in)
        .ok_or(JitError::InvalidResponse)?;
    Ok(JitCredential::token(
        response.access_token,
        check_expiry(end, now, ceiling)?,
    ))
}

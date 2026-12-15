//! Bounded opaque-object transports. URLs are configured by the operator only.
//!
//! Object keys here are operator-configured storage keys, validated with
//! [`crate::validate_path`]; they are distinct from user-facing Mark 2
//! [`crate::SecretKey`] addresses, which the stores above translate before
//! dispatch.
use crate::{MAX_OBJECT_BYTES, RemoteError, validate_path};
use async_trait::async_trait;
use std::{collections::BTreeMap, time::Duration};
use zeroize::Zeroizing;

/// Opaque object transport. No provider diagnostics escape this boundary.
#[async_trait]
pub trait ObjectStore: Send + Sync {
    /// Fetch at most eight MiB.
    async fn get(&self, key: &str) -> Result<Zeroizing<Vec<u8>>, RemoteError>;
    /// Replace an object once.
    async fn put(&self, key: &str, bytes: Zeroizing<Vec<u8>>) -> Result<(), RemoteError>;
    /// Remove an object.
    async fn delete(&self, key: &str) -> Result<(), RemoteError>;
}

/// In-process object transport for tests.
#[derive(Default)]
pub struct MemoryObjectStore(tokio::sync::RwLock<BTreeMap<String, Zeroizing<Vec<u8>>>>);

#[async_trait]
impl ObjectStore for MemoryObjectStore {
    async fn get(&self, key: &str) -> Result<Zeroizing<Vec<u8>>, RemoteError> {
        validate_path(key)?;
        self.0
            .read()
            .await
            .get(key)
            .cloned()
            .ok_or(RemoteError::NotFound)
    }
    async fn put(&self, key: &str, bytes: Zeroizing<Vec<u8>>) -> Result<(), RemoteError> {
        validate_path(key)?;
        if bytes.len() > MAX_OBJECT_BYTES {
            return Err(RemoteError::Invalid);
        }
        self.0.write().await.insert(key.into(), bytes);
        Ok(())
    }
    async fn delete(&self, key: &str) -> Result<(), RemoteError> {
        validate_path(key)?;
        self.0
            .write()
            .await
            .remove(key)
            .ok_or(RemoteError::NotFound)?;
        Ok(())
    }
}

/// Validate an operator-supplied transport URL. Query credentials are forbidden.
///
/// # Errors
/// Rejects userinfo, fragments, queries, plaintext except explicit numeric loopback.
pub fn validate_url(raw: &str, loopback_test: bool) -> Result<url::Url, RemoteError> {
    let u = url::Url::parse(raw).map_err(|_| RemoteError::Invalid)?;
    if !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
        || u.host_str().is_none()
        || !(u.scheme() == "https"
            || (loopback_test
                && u.scheme() == "http"
                && matches!(u.host_str(), Some("127.0.0.1" | "[::1]" | "::1"))))
    {
        return Err(RemoteError::Invalid);
    }
    Ok(u)
}

/// HTTPS object adapter with a bearer credential read at each operation.
pub struct HttpBearerObjectStore {
    base: url::Url,
    credential_env: Option<String>,
    client: reqwest::Client,
}

impl HttpBearerObjectStore {
    /// Construct a no-proxy/no-redirect transport.
    ///
    /// # Errors
    /// Invalid URL or TLS configuration.
    pub fn new(
        url: &str,
        credential_env: Option<String>,
        loopback_test: bool,
    ) -> Result<Self, RemoteError> {
        let base = validate_url(url, loopback_test)?;
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| RemoteError::Unavailable)?;
        Ok(Self {
            base,
            credential_env,
            client,
        })
    }
    fn url(&self, key: &str) -> Result<url::Url, RemoteError> {
        validate_path(key)?;
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|()| RemoteError::Invalid)?
            .pop_if_empty()
            .extend(key.split('/'));
        Ok(url)
    }
    async fn request(
        &self,
        method: reqwest::Method,
        key: &str,
        bytes: Zeroizing<Vec<u8>>,
        headers: reqwest::header::HeaderMap,
    ) -> Result<Zeroizing<Vec<u8>>, RemoteError> {
        if bytes.len() > MAX_OBJECT_BYTES {
            return Err(RemoteError::Invalid);
        }
        let mut req = self.client.request(method, self.url(key)?).headers(headers);
        if let Some(env) = &self.credential_env {
            req = req.bearer_auth(crate::factory::env_secret(env)?.as_str());
        }
        // reqwest takes ownership of the outbound body. Retain the source in a
        // zeroizing buffer; the body copy lives only for the request.
        let mut response = req
            .body(bytes.to_vec())
            .send()
            .await
            .map_err(|_| RemoteError::Unavailable)?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(RemoteError::NotFound);
        }
        if !response.status().is_success() {
            return Err(RemoteError::Unavailable);
        }
        if response
            .content_length()
            .is_some_and(|n| n > MAX_OBJECT_BYTES as u64)
        {
            return Err(RemoteError::Unavailable);
        }
        let mut out = Zeroizing::new(Vec::new());
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| RemoteError::Unavailable)?
        {
            if chunk.len() > MAX_OBJECT_BYTES - out.len() {
                return Err(RemoteError::Unavailable);
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }
}

#[async_trait]
impl ObjectStore for HttpBearerObjectStore {
    async fn get(&self, key: &str) -> Result<Zeroizing<Vec<u8>>, RemoteError> {
        self.request(
            reqwest::Method::GET,
            key,
            Zeroizing::new(vec![]),
            reqwest::header::HeaderMap::default(),
        )
        .await
    }
    async fn put(&self, key: &str, bytes: Zeroizing<Vec<u8>>) -> Result<(), RemoteError> {
        self.request(
            reqwest::Method::PUT,
            key,
            bytes,
            reqwest::header::HeaderMap::default(),
        )
        .await?;
        Ok(())
    }
    async fn delete(&self, key: &str) -> Result<(), RemoteError> {
        self.request(
            reqwest::Method::DELETE,
            key,
            Zeroizing::new(vec![]),
            reqwest::header::HeaderMap::default(),
        )
        .await?;
        Ok(())
    }
}

/// Pure-Rust S3 `SigV4` object transport; no SDK and no credential cache.
pub struct S3SigV4ObjectStore {
    transport: HttpBearerObjectStore,
    region: String,
    access_key_env: String,
    secret_key_env: String,
    session_token_env: Option<String>,
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// Canonical S3 URI path using AWS's unreserved-byte encoding.
/// The URL parser has already escaped the request path; avoid double encoding.
#[must_use]
pub fn s3_canonical_path(path: &str) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for b in percent_encoding::percent_decode_str(path) {
        if b.is_ascii_alphanumeric() || b"-_.~/".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}
fn mac(key: &[u8], bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, RemoteError> {
    use hmac::{Hmac, KeyInit, Mac};
    let mut m = Hmac::<sha2::Sha256>::new_from_slice(key).map_err(|_| RemoteError::Invalid)?;
    m.update(bytes);
    Ok(Zeroizing::new(m.finalize().into_bytes().to_vec()))
}

impl S3SigV4ObjectStore {
    /// Endpoint includes bucket prefix; keys are appended as path segments.
    ///
    /// # Errors
    /// Rejects unsafe URL and invalid signing region.
    pub fn new(
        endpoint: &str,
        region: String,
        access_key_env: String,
        secret_key_env: String,
        session_token_env: Option<String>,
        loopback_test: bool,
    ) -> Result<Self, RemoteError> {
        if region.is_empty()
            || !region
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(RemoteError::Invalid);
        }
        Ok(Self {
            transport: HttpBearerObjectStore::new(endpoint, None, loopback_test)?,
            region,
            access_key_env,
            secret_key_env,
            session_token_env,
        })
    }
    async fn request(
        &self,
        method: reqwest::Method,
        key: &str,
        bytes: Zeroizing<Vec<u8>>,
    ) -> Result<Zeroizing<Vec<u8>>, RemoteError> {
        use sha2::{Digest, Sha256};
        use time::macros::format_description;
        if bytes.len() > MAX_OBJECT_BYTES {
            return Err(RemoteError::Invalid);
        }
        let url = self.transport.url(key)?;
        let now = time::OffsetDateTime::now_utc();
        let stamp = now
            .format(format_description!(
                "[year][month][day]T[hour][minute][second]Z"
            ))
            .map_err(|_| RemoteError::Unavailable)?;
        let date = &stamp[..8];
        let scope = format!("{date}/{}/s3/aws4_request", self.region);
        let access = crate::factory::env_secret(&self.access_key_env)?;
        let secret = crate::factory::env_secret(&self.secret_key_env)?;
        let token = self
            .session_token_env
            .as_deref()
            .map(crate::factory::env_secret)
            .transpose()?;
        let payload_hash = hex(&Sha256::digest(&bytes));
        let host = match url.port() {
            Some(p) => format!("{}:{p}", url.host_str().ok_or(RemoteError::Invalid)?),
            None => url.host_str().ok_or(RemoteError::Invalid)?.into(),
        };
        let mut canonical_headers = Zeroizing::new(format!(
            "host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{stamp}\n"
        ));
        let mut signed = String::from("host;x-amz-content-sha256;x-amz-date");
        if let Some(token) = &token {
            if token.chars().any(char::is_whitespace) {
                return Err(RemoteError::Invalid);
            }
            canonical_headers.push_str("x-amz-security-token:");
            canonical_headers.push_str(token.as_str());
            canonical_headers.push('\n');
            signed.push_str(";x-amz-security-token");
        }
        let canonical = Zeroizing::new(format!(
            "{}\n{}\n\n{}\n{signed}\n{payload_hash}",
            method.as_str(),
            s3_canonical_path(url.path()),
            canonical_headers.as_str()
        ));
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
            hex(&Sha256::digest(canonical.as_bytes()))
        );
        let initial = Zeroizing::new(format!("AWS4{}", secret.as_str()));
        let date_key = mac(initial.as_bytes(), date.as_bytes())?;
        let region_key = mac(&date_key, self.region.as_bytes())?;
        let service_key = mac(&region_key, b"s3")?;
        let signing_key = mac(&service_key, b"aws4_request")?;
        let signature = mac(&signing_key, string_to_sign.as_bytes())?;
        let auth = Zeroizing::new(format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={}",
            access.as_str(),
            hex(&signature)
        ));
        let mut headers = reqwest::header::HeaderMap::new();
        for (name, value) in [
            ("host", host.as_str()),
            ("x-amz-date", &stamp),
            ("x-amz-content-sha256", &payload_hash),
            ("authorization", auth.as_str()),
        ] {
            let mut value =
                reqwest::header::HeaderValue::from_str(value).map_err(|_| RemoteError::Invalid)?;
            value.set_sensitive(true);
            headers.insert(reqwest::header::HeaderName::from_static(name), value);
        }
        if let Some(token) = token {
            let mut h =
                reqwest::header::HeaderValue::from_str(&token).map_err(|_| RemoteError::Invalid)?;
            h.set_sensitive(true);
            headers.insert("x-amz-security-token", h);
        }
        self.transport.request(method, key, bytes, headers).await
    }
}

#[async_trait]
impl ObjectStore for S3SigV4ObjectStore {
    async fn get(&self, key: &str) -> Result<Zeroizing<Vec<u8>>, RemoteError> {
        self.request(reqwest::Method::GET, key, Zeroizing::new(vec![]))
            .await
    }
    async fn put(&self, key: &str, bytes: Zeroizing<Vec<u8>>) -> Result<(), RemoteError> {
        self.request(reqwest::Method::PUT, key, bytes).await?;
        Ok(())
    }
    async fn delete(&self, key: &str) -> Result<(), RemoteError> {
        self.request(reqwest::Method::DELETE, key, Zeroizing::new(vec![]))
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn s3_uri_encoding_and_hmac_sha256_vector() {
        assert_eq!(
            super::s3_canonical_path("/bucket/a b+%E2%82%AC"),
            "/bucket/a%20b%2B%E2%82%AC"
        );
        // Public RFC 4231 test case 1, not a credential.
        let actual = super::mac(&[0x0b; 20], b"Hi There").unwrap();
        assert_eq!(
            super::hex(&actual),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }
}

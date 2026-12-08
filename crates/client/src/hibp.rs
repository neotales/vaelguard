//! Offline SHA-1 breach checks and strictly opt-in online HIBP k-anonymity range checks.

use std::path::Path;
use std::time::Duration;

use vaelguard_core::SecretBytes;
use vaelguard_seal::{
    BreachResult, MAX_HIBP_RANGE_BODY_BYTES, check_password_offline as seal_check_offline,
    ensure_breach_check_allowed, parse_hibp_range_response, sha1_prefix_and_suffix,
};
use zeroize::Zeroizing;

use crate::error::ClientError;

const HIBP_RANGE_BASE: &str = "https://api.pwnedpasswords.com/range/";
const HIBP_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const HIBP_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Check `password` offline against a sorted `40HEX:COUNT` HIBP hashlist file (`<= 8 KiB` RAM).
///
/// # Errors
/// Returns [`ClientError::Seal`] if the hashlist path is invalid, symlinked, or malformed.
pub fn check_password_offline(
    password: &SecretBytes,
    hashlist_path: &Path,
) -> Result<BreachResult, ClientError> {
    check_password_offline_for_mode(password, hashlist_path, false)
}

/// FIPS-aware offline SHA-1 breach check (`fips_mode = true` fails closed with
/// [`ClientError::FipsDisallowed`]).
///
/// # Errors
/// Returns [`ClientError::FipsDisallowed`] when `fips_mode == true`, or [`ClientError`] on
/// invalid/symlinked hashlist path or malformed records.
pub fn check_password_offline_for_mode(
    password: &SecretBytes,
    hashlist_path: &Path,
    fips_mode: bool,
) -> Result<BreachResult, ClientError> {
    ensure_breach_check_allowed(fips_mode)?;
    Ok(seal_check_offline(password, hashlist_path)?)
}

/// Strictly opt-in online HIBP k-anonymity range check (`GET https://api.pwnedpasswords.com/range/<5HEX>`).
///
/// Sends ONLY the 5-character uppercase SHA-1 prefix with `Add-Padding: true`, disables HTTP
/// redirects, enforces a 5s request timeout, and streams the response bounded to `<= 2 MiB` into
/// a [`Zeroizing<Vec<u8>>`] buffer before matching the 35-character suffix locally.
///
/// # Errors
/// Returns [`ClientError::Transport`], [`ClientError::HttpStatus`], or [`ClientError::Decode`] on
/// network or response bound errors.
pub async fn check_password_online_hibp(
    password: &SecretBytes,
) -> Result<BreachResult, ClientError> {
    check_password_online_hibp_for_mode(password, false).await
}

/// FIPS-aware online HIBP k-anonymity range check (`fips_mode = true` fails closed with
/// [`ClientError::FipsDisallowed`]).
///
/// # Errors
/// Returns [`ClientError::FipsDisallowed`] when `fips_mode == true`, or [`ClientError`] on
/// network/HTTP/response bound errors.
pub async fn check_password_online_hibp_for_mode(
    password: &SecretBytes,
    fips_mode: bool,
) -> Result<BreachResult, ClientError> {
    ensure_breach_check_allowed(fips_mode)?;
    let split = sha1_prefix_and_suffix(password);
    // Workspace intentionally standardizes on the `ring` rustls provider (no OpenSSL / aws-lc-rs).
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(HIBP_CONNECT_TIMEOUT)
        .timeout(HIBP_REQUEST_TIMEOUT)
        .build()
        .map_err(|_| ClientError::Transport)?;
    check_password_online_hibp_with_base(&client, HIBP_RANGE_BASE, &split).await
}

/// Internal testable helper accepting a custom range endpoint base URL (e.g. local mock server).
pub(crate) async fn check_password_online_hibp_with_base(
    client: &reqwest::Client,
    base_url: &str,
    split: &vaelguard_seal::BreachHashSplit,
) -> Result<BreachResult, ClientError> {
    let url = format!("{base_url}{}", split.prefix());
    let mut resp = client
        .get(&url)
        .header("Add-Padding", "true")
        .header("User-Agent", "vaelguard-client")
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                ClientError::Timeout("hibp request timed out")
            } else {
                ClientError::Transport
            }
        })?;

    let status = resp.status().as_u16();
    if status != 200 {
        return Err(ClientError::HttpStatus(status));
    }

    if let Some(cl) = resp.content_length()
        && cl > MAX_HIBP_RANGE_BODY_BYTES as u64
    {
        return Err(ClientError::Decode);
    }

    let mut body = Zeroizing::new(Vec::new());
    while let Some(chunk) = resp.chunk().await.map_err(|_| ClientError::Transport)? {
        if body
            .len()
            .checked_add(chunk.len())
            .is_none_or(|n| n > MAX_HIBP_RANGE_BODY_BYTES)
        {
            return Err(ClientError::Decode);
        }
        body.extend_from_slice(&chunk);
    }

    let count = parse_hibp_range_response(split.suffix_str(), &body)?;
    Ok(BreachResult {
        compromised: count.is_some(),
        count: count.unwrap_or(0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::extract::Path as AxumPath;
    use axum::http::HeaderMap;
    use axum::routing::get;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn hibp_range_helper_sends_5hex_prefix_and_padding_header() {
        let pw = SecretBytes::from_slice(b"correct-horse-hibp-probe");
        let split = sha1_prefix_and_suffix(&pw);
        let expected_prefix = split.prefix().to_owned();
        let expected_suffix = split.suffix_str().to_owned();

        let app = Router::new().route(
            "/{prefix}",
            get(move |AxumPath(p): AxumPath<String>, headers: HeaderMap| {
                let exp_p = expected_prefix.clone();
                let exp_s = expected_suffix.clone();
                async move {
                    assert_eq!(p, exp_p);
                    assert_eq!(
                        headers.get("add-padding").and_then(|v| v.to_str().ok()),
                        Some("true")
                    );
                    format!("{exp_s}:77\r\n00000000000000000000000000000000000:0\r\n")
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("client");
        let res = check_password_online_hibp_with_base(&client, &format!("http://{addr}/"), &split)
            .await
            .expect("online check");
        assert!(res.compromised);
        assert_eq!(res.count, 77);
    }
}

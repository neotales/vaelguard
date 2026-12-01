//! Fuzz `vaelsguard_server::parse_auth_channel` (dual-channel auth, mixed-auth rejection,
//! exact redacted `Debug`), `/api/v1/**` query/filter parsers (`parse_items_query`,
//! `parse_changes_query`, `parse_audit_query`, `parse_purge_query`, `parse_row_version_query`,
//! `parse_delete_secret_query`, `parse_optional_secret_id_query`), `parse_composite_link_id`,
//! `decode_key_hex`, and `WireSecretBytes`/`Base64Bytes` JSON deserialization.

#![no_main]
#![forbid(unsafe_code)]

use axum::http::{HeaderMap, HeaderValue, header};
use libfuzzer_sys::fuzz_target;
use vaelsguard_core::api::{Base64Bytes, MAX_WIRE_BYTES, WireSecretBytes};
use vaelsguard_server::{
    AuthChannel, AuthChannelError, MAX_PAGE_LIMIT, MAX_SEARCH_QUERY_BYTES, VersionSelector,
    decode_key_hex, parse_audit_query, parse_auth_channel, parse_changes_query,
    parse_composite_link_id, parse_delete_secret_query, parse_items_query,
    parse_optional_secret_id_query, parse_purge_query, parse_row_version_query,
    parse_version_selector,
};

fn assert_exact_redacted_debug(ch: &AuthChannel) {
    let dbg = format!("{ch:?}");
    match ch {
        AuthChannel::Session {
            token,
            has_cookie_header,
        } => {
            assert!(!token.is_empty());
            assert_eq!(
                dbg,
                format!(
                    "AuthChannel::Session {{ token: \"[redacted]\", has_cookie_header: {has_cookie_header} }}"
                )
            );
        }
        AuthChannel::ApiKey {
            token,
            has_cookie_header,
        } => {
            assert!(!has_cookie_header);
            assert!(!token.is_empty());
            assert!(
                !token
                    .as_bytes()
                    .iter()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            );
            assert_eq!(
                dbg,
                format!(
                    "AuthChannel::ApiKey {{ token: \"[redacted]\", has_cookie_header: {has_cookie_header} }}"
                )
            );
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(hv) = HeaderValue::from_bytes(data) {
        // 1. Cookie header only
        let mut cookie_headers = HeaderMap::new();
        cookie_headers.insert(header::COOKIE, hv.clone());
        if let Ok(ch) = parse_auth_channel(&cookie_headers, "neotales.session") {
            assert_exact_redacted_debug(&ch);
        }

        // 2. Authorization header only
        let mut bearer_headers = HeaderMap::new();
        bearer_headers.insert(header::AUTHORIZATION, hv.clone());
        if let Ok(ch) = parse_auth_channel(&bearer_headers, "neotales.session") {
            assert_exact_redacted_debug(&ch);
        }

        // 3. x-api-key header only
        let mut xkey_headers = HeaderMap::new();
        xkey_headers.insert("x-api-key", hv.clone());
        if let Ok(ch) = parse_auth_channel(&xkey_headers, "neotales.session") {
            assert_exact_redacted_debug(&ch);
        }

        // 4. Dual API key headers (Authorization + x-api-key) MUST fail with MalformedHeader.
        let mut dual_api = HeaderMap::new();
        dual_api.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer k1"));
        dual_api.insert("x-api-key", hv.clone());
        assert_eq!(
            parse_auth_channel(&dual_api, "neotales.session"),
            Err(AuthChannelError::MalformedHeader)
        );
    }

    // 5. Arbitrary Cookie paired with arbitrary Authorization / x-api-key MUST fail (MixedAuth or MalformedHeader).
    let (left, right) = data.split_at(data.len() / 2);
    if let (Ok(cookie_hv), Ok(api_hv)) = (
        HeaderValue::from_bytes(left),
        HeaderValue::from_bytes(right),
    ) {
        let mut mixed_xkey = HeaderMap::new();
        mixed_xkey.insert(header::COOKIE, cookie_hv.clone());
        mixed_xkey.insert("x-api-key", api_hv.clone());
        assert!(matches!(
            parse_auth_channel(&mixed_xkey, "neotales.session"),
            Err(AuthChannelError::MixedAuth | AuthChannelError::MalformedHeader)
        ));

        let mut mixed_bearer = HeaderMap::new();
        mixed_bearer.insert(header::COOKIE, cookie_hv);
        mixed_bearer.insert(header::AUTHORIZATION, api_hv);
        assert!(matches!(
            parse_auth_channel(&mixed_bearer, "neotales.session"),
            Err(AuthChannelError::MixedAuth | AuthChannelError::MalformedHeader)
        ));
    }

    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(items_filter) = parse_items_query(text)
            && let Some(q) = &items_filter.q
        {
            assert!(q.len() <= MAX_SEARCH_QUERY_BYTES);
            assert!(!q.bytes().any(|b| b < 0x20 || b == 0x7F));
        }

        if let Ok(changes_filter) = parse_changes_query(text) {
            assert!((1..=MAX_PAGE_LIMIT).contains(&changes_filter.limit));
        }

        if let Ok(audit_filter) = parse_audit_query(text) {
            assert!((1..=MAX_PAGE_LIMIT).contains(&audit_filter.limit));
        }

        let _ = parse_purge_query(text);
        let _ = parse_row_version_query(text);
        let _ = parse_delete_secret_query(text);
        let _ = parse_optional_secret_id_query(text);
        let _ = parse_composite_link_id(text);
        match parse_version_selector(text) {
            Ok(VersionSelector::Latest) => assert_eq!(text, "latest"),
            Ok(VersionSelector::Num(n)) => assert!(n >= 1),
            Ok(VersionSelector::Id(_)) | Err(_) => {}
        }

        if let Some(key) = decode_key_hex(text) {
            assert_eq!(format!("{key:?}"), "KeyBytes([redacted])");
        }
    }

    if let Ok(secret_bytes) = serde_json::from_slice::<WireSecretBytes>(data) {
        assert!(secret_bytes.as_secret().len() <= MAX_WIRE_BYTES);
        assert_eq!(format!("{secret_bytes:?}"), "WireSecretBytes([redacted])");
    }
    if let Ok(b64_bytes) = serde_json::from_slice::<Base64Bytes>(data) {
        assert!(b64_bytes.0.len() <= MAX_WIRE_BYTES);
    }
});

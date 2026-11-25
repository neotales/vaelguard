//! Fuzz `decode_hex`, `presented_key` (API-key header parsing), and
//! `normalized_email` invariants.

#![no_main]

use axum::body::Body;
use axum::http::{Request, header};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = header::HeaderValue::from_bytes(data) {
        let auth_request = Request::builder()
            .header(header::AUTHORIZATION, value.clone())
            .body(Body::empty())
            .expect("a request with a valid authorization header");
        if let Some(key) = neotales_x_auth_axum::presented_key(&auth_request) {
            let raw = value.to_str().expect("presented_key requires valid utf-8");
            assert!(raw.starts_with("Bearer ") || raw.starts_with("bearer "));
            assert!(!key.is_empty());
            assert!(
                !key.bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            );
            assert_eq!(key.len(), raw.len() - "Bearer ".len());
        }

        let api_key_request = Request::builder()
            .header("x-api-key", value.clone())
            .body(Body::empty())
            .expect("a request with a valid x-api-key header");
        if let Some(key) = neotales_x_auth_axum::presented_key(&api_key_request) {
            let raw = value
                .to_str()
                .expect("presented_key requires valid utf-8");
            assert!(!key.is_empty());
            assert!(
                !key.bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            );
            assert_eq!(key.as_str(), raw);
        }

        let dual_request = Request::builder()
            .header(header::AUTHORIZATION, value.clone())
            .header("x-api-key", value)
            .body(Body::empty())
            .expect("a request with both headers");
        assert!(neotales_x_auth_axum::presented_key(&dual_request).is_none());
    }

    if let Ok(text) = std::str::from_utf8(data) {
        let decoded = navault_server::decode_hex(text);
        let valid_hex = text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit());
        assert_eq!(decoded.is_some(), valid_hex);
        if let Some(key) = decoded {
            assert_eq!(key.as_bytes().len(), navault_server::KEY_LEN);
            assert_eq!(format!("{key:?}"), "DigestKey([redacted])");
        }

        if let Ok(normalized) = neotales_x_auth::normalized_email(text) {
            assert!(normalized.len() <= 254);
            assert!(
                !normalized
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control())
            );
            let (local, domain) = normalized.split_once('@').expect("normalized email has @");
            assert!(!local.is_empty());
            assert!(!domain.is_empty());
            assert!(!domain.contains('@'));
            assert_eq!(
                neotales_x_auth::normalized_email(&normalized),
                Ok(normalized.clone())
            );
        }
    }
});

//! Fuzz `vaelsguard_server::parse_auth_channel` (dual-channel auth, mixed-auth rejection,
//! redacted `Debug`) and `/api/v1/**` query/filter parsers (`parse_items_query`,
//! `parse_changes_query`, `parse_audit_query`, `parse_purge_query`, `parse_optional_item_id_query`).

#![no_main]

use axum::http::{HeaderMap, HeaderValue, header};
use libfuzzer_sys::fuzz_target;
use vaelsguard_server::{
    AuthChannel, AuthChannelError, MAX_PAGE_LIMIT, MAX_SEARCH_QUERY_BYTES, parse_audit_query,
    parse_auth_channel, parse_changes_query, parse_items_query, parse_optional_item_id_query,
    parse_purge_query,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(hv) = HeaderValue::from_bytes(data) {
        // 1. Cookie header only
        let mut cookie_headers = HeaderMap::new();
        cookie_headers.insert(header::COOKIE, hv.clone());
        if let Ok(ch) = parse_auth_channel(&cookie_headers, "neotales.session") {
            let dbg = format!("{ch:?}");
            assert!(dbg.contains("[redacted]"));
            if let AuthChannel::Session { token, .. } = &ch {
                assert!(!token.is_empty());
                assert!(!dbg.contains(token.as_str()));
            }
        }

        // 2. Authorization header only
        let mut bearer_headers = HeaderMap::new();
        bearer_headers.insert(header::AUTHORIZATION, hv.clone());
        if let Ok(ch) = parse_auth_channel(&bearer_headers, "neotales.session") {
            let dbg = format!("{ch:?}");
            assert!(dbg.contains("[redacted]"));
            if let AuthChannel::ApiKey {
                token,
                has_cookie_header,
            } = &ch
            {
                assert!(!has_cookie_header);
                assert!(!token.is_empty());
                assert!(
                    !token
                        .as_bytes()
                        .iter()
                        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
                );
                assert!(!dbg.contains(token.as_str()));
            }
        }

        // 3. Mixed session cookie + API key MUST always fail (MixedAuth or MalformedHeader).
        let mut mixed = HeaderMap::new();
        mixed.insert(
            header::COOKIE,
            HeaderValue::from_static("neotales.session=sess123"),
        );
        mixed.insert("x-api-key", hv.clone());
        let res = parse_auth_channel(&mixed, "neotales.session");
        assert!(matches!(
            res,
            Err(AuthChannelError::MixedAuth | AuthChannelError::MalformedHeader)
        ));

        let mut mixed_bearer = HeaderMap::new();
        mixed_bearer.insert(
            header::COOKIE,
            HeaderValue::from_static("neotales.session=sess123"),
        );
        mixed_bearer.insert(header::AUTHORIZATION, hv);
        let res2 = parse_auth_channel(&mixed_bearer, "neotales.session");
        assert!(matches!(
            res2,
            Err(AuthChannelError::MixedAuth | AuthChannelError::MalformedHeader)
        ));
    }

    if let Ok(query_str) = std::str::from_utf8(data) {
        if let Ok(items_filter) = parse_items_query(query_str)
            && let Some(q) = &items_filter.q
        {
            assert!(q.len() <= MAX_SEARCH_QUERY_BYTES);
            assert!(!q.bytes().any(|b| b < 0x20 || b == 0x7F));
        }

        if let Ok(changes_filter) = parse_changes_query(query_str) {
            assert!((1..=MAX_PAGE_LIMIT).contains(&changes_filter.limit));
        }

        if let Ok(audit_filter) = parse_audit_query(query_str) {
            assert!((1..=MAX_PAGE_LIMIT).contains(&audit_filter.limit));
        }

        let _ = parse_purge_query(query_str);
        let _ = parse_optional_item_id_query(query_str);
    }
});

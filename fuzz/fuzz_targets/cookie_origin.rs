//! Fuzz cookie parsing (`Cookie` header splitting), strict `Origin` matching,
//! and strict `Host` header allowlist parsing.

#![no_main]

use axum::body::Body;
use axum::http::{Request, header};
use libfuzzer_sys::fuzz_target;

const ORIGIN_HOSTS: [&str; 6] = [
    "http://localhost",
    "http://127.0.0.1",
    "http://[::1]",
    "http://localhost:8787",
    "http://127.0.0.1:8787",
    "http://[::1]:8787",
];

const ALLOWED_HOSTS: [&str; 3] = ["127.0.0.1:8787", "localhost:8787", "[::1]:8787"];

fn assert_strict_origin_rejections(text: &str) {
    for allowed in ORIGIN_HOSTS {
        if let Some(authority) = text
            .strip_prefix("http://")
            .or_else(|| text.strip_prefix("https://"))
        {
            let has_path = authority.contains('/');
            let has_query = authority.contains('?');
            let has_fragment = authority.contains('#');
            let has_userinfo = authority.contains('@');
            if has_path || has_query || has_fragment || has_userinfo {
                assert!(!vaelsguard_server::origin_matches(allowed, text));
            }
        }
        // Zero port, leading-zero port, path, query, and suffix attacks must always fail.
        for bad in [
            format!("{allowed}:0"),
            format!("{allowed}:00080"),
            format!("{allowed}/path"),
            format!("{allowed}?q=1"),
            format!("{allowed}#frag"),
            format!("{allowed}.evil.test"),
        ] {
            assert!(
                !vaelsguard_server::origin_matches(allowed, &bad),
                "accepted malformed origin {bad:?} for {allowed:?}"
            );
        }
        if allowed.ends_with(":8787") && !text.is_empty() {
            let suffixed = format!("{allowed}{text}");
            assert!(
                !vaelsguard_server::origin_matches(allowed, &suffixed),
                "accepted suffixed origin {suffixed:?} for {allowed:?}"
            );
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = header::HeaderValue::from_bytes(data) {
        let single = Request::builder()
            .header(header::COOKIE, value.clone())
            .body(Body::empty())
            .expect("a request with a valid header value");
        if let Some(parsed) = vaelsguard_server::cookie(&single, "neotales.session") {
            assert!(!parsed.contains(';'));
            assert_eq!(parsed, parsed.trim());
        }

        // HTTP/2 split Cookie headers: second header carries the target cookie.
        let split = Request::builder()
            .header(header::COOKIE, "other=1")
            .header(header::COOKIE, value)
            .body(Body::empty())
            .expect("a request with split cookie headers");
        if let Some(parsed) = vaelsguard_server::cookie(&split, "neotales.session") {
            assert!(!parsed.contains(';'));
            assert_eq!(parsed, parsed.trim());
        }
    }

    if let Ok(text) = std::str::from_utf8(data) {
        for allowed in ORIGIN_HOSTS {
            if vaelsguard_server::origin_matches(allowed, text) {
                let rest = text
                    .strip_prefix("http://")
                    .or_else(|| text.strip_prefix("https://"))
                    .expect("matched origin must have http(s) scheme");
                assert!(!rest.contains('/'));
                assert!(!rest.contains('?'));
                assert!(!rest.contains('#'));
                assert!(!rest.contains('@'));
                assert!(!rest.ends_with(":0"));
            }
        }
        assert_strict_origin_rejections(text);

        for allowed in ALLOWED_HOSTS {
            let matched = vaelsguard_server::host_matches(allowed, text);
            assert_eq!(matched, text.eq_ignore_ascii_case(allowed));
            assert!(!vaelsguard_server::host_matches(
                allowed,
                &format!("{text}/path")
            ));
            assert!(!vaelsguard_server::host_matches(
                allowed,
                &format!("{text}?q=1")
            ));
            assert!(!vaelsguard_server::host_matches(
                allowed,
                &format!("user@{text}")
            ));
            assert!(!vaelsguard_server::host_matches(allowed, "127.0.0.1:0"));
            assert!(!vaelsguard_server::host_matches(allowed, "127.0.0.1:00080"));
        }
    }
});

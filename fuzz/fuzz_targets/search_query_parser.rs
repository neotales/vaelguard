#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    if let Ok(raw) = std::str::from_utf8(data) {
        if let Ok(query) = vaelguard_server::search_query::parse_search_query(raw) {
            assert!(raw.len() <= 2048);
            assert!(query.q.len() <= 256);
            assert!(!query.q.chars().any(char::is_control));
            assert!((1..=200).contains(&query.limit));
            assert!(
                query
                    .expiring_within_days
                    .is_none_or(|days| (1..=365).contains(&days))
            );
        }
    }
});

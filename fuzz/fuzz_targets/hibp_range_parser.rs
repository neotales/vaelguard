//! Fuzz bounded HIBP k-anonymity range response parsing.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaelsguard_seal::{parse_hex40_count_line, parse_hibp_range_response};

fuzz_target!(|data: &[u8]| {
    if let Ok(Some((hex, _count))) = parse_hex40_count_line(data) {
        assert!(hex.iter().all(u8::is_ascii_hexdigit));
    }
    if data.len() >= 35
        && let Ok(suffix) = std::str::from_utf8(&data[..35])
    {
        if let Ok(Some(count)) = parse_hibp_range_response(suffix, &data[35..]) {
            assert!(count >= 1);
        }
    }
    let fixed_suffix = "0123456789ABCDEF0123456789ABCDEF012";
    if let Ok(Some(count)) = parse_hibp_range_response(fixed_suffix, data) {
        assert!(count >= 1);
    }
});

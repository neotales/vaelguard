//! Fuzz canonical ACL permission JSON, agent allowed-field manifests, RFC3339 timestamps, and SQLite open paths.

#![no_main]

use std::path::Path;

use libfuzzer_sys::fuzz_target;
use vaelguard_core::{
    encode_agent_allowed_fields, encode_canonical_permissions, format_rfc3339_micros,
    parse_agent_allowed_fields, parse_canonical_permissions, parse_rfc3339_micros,
};
use vaelguard_store::sqlite::validate_sqlite_open_path;

fuzz_target!(|data: &[u8]| {
    // 1. Validate raw OsStr bytes on Unix (non-UTF-8 paths must never bypass checks).
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let path = Path::new(OsStr::from_bytes(data));
        if let Ok(is_disk) = validate_sqlite_open_path(path) {
            assert!(!data.is_empty());
            assert!(!data.contains(&0));
            assert!(!(data.len() >= 5 && data[..5].eq_ignore_ascii_case(b"file:")));
            assert_eq!(is_disk, data != b":memory:");
        }
    }

    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };

    #[cfg(not(unix))]
    {
        let _ = validate_sqlite_open_path(Path::new(raw));
    }

    // 2. Canonical ACL permission JSON parser.
    if let Ok(caps) = parse_canonical_permissions(raw) {
        let reencoded = encode_canonical_permissions(&caps).expect("valid caps re-encode");
        let reparsed = parse_canonical_permissions(&reencoded).expect("canonical JSON re-parses");
        assert_eq!(reparsed, caps);
    }

    // 3. Agent allowed-field manifest JSON parser (Mark 2 replacement for the
    // removed KV field-manifest codec).
    if let Ok(fields) = parse_agent_allowed_fields(raw) {
        assert!(fields.len() <= 64);
        for f in &fields {
            assert!(!f.is_empty() && f.len() <= 128);
            assert!(!f.bytes().any(|b| b < 0x20 || b == 0x7F));
            assert!(!f.chars().any(char::is_control));
        }
        let _ = encode_agent_allowed_fields(&fields).expect("parsed manifest re-encodes");
    }

    // 4. Microsecond-floored RFC3339 timestamp parser.
    if let Ok(ts) = parse_rfc3339_micros(raw)
        && let Ok(formatted) = format_rfc3339_micros(ts)
    {
        let reparsed = parse_rfc3339_micros(&formatted).expect("formatted timestamp re-parses");
        assert_eq!(reparsed, ts);
    }
});

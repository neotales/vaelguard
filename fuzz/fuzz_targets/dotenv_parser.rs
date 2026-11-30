//! Fuzz `.env` byte-cursor parser (`parse_dotenv_bytes`), variable key validation,
//! size/entry/value bounds, and redacted `Debug` output for literal secrets.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaelsguard_client::{
    DotenvValue, MAX_DOTENV_BYTES, MAX_DOTENV_ENTRIES, MAX_DOTENV_VALUE_BYTES, parse_dotenv_bytes,
    validate_dotenv_key,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(entries) = parse_dotenv_bytes(data) {
        assert!(data.len() <= MAX_DOTENV_BYTES);
        assert!(entries.len() <= MAX_DOTENV_ENTRIES);
        for entry in &entries {
            assert!(validate_dotenv_key(&entry.key).is_ok());
            if let DotenvValue::Literal(ref text) = entry.value {
                assert!(text.len() <= MAX_DOTENV_VALUE_BYTES);
                let dbg = format!("{entry:?}");
                assert!(dbg.contains("[redacted]"));
            }
        }
    }

    if let Ok(s) = std::str::from_utf8(data) {
        let _ = validate_dotenv_key(s);
    }
});

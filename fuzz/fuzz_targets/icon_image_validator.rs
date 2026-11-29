//! Fuzz custom icon image validation, decompression-bomb limits, and PNG canonicalization.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaelsguard_core::{MAX_ICON_BYTES, MAX_ICON_DIMENSION, validate_and_normalize_icon};

fuzz_target!(|data: &[u8]| {
    if let Ok(normalized) = validate_and_normalize_icon(data) {
        assert!(data.len() <= MAX_ICON_BYTES);
        assert!(!normalized.png_bytes.is_empty() && normalized.png_bytes.len() <= MAX_ICON_BYTES);
        assert!((1..=MAX_ICON_DIMENSION).contains(&u32::from(normalized.width)));
        assert!((1..=MAX_ICON_DIMENSION).contains(&u32::from(normalized.height)));
        assert!(normalized.png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

        // Re-validating canonical output must always succeed with identical dimensions.
        let second = validate_and_normalize_icon(&normalized.png_bytes)
            .expect("canonical PNG re-validates cleanly");
        assert_eq!(second.width, normalized.width);
        assert_eq!(second.height, normalized.height);
    }
});

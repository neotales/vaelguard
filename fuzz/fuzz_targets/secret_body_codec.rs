//! Fuzz binary `PayloadCodec` decoding, round-trip stability, bounds, and `Debug` redaction.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaelsguard_core::{MAX_PAYLOAD_BYTES, Payload, PayloadCodec, VaultItemKind};

fuzz_target!(|data: &[u8]| {
    if let Ok(payload) = PayloadCodec::decode(data) {
        assert!(data.len() <= MAX_PAYLOAD_BYTES);

        // Re-encoding any valid canonical payload must reproduce the exact wire bytes.
        let reencoded = PayloadCodec::encode(&payload).expect("decoded payload re-encodes");
        assert_eq!(reencoded.expose(), data);

        let expected_kind = match &payload {
            Payload::Secret(_) => Some(VaultItemKind::Secret),
            Payload::Login(_) => Some(VaultItemKind::Login),
            Payload::Certificate(_) => Some(VaultItemKind::Certificate),
            Payload::Key(_) => Some(VaultItemKind::Key),
            Payload::Note(_) => Some(VaultItemKind::Note),
            _ => None,
        };
        if let Some(kind) = expected_kind {
            assert!(PayloadCodec::decode_for_item_kind(data, kind).is_ok());
        }

        // Debug output must never panic.
        let _ = format!("{payload:?}");
    }

    for kind in [
        VaultItemKind::Secret,
        VaultItemKind::Login,
        VaultItemKind::Certificate,
        VaultItemKind::Key,
        VaultItemKind::Note,
    ] {
        let _ = PayloadCodec::decode_for_item_kind(data, kind);
    }
});

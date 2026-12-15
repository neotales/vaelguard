//! Fuzz Mark 2 `VGPM2` frame and fixed-size sealed-body decoders.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaelguard_core::{PrincipalKeyBackupBody, Vgpm2Codec, WrappedDekBody, WrappedLocalMkBody};

fuzz_target!(|data: &[u8]| {
    if let Ok(payload) = Vgpm2Codec::decode(data) {
        let encoded = Vgpm2Codec::encode(&payload).expect("decoded payload re-encodes");
        let encoded = encoded.expose();
        assert_eq!(encoded, data);
        let reparsed = Vgpm2Codec::decode(encoded).expect("encoded payload decodes");
        let reencoded = Vgpm2Codec::encode(&reparsed).expect("re-decoded payload re-encodes");
        assert_eq!(reencoded.expose(), encoded);
    }

    for tag in 1..=5 {
        let _ = Vgpm2Codec::decode_expected(data, tag);
    }
    let _ = WrappedDekBody::decode(data);
    let _ = WrappedLocalMkBody::decode(data);
    let _ = PrincipalKeyBackupBody::decode(data);

    if matches!(data.first(), Some(0x01..=0x03)) {
        assert!(Vgpm2Codec::decode(data).is_err());
    }
});

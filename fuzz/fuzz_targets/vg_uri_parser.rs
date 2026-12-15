//! Fuzz Mark 2 `vg://` addresses, key/selector parsers, URL validation, and tag pairs.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaelguard_core::{
    AttachmentKey, FieldKey, GroupPrefix, MAX_VG_URI_WIRE_BYTES, MountSlug, PathSegment, SecretKey,
    VaultSecretTag, VaultSlug, VgSelector, VgUri, validate_plaintext_url,
};

fuzz_target!(|data: &[u8]| {
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };

    if let Err(error) = VgUri::parse(raw) {
        assert!(!error.to_string().contains(raw));
    } else if let Ok(uri) = VgUri::parse(raw) {
        let canonical = uri.to_string();
        assert!(canonical.len() <= MAX_VG_URI_WIRE_BYTES);
        assert_eq!(VgUri::parse(&canonical), Ok(uri));
    }

    for error in [
        VaultSlug::parse(raw).err(),
        MountSlug::parse(raw).err(),
        PathSegment::parse(raw).err(),
        GroupPrefix::parse(raw).err(),
        SecretKey::parse(raw).err(),
        FieldKey::parse(raw).err(),
        AttachmentKey::parse(raw).err(),
        VgSelector::parse(raw).err(),
    ]
    .into_iter()
    .flatten()
    {
        assert!(!error.to_string().contains(raw));
    }
    if let Err(error) = validate_plaintext_url(raw) {
        assert!(!error.to_string().contains(raw));
    }
    if let Err(error) = VaultSecretTag::parse_pair(raw) {
        assert!(!error.to_string().contains(raw));
    }
});

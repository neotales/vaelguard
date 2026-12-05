//! Fuzz `VaultPath`, `VaultSlug`, and `VgUri` parsing and key/certificate fragment refusal.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaelguard_core::{
    MAX_FOLDER_DEPTH, MAX_VAULT_PATH_BYTES, MAX_VAULT_SLUG_BYTES, VaultPath, VaultSecretKind,
    VaultSlug, VgUri, derive_canonical_path, slugify_segment,
};

fuzz_target!(|data: &[u8]| {
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };

    if let Ok(slug) = VaultSlug::parse(raw) {
        let s = slug.as_str();
        assert!(!s.is_empty() && s.len() <= MAX_VAULT_SLUG_BYTES);
        assert!(!s.starts_with('-') && !s.ends_with('-'));
        assert!(
            s.bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        );
        assert_eq!(VaultSlug::parse(s), Ok(slug));
    }

    if let Ok(path) = VaultPath::parse(raw) {
        let p = path.as_str();
        assert!(!p.is_empty() && p.len() <= MAX_VAULT_PATH_BYTES);
        assert!(!p.starts_with('/') && !p.ends_with('/'));
        assert!(!p.contains(['?', '#', '\0']));
        assert!(
            p.split('/')
                .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
        );
        assert_eq!(VaultPath::parse(p), Ok(path));
    }

    if let Ok(uri) = VgUri::parse(raw) {
        assert!(
            !matches!(
                uri.kind,
                VaultSecretKind::Key | VaultSecretKind::Certificate
            ) || uri.field.is_none(),
            "fragments on keys and certificates must always be rejected"
        );
        let formatted = uri.to_string();
        let reparsed = VgUri::parse(&formatted).expect("formatted VgUri re-parses identically");
        assert_eq!(reparsed, uri);
    }

    if let Ok(seg) = slugify_segment(raw) {
        assert!(!seg.is_empty() && seg.len() <= 128);
        assert!(seg != "." && seg != "..");
        assert!(!seg.chars().any(char::is_control));
    }

    let parts: Vec<&str> = raw.split('\n').collect();
    if let Some((&title, folders)) = parts.split_last() {
        let derived = derive_canonical_path(folders, title);
        if folders.len() > MAX_FOLDER_DEPTH {
            assert!(derived.is_err());
        } else if let Ok(vp) = derived {
            assert_eq!(VaultPath::parse(vp.as_str()), Ok(vp));
        }
    }
});

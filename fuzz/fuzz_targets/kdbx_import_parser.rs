//! Fuzz `import_bytes` against hostile KDBX bytes.
//!
//! The harness password `b"fuzz"` is a non-secret constant, not a credential.
//! This target does not embed a KDBX sample, a key, or a passphrase.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaelguard_import_kdbx::{KdbxCredentialsInput, REDACTED, import_bytes, server_limits};

fuzz_target!(|data: &[u8]| {
    let creds = KdbxCredentialsInput::password_only(b"fuzz");
    let limits = server_limits();
    match import_bytes(data, &creds, &limits) {
        Ok(bundle) => {
            let shown = format!("{bundle:?}");
            assert!(shown.contains(REDACTED), "{shown}");
            for item in bundle.list() {
                let entry = bundle
                    .get(&item.path)
                    .expect("canonical list path must resolve");
                let entry_shown = format!("{entry:?}");
                assert!(entry_shown.contains(REDACTED), "{entry_shown}");
                assert_eq!(entry.title, item.title);
            }
        }
        Err(error) => {
            let shown = error.to_string();
            assert!(!shown.contains("fuzz"));
            assert!(!shown.to_lowercase().contains("password"));
            assert!(!shown.contains(REDACTED));
        }
    }
});

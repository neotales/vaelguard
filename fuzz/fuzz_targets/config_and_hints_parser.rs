//! Fuzz XDG `config.json` parser (`parse_config_json`) and local unlock slot factor hint validator.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaelsguard_client::{
    MAX_CLIPBOARD_TTL_SECS, MAX_CONFIG_BYTES, MAX_IDLE_LOCK_SECS, MIN_CLIPBOARD_TTL_SECS,
    MIN_IDLE_LOCK_SECS, parse_config_json, validate_config,
};
use vaelsguard_core::{LocalFactorKind, validate_local_factor_hint_json};

fuzz_target!(|data: &[u8]| {
    if let Ok(cfg) = parse_config_json(data) {
        assert!(data.len() <= MAX_CONFIG_BYTES);
        assert!(
            (MIN_CLIPBOARD_TTL_SECS..=MAX_CLIPBOARD_TTL_SECS).contains(&cfg.clipboard_ttl_secs)
        );
        assert!((MIN_IDLE_LOCK_SECS..=MAX_IDLE_LOCK_SECS).contains(&cfg.idle_lock_secs));
        assert!(validate_config(&cfg).is_ok());
    }

    if let Ok(hint_str) = std::str::from_utf8(data) {
        for kind in [
            LocalFactorKind::Password,
            LocalFactorKind::KeyFile,
            LocalFactorKind::Fido2HmacSecret,
            LocalFactorKind::OsKeyring,
            LocalFactorKind::Recovery,
            LocalFactorKind::YubiKeyChallenge,
        ] {
            let _ = validate_local_factor_hint_json(kind, hint_str);
        }
    }
});

//! Fuzz `.vaelsguard.toml` parser (`parse_shell_config_toml`), `shell_trust.json` parser
//! (`parse_shell_trust_json`), `__VAELSGUARD_EXPORTED` parser (`parse_exported_env_names`),
//! and unified `validate_shell_env_var` blocklist enforcement.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaelsguard_client::{
    MAX_EXPORTED_VARS_BYTES, MAX_EXPORTED_VARS_COUNT, MAX_SHELL_CONFIG_BYTES,
    MAX_SHELL_TRUST_BYTES, MAX_SHELL_TRUST_ENTRIES, parse_exported_env_names,
    parse_shell_config_toml, parse_shell_trust_json, validate_shell_env_var,
    validate_shell_trust_store,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(cfg) = parse_shell_config_toml(data) {
        assert!(data.len() <= MAX_SHELL_CONFIG_BYTES);
        for k in cfg.env.keys() {
            assert!(validate_shell_env_var(k).is_ok());
        }
    }

    if let Ok(store) = parse_shell_trust_json(data) {
        assert!(data.len() <= MAX_SHELL_TRUST_BYTES);
        assert!(store.entries.len() <= MAX_SHELL_TRUST_ENTRIES);
        assert!(validate_shell_trust_store(&store).is_ok());
    }

    if let Ok(s) = std::str::from_utf8(data) {
        let _ = validate_shell_env_var(s);
        if let Ok(names) = parse_exported_env_names(s) {
            assert!(s.len() <= MAX_EXPORTED_VARS_BYTES);
            assert!(names.len() <= MAX_EXPORTED_VARS_COUNT);
            for name in &names {
                assert!(validate_shell_env_var(name).is_ok());
            }
        }
    }
});

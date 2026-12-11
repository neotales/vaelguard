#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(parsed) = vaelguard_server::vaelspire::parse_oidc_token_response(data) {
        assert!(!parsed.access_token.is_empty());
        assert!(parsed.access_token.len() <= vaelguard_server::vaelspire::MAX_TOKEN_BYTES);
        assert!(
            parsed
                .access_token
                .bytes()
                .all(|b| (0x21..=0x7e).contains(&b))
        );
        assert!(parsed.expires_in != Some(0));
        if let Some(id_token) = parsed.id_token.as_deref() {
            assert!(id_token.len() <= vaelguard_server::vaelspire::MAX_TOKEN_BYTES);
            assert!(id_token.bytes().all(|b| (0x21..=0x7e).contains(&b)));
        }
        let debug = format!("{parsed:?}");
        assert!(debug.contains("[redacted]"));
        if parsed.id_token.is_some() {
            assert!(debug.contains("[redacted]"));
        }
    }
    if let Ok(query) = std::str::from_utf8(data) {
        if let Ok(parsed) = vaelguard_server::vaelspire::parse_oidc_callback_query(Some(query)) {
            let debug = format!("{parsed:?}");
            for secret in parsed
                .code
                .as_deref()
                .into_iter()
                .chain(parsed.state.as_deref())
            {
                assert!(secret.len() <= 2048);
                assert!(secret.bytes().all(|byte| (0x21..=0x7e).contains(&byte)));
            }
            if let Some(error) = parsed.error.as_deref() {
                assert!(error.len() <= 2048);
                assert!(error.bytes().all(|byte| (0x21..=0x7e).contains(&byte)));
            }
            if parsed.code.is_some() || parsed.state.is_some() || parsed.error.is_some() {
                assert!(debug.contains("[redacted]"));
            }
        }
    } else {
        let _ = vaelguard_server::vaelspire::parse_oidc_callback_query(None);
    }
});

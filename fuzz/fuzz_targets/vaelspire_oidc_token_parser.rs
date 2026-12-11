#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = vaelguard_server::vaelspire::parse_oidc_token_response(data);
    if let Ok(query) = std::str::from_utf8(data) {
        let _ = vaelguard_server::vaelspire::parse_oidc_callback_query(Some(query));
    } else {
        let _ = vaelguard_server::vaelspire::parse_oidc_callback_query(None);
    }
});

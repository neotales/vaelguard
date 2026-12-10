#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut headers = axum::http::HeaderMap::new();
    for (name, chunk) in [
        "x-vaelspire-user-id",
        "x-vaelspire-tenant-id",
        "x-vaelspire-auth-method",
        "x-vaelspire-roles",
        "x-vaelspire-groups",
        "x-vaelspire-is-bot",
        "x-vaelspire-actor",
        "x-vaelspire-token-binding",
    ]
    .into_iter()
    .zip(data.split(|b| *b == b'\n'))
    {
        if let Ok(value) = axum::http::HeaderValue::from_bytes(chunk) {
            headers.append(name, value);
        }
    }
    vaelguard_server::vaelspire::fuzz_parsers(data, &headers);
});

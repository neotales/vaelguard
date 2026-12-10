//! Remote paths and operator endpoint validation; no embedded credentials.
#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    let _ = vaelguard_server::backends::parse_http_secret_response(data);
    let _ = vaelguard_server::validate_upload_json(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = vaelguard_remote::validate_path(text);
        let _ = vaelguard_remote::object_store::validate_url(text, false);
        let _ = vaelguard_remote::object_store::validate_url(text, true);
        let _ = vaelguard_remote::object_store::s3_canonical_path(text);
    }
});

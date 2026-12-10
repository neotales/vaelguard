#![no_main]
#![forbid(unsafe_code)]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    let _ = vaelguard_store::ext::wrap::validate_wrap_http_json(data);
});

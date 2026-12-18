#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|bytes: &[u8]| {
    let _ = vaelkeep::pki_input::csr_identity(bytes);
});

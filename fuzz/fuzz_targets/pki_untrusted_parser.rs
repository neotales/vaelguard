#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Each parser is reached before requiring any CA key or issuer certificate.
    let _ = vaelkeep_pki::validate_csr(data);
    let _ = vaelkeep_pki::parse_and_verify_crl(data, &[]);
    let _ = vaelkeep_pki::validate_ssh_public_key(data);
});

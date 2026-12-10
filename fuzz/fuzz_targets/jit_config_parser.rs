#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use vaelguard_jit::{
    TargetConfig,
    cloud::{parse_aws_response, parse_azure_response, parse_gcp_response, validate_cloud_url},
};

fuzz_target!(|data: &[u8]| {
    if let Ok(target) = TargetConfig::parse(data) {
        let _ = target.clamp_ttl(0);
        let _ = target.clamp_ttl(u64::MAX);
    }
    // No embedded credentials: all provider material comes from fuzzer bytes.
    let _ = parse_aws_response(data, 0, 3600);
    let _ = parse_gcp_response(data, 0, 3600);
    let _ = parse_azure_response(data, 0, 3600);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = validate_cloud_url(text, false);
    }
});

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = vaelguard_server::parse_agent_proxy_request(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let allowed = vec!["api.example.com".to_owned()];
        let _ = vaelguard_server::validate_proxy_target_url("GET", text, &allowed, false);
        let _ = vaelguard::inject::parse_template_segments(text);
    }
});

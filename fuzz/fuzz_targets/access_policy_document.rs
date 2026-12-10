#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use vaelguard_access::PolicyDocument;

fuzz_target!(|data: &[u8]| {
    // Wire DTOs share the bounded API body parser; exercise their serde surfaces too.
    if data.len() <= 256 * 1024 {
        let _ = serde_json::from_slice::<vaelguard_access::CreatePolicyRequestDto>(data);
        let _ = serde_json::from_slice::<vaelguard_access::UpdatePolicyRequestDto>(data);
        let _ = serde_json::from_slice::<vaelguard_access::CreatePolicyBindingRequestDto>(data);
        let _ = serde_json::from_slice::<vaelguard_access::EvaluatePolicyRequestDto>(data);
    }
    if let Ok(document) = PolicyDocument::parse_canonical(data) {
        let canonical = document.canonical_json().expect("validated document");
        assert_eq!(canonical.as_bytes(), data);
    }
});

//! Fuzz strict `&str`-slicing `otpauth://` URI parsing, bounds, and `Debug` redaction.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaelsguard_seal::{
    MAX_OTP_SECRET_BYTES, MAX_OTPAUTH_URI_BYTES, MIN_OTP_SECRET_BYTES, OtpAuthUri, OtpKind,
};

fuzz_target!(|data: &[u8]| {
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };

    if let Ok(parsed) = OtpAuthUri::parse(raw) {
        assert!(raw.len() <= MAX_OTPAUTH_URI_BYTES);
        assert!((MIN_OTP_SECRET_BYTES..=MAX_OTP_SECRET_BYTES).contains(&parsed.secret.len()));
        assert!(matches!(parsed.digits, 6 | 8));
        assert!(!parsed.label.is_empty());
        match parsed.kind {
            OtpKind::Totp => {
                let period = parsed.period_secs.expect("TOTP always carries period");
                assert!((15..=120).contains(&period));
                assert!(parsed.counter.is_none());
            }
            OtpKind::Hotp => {
                assert!(parsed.period_secs.is_none());
                assert!(parsed.counter.is_some());
            }
        }
        let dbg = format!("{parsed:?}");
        assert!(dbg.contains("[redacted]"));
    }
});

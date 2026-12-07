#![no_main]

use std::net::{IpAddr, Ipv4Addr};

use axum::http::{HeaderMap, HeaderValue};
use libfuzzer_sys::fuzz_target;
use vaelguard_server::{
    CidrNet, TrustedProxySet, parse_forwarded_for_str, parse_forwarded_ip_token,
    parse_forwarded_proto, parse_traceparent, parse_tracestate, parse_x_forwarded_for_str,
};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };

    let _ = CidrNet::parse(s);
    let _ = parse_forwarded_ip_token(s);
    let _ = parse_x_forwarded_for_str(s);
    let _ = parse_forwarded_for_str(s);
    let _ = parse_forwarded_proto(s);
    let _ = parse_traceparent(s);
    let _ = parse_tracestate(s);

    if let Ok(hv) = HeaderValue::from_str(s) {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", hv.clone());
        headers.insert("forwarded", hv.clone());
        headers.insert("x-forwarded-proto", hv);
        if let Ok(trusted) = TrustedProxySet::parse_list(["127.0.0.1/32", "10.0.0.0/8", "::1/128"])
        {
            let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
            let _ = trusted.resolve_client_ip(peer, &headers);
            let _ = trusted.forwarded_is_https(peer, &headers);
        }
    }
});

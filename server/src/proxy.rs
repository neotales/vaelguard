//! Trusted reverse-proxy CIDR allowlist and safe `Forwarded` / `X-Forwarded-For` /
//! `X-Forwarded-Proto` header parsing.
//!
//! Forwarded headers are **strictly ignored** unless the immediate TCP peer IP belongs to the
//! configured [`TrustedProxySet`]. When trusted, hops are walked right-to-left and the first
//! non-trusted IP is returned so spoofed left-hand headers cannot override client identity.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use axum::http::HeaderMap;

/// Maximum bytes parsed from any forwarded header (`2 KiB`).
pub const MAX_FORWARDED_HEADER_BYTES: usize = 2048;
/// Maximum hops inspected in a forwarded chain (`16`).
pub const MAX_FORWARDED_HOPS: usize = 16;

/// Validated IPv4 or IPv6 CIDR block (`ip/prefix_len`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CidrNet {
    network: IpAddr,
    prefix_len: u8,
}

impl CidrNet {
    /// Parse a single IP (`"127.0.0.1"`, `"::1"`) or CIDR block (`"10.0.0.0/8"`, `"fd00::/8"`).
    ///
    /// # Errors
    /// Returns `Err(&'static str)` on malformed IP, malformed prefix length, or control characters.
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > 64
            || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F)
        {
            return Err("invalid CIDR string");
        }
        let (ip_str, prefix_opt) = match trimmed.split_once('/') {
            Some((ip, pfx)) => (ip, Some(pfx)),
            None => (trimmed, None),
        };
        let ip = IpAddr::from_str(ip_str).map_err(|_| "invalid IP address in CIDR")?;
        let max_bits: u8 = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix_len = match prefix_opt {
            None => max_bits,
            Some(pfx) => {
                if pfx.is_empty() || pfx.len() > 3 || !pfx.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("invalid CIDR prefix length");
                }
                let val: u8 = pfx.parse().map_err(|_| "invalid CIDR prefix length")?;
                if val > max_bits {
                    return Err("CIDR prefix length out of range");
                }
                val
            }
        };
        let network = mask_ip(ip, prefix_len);
        Ok(Self {
            network,
            prefix_len,
        })
    }

    /// Returns `true` if `addr` falls within this CIDR block (normalizing IPv4-mapped IPv6).
    #[must_use]
    pub fn contains(&self, addr: IpAddr) -> bool {
        let addr = normalize_ip(addr);
        match (self.network, addr) {
            (IpAddr::V4(net), IpAddr::V4(cand)) => mask_v4(cand, self.prefix_len) == net,
            (IpAddr::V6(net), IpAddr::V6(cand)) => mask_v6(cand, self.prefix_len) == net,
            _ => false,
        }
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

fn mask_ip(ip: IpAddr, prefix_len: u8) -> IpAddr {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => IpAddr::V4(mask_v4(v4, prefix_len.min(32))),
        IpAddr::V6(v6) => IpAddr::V6(mask_v6(v6, prefix_len.min(128))),
    }
}

fn mask_v4(ip: Ipv4Addr, prefix_len: u8) -> Ipv4Addr {
    if prefix_len == 0 {
        return Ipv4Addr::UNSPECIFIED;
    }
    let shift = 32u32.saturating_sub(u32::from(prefix_len));
    let mask = u32::MAX.checked_shl(shift).unwrap_or(0);
    Ipv4Addr::from(u32::from(ip) & mask)
}

fn mask_v6(ip: Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    if prefix_len == 0 {
        return Ipv6Addr::UNSPECIFIED;
    }
    let shift = 128u32.saturating_sub(u32::from(prefix_len));
    let mask = u128::MAX.checked_shl(shift).unwrap_or(0);
    Ipv6Addr::from(u128::from(ip) & mask)
}

/// Ordered allowlist of trusted reverse-proxy CIDRs.
///
/// Empty by default (no proxy headers trusted).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedProxySet {
    cidrs: Vec<CidrNet>,
}

impl TrustedProxySet {
    /// Parse a list of IP/CIDR entries into a [`TrustedProxySet`].
    ///
    /// # Errors
    /// Returns an error if any entry is malformed or more than 64 entries are supplied.
    pub fn parse_list<I, S>(entries: I) -> Result<Self, &'static str>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut cidrs = Vec::new();
        for entry in entries {
            if cidrs.len() >= 64 {
                return Err("too many trusted_proxies entries (max 64)");
            }
            cidrs.push(CidrNet::parse(entry.as_ref())?);
        }
        Ok(Self { cidrs })
    }

    /// Returns `true` when no trusted proxies are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cidrs.is_empty()
    }

    /// Returns `true` if `ip` matches any configured trusted proxy CIDR.
    #[must_use]
    pub fn is_trusted(&self, ip: IpAddr) -> bool {
        self.cidrs.iter().any(|c| c.contains(ip))
    }

    /// Resolve the effective client IP from `peer_ip` and HTTP headers.
    ///
    /// - If `peer_ip` is NOT trusted, returns `peer_ip` verbatim and ignores all forwarded headers.
    /// - If `peer_ip` IS trusted, parses RFC 7239 `Forwarded` (`for=...`) if present, otherwise
    ///   `X-Forwarded-For`, walking right-to-left and returning the first untrusted valid IP.
    ///   If every forwarded hop is trusted (or malformed/empty), returns the leftmost valid hop
    ///   or falls back to `peer_ip`.
    #[must_use]
    pub fn resolve_client_ip(&self, peer_ip: IpAddr, headers: &HeaderMap) -> IpAddr {
        let peer_ip = normalize_ip(peer_ip);
        if !self.is_trusted(peer_ip) {
            return peer_ip;
        }

        let hops = if headers.contains_key("forwarded") {
            parse_forwarded_for_headers(headers)
        } else {
            parse_x_forwarded_for_headers(headers)
        };

        if hops.is_empty() {
            return peer_ip;
        }

        // Walk right-to-left (nearest proxy -> client); first non-trusted IP is the client.
        for &hop in hops.iter().rev() {
            if !self.is_trusted(hop) {
                return hop;
            }
        }
        hops[0]
    }

    /// Resolve whether the original client connection used HTTPS (`X-Forwarded-Proto` / `Forwarded: proto=...`),
    /// honoring forwarded protocol headers ONLY when `peer_ip` is in this trusted set.
    #[must_use]
    pub fn forwarded_is_https(&self, peer_ip: IpAddr, headers: &HeaderMap) -> Option<bool> {
        if !self.is_trusted(normalize_ip(peer_ip)) {
            return None;
        }
        if let Some(val) = headers.get("forwarded").and_then(|v| v.to_str().ok())
            && let Some(proto) = parse_forwarded_proto(val)
        {
            return Some(proto.eq_ignore_ascii_case("https"));
        }
        if let Some(val) = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
        {
            let trimmed = val.trim();
            if trimmed.len() <= 32 {
                let first = trimmed.split(',').next().unwrap_or("").trim();
                if first.eq_ignore_ascii_case("https") {
                    return Some(true);
                }
                if first.eq_ignore_ascii_case("http") {
                    return Some(false);
                }
            }
        }
        None
    }
}

/// Parse an `X-Forwarded-For` header value into a bounded list of validated [`IpAddr`]s.
///
/// Fails closed (returns empty `Vec`) on malformed hops, control chars, or hop overflow
/// (`> MAX_FORWARDED_HOPS`) so nearest untrusted hops can never be silently truncated.
#[must_use]
pub fn parse_x_forwarded_for_str(raw: &str) -> Vec<IpAddr> {
    if raw.len() > MAX_FORWARDED_HEADER_BYTES || raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for part in raw.split(',') {
        if out.len() >= MAX_FORWARDED_HOPS {
            return Vec::new();
        }
        if let Some(ip) = parse_forwarded_ip_token(part) {
            out.push(normalize_ip(ip));
        } else {
            return Vec::new();
        }
    }
    out
}

fn parse_x_forwarded_for_headers(headers: &HeaderMap) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut total_bytes = 0usize;
    for hv in headers.get_all("x-forwarded-for") {
        let Ok(s) = hv.to_str() else {
            return Vec::new();
        };
        total_bytes = total_bytes.saturating_add(s.len());
        if total_bytes > MAX_FORWARDED_HEADER_BYTES {
            return Vec::new();
        }
        let parsed = parse_x_forwarded_for_str(s);
        if parsed.is_empty() {
            return Vec::new();
        }
        if out.len().saturating_add(parsed.len()) > MAX_FORWARDED_HOPS {
            return Vec::new();
        }
        out.extend(parsed);
    }
    out
}

/// Parse an RFC 7239 `Forwarded` header value into a bounded list of `for=` [`IpAddr`]s.
///
/// Requires every comma-separated element to carry exactly one unambiguous, valid `for=` IP
/// and fails closed (returns empty `Vec`) on malformed elements or hop overflow
/// (`> MAX_FORWARDED_HOPS`).
#[must_use]
pub fn parse_forwarded_for_str(raw: &str) -> Vec<IpAddr> {
    if raw.len() > MAX_FORWARDED_HEADER_BYTES || raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for element in raw.split(',') {
        if out.len() >= MAX_FORWARDED_HOPS {
            return Vec::new();
        }
        let mut found_for: Option<IpAddr> = None;
        for param in element.split(';') {
            let trimmed = param.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((k, v)) = trimmed.split_once('=') else {
                return Vec::new();
            };
            if k.trim().eq_ignore_ascii_case("for") {
                if found_for.is_some() {
                    return Vec::new();
                }
                let Some(ip) = parse_forwarded_ip_token(v) else {
                    return Vec::new();
                };
                found_for = Some(normalize_ip(ip));
            }
        }
        let Some(ip) = found_for else {
            return Vec::new();
        };
        out.push(ip);
    }
    out
}

fn parse_forwarded_for_headers(headers: &HeaderMap) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut total_bytes = 0usize;
    for hv in headers.get_all("forwarded") {
        let Ok(s) = hv.to_str() else {
            return Vec::new();
        };
        total_bytes = total_bytes.saturating_add(s.len());
        if total_bytes > MAX_FORWARDED_HEADER_BYTES {
            return Vec::new();
        }
        let parsed = parse_forwarded_for_str(s);
        if parsed.is_empty() || out.len().saturating_add(parsed.len()) > MAX_FORWARDED_HOPS {
            return Vec::new();
        }
        out.extend(parsed);
    }
    out
}

/// Extract the first `proto=` token from an RFC 7239 `Forwarded` header.
#[must_use]
pub fn parse_forwarded_proto(raw: &str) -> Option<&str> {
    if raw.len() > MAX_FORWARDED_HEADER_BYTES || raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return None;
    }
    for element in raw.split(',').take(MAX_FORWARDED_HOPS) {
        for param in element.split(';') {
            if let Some((k, v)) = param.split_once('=')
                && k.trim().eq_ignore_ascii_case("proto")
            {
                let v = v.trim().trim_matches('"');
                if v.eq_ignore_ascii_case("http") || v.eq_ignore_ascii_case("https") {
                    return Some(v);
                }
            }
        }
    }
    None
}

/// Parse a single forwarded IP token (`1.2.3.4`, `1.2.3.4:1234`, `"[2001:db8::1]:443"`, `"[2001:db8::1]"`).
#[must_use]
pub fn parse_forwarded_ip_token(raw: &str) -> Option<IpAddr> {
    let mut s = raw.trim();
    if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        s = &s[1..s.len() - 1];
    }
    if s.is_empty() || s.len() > 64 {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        if !after.is_empty() {
            let port_str = after.strip_prefix(':')?;
            let _port: u16 = port_str.parse().ok()?;
        }
        return IpAddr::from_str(host).ok();
    }
    if let Ok(ip) = IpAddr::from_str(s) {
        return Some(ip);
    }
    // Try IPv4:port
    if let Some((host, port_str)) = s.rsplit_once(':')
        && port_str.parse::<u16>().is_ok()
    {
        return Ipv4Addr::from_str(host).ok().map(IpAddr::V4);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn cidr_parsing_and_matching() {
        let net4 = CidrNet::parse("10.0.0.0/8").expect("v4 cidr");
        assert!(net4.contains(IpAddr::V4(Ipv4Addr::new(10, 42, 1, 9))));
        assert!(!net4.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));

        let net6 = CidrNet::parse("fd00::/8").expect("v6 cidr");
        assert!(net6.contains(IpAddr::from_str("fd12::1").expect("v6")));
        assert!(!net6.contains(IpAddr::from_str("2001:db8::1").expect("v6")));

        assert!(CidrNet::parse("10.0.0.1/33").is_err());
        assert!(CidrNet::parse("not-an-ip").is_err());
    }

    #[test]
    fn untrusted_peer_ignores_forwarded_headers() {
        let set = TrustedProxySet::parse_list(["127.0.0.1/32"]).expect("set");
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        let peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        assert_eq!(set.resolve_client_ip(peer, &headers), peer);
    }

    #[test]
    fn trusted_peer_walks_right_to_left_stopping_at_first_untrusted_hop() {
        let set = TrustedProxySet::parse_list(["10.0.0.0/8", "127.0.0.1"]).expect("set");
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("9.9.9.9, 198.51.100.7, 10.1.2.3"),
        );
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert_eq!(
            set.resolve_client_ip(peer, &headers),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))
        );
    }

    #[test]
    fn rfc7239_forwarded_parses_ipv6_and_proto() {
        let set = TrustedProxySet::parse_list(["127.0.0.1"]).expect("set");
        let mut headers = HeaderMap::new();
        headers.insert(
            "forwarded",
            HeaderValue::from_static("for=\"[2001:db8:cafe::17]:4711\";proto=https"),
        );
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert_eq!(
            set.resolve_client_ip(peer, &headers),
            IpAddr::from_str("2001:db8:cafe::17").expect("v6")
        );
        assert_eq!(set.forwarded_is_https(peer, &headers), Some(true));
    }
}

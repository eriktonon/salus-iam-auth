use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use url::{Host, Url};

use crate::domain::error::HttpGuardError;

pub const DEFAULT_SOVEREIGN_LAN_CIDR: &str = "10.20.30.0/24";

/// Validates that a raw target string is strictly HTTPS with no whitespace or embedded credentials.
pub fn validate_https_url(raw: &str) -> Result<Url, HttpGuardError> {
    if raw.is_empty() || raw.len() > 2048 || raw.chars().any(char::is_whitespace) {
        return Err(HttpGuardError::InvalidUrl(
            "URL must be non-empty, <= 2048 chars, and contain no whitespace".to_owned(),
        ));
    }
    let parsed = Url::parse(raw).map_err(|e| HttpGuardError::InvalidUrl(e.to_string()))?;
    if parsed.scheme() != "https" {
        return Err(HttpGuardError::InvalidUrl(
            "only https:// scheme is permitted".to_owned(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(HttpGuardError::InvalidUrl(
            "embedded credentials in URL are forbidden".to_owned(),
        ));
    }
    if parsed.host().is_none() {
        return Err(HttpGuardError::InvalidUrl("URL missing host".to_owned()));
    }
    Ok(parsed)
}

/// Dual-stack Anti-SSRF validator blocking all private, loopback, IMDS, CGNAT, ULA,
/// IPv4-mapped (`::ffff:0:0/96`), NAT64 (`64:ff9b::/96`), 6to4 (`2002::/16`), and Teredo (`2001::/32`).
pub fn validate_public_wan_ip(ip: IpAddr) -> Result<(), HttpGuardError> {
    match ip {
        IpAddr::V4(v4) => validate_public_ipv4(v4),
        IpAddr::V6(v6) => validate_public_ipv6(v6),
    }
}

fn validate_public_ipv4(ip: Ipv4Addr) -> Result<(), HttpGuardError> {
    const BLOCKED_V4: &[(&str, &str)] = &[
        ("0.0.0.0/8", "unspecified/this-network"),
        ("10.0.0.0/8", "RFC1918 private"),
        ("100.64.0.0/10", "RFC6598 CGNAT"),
        ("127.0.0.0/8", "loopback"),
        ("169.254.0.0/16", "link-local / cloud IMDS"),
        ("172.16.0.0/12", "RFC1918 private"),
        ("192.0.0.0/24", "IETF protocol assignment"),
        ("192.0.2.0/24", "TEST-NET-1"),
        ("192.88.99.0/24", "6to4 relay anycast"),
        ("192.168.0.0/16", "RFC1918 private"),
        ("198.18.0.0/15", "benchmarking"),
        ("198.51.100.0/24", "TEST-NET-2"),
        ("203.0.113.0/24", "TEST-NET-3"),
        ("224.0.0.0/4", "multicast"),
        ("240.0.0.0/4", "reserved/broadcast"),
    ];

    for (cidr, reason) in BLOCKED_V4 {
        if let Ok(net) = Ipv4Net::from_str(cidr)
            && net.contains(&ip)
        {
            return Err(HttpGuardError::SsrfBlocked(format!(
                "IPv4 {ip} blocked ({reason}: {cidr})"
            )));
        }
    }
    Ok(())
}

fn validate_public_ipv6(ip: Ipv6Addr) -> Result<(), HttpGuardError> {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return Err(HttpGuardError::SsrfBlocked(format!(
            "IPv6 {ip} blocked (unspecified/loopback/multicast)"
        )));
    }
    if ip.to_ipv4().is_some() || ip.to_ipv4_mapped().is_some() {
        return Err(HttpGuardError::SsrfBlocked(format!(
            "IPv6 {ip} blocked (IPv4-mapped/compatible forbidden on WAN)"
        )));
    }
    for (cidr, reason) in &[
        ("64:ff9b::/96", "NAT64 well-known RFC6052"),
        ("64:ff9b:1::/48", "NAT64 local-use RFC8215"),
        ("fc00::/7", "ULA RFC4193"),
        ("fe80::/10", "link-local"),
    ] {
        if let Ok(net) = Ipv6Net::from_str(cidr)
            && net.contains(&ip)
        {
            return Err(HttpGuardError::SsrfBlocked(format!(
                "IPv6 {ip} blocked ({reason}: {cidr})"
            )));
        }
    }

    let global_unicast = Ipv6Net::from_str("2000::/3")
        .map_err(|e| HttpGuardError::SsrfBlocked(format!("invalid IPv6 policy CIDR: {e}")))?;
    if !global_unicast.contains(&ip) {
        return Err(HttpGuardError::SsrfBlocked(format!(
            "IPv6 {ip} blocked (outside Global Unicast 2000::/3)"
        )));
    }

    const BLOCKED_V6_IN_GLOBAL: &[(&str, &str)] = &[
        ("2001::/32", "Teredo tunneling RFC4380"),
        ("2001:2::/48", "benchmarking RFC5180"),
        ("2001:10::/28", "ORCHID deprecated RFC4843"),
        ("2001:20::/28", "ORCHIDv2 RFC7343"),
        ("2001:db8::/32", "documentation RFC3849"),
        ("2002::/16", "6to4 tunneling RFC3056"),
        ("3fff::/20", "documentation RFC9637"),
    ];

    for (cidr, reason) in BLOCKED_V6_IN_GLOBAL {
        if let Ok(net) = Ipv6Net::from_str(cidr)
            && net.contains(&ip)
        {
            return Err(HttpGuardError::SsrfBlocked(format!(
                "IPv6 {ip} blocked ({reason}: {cidr})"
            )));
        }
    }
    Ok(())
}

/// Validates that an IP address lies strictly inside the explicit Sovereign LAN allowlist.
pub fn validate_sovereign_lan_ip(ip: IpAddr, allowlist: &[IpNet]) -> Result<(), HttpGuardError> {
    if allowlist.is_empty() {
        return Err(HttpGuardError::LanNotAllowlisted(
            "sovereign LAN allowlist is empty".to_owned(),
        ));
    }
    if allowlist.iter().any(|net| net.contains(&ip)) {
        Ok(())
    } else {
        Err(HttpGuardError::LanNotAllowlisted(format!(
            "IP {ip} is outside explicit Sovereign LAN allowlist"
        )))
    }
}

/// Static URL pre-validation for `PublicWanClient` (blocks localhost/private IP literals before DNS/TCP).
pub fn validate_public_wan_url_static(raw: &str) -> Result<Url, HttpGuardError> {
    let url = validate_https_url(raw)?;
    match url.host() {
        Some(Host::Ipv4(v4)) => validate_public_wan_ip(IpAddr::V4(v4))?,
        Some(Host::Ipv6(v6)) => validate_public_wan_ip(IpAddr::V6(v6))?,
        Some(Host::Domain(domain)) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            if lower.is_empty()
                || lower == "localhost"
                || lower.ends_with(".localhost")
                || lower.ends_with(".local")
                || lower.ends_with(".internal")
            {
                return Err(HttpGuardError::SsrfBlocked(format!(
                    "internal domain '{domain}' blocked on PublicWanClient"
                )));
            }
        }
        None => return Err(HttpGuardError::InvalidUrl("missing host".to_owned())),
    }
    Ok(url)
}

/// Static URL pre-validation for `SovereignLanClient` against explicit CIDR & DNS suffix allowlist.
pub fn validate_sovereign_lan_url_static(
    raw: &str,
    allowlist: &[IpNet],
    allowed_suffixes: &[String],
) -> Result<Url, HttpGuardError> {
    let url = validate_https_url(raw)?;
    match url.host() {
        Some(Host::Ipv4(v4)) => validate_sovereign_lan_ip(IpAddr::V4(v4), allowlist)?,
        Some(Host::Ipv6(v6)) => validate_sovereign_lan_ip(IpAddr::V6(v6), allowlist)?,
        Some(Host::Domain(domain)) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            let matched = allowed_suffixes.iter().any(|suffix| {
                let norm = suffix.trim_end_matches('.').to_ascii_lowercase();
                !norm.is_empty() && (lower == norm || lower.ends_with(&format!(".{norm}")))
            });
            if !matched {
                return Err(HttpGuardError::LanNotAllowlisted(format!(
                    "hostname '{domain}' not in Sovereign LAN domain allowlist"
                )));
            }
        }
        None => return Err(HttpGuardError::InvalidUrl("missing host".to_owned())),
    }
    Ok(url)
}

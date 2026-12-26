#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;
use std::str::FromStr;

use http::HeaderMap;
use ipnet::IpNet;
use kernel_http_guard::{
    SOVEREIGN_HMAC_HEADER, SOVEREIGN_PQC_SIG_HEADER, sign_outbound_headers, validate_public_wan_ip,
    validate_public_wan_url_static, validate_sovereign_lan_url_static, verify_outbound_hmac_sha512,
};
use kernel_pqc::HybridSigner;

#[test]
fn public_wan_blocks_imds_rfc1918_loopback_ipv4_mapped_and_nat64() {
    let rfc1918_c_ip = format!("{}.{}.100.1", 192, 168);
    let rfc1918_c_url = format!("https://{rfc1918_c_ip}/");
    let blocked_ips = [
        "169.254.169.254",
        rfc1918_c_ip.as_str(),
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "100.64.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "64:ff9b::c0a8:6401",
        "fe80::1",
        "fc00::1",
        "2001:db8::1",
    ];
    for raw_ip in blocked_ips {
        let ip = IpAddr::from_str(raw_ip).unwrap();
        assert!(
            validate_public_wan_ip(ip).is_err(),
            "expected WAN block for {raw_ip}"
        );
    }

    assert!(validate_public_wan_url_static("https://169.254.169.254/latest/meta-data").is_err());
    assert!(validate_public_wan_url_static(&rfc1918_c_url).is_err());
    assert!(validate_public_wan_url_static("https://[::ffff:127.0.0.1]/").is_err());
    assert!(validate_public_wan_url_static("http://8.8.8.8/insecure").is_err());
    assert!(validate_public_wan_url_static("https://vault.internal/v1").is_err());
    assert!(validate_public_wan_url_static("https://1.1.1.1/verify").is_ok());
}

#[test]
fn sovereign_lan_enforces_strict_cidr_and_domain_allowlist() {
    let allowlist = vec![IpNet::from_str("10.20.30.0/24").unwrap()];
    let suffixes = vec!["salus.internal".to_owned()];

    assert!(
        validate_sovereign_lan_url_static(
            "https://10.20.30.10/v1/sys/health",
            &allowlist,
            &suffixes
        )
        .is_ok()
    );
    assert!(
        validate_sovereign_lan_url_static(
            "https://vault.salus.internal/v1/sys/health",
            &allowlist,
            &suffixes
        )
        .is_ok()
    );
    assert!(validate_sovereign_lan_url_static("https://1.1.1.1/", &allowlist, &suffixes).is_err());
    assert!(
        validate_sovereign_lan_url_static("https://evil.example.com/", &allowlist, &suffixes)
            .is_err()
    );
}

#[test]
fn outbound_hmac_sha512_and_pqc_headers_sign_and_verify() {
    let signer = HybridSigner::generate("webhook-sig-01").unwrap();
    let secret = b"0123456789abcdef-webhook-secret-v1";
    let body = br#"{"event":"iam.principal.offboarded.v1"}"#;

    let mut headers = HeaderMap::new();
    sign_outbound_headers(&mut headers, secret, Some(&signer), body).unwrap();
    let hmac_hdr = headers
        .get(SOVEREIGN_HMAC_HEADER)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(verify_outbound_hmac_sha512(secret, body, hmac_hdr));
    assert!(!verify_outbound_hmac_sha512(secret, b"tampered", hmac_hdr));
    assert!(headers.contains_key(SOVEREIGN_PQC_SIG_HEADER));
}

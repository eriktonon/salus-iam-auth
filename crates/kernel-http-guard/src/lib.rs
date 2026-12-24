#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod adapters;
pub mod application;
pub mod domain;

pub use adapters::dns_resolver::{DnsGuardMode, GuardedDnsResolver};
pub use adapters::lan_client::SovereignLanClient;
pub use adapters::wan_client::PublicWanClient;
pub use application::outbound_signing::{
    SOVEREIGN_HMAC_HEADER, SOVEREIGN_PQC_SIG_HEADER, compute_outbound_hmac_sha512,
    sign_outbound_headers, verify_outbound_hmac_sha512,
};
pub use application::response::{
    HttpResponseBytes, MAX_LAN_RESPONSE_BYTES, MAX_WAN_RESPONSE_BYTES,
};
pub use domain::error::HttpGuardError;
pub use domain::policy::{
    DEFAULT_SOVEREIGN_LAN_CIDR, validate_https_url, validate_public_wan_ip,
    validate_public_wan_url_static, validate_sovereign_lan_ip, validate_sovereign_lan_url_static,
};

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use http::HeaderMap;
use ipnet::IpNet;
use kernel_pqc::build_pqc_tls_client_config;
use reqwest::redirect::Policy;

use crate::adapters::dns_resolver::{DnsGuardMode, GuardedDnsResolver};
use crate::application::response::{
    HttpResponseBytes, MAX_LAN_RESPONSE_BYTES, read_bounded_response,
};
use crate::domain::error::HttpGuardError;
use crate::domain::policy::{DEFAULT_SOVEREIGN_LAN_CIDR, validate_sovereign_lan_url_static};

/// Hardened Sovereign LAN HTTP client restricted to explicit RFC1918 allowlist + optional private Root CA (`AD-09`).
#[derive(Clone)]
pub struct SovereignLanClient {
    client: reqwest::Client,
    allowlist: Arc<Vec<IpNet>>,
    allowed_suffixes: Arc<Vec<String>>,
    strict_pqc: bool,
}

impl SovereignLanClient {
    pub fn new(
        allowlist: Vec<IpNet>,
        allowed_suffixes: Vec<String>,
        private_ca_pem: Option<&[u8]>,
        strict_pqc: bool,
        default_timeout: Duration,
    ) -> Result<Self, HttpGuardError> {
        let effective_allowlist = if allowlist.is_empty() {
            let default_net = IpNet::from_str(DEFAULT_SOVEREIGN_LAN_CIDR)
                .map_err(|e| HttpGuardError::ClientBuild(e.to_string()))?;
            vec![default_net]
        } else {
            allowlist
        };
        let allowlist_arc = Arc::new(effective_allowlist);

        let tls_cfg = build_pqc_tls_client_config(private_ca_pem, strict_pqc)
            .map_err(|e| HttpGuardError::ClientBuild(format!("LAN PQC TLS config: {e}")))?;
        let dns = GuardedDnsResolver::new(DnsGuardMode::SovereignLan(Arc::clone(&allowlist_arc)))?;

        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls_cfg)
            .dns_resolver(Arc::new(dns))
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(2))
            .timeout(default_timeout)
            .no_proxy()
            .build()
            .map_err(|e| HttpGuardError::ClientBuild(e.to_string()))?;

        Ok(Self {
            client,
            allowlist: allowlist_arc,
            allowed_suffixes: Arc::new(allowed_suffixes),
            strict_pqc,
        })
    }

    #[must_use]
    pub const fn is_strict_pqc(&self) -> bool {
        self.strict_pqc
    }

    pub fn validate_url(&self, raw_url: &str) -> Result<url::Url, HttpGuardError> {
        validate_sovereign_lan_url_static(raw_url, &self.allowlist, &self.allowed_suffixes)
    }

    pub async fn get_bytes(
        &self,
        raw_url: &str,
        headers: HeaderMap,
        timeout: Duration,
    ) -> Result<HttpResponseBytes, HttpGuardError> {
        let url = self.validate_url(raw_url)?;
        let resp = self
            .client
            .get(url)
            .headers(headers)
            .timeout(timeout)
            .send()
            .await
            .map_err(|e| HttpGuardError::Transport(e.to_string()))?;
        read_bounded_response(resp, MAX_LAN_RESPONSE_BYTES)
            .await
            .map(|r| r.with_tls_pqc_negotiated(self.strict_pqc))
    }

    pub async fn post_raw_bytes(
        &self,
        raw_url: &str,
        headers: HeaderMap,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<HttpResponseBytes, HttpGuardError> {
        let url = self.validate_url(raw_url)?;
        let resp = self
            .client
            .post(url)
            .headers(headers)
            .timeout(timeout)
            .body(body)
            .send()
            .await
            .map_err(|e| HttpGuardError::Transport(e.to_string()))?;
        read_bounded_response(resp, MAX_LAN_RESPONSE_BYTES)
            .await
            .map(|r| r.with_tls_pqc_negotiated(self.strict_pqc))
    }
}

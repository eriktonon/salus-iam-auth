use std::sync::Arc;
use std::time::Duration;

use http::HeaderMap;
use kernel_pqc::build_pqc_tls_client_config;
use reqwest::redirect::Policy;

use crate::adapters::dns_resolver::{DnsGuardMode, GuardedDnsResolver};
use crate::application::response::{
    HttpResponseBytes, MAX_WAN_RESPONSE_BYTES, read_bounded_response,
};
use crate::domain::error::HttpGuardError;
use crate::domain::policy::validate_public_wan_url_static;

/// Hardened WAN HTTP client enforcing TLS 1.3 PQC (`X25519MLKEM768`), DNS pinning, Anti-SSRF, and zero redirects (`AD-09`).
#[derive(Clone)]
pub struct PublicWanClient {
    client: reqwest::Client,
    strict_pqc: bool,
}

impl PublicWanClient {
    pub fn new(strict_pqc: bool, default_timeout: Duration) -> Result<Self, HttpGuardError> {
        let tls_cfg = build_pqc_tls_client_config(None, strict_pqc)
            .map_err(|e| HttpGuardError::ClientBuild(format!("PQC TLS config: {e}")))?;
        let dns = GuardedDnsResolver::new(DnsGuardMode::PublicWan)?;

        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls_cfg)
            .dns_resolver(Arc::new(dns))
            .redirect(Policy::none())
            .connect_timeout(Duration::from_millis(1200))
            .timeout(default_timeout)
            .no_proxy()
            .build()
            .map_err(|e| HttpGuardError::ClientBuild(e.to_string()))?;

        Ok(Self { client, strict_pqc })
    }

    #[must_use]
    pub const fn is_strict_pqc(&self) -> bool {
        self.strict_pqc
    }

    pub fn validate_url(&self, raw_url: &str) -> Result<url::Url, HttpGuardError> {
        validate_public_wan_url_static(raw_url)
    }

    pub async fn get_bytes(
        &self,
        raw_url: &str,
        headers: HeaderMap,
        timeout: Duration,
    ) -> Result<HttpResponseBytes, HttpGuardError> {
        let url = validate_public_wan_url_static(raw_url)?;
        let resp = self
            .client
            .get(url)
            .headers(headers)
            .timeout(timeout)
            .send()
            .await
            .map_err(|e| HttpGuardError::Transport(e.to_string()))?;

        read_bounded_response(resp, MAX_WAN_RESPONSE_BYTES)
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
        let url = validate_public_wan_url_static(raw_url)?;
        let resp = self
            .client
            .post(url)
            .headers(headers)
            .timeout(timeout)
            .body(body)
            .send()
            .await
            .map_err(|e| HttpGuardError::Transport(e.to_string()))?;

        read_bounded_response(resp, MAX_WAN_RESPONSE_BYTES)
            .await
            .map(|r| r.with_tls_pqc_negotiated(self.strict_pqc))
    }
}

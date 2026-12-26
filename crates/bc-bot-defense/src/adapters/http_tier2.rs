use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use http::header::CONTENT_TYPE;
use http::{HeaderMap, HeaderValue};
use kernel_http_guard::PublicWanClient;
use kernel_pqc::canonical_envelope_aad;
use kernel_types::{KernelError, TenantId, VaultRef};
use kernel_vault::SecretStorePort;
use serde::Deserialize;

use crate::domain::models::ExternalVerifierKind;
use crate::domain::ports::ExternalChallengeVerifierPort;

/// Server-side Tier 2 HTTP verifier adapter isolated strictly under `PublicWanClient` (`AD-05`).
/// Holds ZERO `PgPool` reference, enforces `timeout <= 1500 ms`, and posts RFC 3986
/// `application/x-www-form-urlencoded` bodies compatible with Cloudflare Turnstile and hCaptcha Enterprise (`F-20`).
pub struct HttpExternalChallengeVerifier {
    wan_client: PublicWanClient,
    secret_store: Arc<dyn SecretStorePort>,
    custom_endpoint_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct UpstreamSiteverifyResponse {
    success: bool,
}

impl HttpExternalChallengeVerifier {
    #[must_use]
    pub fn new(
        wan_client: PublicWanClient,
        secret_store: Arc<dyn SecretStorePort>,
        custom_endpoint_url: Option<String>,
    ) -> Self {
        Self {
            wan_client,
            secret_store,
            custom_endpoint_url,
        }
    }

    fn resolve_endpoint(&self, provider: ExternalVerifierKind) -> Result<&str, KernelError> {
        match provider {
            ExternalVerifierKind::None => {
                Err(KernelError::validation("external verifier kind is none"))
            }
            ExternalVerifierKind::CloudflareTurnstile => {
                Ok("https://challenges.cloudflare.com/turnstile/v0/siteverify")
            }
            ExternalVerifierKind::HcaptchaEnterprise => Ok("https://api.hcaptcha.com/siteverify"),
            ExternalVerifierKind::CustomHttpVerifier => self
                .custom_endpoint_url
                .as_deref()
                .ok_or_else(|| KernelError::Internal("custom verifier URL missing".to_owned())),
        }
    }

    /// Formats canonical `secret=...&response=...&remoteip=...` `application/x-www-form-urlencoded` body (`F-20`).
    #[must_use]
    pub fn encode_siteverify_form(secret: &str, response_token: &str, remote_ip: &str) -> Vec<u8> {
        format!(
            "secret={}&response={}&remoteip={}",
            percent_encode_component(secret),
            percent_encode_component(response_token),
            percent_encode_component(remote_ip)
        )
        .into_bytes()
    }
}

fn percent_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

#[async_trait]
impl ExternalChallengeVerifierPort for HttpExternalChallengeVerifier {
    async fn verify_external_token(
        &self,
        tenant_id: TenantId,
        provider: ExternalVerifierKind,
        secret_vault_ref: &VaultRef,
        token: &str,
        remote_ip: &str,
        timeout_ms: u64,
    ) -> Result<bool, KernelError> {
        let clamped_timeout = Duration::from_millis(timeout_ms.clamp(200, 1500));
        let endpoint = self.resolve_endpoint(provider)?;

        let aad = canonical_envelope_aad(
            tenant_id,
            "tier2_verifier_secret",
            secret_vault_ref.as_str(),
        );
        let secret_bytes = self.secret_store.get_secret(secret_vault_ref, &aad).await?;
        let secret_str = std::str::from_utf8(secret_bytes.as_slice())
            .map_err(|_| KernelError::Internal("invalid UTF-8 in tier2 secret".to_owned()))?;

        let payload = Self::encode_siteverify_form(secret_str, token, remote_ip);

        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );

        let resp = self
            .wan_client
            .post_raw_bytes(endpoint, headers, payload, clamped_timeout)
            .await?;

        if !resp.is_success() {
            return Err(KernelError::ServiceUnavailable(format!(
                "upstream verifier returned HTTP {}",
                resp.status
            )));
        }
        let parsed: UpstreamSiteverifyResponse = serde_json::from_slice(&resp.body)
            .map_err(|e| KernelError::ServiceUnavailable(format!("invalid upstream json: {e}")))?;
        Ok(parsed.success)
    }
}

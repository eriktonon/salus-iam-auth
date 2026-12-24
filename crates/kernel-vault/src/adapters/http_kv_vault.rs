use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderMap, HeaderValue};
use kernel_http_guard::SovereignLanClient;
use kernel_pqc::PqcSealedEnvelope;
use kernel_types::VaultRef;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::application::envelope_vault::PqcEnvelopeVault;
use crate::domain::error::VaultError;
use crate::domain::port::SecretStorePort;

/// Configuration for an HTTP KV v2 secret store compatible with HashiCorp Vault and OpenBao.
#[derive(Clone)]
pub struct HttpKvVaultConfig {
    pub base_url: String,
    pub bearer_token: Zeroizing<String>,
    pub request_timeout: Duration,
}

impl fmt::Debug for HttpKvVaultConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpKvVaultConfig")
            .field("base_url", &self.base_url)
            .field("bearer_token", &"[REDACTED]")
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

/// HTTP KV v2 secret store adapter compatible with HashiCorp Vault and OpenBao
/// (`/v1/secret/data/{path}` & `/v1/sys/health`), running strictly over `SovereignLanClient`.
pub struct HttpKvVaultAdapter {
    config: HttpKvVaultConfig,
    lan_client: SovereignLanClient,
    envelope_vault: Arc<PqcEnvelopeVault>,
}

#[derive(Debug, Serialize, Deserialize)]
struct VaultKvPayload {
    #[serde(default)]
    envelope: Option<PqcSealedEnvelope>,
}

#[derive(Debug, Deserialize)]
struct VaultReadResponse {
    data: Option<VaultKvPayload>,
}

impl HttpKvVaultAdapter {
    pub fn new(
        config: HttpKvVaultConfig,
        lan_client: SovereignLanClient,
        envelope_vault: Arc<PqcEnvelopeVault>,
    ) -> Result<Self, VaultError> {
        lan_client
            .validate_url(&config.base_url)
            .map_err(|e| VaultError::Backend(format!("invalid HTTP KV Vault URL: {e}")))?;
        Ok(Self {
            config,
            lan_client,
            envelope_vault,
        })
    }

    fn auth_headers(&self) -> Result<HeaderMap, VaultError> {
        let mut headers = HeaderMap::new();
        let bearer = Zeroizing::new(format!("Bearer {}", self.config.bearer_token.as_str()));
        let mut auth_val = HeaderValue::from_str(&bearer)
            .map_err(|e| VaultError::InvalidInput(format!("invalid vault bearer token: {e}")))?;
        auth_val.set_sensitive(true);
        headers.insert(AUTHORIZATION, auth_val);
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        Ok(headers)
    }

    fn secret_url(&self, secret_ref: &VaultRef) -> String {
        let base = self.config.base_url.trim_end_matches('/');
        format!("{base}/v1/secret/data/{}", secret_ref.vault_path())
    }
}

#[async_trait]
impl SecretStorePort for HttpKvVaultAdapter {
    async fn get_secret(
        &self,
        secret_ref: &VaultRef,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let url = self.secret_url(secret_ref);
        let headers = self.auth_headers()?;
        let resp = self
            .lan_client
            .get_bytes(&url, headers, self.config.request_timeout)
            .await
            .map_err(|e| VaultError::Backend(e.to_string()))?;

        if resp.status.as_u16() == 404 {
            return Err(VaultError::NotFound(secret_ref.to_string()));
        }
        if !resp.is_success() {
            return Err(VaultError::Backend(format!(
                "HTTP KV Vault read failed with HTTP {}",
                resp.status
            )));
        }

        let envelope = extract_sealed_envelope(&resp.body, secret_ref)?;
        self.envelope_vault.unseal(&envelope, aad)
    }

    async fn put_secret(
        &self,
        secret_ref: &VaultRef,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<(), VaultError> {
        let envelope = self.envelope_vault.seal(plaintext, aad)?;
        let body = serde_json::to_vec(&serde_json::json!({
            "data": VaultKvPayload {
                envelope: Some(envelope),
            }
        }))
        .map_err(|e| VaultError::Backend(e.to_string()))?;

        let url = self.secret_url(secret_ref);
        let headers = self.auth_headers()?;
        let resp = self
            .lan_client
            .post_raw_bytes(&url, headers, body, self.config.request_timeout)
            .await
            .map_err(|e| VaultError::Backend(e.to_string()))?;

        if !resp.is_success() {
            return Err(VaultError::Backend(format!(
                "HTTP KV Vault write failed with HTTP {}",
                resp.status
            )));
        }
        Ok(())
    }

    async fn health_check(&self) -> Result<(), VaultError> {
        let url = format!(
            "{}/v1/sys/health",
            self.config.base_url.trim_end_matches('/')
        );
        let resp = self
            .lan_client
            .get_bytes(&url, HeaderMap::new(), Duration::from_secs(2))
            .await
            .map_err(|e| VaultError::Backend(e.to_string()))?;
        if resp.is_success() {
            Ok(())
        } else {
            Err(VaultError::Backend(format!(
                "HTTP KV Vault unhealthy HTTP {}",
                resp.status
            )))
        }
    }
}

/// Extracts and enforces presence of a PQC sealed envelope from a Vault KV v2 response.
pub fn extract_sealed_envelope(
    body: &[u8],
    secret_ref: &VaultRef,
) -> Result<PqcSealedEnvelope, VaultError> {
    let parsed: VaultReadResponse = serde_json::from_slice(body)
        .map_err(|e| VaultError::Backend(format!("invalid HTTP KV Vault JSON: {e}")))?;
    let data = parsed
        .data
        .ok_or_else(|| VaultError::NotFound(secret_ref.to_string()))?;
    data.envelope.ok_or_else(|| {
        VaultError::InvalidInput(format!(
            "HTTP KV Vault secret '{secret_ref}' missing mandatory PQC sealed envelope"
        ))
    })
}

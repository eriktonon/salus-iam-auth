use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderMap, HeaderName, HeaderValue};
use kernel_http_guard::SovereignLanClient;
use kernel_pqc::PqcSealedEnvelope;
use kernel_types::VaultRef;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::application::envelope_vault::PqcEnvelopeVault;
use crate::domain::error::VaultError;
use crate::domain::port::SecretStorePort;

pub const X_VAULT_TOKEN_HEADER: &str = "x-vault-token";

/// Configuration for an HTTP KV v2 secret store compatible with HashiCorp Vault and OpenBao.
#[derive(Clone)]
pub struct HttpKvVaultConfig {
    pub base_url: String,
    pub kv_mount: String,
    pub bearer_token: Zeroizing<String>,
    pub request_timeout: Duration,
}

impl Default for HttpKvVaultConfig {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            kv_mount: "secret".to_owned(),
            bearer_token: Zeroizing::new(String::new()),
            request_timeout: Duration::from_secs(2),
        }
    }
}

impl HttpKvVaultConfig {
    #[must_use]
    pub fn new(
        base_url: impl Into<String>,
        bearer_token: Zeroizing<String>,
        request_timeout: Duration,
    ) -> Self {
        Self {
            base_url: base_url.into(),
            kv_mount: "secret".to_owned(),
            bearer_token,
            request_timeout,
        }
    }

    #[must_use]
    pub fn with_kv_mount(mut self, kv_mount: impl Into<String>) -> Self {
        self.kv_mount = kv_mount.into();
        self
    }
}

impl fmt::Debug for HttpKvVaultConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpKvVaultConfig")
            .field("base_url", &self.base_url)
            .field("kv_mount", &self.kv_mount)
            .field("bearer_token", &"[REDACTED]")
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

/// HTTP KV v2 secret store adapter compatible with HashiCorp Vault and OpenBao
/// (`/v1/{kv_mount}/data/{path}` & `/v1/sys/health?standbyok=true`), running strictly over `SovereignLanClient`.
pub struct HttpKvVaultAdapter {
    config: HttpKvVaultConfig,
    normalized_mount: String,
    lan_client: SovereignLanClient,
    envelope_vault: Arc<PqcEnvelopeVault>,
}

#[derive(Debug, Serialize, Deserialize)]
struct VaultKvPayload {
    #[serde(default)]
    envelope: Option<PqcSealedEnvelope>,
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
        let normalized_mount = normalize_kv_mount(&config.kv_mount)?;
        Ok(Self {
            config,
            normalized_mount,
            lan_client,
            envelope_vault,
        })
    }

    pub fn build_auth_headers(&self) -> Result<HeaderMap, VaultError> {
        let mut headers = HeaderMap::new();
        let raw_tok = self.config.bearer_token.as_str().trim();
        if raw_tok.is_empty() {
            return Err(VaultError::InvalidInput(
                "vault token must not be empty".to_owned(),
            ));
        }

        let bearer = Zeroizing::new(format!("Bearer {raw_tok}"));
        let mut auth_val = HeaderValue::from_str(&bearer)
            .map_err(|e| VaultError::InvalidInput(format!("invalid vault bearer token: {e}")))?;
        auth_val.set_sensitive(true);
        headers.insert(AUTHORIZATION, auth_val);

        let mut vault_tok_val = HeaderValue::from_str(raw_tok)
            .map_err(|e| VaultError::InvalidInput(format!("invalid X-Vault-Token: {e}")))?;
        vault_tok_val.set_sensitive(true);
        headers.insert(HeaderName::from_static(X_VAULT_TOKEN_HEADER), vault_tok_val);

        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        Ok(headers)
    }

    #[must_use]
    pub fn secret_data_url(&self, secret_ref: &VaultRef) -> String {
        let base = self.config.base_url.trim_end_matches('/');
        format!(
            "{base}/v1/{}/data/{}",
            self.normalized_mount,
            secret_ref.vault_path()
        )
    }

    #[must_use]
    pub fn health_url(&self) -> String {
        format!(
            "{}/v1/sys/health?standbyok=true",
            self.config.base_url.trim_end_matches('/')
        )
    }
}

fn normalize_kv_mount(raw_mount: &str) -> Result<String, VaultError> {
    let trimmed = raw_mount.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Ok("secret".to_owned());
    }
    if trimmed.contains("..")
        || trimmed.len() > 128
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-'))
    {
        return Err(VaultError::InvalidInput(
            "invalid HTTP KV Vault mount path".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

#[async_trait]
impl SecretStorePort for HttpKvVaultAdapter {
    async fn get_secret(
        &self,
        secret_ref: &VaultRef,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let url = self.secret_data_url(secret_ref);
        let headers = self.build_auth_headers()?;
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

        let url = self.secret_data_url(secret_ref);
        let headers = self.build_auth_headers()?;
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
        let url = self.health_url();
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

/// Extracts and enforces presence of a PQC sealed envelope from a Vault KV v2 response,
/// supporting both real KV v2 double-nested `data.data.envelope` and single-nested `data.envelope`.
pub fn extract_sealed_envelope(
    body: &[u8],
    secret_ref: &VaultRef,
) -> Result<PqcSealedEnvelope, VaultError> {
    let root: Value = serde_json::from_slice(body)
        .map_err(|e| VaultError::Backend(format!("invalid HTTP KV Vault JSON: {e}")))?;
    let outer_data = root
        .get("data")
        .filter(|v| !v.is_null())
        .ok_or_else(|| VaultError::NotFound(secret_ref.to_string()))?;

    if outer_data.get("data").is_some_and(Value::is_null) {
        return Err(VaultError::NotFound(secret_ref.to_string()));
    }

    let env_val = outer_data
        .get("data")
        .and_then(|inner| inner.get("envelope"))
        .filter(|v| !v.is_null())
        .or_else(|| outer_data.get("envelope").filter(|v| !v.is_null()))
        .ok_or_else(|| {
            VaultError::InvalidInput(format!(
                "HTTP KV Vault secret '{secret_ref}' missing mandatory PQC sealed envelope"
            ))
        })?;

    serde_json::from_value::<PqcSealedEnvelope>(env_val.clone()).map_err(|e| {
        VaultError::InvalidInput(format!(
            "HTTP KV Vault secret '{secret_ref}' invalid PQC sealed envelope: {e}"
        ))
    })
}

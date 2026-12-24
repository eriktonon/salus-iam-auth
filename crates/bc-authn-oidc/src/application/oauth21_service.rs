use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use kernel_pqc::fill_os_random;
use kernel_types::KernelError;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::domain::models::sha256_hex_digest;
use crate::domain::oauth_models::{
    AuthorizationCodeRecord, AuthorizeCodeInput, AuthorizeCodeIssued, ParCreatedOutput,
    ParRequestInput, ParRequestRecord, TokenGrantInput, TokenIssuedOutput,
};
use crate::domain::ports::{AuthnRepository, TenantOAuthContextPort};

/// OAuth 2.1 PAR, Authorize (PKCE `S256` mandatory), Token, Introspect & Revoke service (`AD-04`, `AD-06`).
pub struct OAuth21Service {
    pub(crate) repo: Arc<dyn AuthnRepository>,
    pub(crate) tenant_ctx: Arc<dyn TenantOAuthContextPort>,
}

impl OAuth21Service {
    #[must_use]
    pub fn new(
        repo: Arc<dyn AuthnRepository>,
        tenant_ctx: Arc<dyn TenantOAuthContextPort>,
    ) -> Self {
        Self { repo, tenant_ctx }
    }

    pub async fn create_par(
        &self,
        tenant_slug: &str,
        input: ParRequestInput,
        now: DateTime<Utc>,
    ) -> Result<ParCreatedOutput, KernelError> {
        validate_oauth21_pkce_params(
            &input.response_type,
            &input.code_challenge_method,
            &input.code_challenge,
        )?;

        let client = self
            .tenant_ctx
            .resolve_client_and_verify_secret(
                tenant_slug,
                &input.client_id,
                input.client_secret.as_deref(),
            )
            .await?;

        if client.redirect_uris.is_empty()
            || !client
                .redirect_uris
                .iter()
                .any(|u| u == &input.redirect_uri)
        {
            return Err(KernelError::validation_field(
                "redirect_uri",
                "redirect_uri does not match registered client redirect_uris",
            ));
        }

        let request_uri = format!("urn:ietf:params:oauth:request_uri:{}", Uuid::now_v7());
        let expires_at = now + Duration::seconds(60);
        self.repo
            .store_par_request(ParRequestRecord {
                id: Uuid::now_v7(),
                tenant_id: client.tenant_id,
                client_id: client.client_id,
                request_uri: request_uri.clone(),
                redirect_uri: input.redirect_uri,
                response_type: "code".to_owned(),
                scope: input.scope,
                state: input.state,
                oidc_nonce: input.nonce,
                code_challenge_s256: input.code_challenge,
                code_challenge_method: "S256".to_owned(),
                expires_at,
            })
            .await?;

        Ok(ParCreatedOutput {
            request_uri,
            expires_in: 60,
        })
    }

    pub async fn authorize_code(
        &self,
        tenant_slug: &str,
        input: AuthorizeCodeInput,
        now: DateTime<Utc>,
    ) -> Result<AuthorizeCodeIssued, KernelError> {
        let (redirect_uri, scope, state, oidc_nonce, challenge_s256) =
            if let Some(req_uri) = input.request_uri.as_deref() {
                let par = self
                    .repo
                    .consume_par_request(input.tenant_id, req_uri, now)
                    .await?
                    .ok_or_else(|| {
                        KernelError::Unauthorized(
                            "PAR request_uri invalid, consumed, or expired".to_owned(),
                        )
                    })?;
                if par.client_id != input.client_id {
                    return Err(KernelError::Unauthorized(
                        "PAR client_id mismatch".to_owned(),
                    ));
                }
                (
                    par.redirect_uri,
                    par.scope,
                    par.state,
                    par.oidc_nonce,
                    par.code_challenge_s256,
                )
            } else {
                let rt = input.response_type.as_deref().unwrap_or("");
                let method = input.code_challenge_method.as_deref().unwrap_or("");
                let chal = input.code_challenge.as_deref().unwrap_or("");
                validate_oauth21_pkce_params(rt, method, chal)?;

                let redirect = input
                    .redirect_uri
                    .ok_or_else(|| KernelError::validation_field("redirect_uri", "required"))?;
                let client = self
                    .tenant_ctx
                    .resolve_client_metadata(tenant_slug, &input.client_id)
                    .await?;
                if client.redirect_uris.is_empty()
                    || !client.redirect_uris.iter().any(|u| u == &redirect)
                {
                    return Err(KernelError::validation_field(
                        "redirect_uri",
                        "redirect_uri does not match registered client redirect_uris",
                    ));
                }
                (
                    redirect,
                    input.scope.unwrap_or_else(|| "openid".to_owned()),
                    input.state,
                    input.oidc_nonce,
                    chal.to_owned(),
                )
            };

        let mut code_bytes = [0u8; 32];
        fill_os_random(&mut code_bytes);
        let raw_code = URL_SAFE_NO_PAD.encode(code_bytes);
        let code_sha256 = sha256_hex_digest(&raw_code);
        let expires_at = now + Duration::seconds(60);

        self.repo
            .store_auth_code(AuthorizationCodeRecord {
                id: Uuid::now_v7(),
                tenant_id: input.tenant_id,
                principal_id: input.principal_id,
                session_id: input.session_id,
                client_id: input.client_id,
                code_sha256,
                redirect_uri: redirect_uri.clone(),
                scope: scope.clone(),
                oidc_nonce,
                amr: if input.amr.is_empty() {
                    vec!["pwd".to_owned()]
                } else {
                    input.amr
                },
                code_challenge_s256: challenge_s256,
                code_challenge_method: "S256".to_owned(),
                expires_at,
            })
            .await?;

        Ok(AuthorizeCodeIssued {
            code: raw_code,
            redirect_uri,
            scope,
            state,
            expires_in: 60,
        })
    }

    pub async fn exchange_token(
        &self,
        tenant_slug: &str,
        input: TokenGrantInput,
        now: DateTime<Utc>,
    ) -> Result<TokenIssuedOutput, KernelError> {
        self.execute_token_grant(tenant_slug, input, now).await
    }
}

pub fn verify_pkce_s256(
    code_verifier: &str,
    expected_challenge_s256: &str,
) -> Result<(), KernelError> {
    if !(43..=128).contains(&code_verifier.len()) {
        return Err(KernelError::Unauthorized(
            "PKCE code_verifier length must be 43..=128 chars".to_owned(),
        ));
    }
    let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
    if !bool::from(
        computed
            .as_bytes()
            .ct_eq(expected_challenge_s256.as_bytes()),
    ) {
        return Err(KernelError::Unauthorized(
            "PKCE S256 verification failed".to_owned(),
        ));
    }
    Ok(())
}

fn validate_oauth21_pkce_params(
    response_type: &str,
    method: &str,
    challenge: &str,
) -> Result<(), KernelError> {
    if response_type != "code" {
        return Err(KernelError::unprocessable_code(
            "IMPLICIT_FLOW_FORBIDDEN",
            "OAuth 2.1 strictly requires response_type=code (implicit flow forbidden)",
            None,
        ));
    }
    if method != "S256" || !(43..=128).contains(&challenge.len()) {
        return Err(KernelError::unprocessable_code(
            "PKCE_S256_MANDATORY",
            "OAuth 2.1 strictly requires code_challenge_method=S256 and 43..=128 char challenge",
            None,
        ));
    }
    Ok(())
}

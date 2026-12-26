use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use kernel_pqc::fill_os_random;
use kernel_types::KernelError;
use subtle::ConstantTimeEq;
use uuid::Uuid;

pub use crate::application::token_grants::verify_pkce_s256;
use crate::application::token_refresh::scope_allowed_by_client;
use crate::domain::models::sha256_hex_digest;
use crate::domain::oauth_models::{
    AuthorizationCodeRecord, AuthorizeCodeInput, AuthorizeCodeIssued, ParCreatedOutput,
    ParRequestInput, ParRequestRecord, TokenGrantInput, TokenIssuedOutput,
};
use crate::domain::ports::{AuthnRepository, TenantOAuthContextPort};

/// OAuth 2.1 PAR, Authorize (PKCE `S256` mandatory), DPoP, Token, UserInfo, Introspect & Revoke service (`AD-04`, `AD-06`, `AD-11`).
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

        let dpop_jkt = normalize_optional_jkt(input.dpop_jkt);
        if client.require_dpop && dpop_jkt.is_none() {
            return Err(KernelError::Unauthorized(
                "DPoP proof (dpop_jkt) is required for this OAuth client".to_owned(),
            ));
        }
        let effective_scope = intersect_client_scopes(&input.scope, &client.allowed_scopes)?;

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
                scope: effective_scope,
                state: input.state,
                oidc_nonce: input.nonce,
                code_challenge_s256: input.code_challenge,
                code_challenge_method: "S256".to_owned(),
                dpop_jkt,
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
        let client = self
            .tenant_ctx
            .resolve_client_metadata(tenant_slug, &input.client_id)
            .await?;
        let req_jkt = normalize_optional_jkt(input.dpop_jkt);

        let (redirect_uri, scope, state, oidc_nonce, challenge_s256, dpop_jkt) =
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
                if let (Some(par_jkt), Some(in_jkt)) = (&par.dpop_jkt, &req_jkt)
                    && !bool::from(par_jkt.as_bytes().ct_eq(in_jkt.as_bytes()))
                {
                    return Err(KernelError::Unauthorized(
                        "DPoP JWK thumbprint mismatch with PAR request".to_owned(),
                    ));
                }
                let effective_scope = intersect_client_scopes(&par.scope, &client.allowed_scopes)?;
                (
                    par.redirect_uri,
                    effective_scope,
                    par.state,
                    par.oidc_nonce,
                    par.code_challenge_s256,
                    par.dpop_jkt.or(req_jkt),
                )
            } else {
                let rt = input.response_type.as_deref().unwrap_or("");
                let method = input.code_challenge_method.as_deref().unwrap_or("");
                let chal = input.code_challenge.as_deref().unwrap_or("");
                validate_oauth21_pkce_params(rt, method, chal)?;

                let redirect = input
                    .redirect_uri
                    .ok_or_else(|| KernelError::validation_field("redirect_uri", "required"))?;
                if client.redirect_uris.is_empty()
                    || !client.redirect_uris.iter().any(|u| u == &redirect)
                {
                    return Err(KernelError::validation_field(
                        "redirect_uri",
                        "redirect_uri does not match registered client redirect_uris",
                    ));
                }
                let raw_scope = input.scope.as_deref().unwrap_or("openid");
                let effective_scope = intersect_client_scopes(raw_scope, &client.allowed_scopes)?;
                (
                    redirect,
                    effective_scope,
                    input.state,
                    input.oidc_nonce,
                    chal.to_owned(),
                    req_jkt,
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
                dpop_jkt,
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

pub(crate) fn normalize_optional_jkt(raw: Option<String>) -> Option<String> {
    raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

/// Intersects requested space-separated scopes against `client.allowed_scopes` when non-empty (`F-12`).
pub(crate) fn intersect_client_scopes(
    requested_raw: &str,
    allowed_scopes: &[String],
) -> Result<String, KernelError> {
    let mut requested: Vec<&str> = Vec::new();
    for tok in requested_raw.split_whitespace() {
        if !tok.is_empty() && !tok.ends_with(":*") && !requested.contains(&tok) {
            requested.push(tok);
        }
    }
    if allowed_scopes.is_empty() {
        return Ok(if requested.is_empty() {
            "openid".to_owned()
        } else {
            requested.join(" ")
        });
    }
    if requested.is_empty() {
        return Ok(allowed_scopes
            .iter()
            .filter(|s| !s.ends_with(":*"))
            .cloned()
            .collect::<Vec<_>>()
            .join(" "));
    }
    let effective: Vec<&str> = requested
        .into_iter()
        .filter(|req| scope_allowed_by_client(req, allowed_scopes))
        .collect();
    if effective.is_empty() {
        return Err(KernelError::Forbidden(
            "requested scopes are not permitted for this OAuth client".to_owned(),
        ));
    }
    Ok(effective.join(" "))
}

fn validate_oauth21_pkce_params(
    rt: &str,
    method: &str,
    challenge: &str,
) -> Result<(), KernelError> {
    if rt != "code" {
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

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use kernel_pqc::{
    JwtClaims, JwtConfirmationClaim, SUITE_SIG_EDDSA, fill_os_random, sign_eddsa_jwt,
    sign_eddsa_jwt_with_typ,
};
use kernel_types::KernelError;
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::application::oauth21_service::{OAuth21Service, normalize_optional_jkt};
use crate::domain::models::sha256_hex_digest;
use crate::domain::oauth_models::{
    OAuthClientContext, RefreshTokenRecord, TokenGrantInput, TokenIssuedOutput,
};

pub const GRANT_TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
pub const TOKEN_TYPE_PQC_HYBRID: &str = "urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt";
pub const TOKEN_TYPE_PQC_COMPOSITE_JWS: &str = "urn:ietf:params:oauth:token-type:pqc-composite-jws";
pub const TOKEN_TYPE_MLDSA65_JWS: &str = "urn:ietf:params:oauth:token-type:mldsa65-jws";

/// Computes OIDC Core §3.1.3.6 `at_hash`: Base64URL of leftmost 256 bits of `SHA-512(access_token)` (`EdDSA`/`SHA-512`).
#[must_use]
pub fn compute_oidc_at_hash_s512(access_token: &str) -> String {
    let digest = Sha512::digest(access_token.as_bytes());
    URL_SAFE_NO_PAD.encode(&digest[..32])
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

impl OAuth21Service {
    pub(crate) async fn execute_token_grant(
        &self,
        tenant_slug: &str,
        input: TokenGrantInput,
        now: DateTime<Utc>,
    ) -> Result<TokenIssuedOutput, KernelError> {
        if input.grant_type == "password" || input.grant_type == "implicit" {
            return Err(KernelError::unprocessable_code(
                "UNSUPPORTED_OAUTH21_GRANT",
                "OAuth 2.0 password and implicit grants are strictly prohibited in OAuth 2.1",
                None,
            ));
        }

        let client_id = input
            .client_id
            .as_deref()
            .ok_or_else(|| KernelError::validation_field("client_id", "client_id is required"))?;
        let client = self
            .tenant_ctx
            .resolve_client_and_verify_secret(
                tenant_slug,
                client_id,
                input.client_secret.as_deref(),
            )
            .await?;

        if !client
            .allowed_grant_types
            .iter()
            .any(|g| g == &input.grant_type)
        {
            return Err(KernelError::Forbidden(format!(
                "client '{}' is not authorized for grant_type '{}'",
                client.client_id, input.grant_type
            )));
        }

        match input.grant_type.as_str() {
            "authorization_code" => self.handle_authorization_code(&client, input, now).await,
            "refresh_token" => self.handle_refresh_token(&client, input, now).await,
            "client_credentials" => self.handle_client_credentials(&client, input, now).await,
            GRANT_TOKEN_EXCHANGE => {
                self.handle_rfc8693_token_exchange(tenant_slug, &client, input, now)
                    .await
            }
            other => Err(KernelError::validation_field(
                "grant_type",
                format!("unsupported grant_type '{other}'"),
            )),
        }
    }

    async fn handle_authorization_code(
        &self,
        client: &OAuthClientContext,
        input: TokenGrantInput,
        now: DateTime<Utc>,
    ) -> Result<TokenIssuedOutput, KernelError> {
        let raw_code = input
            .code
            .as_deref()
            .ok_or_else(|| KernelError::validation_field("code", "code is required"))?;
        let verifier = input.code_verifier.as_deref().ok_or_else(|| {
            KernelError::unprocessable_code("PKCE_S256_MANDATORY", "code_verifier required", None)
        })?;
        let redirect_uri = input.redirect_uri.as_deref().ok_or_else(|| {
            KernelError::validation_field("redirect_uri", "redirect_uri required")
        })?;

        let code_hash = sha256_hex_digest(raw_code);
        let auth_code = self
            .repo
            .consume_auth_code(client.tenant_id, &code_hash, now)
            .await?
            .ok_or_else(|| {
                KernelError::Unauthorized("authorization_code invalid or expired".to_owned())
            })?;

        if auth_code.client_id != client.client_id || auth_code.redirect_uri != redirect_uri {
            return Err(KernelError::Unauthorized(
                "code client_id or redirect_uri mismatch".to_owned(),
            ));
        }
        verify_pkce_s256(verifier, &auth_code.code_challenge_s256)?;

        let presented_jkt = normalize_optional_jkt(input.dpop_jkt);
        if let Some(ref code_jkt) = auth_code.dpop_jkt {
            let Some(ref pres) = presented_jkt else {
                return Err(KernelError::Unauthorized(
                    "DPoP proof required for DPoP-bound authorization_code".to_owned(),
                ));
            };
            if !bool::from(code_jkt.as_bytes().ct_eq(pres.as_bytes())) {
                return Err(KernelError::Unauthorized(
                    "DPoP JWK thumbprint mismatch on authorization_code".to_owned(),
                ));
            }
        }
        if client.require_dpop && presented_jkt.is_none() {
            return Err(KernelError::Unauthorized(
                "DPoP proof is mandatory for this OAuth client".to_owned(),
            ));
        }
        let bound_jkt = presented_jkt.or(auth_code.dpop_jkt);

        let signer = self
            .tenant_ctx
            .load_active_hybrid_signer(client.tenant_id)
            .await?;
        let oidc_claims = self
            .resolve_effective_oidc_claims(
                client.tenant_id,
                auth_code.principal_id,
                &auth_code.scope,
            )
            .await?;
        let ttl = client.access_token_ttl_seconds.clamp(60, 900);
        let access_jti = Uuid::now_v7().to_string();
        let now_ts = now.timestamp();

        let access_claims = JwtClaims {
            iss: client.issuer_url.clone(),
            sub: auth_code.principal_id.to_string(),
            aud: vec![client.client_id.clone()],
            exp: now_ts + ttl,
            nbf: now_ts - 5,
            iat: now_ts,
            jti: access_jti.clone(),
            tenant_id: client.tenant_id,
            scope: Some(auth_code.scope.clone()),
            amr: auth_code.amr.clone(),
            groups: oidc_claims.groups.clone(),
            roles: oidc_claims.roles.clone(),
            token_use: Some("access".to_owned()),
            cnf: bound_jkt.clone().map(|jkt| JwtConfirmationClaim { jkt }),
            ..JwtClaims::default()
        };
        let access_token = sign_eddsa_jwt_with_typ(&signer, &access_claims, "at+jwt")?;

        let id_token = if auth_code.scope.split_whitespace().any(|s| s == "openid") {
            let id_claims = JwtClaims {
                iss: client.issuer_url.clone(),
                sub: auth_code.principal_id.to_string(),
                aud: vec![client.client_id.clone()],
                exp: now_ts + ttl,
                nbf: now_ts - 5,
                iat: now_ts,
                jti: Uuid::now_v7().to_string(),
                tenant_id: client.tenant_id,
                amr: auth_code.amr.clone(),
                nonce: auth_code.oidc_nonce,
                at_hash: Some(compute_oidc_at_hash_s512(&access_token)),
                auth_time: Some(now_ts),
                email: oidc_claims.email,
                email_verified: oidc_claims.email_verified,
                name: oidc_claims.name,
                preferred_username: oidc_claims.preferred_username,
                groups: oidc_claims.groups,
                roles: oidc_claims.roles,
                token_use: Some("id".to_owned()),
                ..JwtClaims::default()
            };
            Some(sign_eddsa_jwt(&signer, &id_claims)?)
        } else {
            None
        };

        let mut rt_bytes = [0u8; 32];
        fill_os_random(&mut rt_bytes);
        let raw_refresh = URL_SAFE_NO_PAD.encode(rt_bytes);
        self.repo
            .store_refresh_token(RefreshTokenRecord {
                id: Uuid::now_v7(),
                tenant_id: client.tenant_id,
                principal_id: auth_code.principal_id,
                session_id: auth_code.session_id,
                family_id: Uuid::now_v7(),
                parent_token_id: None,
                client_id: client.client_id.clone(),
                token_sha256: sha256_hex_digest(&raw_refresh),
                scope: auth_code.scope.clone(),
                amr: auth_code.amr,
                rotation_generation: 0,
                dpop_jkt: bound_jkt.clone(),
                expires_at: now + Duration::seconds(client.refresh_token_ttl_seconds.max(3600)),
            })
            .await?;

        Ok(TokenIssuedOutput {
            access_token,
            id_token,
            refresh_token: Some(raw_refresh),
            issued_token_type: Some("urn:ietf:params:oauth:token-type:access_token".to_owned()),
            token_type: if bound_jkt.is_some() {
                "DPoP"
            } else {
                "Bearer"
            }
            .to_owned(),
            expires_in: ttl,
            scope: Some(auth_code.scope),
            jti: Some(access_jti),
            suite_id: Some(SUITE_SIG_EDDSA.to_owned()),
        })
    }
}

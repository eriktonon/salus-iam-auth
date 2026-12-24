use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use kernel_pqc::{JwtClaims, SUITE_SIG_EDDSA, fill_os_random, sign_eddsa_jwt};
use kernel_types::KernelError;
use uuid::Uuid;

use crate::application::oauth21_service::{OAuth21Service, verify_pkce_s256};
use crate::domain::models::sha256_hex_digest;
use crate::domain::oauth_models::{
    OAuthClientContext, RefreshRotationOutcome, RefreshTokenRecord, RotateRefreshInput,
    TokenGrantInput, TokenIssuedOutput,
};

pub(crate) const GRANT_TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
pub(crate) const TOKEN_TYPE_PQC_HYBRID: &str =
    "urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt";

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

        let signer = self
            .tenant_ctx
            .load_active_hybrid_signer(client.tenant_id)
            .await?;
        let ttl = client.access_token_ttl_seconds.clamp(60, 900);
        let jti = Uuid::now_v7().to_string();
        let now_ts = now.timestamp();

        let claims = JwtClaims {
            iss: client.issuer_url.clone(),
            sub: auth_code.principal_id.to_string(),
            aud: vec![client.client_id.clone()],
            exp: now_ts + ttl,
            nbf: now_ts - 5,
            iat: now_ts,
            jti: jti.clone(),
            tenant_id: client.tenant_id,
            scope: Some(auth_code.scope.clone()),
            amr: auth_code.amr.clone(),
            artifact_sha256: None,
        };
        let access_token = sign_eddsa_jwt(&signer, &claims)?;
        let id_token = sign_eddsa_jwt(&signer, &claims)?;

        let mut rt_bytes = [0u8; 32];
        fill_os_random(&mut rt_bytes);
        let raw_refresh = URL_SAFE_NO_PAD.encode(rt_bytes);
        let rt_rec = RefreshTokenRecord {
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
            expires_at: now + Duration::seconds(client.refresh_token_ttl_seconds.max(3600)),
        };
        self.repo.store_refresh_token(rt_rec).await?;

        Ok(TokenIssuedOutput {
            access_token,
            id_token: Some(id_token),
            refresh_token: Some(raw_refresh),
            issued_token_type: Some("urn:ietf:params:oauth:token-type:access_token".to_owned()),
            token_type: "Bearer".to_owned(),
            expires_in: ttl,
            scope: Some(auth_code.scope),
            jti: Some(jti),
            suite_id: Some(SUITE_SIG_EDDSA.to_owned()),
        })
    }

    async fn handle_refresh_token(
        &self,
        client: &OAuthClientContext,
        input: TokenGrantInput,
        now: DateTime<Utc>,
    ) -> Result<TokenIssuedOutput, KernelError> {
        let raw_rt = input
            .refresh_token
            .as_deref()
            .ok_or_else(|| KernelError::validation_field("refresh_token", "required"))?;
        let presented_sha = sha256_hex_digest(raw_rt);

        let mut next_bytes = [0u8; 32];
        fill_os_random(&mut next_bytes);
        let next_raw = URL_SAFE_NO_PAD.encode(next_bytes);
        let outcome = self
            .repo
            .rotate_refresh_token(RotateRefreshInput {
                tenant_id: client.tenant_id,
                client_id: client.client_id.clone(),
                presented_token_sha256: presented_sha,
                new_token_id: Uuid::now_v7(),
                new_token_sha256: sha256_hex_digest(&next_raw),
                ttl_seconds: client.refresh_token_ttl_seconds.max(3600),
                now,
            })
            .await?;

        match outcome {
            RefreshRotationOutcome::Rotated(new_rec) => {
                let signer = self
                    .tenant_ctx
                    .load_active_hybrid_signer(client.tenant_id)
                    .await?;
                let ttl = client.access_token_ttl_seconds.clamp(60, 900);
                let jti = Uuid::now_v7().to_string();
                let now_ts = now.timestamp();
                let claims = JwtClaims {
                    iss: client.issuer_url.clone(),
                    sub: new_rec.principal_id.to_string(),
                    aud: vec![client.client_id.clone()],
                    exp: now_ts + ttl,
                    nbf: now_ts - 5,
                    iat: now_ts,
                    jti: jti.clone(),
                    tenant_id: client.tenant_id,
                    scope: Some(new_rec.scope.clone()),
                    amr: new_rec.amr,
                    artifact_sha256: None,
                };
                let access_token = sign_eddsa_jwt(&signer, &claims)?;
                Ok(TokenIssuedOutput {
                    access_token,
                    id_token: None,
                    refresh_token: Some(next_raw),
                    issued_token_type: Some(
                        "urn:ietf:params:oauth:token-type:access_token".to_owned(),
                    ),
                    token_type: "Bearer".to_owned(),
                    expires_in: ttl,
                    scope: Some(new_rec.scope),
                    jti: Some(jti),
                    suite_id: Some(SUITE_SIG_EDDSA.to_owned()),
                })
            }
            RefreshRotationOutcome::ReuseDetectedFamilyKilled { family_id, .. } => {
                Err(KernelError::Unauthorized(format!(
                    "REFRESH_TOKEN_REUSE_DETECTED: token family {family_id} and session revoked"
                )))
            }
            RefreshRotationOutcome::NotFoundOrExpired => Err(KernelError::Unauthorized(
                "refresh_token invalid, revoked, or expired".to_owned(),
            )),
        }
    }
}

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use kernel_pqc::{
    JwtClaims, JwtConfirmationClaim, SUITE_SIG_EDDSA, fill_os_random, sign_eddsa_jwt_with_typ,
};
use kernel_types::KernelError;
use uuid::Uuid;

use crate::application::oauth21_service::{OAuth21Service, normalize_optional_jkt};
use crate::domain::models::sha256_hex_digest;
use crate::domain::oauth_models::{
    OAuthClientContext, RefreshRotationOutcome, RotateRefreshInput, TokenGrantInput,
    TokenIssuedOutput,
};

pub(crate) fn scope_allowed_by_client(req: &str, allowed_scopes: &[String]) -> bool {
    !req.ends_with(":*")
        && allowed_scopes.iter().any(|allowed| {
            allowed == req
                || allowed
                    .strip_suffix(":*")
                    .and_then(|p| req.strip_prefix(p))
                    .and_then(|r| r.strip_prefix(':'))
                    .is_some_and(|s| {
                        (1..=128).contains(&s.len())
                            && s.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
                    })
        })
}

impl OAuth21Service {
    pub(crate) async fn handle_refresh_token(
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
        let presented_dpop_jkt = normalize_optional_jkt(input.dpop_jkt);

        let mut next_bytes = [0u8; 32];
        fill_os_random(&mut next_bytes);
        let next_raw = URL_SAFE_NO_PAD.encode(next_bytes);
        let outcome = self
            .repo
            .rotate_refresh_token(RotateRefreshInput {
                tenant_id: client.tenant_id,
                client_id: client.client_id.clone(),
                presented_token_sha256: presented_sha,
                presented_dpop_jkt,
                require_dpop: client.require_dpop,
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
                let oidc_claims = self
                    .resolve_effective_oidc_claims(
                        client.tenant_id,
                        new_rec.principal_id,
                        &new_rec.scope,
                    )
                    .await?;
                let ttl = client.access_token_ttl_seconds.clamp(60, 900);
                let jti = Uuid::now_v7().to_string();
                let now_ts = now.timestamp();
                let token_type = if new_rec.dpop_jkt.is_some() {
                    "DPoP"
                } else {
                    "Bearer"
                }
                .to_owned();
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
                    groups: oidc_claims.groups,
                    roles: oidc_claims.roles,
                    token_use: Some("access".to_owned()),
                    cnf: new_rec.dpop_jkt.map(|jkt| JwtConfirmationClaim { jkt }),
                    ..JwtClaims::default()
                };
                let access_token = sign_eddsa_jwt_with_typ(&signer, &claims, "at+jwt")?;
                Ok(TokenIssuedOutput {
                    access_token,
                    id_token: None,
                    refresh_token: Some(next_raw),
                    issued_token_type: Some(
                        "urn:ietf:params:oauth:token-type:access_token".to_owned(),
                    ),
                    token_type,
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
            RefreshRotationOutcome::DpopMismatch => Err(KernelError::Unauthorized(
                "DPoP proof missing or mismatched for sender-constrained refresh_token".to_owned(),
            )),
            RefreshRotationOutcome::NotFoundOrExpired => Err(KernelError::Unauthorized(
                "refresh_token invalid, revoked, or expired".to_owned(),
            )),
        }
    }
}

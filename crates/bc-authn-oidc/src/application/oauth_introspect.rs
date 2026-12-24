use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use iam_pqc_sdk::{TokenVerificationOptions, verify_eddsa_oidc_jwt, verify_hybrid_pqc_token};
use kernel_pqc::{SUITE_SIG_EDDSA, SUITE_SIG_HYBRID};
use kernel_types::{KernelError, PrincipalId};
use uuid::Uuid;

use crate::application::oauth21_service::OAuth21Service;
use crate::domain::models::{PrincipalStatus, sha256_hex_digest};
use crate::domain::oauth_models::{IntrospectionOutput, TokenFormat};

impl OAuth21Service {
    pub async fn introspect_token(
        &self,
        tenant_slug: &str,
        raw_token: &str,
        now: DateTime<Utc>,
    ) -> Result<IntrospectionOutput, KernelError> {
        let (tenant_id, issuer_url, _) = self
            .tenant_ctx
            .resolve_tenant_issuer_and_id(tenant_slug)
            .await?;

        let dot_count = raw_token.chars().filter(|c| *c == '.').count();
        if dot_count == 0 {
            let hash = sha256_hex_digest(raw_token);
            let Some(sess) = self.repo.find_active_session_by_hash(&hash, now).await? else {
                return Ok(IntrospectionOutput::inactive());
            };
            if sess.tenant_id != tenant_id || sess.principal_status != PrincipalStatus::Active {
                return Ok(IntrospectionOutput::inactive());
            }
            return Ok(IntrospectionOutput {
                active: true,
                token_format: Some(TokenFormat::PhantomOpaque.as_str().to_owned()),
                sub: Some(sess.principal_id.to_string()),
                tenant_id: Some(tenant_id),
                scope: Some(sess.scopes.join(" ")),
                amr: sess.amr,
                exp: Some(sess.expires_at.timestamp()),
                suite_id: Some(sess.transport_pqc_suite),
                artifact_sha256: None,
            });
        }

        let (std_jwks, pqc_jwks) = self.tenant_ctx.load_verifying_jwks(tenant_id).await?;
        let mut opts = TokenVerificationOptions::new(issuer_url, "", now);

        let (claims, fmt, suite) = if dot_count == 2 {
            let Some(aud) = peek_first_audience(raw_token) else {
                return Ok(IntrospectionOutput::inactive());
            };
            opts.expected_audience = aud;
            let Ok(c) = verify_eddsa_oidc_jwt(raw_token, &std_jwks, &opts) else {
                return Ok(IntrospectionOutput::inactive());
            };
            (c, TokenFormat::OidcEddsa, SUITE_SIG_EDDSA)
        } else if dot_count == 3 {
            let Some(aud) = peek_first_audience(raw_token) else {
                return Ok(IntrospectionOutput::inactive());
            };
            opts.expected_audience = aud;
            let Ok(c) = verify_hybrid_pqc_token(raw_token, &pqc_jwks, &opts) else {
                return Ok(IntrospectionOutput::inactive());
            };
            (c, TokenFormat::HybridPqcMldsa65, SUITE_SIG_HYBRID)
        } else {
            return Ok(IntrospectionOutput::inactive());
        };

        if let Ok(jti_uuid) = Uuid::parse_str(&claims.jti)
            && self.repo.is_jti_revoked(tenant_id, jti_uuid).await?
        {
            return Ok(IntrospectionOutput::inactive());
        }
        if let Ok(sub_uuid) = Uuid::parse_str(&claims.sub)
            && let Some(p) = self
                .repo
                .find_principal_by_id(tenant_id, PrincipalId::from_uuid(sub_uuid))
                .await?
            && p.status != PrincipalStatus::Active
        {
            return Ok(IntrospectionOutput::inactive());
        }

        Ok(IntrospectionOutput {
            active: true,
            token_format: Some(fmt.as_str().to_owned()),
            sub: Some(claims.sub),
            tenant_id: Some(claims.tenant_id),
            scope: claims.scope,
            amr: claims.amr,
            exp: Some(claims.exp),
            suite_id: Some(suite.to_owned()),
            artifact_sha256: claims.artifact_sha256,
        })
    }

    pub async fn revoke_token(
        &self,
        tenant_slug: &str,
        raw_token: &str,
        now: DateTime<Utc>,
    ) -> Result<(), KernelError> {
        let (tenant_id, _, _) = self
            .tenant_ctx
            .resolve_tenant_issuer_and_id(tenant_slug)
            .await?;
        let dot_count = raw_token.chars().filter(|c| *c == '.').count();

        if dot_count == 0 {
            let hash = sha256_hex_digest(raw_token);
            if let Some(sess) = self.repo.find_active_session_by_hash(&hash, now).await?
                && sess.tenant_id == tenant_id
            {
                self.repo.revoke_session(tenant_id, sess.session_id).await?;
                return Ok(());
            }
            let _ = self
                .repo
                .revoke_refresh_token_by_hash(tenant_id, &hash, now)
                .await?;
            return Ok(());
        }

        if let Some((jti, sub, exp, fmt)) = peek_jwt_jti_sub_exp(raw_token, dot_count) {
            let exp_dt = chrono::TimeZone::timestamp_opt(&Utc, exp, 0)
                .single()
                .unwrap_or_else(|| now + Duration::minutes(15));
            self.repo
                .revoke_jti(tenant_id, jti, sub, fmt, "rfc7009_revocation", exp_dt)
                .await?;
        }
        Ok(())
    }
}

fn peek_first_audience(raw_jwt: &str) -> Option<String> {
    let seg = raw_jwt.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(seg).ok()?;
    let val: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    val.get("aud")?
        .as_array()?
        .first()?
        .as_str()
        .map(str::to_owned)
}

fn peek_jwt_jti_sub_exp(
    raw_jwt: &str,
    dot_count: usize,
) -> Option<(Uuid, Option<PrincipalId>, i64, TokenFormat)> {
    let fmt = match dot_count {
        2 => TokenFormat::OidcEddsa,
        3 => TokenFormat::HybridPqcMldsa65,
        _ => return None,
    };
    let seg = raw_jwt.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(seg).ok()?;
    let val: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let jti = Uuid::parse_str(val.get("jti")?.as_str()?).ok()?;
    let exp = val.get("exp")?.as_i64()?;
    let sub = val
        .get("sub")
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok())
        .map(PrincipalId::from_uuid);
    Some((jti, sub, exp, fmt))
}

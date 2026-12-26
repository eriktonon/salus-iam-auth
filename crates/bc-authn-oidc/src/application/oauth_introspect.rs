use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, TimeZone, Utc};
use iam_pqc_sdk::{
    TokenVerificationOptions, verify_eddsa_oidc_jwt, verify_hybrid_pqc_token,
    verify_pqc_access_token,
};
use kernel_pqc::{
    ALG_ED25519_RFC9864, JwtClaims, PqcJwksDocument, SUITE_SIG_EDDSA, SUITE_SIG_HYBRID,
    SUITE_SIG_MLDSA65_AKP, SUITE_SIG_RFC10073, StandardJwksDocument,
};
use kernel_types::{KernelError, PrincipalId};
use uuid::Uuid;

use crate::application::oauth21_service::OAuth21Service;
use crate::domain::models::{PrincipalStatus, sha256_hex_digest};
use crate::domain::oauth_models::{IntrospectionOutput, TokenFormat};

/// Hard ceiling (`900s`) on JTI revocation denylist TTL (`F-03`, `AD-04`).
const MAX_REVOKED_JTI_TTL_SECS: i64 = 900;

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
                cnf: None,
            });
        }

        let (std_jwks, pqc_jwks) = self.tenant_ctx.load_verifying_jwks(tenant_id).await?;
        let Some((claims, fmt, suite)) =
            verify_any_tenant_jwt(raw_token, &issuer_url, &std_jwks, &pqc_jwks, now)
        else {
            return Ok(IntrospectionOutput::inactive());
        };
        if claims.tenant_id != tenant_id || claims.token_use.as_deref() == Some("id") {
            return Ok(IntrospectionOutput::inactive());
        }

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
            suite_id: Some(suite),
            artifact_sha256: claims.artifact_sha256,
            cnf: claims.cnf,
        })
    }

    pub async fn revoke_token(
        &self,
        tenant_slug: &str,
        raw_token: &str,
        now: DateTime<Utc>,
    ) -> Result<(), KernelError> {
        self.revoke_token_authenticated(tenant_slug, raw_token, None, None, now)
            .await
    }

    /// RFC 7009 §2.2 cryptographically verified revocation (`F-03`):
    /// verifies JWT signature (`EdDSA`/`Ed25519`, `RFC 10073`, `ML-DSA-65`, or 4-part hybrid)
    /// BEFORE inserting `jti` into `revoked_hybrid_jtis`, clamps `exp <= now + 900s`, enforces
    /// optional caller/client ownership, and returns `Ok(())` without DB writes on invalid tokens.
    pub async fn revoke_token_authenticated(
        &self,
        tenant_slug: &str,
        raw_token: &str,
        caller_client_id: Option<&str>,
        caller_principal_id: Option<PrincipalId>,
        now: DateTime<Utc>,
    ) -> Result<(), KernelError> {
        let (tenant_id, issuer_url, _) = self
            .tenant_ctx
            .resolve_tenant_issuer_and_id(tenant_slug)
            .await?;
        let dot_count = raw_token.chars().filter(|c| *c == '.').count();

        if dot_count == 0 {
            let hash = sha256_hex_digest(raw_token);
            if let Some(sess) = self.repo.find_active_session_by_hash(&hash, now).await?
                && sess.tenant_id == tenant_id
            {
                if let Some(pid) = caller_principal_id
                    && sess.principal_id != pid
                {
                    return Ok(());
                }
                self.repo.revoke_session(tenant_id, sess.session_id).await?;
                return Ok(());
            }
            let _ = self
                .repo
                .revoke_refresh_token_by_hash(tenant_id, &hash, now)
                .await?;
            return Ok(());
        }

        let (std_jwks, pqc_jwks) = self.tenant_ctx.load_verifying_jwks(tenant_id).await?;
        let Some((claims, fmt, _)) =
            verify_any_tenant_jwt(raw_token, &issuer_url, &std_jwks, &pqc_jwks, now)
        else {
            return Ok(());
        };
        if claims.tenant_id != tenant_id {
            return Ok(());
        }
        if let Some(cid) = caller_client_id
            && claims.sub != cid
            && !claims.aud.iter().any(|a| a == cid)
        {
            return Ok(());
        }
        if caller_client_id.is_none()
            && let Some(pid) = caller_principal_id
            && claims.sub != pid.to_string()
        {
            return Ok(());
        }

        let Ok(jti) = Uuid::parse_str(&claims.jti) else {
            return Ok(());
        };
        let sub_pid = Uuid::parse_str(&claims.sub)
            .ok()
            .map(PrincipalId::from_uuid);
        let max_exp = now + Duration::seconds(MAX_REVOKED_JTI_TTL_SECS);
        let raw_exp_dt = Utc.timestamp_opt(claims.exp, 0).single().unwrap_or(max_exp);
        let clamped_exp = raw_exp_dt.min(max_exp).max(now);

        self.repo
            .revoke_jti(
                tenant_id,
                jti,
                sub_pid,
                fmt,
                "rfc7009_revocation",
                clamped_exp,
            )
            .await?;
        Ok(())
    }
}

pub(crate) fn verify_any_tenant_jwt(
    raw_token: &str,
    issuer_url: &str,
    std_jwks: &StandardJwksDocument,
    pqc_jwks: &PqcJwksDocument,
    now: DateTime<Utc>,
) -> Option<(JwtClaims, TokenFormat, String)> {
    let dot_count = raw_token.chars().filter(|c| *c == '.').count();
    let aud = peek_first_audience(raw_token)?;
    let opts = TokenVerificationOptions::new(issuer_url, aud, now);

    match dot_count {
        2 => match peek_header_alg(raw_token)?.as_str() {
            "EdDSA" | ALG_ED25519_RFC9864 => {
                let c = verify_eddsa_oidc_jwt(raw_token, std_jwks, &opts).ok()?;
                Some((c, TokenFormat::OidcEddsa, SUITE_SIG_EDDSA.to_owned()))
            }
            alg @ (SUITE_SIG_RFC10073 | SUITE_SIG_MLDSA65_AKP) => {
                let c = verify_pqc_access_token(raw_token, pqc_jwks, &opts).ok()?;
                Some((c, TokenFormat::HybridPqcMldsa65, alg.to_owned()))
            }
            _ => None,
        },
        3 => {
            let c = verify_hybrid_pqc_token(raw_token, pqc_jwks, &opts).ok()?;
            Some((
                c,
                TokenFormat::HybridPqcMldsa65,
                SUITE_SIG_HYBRID.to_owned(),
            ))
        }
        _ => None,
    }
}

fn peek_header_alg(raw_jwt: &str) -> Option<String> {
    let seg = raw_jwt.split('.').next()?;
    let bytes = URL_SAFE_NO_PAD.decode(seg).ok()?;
    let val: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    val.get("alg")?.as_str().map(str::to_owned)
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

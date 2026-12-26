use chrono::{DateTime, Utc};
use kernel_types::{KernelError, PrincipalId, TenantId};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::application::oauth_introspect::verify_any_tenant_jwt;
use crate::application::oauth21_service::OAuth21Service;
use crate::domain::models::{OidcPrincipalClaims, PrincipalStatus};

fn put_opt_str(map: &mut serde_json::Map<String, serde_json::Value>, k: &str, v: Option<String>) {
    if let Some(val) = v {
        map.insert(k.to_owned(), serde_json::Value::String(val));
    }
}

fn put_non_empty(
    map: &mut serde_json::Map<String, serde_json::Value>,
    k: &str,
    a: Vec<String>,
    b: Vec<String>,
) {
    let list = if a.is_empty() { b } else { a };
    if !list.is_empty() {
        map.insert(k.to_owned(), serde_json::json!(list));
    }
}

impl OAuth21Service {
    /// Resolves OIDC Core §5.1 / §5.4 claims combining `TenantOAuthContextPort` directory claims
    /// with fallback `AuthnRepository` principal profile/email fields (`F-14`).
    pub(crate) async fn resolve_effective_oidc_claims(
        &self,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        scope: &str,
    ) -> Result<OidcPrincipalClaims, KernelError> {
        let mut claims = self
            .tenant_ctx
            .resolve_principal_oidc_claims(tenant_id, principal_id, scope)
            .await?;

        let has_email = scope.split_whitespace().any(|s| s == "email");
        let has_profile = scope.split_whitespace().any(|s| s == "profile");
        if (has_email || has_profile)
            && (claims.email.is_none() || claims.name.is_none())
            && let Some(p) = self
                .repo
                .find_principal_by_id(tenant_id, principal_id)
                .await?
        {
            if has_email && claims.email.is_none() {
                claims.email = Some(p.email.clone());
                claims.email_verified = Some(p.email_verified);
            }
            if has_profile && claims.name.is_none() {
                claims.name = Some(p.display_name);
            }
            if has_profile && claims.preferred_username.is_none() {
                claims.preferred_username = Some(p.email);
            }
        }
        Ok(claims)
    }

    /// OIDC Core §5.3 UserInfo endpoint evaluator (`F-04`, `F-14`, `AD-11`).
    pub async fn userinfo(
        &self,
        tenant_slug: &str,
        access_token: &str,
        dpop_verified_jkt: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<serde_json::Value, KernelError> {
        let (tenant_id, issuer_url, _) = self
            .tenant_ctx
            .resolve_tenant_issuer_and_id(tenant_slug)
            .await?;
        let (std_jwks, pqc_jwks) = self.tenant_ctx.load_verifying_jwks(tenant_id).await?;
        let (claims, _, _) =
            verify_any_tenant_jwt(access_token, &issuer_url, &std_jwks, &pqc_jwks, now)
                .ok_or_else(|| KernelError::Unauthorized("invalid access_token".to_owned()))?;

        if claims.tenant_id != tenant_id || claims.token_use.as_deref() == Some("id") {
            return Err(KernelError::Unauthorized(
                "invalid tenant or id_token rejected at /userinfo".to_owned(),
            ));
        }
        if let Some(ref cnf) = claims.cnf {
            let pres = dpop_verified_jkt.ok_or_else(|| {
                KernelError::Unauthorized("DPoP-bound token requires DPoP proof".to_owned())
            })?;
            if !bool::from(cnf.jkt.as_bytes().ct_eq(pres.as_bytes())) {
                return Err(KernelError::Unauthorized("DPoP jkt mismatch".to_owned()));
            }
        }
        if let Ok(jti_uuid) = Uuid::parse_str(&claims.jti)
            && self.repo.is_jti_revoked(tenant_id, jti_uuid).await?
        {
            return Err(KernelError::Unauthorized("access_token revoked".to_owned()));
        }

        let scope_str = claims.scope.as_deref().unwrap_or("openid");
        if !scope_str.split_whitespace().any(|s| s == "openid") {
            return Err(KernelError::Forbidden(
                "userinfo requires 'openid' scope".to_owned(),
            ));
        }

        let mut map = serde_json::Map::new();
        map.insert(
            "sub".to_owned(),
            serde_json::Value::String(claims.sub.clone()),
        );
        if let Ok(sub_uuid) = Uuid::parse_str(&claims.sub) {
            let pid = PrincipalId::from_uuid(sub_uuid);
            if let Some(p) = self.repo.find_principal_by_id(tenant_id, pid).await?
                && p.status != PrincipalStatus::Active
            {
                return Err(KernelError::Locked(
                    "principal locked or offboarded".to_owned(),
                ));
            }
            let oidc = self
                .resolve_effective_oidc_claims(tenant_id, pid, scope_str)
                .await?;
            put_opt_str(&mut map, "email", oidc.email.or(claims.email));
            if let Some(v) = oidc.email_verified.or(claims.email_verified) {
                map.insert("email_verified".to_owned(), serde_json::Value::Bool(v));
            }
            put_opt_str(&mut map, "name", oidc.name.or(claims.name));
            put_opt_str(
                &mut map,
                "preferred_username",
                oidc.preferred_username.or(claims.preferred_username),
            );
            put_non_empty(&mut map, "groups", oidc.groups, claims.groups);
            put_non_empty(&mut map, "roles", oidc.roles, claims.roles);
        }
        Ok(serde_json::Value::Object(map))
    }
}

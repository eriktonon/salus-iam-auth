use std::collections::BTreeSet;

use bc_authn_oidc::{AuthnRepository, OAuthClientContext, OidcPrincipalClaims};
use bc_authz_zanzibar::{AuthzEngine, RelationTuple};
use bc_tenants::{ClientAppRecord, TenantRecord, TenantRepository};
use kernel_types::{KernelError, PrincipalId, TenantId};

#[must_use]
pub fn build_oauth_client_context(
    issuer_base_url: &str,
    tenant: &TenantRecord,
    app: ClientAppRecord,
    is_confidential: bool,
) -> OAuthClientContext {
    OAuthClientContext {
        tenant_id: tenant.id,
        tenant_slug: tenant.slug.clone(),
        issuer_url: format!(
            "{}/t/{}",
            issuer_base_url.trim_end_matches('/'),
            tenant.slug
        ),
        client_id: app.client_id,
        is_confidential,
        redirect_uris: app.redirect_uris,
        allowed_grant_types: app.allowed_grant_types,
        allowed_scopes: app.allowed_scopes,
        allowed_audiences: app.allowed_audiences,
        access_token_ttl_seconds: i64::from(app.access_token_ttl_seconds),
        refresh_token_ttl_seconds: i64::from(tenant.refresh_token_ttl_seconds),
        require_pqc_token_exchange: app.require_pqc_token_exchange,
        require_dpop: app.require_dpop,
        first_party_skip_consent: app.first_party_skip_consent,
    }
}

/// Extracts OIDC `groups` and `roles` claims from active Zanzibar subject tuples, matching
/// the exact tuple convention written by `POST /api/v1/tenants/{id}/users` and `salus bootstrap apply`.
#[must_use]
pub fn extract_oidc_groups_and_roles(
    tenant_slug: &str,
    tuples: &[RelationTuple],
) -> (Vec<String>, Vec<String>) {
    let is_wally_tenant = matches!(tenant_slug, "wally" | "wally-west");
    let mut groups = BTreeSet::new();
    let mut roles = BTreeSet::new();
    let mut fallback_wally_role: Option<&str> = None;

    for t in tuples {
        match (
            t.object.object_type.as_str(),
            t.object.object_id.as_str(),
            t.relation.as_str(),
        ) {
            ("group", grp_id, "member") => {
                groups.insert(grp_id.to_owned());
            }
            ("tenant", obj_id, rel) if obj_id == tenant_slug => {
                let clean = rel.strip_prefix("role_").unwrap_or(rel);
                let scoped = format!("{tenant_slug}:{clean}");
                groups.insert(scoped.clone());
                roles.insert(scoped);
            }
            ("app", "wally-west", rel @ ("admin" | "operator" | "viewer")) => {
                if is_wally_tenant {
                    let scoped = format!("wally:{rel}");
                    groups.insert(scoped.clone());
                    roles.insert(scoped);
                } else {
                    fallback_wally_role = Some(rel);
                }
            }
            ("app", other_ns, rel) => {
                let clean = rel.strip_prefix("role_").unwrap_or(rel);
                let scoped = format!("{other_ns}:{clean}");
                groups.insert(scoped.clone());
                roles.insert(scoped);
            }
            ("perm", "wally-west", rel) => {
                if is_wally_tenant {
                    roles.insert(format!("wally:{}", rel.replace('_', ":")));
                }
            }
            ("perm", other_ns, rel) => {
                let scoped = format!("{other_ns}:{}", rel.replace('_', ":"));
                groups.insert(scoped.clone());
                roles.insert(scoped);
            }
            _ => {}
        }
    }

    if !is_wally_tenant
        && groups.is_empty()
        && !tenant_slug.is_empty()
        && let Some(rel) = fallback_wally_role
    {
        let scoped = format!("{tenant_slug}:{rel}");
        groups.insert(scoped.clone());
        roles.insert(scoped);
    }

    (groups.into_iter().collect(), roles.into_iter().collect())
}

/// Resolves OIDC Core §5.1 / §5.4 profile, email, group, and role claims across `bc-tenants`,
/// `bc-authn-oidc`, and `bc-authz-zanzibar` without cross-BC crate imports (`AD-01`, `F-14`).
pub async fn resolve_oidc_claims_for_principal(
    tenant_repo: &dyn TenantRepository,
    authn_repo: &dyn AuthnRepository,
    authz_engine: &AuthzEngine,
    tenant_id: TenantId,
    principal_id: PrincipalId,
    scope: &str,
) -> Result<OidcPrincipalClaims, KernelError> {
    let tenant_slug = tenant_repo
        .find_tenant_by_id(tenant_id)
        .await?
        .map(|t| t.slug)
        .unwrap_or_default();
    let tuples = authz_engine
        .list_subject_tuples(tenant_id, "user", &principal_id.as_uuid().to_string())
        .await?;
    let (groups, roles) = extract_oidc_groups_and_roles(&tenant_slug, &tuples);

    let has_email = scope.split_whitespace().any(|s| s == "email");
    let has_profile = scope.split_whitespace().any(|s| s == "profile");
    let mut claims = OidcPrincipalClaims {
        groups,
        roles,
        ..OidcPrincipalClaims::default()
    };

    if (has_email || has_profile)
        && let Some(p) = authn_repo
            .find_principal_by_id(tenant_id, principal_id)
            .await?
    {
        if has_email {
            claims.email = Some(p.email.clone());
            claims.email_verified = Some(p.email_verified);
        }
        if has_profile {
            claims.name = Some(p.display_name);
            claims.preferred_username = Some(p.email);
        }
    }

    Ok(claims)
}

use bc_authn_oidc::ParRequestRecord;
use bc_tenants::{ClientAppRecord, TenantRecord};
use chrono::{Duration, Utc};
use kernel_observability::HttpApiError;
use kernel_types::{CorrelationId, KernelError};
use uuid::Uuid;

use crate::handlers::oauth21::AuthorizeQueryDto;
use crate::state::IamAppState;
use crate::ui::ParPreview;

pub(crate) async fn load_active_oidc_client(
    state: &IamAppState,
    tenant: &TenantRecord,
    client_id: &str,
    request_uri: &str,
    cid: CorrelationId,
) -> Result<ClientAppRecord, HttpApiError> {
    if !request_uri.starts_with("urn:ietf:params:oauth:request_uri:") || request_uri.len() > 160 {
        return Err(HttpApiError::new(
            KernelError::Unauthorized("invalid or expired PAR request_uri".to_owned()),
            cid,
        ));
    }
    let app = state
        .tenant_repo
        .find_client_app(tenant.id, client_id)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?
        .ok_or_else(|| {
            HttpApiError::new(
                KernelError::Unauthorized("unknown OAuth client_id".to_owned()),
                cid,
            )
        })?;
    if app.status != "active" {
        return Err(HttpApiError::new(
            KernelError::Forbidden("OAuth client app is disabled".to_owned()),
            cid,
        ));
    }
    if let Some(prev) = state
        .par_previews
        .get(tenant.id, request_uri, Utc::now().timestamp())
        && prev.client_id != app.client_id
    {
        return Err(HttpApiError::new(
            KernelError::Unauthorized("PAR request_uri client_id mismatch".to_owned()),
            cid,
        ));
    }
    Ok(app)
}

/// Validates `client_id`, `redirect_uri`, and `PKCE S256` BEFORE rendering login/consent,
/// persisting a 300s single-use PAR `request_uri` (`AD-14`, `F-22` zero open-redirect risk).
pub(crate) async fn ensure_validated_300s_par(
    state: &IamAppState,
    tenant: &TenantRecord,
    q: &AuthorizeQueryDto,
    cid: CorrelationId,
) -> Result<String, HttpApiError> {
    if let Some(ref existing_uri) = q.request_uri {
        let _ = load_active_oidc_client(state, tenant, &q.client_id, existing_uri, cid).await?;
        return Ok(existing_uri.clone());
    }
    let app = state
        .tenant_repo
        .find_client_app(tenant.id, &q.client_id)
        .await
        .map_err(|e| HttpApiError::new(e, cid))?
        .ok_or_else(|| {
            HttpApiError::new(
                KernelError::Unauthorized("unknown OAuth client_id".to_owned()),
                cid,
            )
        })?;
    if app.status != "active"
        || !app
            .allowed_grant_types
            .iter()
            .any(|g| g == "authorization_code")
    {
        return Err(HttpApiError::new(
            KernelError::Forbidden("client not authorized for authorization_code".to_owned()),
            cid,
        ));
    }
    if q.response_type.as_deref() != Some("code") {
        return Err(HttpApiError::new(
            KernelError::unprocessable_code(
                "IMPLICIT_FLOW_FORBIDDEN",
                "OAuth 2.1 requires response_type=code",
                None,
            ),
            cid,
        ));
    }
    let chal = q.code_challenge.as_deref().unwrap_or("");
    if q.code_challenge_method.as_deref() != Some("S256") || !(43..=128).contains(&chal.len()) {
        return Err(HttpApiError::new(
            KernelError::unprocessable_code(
                "PKCE_S256_MANDATORY",
                "OAuth 2.1 requires code_challenge_method=S256 and 43..=128 char challenge",
                None,
            ),
            cid,
        ));
    }
    let redirect = q.redirect_uri.as_deref().ok_or_else(|| {
        HttpApiError::new(
            KernelError::validation_field("redirect_uri", "required"),
            cid,
        )
    })?;
    if !app.redirect_uris.iter().any(|u| u == redirect) {
        return Err(HttpApiError::new(
            KernelError::validation_field(
                "redirect_uri",
                "redirect_uri does not match registered client redirect_uris",
            ),
            cid,
        ));
    }
    let eff_scope = intersect_scopes(q.scope.as_deref().unwrap_or("openid"), &app.allowed_scopes)
        .map_err(|e| HttpApiError::new(e, cid))?;

    let now = Utc::now();
    let expires_at = now + Duration::seconds(300);
    let request_uri = format!("urn:ietf:params:oauth:request_uri:{}", Uuid::now_v7());
    state
        .authn_repo
        .store_par_request(ParRequestRecord {
            id: Uuid::now_v7(),
            tenant_id: tenant.id,
            client_id: app.client_id.clone(),
            request_uri: request_uri.clone(),
            redirect_uri: redirect.to_owned(),
            response_type: "code".to_owned(),
            scope: eff_scope.clone(),
            state: q.state.clone(),
            oidc_nonce: q.nonce.clone(),
            code_challenge_s256: chal.to_owned(),
            code_challenge_method: "S256".to_owned(),
            dpop_jkt: None,
            expires_at,
        })
        .await
        .map_err(|e| HttpApiError::new(e, cid))?;
    state.par_previews.insert(
        tenant.id,
        request_uri.clone(),
        ParPreview {
            client_id: app.client_id,
            redirect_uri: redirect.to_owned(),
            scope: eff_scope,
            state: q.state.clone(),
            expires_at_ts: expires_at.timestamp(),
        },
        now.timestamp(),
    );
    Ok(request_uri)
}

fn intersect_scopes(raw: &str, allowed: &[String]) -> Result<String, KernelError> {
    let mut req: Vec<&str> = Vec::new();
    for t in raw.split_whitespace() {
        if !t.is_empty() && !req.contains(&t) {
            req.push(t);
        }
    }
    if allowed.is_empty() {
        return Ok(if req.is_empty() {
            "openid".into()
        } else {
            req.join(" ")
        });
    }
    if req.is_empty() {
        return Ok(allowed.join(" "));
    }
    let eff: Vec<&str> = req
        .into_iter()
        .filter(|r| allowed.iter().any(|a| a == r))
        .collect();
    if eff.is_empty() {
        return Err(KernelError::Forbidden(
            "requested scopes not permitted".into(),
        ));
    }
    Ok(eff.join(" "))
}

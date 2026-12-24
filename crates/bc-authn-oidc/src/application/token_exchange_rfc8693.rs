use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use kernel_pqc::{JwtClaims, SUITE_SIG_HYBRID, sign_hybrid_pqc_token};
use kernel_types::KernelError;
use uuid::Uuid;

use crate::application::oauth21_service::OAuth21Service;
use crate::application::token_grants::TOKEN_TYPE_PQC_HYBRID;
use crate::domain::oauth_models::{OAuthClientContext, TokenGrantInput, TokenIssuedOutput};

impl OAuth21Service {
    pub(crate) async fn handle_client_credentials(
        &self,
        client: &OAuthClientContext,
        input: TokenGrantInput,
        now: DateTime<Utc>,
    ) -> Result<TokenIssuedOutput, KernelError> {
        if !client.is_confidential {
            return Err(KernelError::Forbidden(
                "public clients cannot use client_credentials grant".to_owned(),
            ));
        }
        let requested_scopes = parse_scope_set(input.scope.as_deref());
        let allowed_set: BTreeSet<String> = client.allowed_scopes.iter().cloned().collect();
        let effective: Vec<String> = if requested_scopes.is_empty() {
            allowed_set.into_iter().collect()
        } else {
            requested_scopes
                .intersection(&allowed_set)
                .cloned()
                .collect()
        };
        if effective.is_empty() {
            return Err(KernelError::Forbidden(
                "no permitted scopes for client".to_owned(),
            ));
        }

        let signer = self
            .tenant_ctx
            .load_active_hybrid_signer(client.tenant_id)
            .await?;
        let ttl = input
            .ttl_seconds
            .unwrap_or(client.access_token_ttl_seconds)
            .clamp(60, 900);
        let jti = Uuid::now_v7().to_string();
        let now_ts = now.timestamp();
        let aud = input.audience.unwrap_or_else(|| client.client_id.clone());
        let scope_str = effective.join(" ");
        let claims = JwtClaims {
            iss: client.issuer_url.clone(),
            sub: client.client_id.clone(),
            aud: vec![aud],
            exp: now_ts + ttl,
            nbf: now_ts - 5,
            iat: now_ts,
            jti: jti.clone(),
            tenant_id: client.tenant_id,
            scope: Some(scope_str.clone()),
            amr: vec!["client_secret".to_owned()],
            artifact_sha256: input.artifact_sha256,
        };
        let access_token = sign_hybrid_pqc_token(&signer, &claims)?;

        Ok(TokenIssuedOutput {
            access_token,
            id_token: None,
            refresh_token: None,
            issued_token_type: Some(TOKEN_TYPE_PQC_HYBRID.to_owned()),
            token_type: "Bearer".to_owned(),
            expires_in: ttl,
            scope: Some(scope_str),
            jti: Some(jti),
            suite_id: Some(SUITE_SIG_HYBRID.to_owned()),
        })
    }

    pub(crate) async fn handle_rfc8693_token_exchange(
        &self,
        tenant_slug: &str,
        client: &OAuthClientContext,
        input: TokenGrantInput,
        now: DateTime<Utc>,
    ) -> Result<TokenIssuedOutput, KernelError> {
        let subject_token = input
            .subject_token
            .as_deref()
            .ok_or_else(|| KernelError::validation_field("subject_token", "required"))?;
        let introspected = self
            .introspect_token(tenant_slug, subject_token, now)
            .await?;
        if !introspected.active || introspected.tenant_id != Some(client.tenant_id) {
            return Err(KernelError::Unauthorized(
                "subject_token inactive or invalid".to_owned(),
            ));
        }

        let subject_scopes = parse_scope_set(introspected.scope.as_deref());
        let client_scopes: BTreeSet<String> = client.allowed_scopes.iter().cloned().collect();
        let requested_scopes = parse_scope_set(input.scope.as_deref());

        let effective: Vec<String> = if requested_scopes.is_empty() {
            subject_scopes
                .intersection(&client_scopes)
                .cloned()
                .collect()
        } else {
            subject_scopes
                .intersection(&client_scopes)
                .cloned()
                .collect::<BTreeSet<_>>()
                .intersection(&requested_scopes)
                .cloned()
                .collect()
        };
        if effective.is_empty() {
            return Err(KernelError::Forbidden(
                "RFC 8693 least-privilege scope intersection (subject ∩ client ∩ requested) is empty"
                    .to_owned(),
            ));
        }

        let ttl = input
            .ttl_seconds
            .unwrap_or(client.access_token_ttl_seconds)
            .clamp(60, 900);
        let aud = input.audience.ok_or_else(|| {
            KernelError::validation_field("audience", "audience is required for RFC 8693")
        })?;
        let signer = self
            .tenant_ctx
            .load_active_hybrid_signer(client.tenant_id)
            .await?;
        let jti = Uuid::now_v7().to_string();
        let now_ts = now.timestamp();
        let scope_str = effective.join(" ");

        let claims = JwtClaims {
            iss: client.issuer_url.clone(),
            sub: introspected.sub.unwrap_or_else(|| client.client_id.clone()),
            aud: vec![aud],
            exp: now_ts + ttl,
            nbf: now_ts - 5,
            iat: now_ts,
            jti: jti.clone(),
            tenant_id: client.tenant_id,
            scope: Some(scope_str.clone()),
            amr: introspected.amr,
            artifact_sha256: input.artifact_sha256,
        };
        let access_token = sign_hybrid_pqc_token(&signer, &claims)?;

        Ok(TokenIssuedOutput {
            access_token,
            id_token: None,
            refresh_token: None,
            issued_token_type: Some(TOKEN_TYPE_PQC_HYBRID.to_owned()),
            token_type: "Bearer".to_owned(),
            expires_in: ttl,
            scope: Some(scope_str),
            jti: Some(jti),
            suite_id: Some(SUITE_SIG_HYBRID.to_owned()),
        })
    }
}

fn parse_scope_set(raw: Option<&str>) -> BTreeSet<String> {
    raw.unwrap_or("")
        .split_whitespace()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

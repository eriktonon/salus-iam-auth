use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use kernel_pqc::{
    HybridSigner, JwtClaims, JwtConfirmationClaim, SUITE_SIG_EDDSA, SUITE_SIG_HYBRID,
    SUITE_SIG_MLDSA65_AKP, SUITE_SIG_RFC10073, sign_eddsa_jwt_with_typ, sign_hybrid_pqc_token,
    sign_mldsa65_akp_jws, sign_rfc10073_composite_jws,
};
use kernel_types::KernelError;
use uuid::Uuid;

use crate::application::oauth21_service::{OAuth21Service, normalize_optional_jkt};
use crate::application::token_grants::{
    TOKEN_TYPE_MLDSA65_JWS, TOKEN_TYPE_PQC_COMPOSITE_JWS, TOKEN_TYPE_PQC_HYBRID,
};
use crate::application::token_refresh::scope_allowed_by_client;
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
        let dpop_jkt = normalize_optional_jkt(input.dpop_jkt);
        if client.require_dpop && dpop_jkt.is_none() {
            return Err(KernelError::Unauthorized(
                "DPoP proof is mandatory for this OAuth client".to_owned(),
            ));
        }

        let requested_scopes = parse_scope_set(input.scope.as_deref());
        let effective: Vec<String> = if client.allowed_scopes.is_empty() {
            requested_scopes
                .into_iter()
                .filter(|s| !s.ends_with(":*"))
                .collect()
        } else if requested_scopes.is_empty() {
            client
                .allowed_scopes
                .iter()
                .filter(|s| !s.ends_with(":*"))
                .cloned()
                .collect()
        } else {
            requested_scopes
                .into_iter()
                .filter(|req| scope_allowed_by_client(req, &client.allowed_scopes))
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
        let aud = input
            .audience
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&client.client_id)
            .to_owned();
        enforce_allowed_audience(client, &aud, "client_credentials")?;
        let scope_str = effective.join(" ");
        let token_type = if dpop_jkt.is_some() { "DPoP" } else { "Bearer" }.to_owned();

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
            token_use: Some("access".to_owned()),
            cnf: dpop_jkt.map(|jkt| JwtConfirmationClaim { jkt }),
            ..JwtClaims::default()
        };
        let (access_token, issued_type, suite_id) = mint_requested_pqc_token(
            &signer,
            &claims,
            input.requested_token_type.as_deref(),
            client.require_pqc_token_exchange,
        )?;

        Ok(TokenIssuedOutput {
            access_token,
            id_token: None,
            refresh_token: None,
            issued_token_type: Some(issued_type),
            token_type,
            expires_in: ttl,
            scope: Some(scope_str),
            jti: Some(jti),
            suite_id: Some(suite_id),
        })
    }

    pub(crate) async fn handle_rfc8693_token_exchange(
        &self,
        tenant_slug: &str,
        client: &OAuthClientContext,
        input: TokenGrantInput,
        now: DateTime<Utc>,
    ) -> Result<TokenIssuedOutput, KernelError> {
        let dpop_jkt = normalize_optional_jkt(input.dpop_jkt);
        if client.require_dpop && dpop_jkt.is_none() {
            return Err(KernelError::Unauthorized(
                "DPoP proof is mandatory for this OAuth client".to_owned(),
            ));
        }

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

        let base_allowed: BTreeSet<String> = if client_scopes.is_empty() {
            subject_scopes
        } else {
            subject_scopes
                .intersection(&client_scopes)
                .cloned()
                .collect()
        };
        let effective: Vec<String> = if requested_scopes.is_empty() {
            base_allowed.into_iter().collect()
        } else {
            base_allowed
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
        let aud = input
            .audience
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                KernelError::validation_field("audience", "audience is required for RFC 8693")
            })?
            .to_owned();
        enforce_allowed_audience(
            client,
            &aud,
            "urn:ietf:params:oauth:grant-type:token-exchange",
        )?;
        let signer = self
            .tenant_ctx
            .load_active_hybrid_signer(client.tenant_id)
            .await?;
        let jti = Uuid::now_v7().to_string();
        let now_ts = now.timestamp();
        let scope_str = effective.join(" ");
        let effective_jkt = dpop_jkt.or_else(|| introspected.cnf.map(|c| c.jkt));
        let token_type = if effective_jkt.is_some() {
            "DPoP"
        } else {
            "Bearer"
        }
        .to_owned();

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
            token_use: Some("access".to_owned()),
            cnf: effective_jkt.map(|jkt| JwtConfirmationClaim { jkt }),
            ..JwtClaims::default()
        };
        let (access_token, issued_type, suite_id) = mint_requested_pqc_token(
            &signer,
            &claims,
            input.requested_token_type.as_deref(),
            true,
        )?;

        Ok(TokenIssuedOutput {
            access_token,
            id_token: None,
            refresh_token: None,
            issued_token_type: Some(issued_type),
            token_type,
            expires_in: ttl,
            scope: Some(scope_str),
            jti: Some(jti),
            suite_id: Some(suite_id),
        })
    }
}

fn mint_requested_pqc_token(
    signer: &HybridSigner,
    claims: &JwtClaims,
    requested_token_type: Option<&str>,
    require_pqc: bool,
) -> Result<(String, String, String), KernelError> {
    match requested_token_type {
        None | Some(TOKEN_TYPE_PQC_HYBRID | SUITE_SIG_HYBRID) => {
            let tok = sign_hybrid_pqc_token(signer, claims)?;
            Ok((
                tok,
                TOKEN_TYPE_PQC_HYBRID.to_owned(),
                SUITE_SIG_HYBRID.to_owned(),
            ))
        }
        Some(
            TOKEN_TYPE_PQC_COMPOSITE_JWS
            | SUITE_SIG_RFC10073
            | "id-MLDSA65-Ed25519-SHA512"
            | "IdMldsa65Ed25519-SHA512",
        ) => {
            let tok = sign_rfc10073_composite_jws(signer, claims)?;
            Ok((
                tok,
                TOKEN_TYPE_PQC_COMPOSITE_JWS.to_owned(),
                SUITE_SIG_RFC10073.to_owned(),
            ))
        }
        Some(TOKEN_TYPE_MLDSA65_JWS | SUITE_SIG_MLDSA65_AKP) => {
            let tok = sign_mldsa65_akp_jws(signer, claims)?;
            Ok((
                tok,
                TOKEN_TYPE_MLDSA65_JWS.to_owned(),
                SUITE_SIG_MLDSA65_AKP.to_owned(),
            ))
        }
        Some("urn:ietf:params:oauth:token-type:access_token" | "EdDSA")
            if !require_pqc || claims.cnf.is_some() =>
        {
            let tok = sign_eddsa_jwt_with_typ(signer, claims, "at+jwt")?;
            Ok((
                tok,
                "urn:ietf:params:oauth:token-type:access_token".to_owned(),
                SUITE_SIG_EDDSA.to_owned(),
            ))
        }
        Some(other) => Err(KernelError::validation_field(
            "requested_token_type",
            format!("unsupported requested_token_type '{other}'"),
        )),
    }
}

fn parse_scope_set(raw: Option<&str>) -> BTreeSet<String> {
    raw.unwrap_or("")
        .split_whitespace()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Enforces `requested_audience ∈ client.allowed_audiences` (RFC 8693 §2.2.2 / RFC 8707 §2 `invalid_target`).
/// When `allowed_audiences` is empty, preserves backward compatibility for existing clients and emits a warning.
fn enforce_allowed_audience(
    client: &OAuthClientContext,
    requested_audience: &str,
    grant_type: &str,
) -> Result<(), KernelError> {
    if client.allowed_audiences.is_empty() {
        tracing::warn!(
            tenant_id = %client.tenant_id,
            client_id = %client.client_id,
            grant_type,
            requested_audience,
            "OAuth client has empty allowed_audiences; allowing requested audience for backward compatibility"
        );
        return Ok(());
    }
    if client
        .allowed_audiences
        .iter()
        .any(|allowed| allowed == requested_audience)
    {
        return Ok(());
    }
    Err(KernelError::Domain {
        status: 400,
        code: "invalid_target",
        message: format!(
            "requested audience '{requested_audience}' is not in client allowed_audiences"
        ),
        fields: None,
    })
}

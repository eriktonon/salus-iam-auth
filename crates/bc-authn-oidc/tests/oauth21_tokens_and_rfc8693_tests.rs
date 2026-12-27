#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bc_authn_oidc::{
    Argon2Bulkhead, AuthnService, AuthorizeCodeInput, InMemoryAuthnRepository, LoginInput,
    OAuth21Service, OAuthClientContext, ParRequestInput, RegisterInput, TenantOAuthContextPort,
    TokenGrantInput,
};
use chrono::Utc;
use kernel_pqc::{HybridSigner, PqcJwksDocument, StandardJwksDocument};
use kernel_types::{KernelError, TenantId};
use sha2::{Digest, Sha256};

struct StubTenantOAuthCtx {
    tenant_id: TenantId,
    signer: Arc<HybridSigner>,
}

#[async_trait]
impl TenantOAuthContextPort for StubTenantOAuthCtx {
    async fn resolve_client_and_verify_secret(
        &self,
        _tenant_slug: &str,
        client_id: &str,
        _client_secret: Option<&str>,
    ) -> Result<OAuthClientContext, KernelError> {
        Ok(OAuthClientContext {
            tenant_id: self.tenant_id,
            tenant_slug: "acme-prod".to_owned(),
            issuer_url: "https://iam.salus.internal:8460/t/acme-prod".to_owned(),
            client_id: client_id.to_owned(),
            is_confidential: true,
            redirect_uris: vec!["https://app.acme.internal/cb".to_owned()],
            allowed_grant_types: vec![
                "authorization_code".to_owned(),
                "refresh_token".to_owned(),
                "client_credentials".to_owned(),
                "urn:ietf:params:oauth:grant-type:token-exchange".to_owned(),
            ],
            allowed_scopes: vec![
                "openid".to_owned(),
                "profile".to_owned(),
                "orders:read".to_owned(),
            ],
            allowed_audiences: Vec::new(),
            access_token_ttl_seconds: 300,
            refresh_token_ttl_seconds: 7200,
            require_pqc_token_exchange: false,
            require_dpop: false,
            first_party_skip_consent: true,
        })
    }

    async fn resolve_tenant_issuer_and_id(
        &self,
        _tenant_slug: &str,
    ) -> Result<(TenantId, String, i64), KernelError> {
        Ok((
            self.tenant_id,
            "https://iam.salus.internal:8460/t/acme-prod".to_owned(),
            28_800,
        ))
    }

    async fn load_active_hybrid_signer(
        &self,
        _tenant_id: TenantId,
    ) -> Result<Arc<HybridSigner>, KernelError> {
        Ok(Arc::clone(&self.signer))
    }

    async fn load_verifying_jwks(
        &self,
        _tenant_id: TenantId,
    ) -> Result<(StandardJwksDocument, PqcJwksDocument), KernelError> {
        let vk = self.signer.verifying_key();
        Ok((
            StandardJwksDocument {
                keys: vec![vk.to_standard_oidc_jwk()],
            },
            PqcJwksDocument::from_verifying_keys(std::slice::from_ref(&vk)),
        ))
    }
}

#[tokio::test]
async fn oauth21_par_pkce_s256_refresh_family_kill_and_rfc8693_hybrid_pqc() {
    let now = Utc::now();
    let tenant_id = TenantId::new();
    let repo = Arc::new(InMemoryAuthnRepository::new());
    let bulkhead = Arc::new(Argon2Bulkhead::fast_test_default(8, 250).unwrap());
    let authn = AuthnService::new(repo.clone(), bulkhead);

    let principal = authn
        .register_principal(RegisterInput {
            tenant_id,
            email: "alice@acme.internal".to_owned(),
            password: "SovereignPassword2026!".to_owned(),
            display_name: "Alice Eng".to_owned(),
        })
        .await
        .unwrap();
    let login = authn
        .login_password(LoginInput {
            tenant_id,
            email: "alice@acme.internal".to_owned(),
            password: "SovereignPassword2026!".to_owned(),
            totp_code: None,
            session_ttl_seconds: 3600,
            lockout_max_attempts: 5,
            lockout_window_seconds: 900,
            client_ip: None,
            now,
        })
        .await
        .unwrap();

    let oauth = OAuth21Service::new(
        repo,
        Arc::new(StubTenantOAuthCtx {
            tenant_id,
            signer: Arc::new(HybridSigner::generate("acme-kid-01").unwrap()),
        }),
    );

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-sovereign-pkce-verifier";
    let challenge_s256 = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

    // PKCE plain rejected 422
    assert_eq!(
        oauth
            .create_par(
                "acme-prod",
                ParRequestInput {
                    client_id: "siam_app1".to_owned(),
                    client_secret: None,
                    redirect_uri: "https://app.acme.internal/cb".to_owned(),
                    response_type: "code".to_owned(),
                    scope: "openid orders:read".to_owned(),
                    state: None,
                    nonce: None,
                    code_challenge: challenge_s256.clone(),
                    code_challenge_method: "plain".to_owned(),
                    dpop_jkt: None,
                },
                now,
            )
            .await
            .unwrap_err()
            .status_code(),
        422
    );

    let par = oauth
        .create_par(
            "acme-prod",
            ParRequestInput {
                client_id: "siam_app1".to_owned(),
                client_secret: None,
                redirect_uri: "https://app.acme.internal/cb".to_owned(),
                response_type: "code".to_owned(),
                scope: "openid orders:read orders:admin".to_owned(),
                state: Some("xyz".to_owned()),
                nonce: None,
                code_challenge: challenge_s256,
                code_challenge_method: "S256".to_owned(),
                dpop_jkt: None,
            },
            now,
        )
        .await
        .unwrap();

    let code_out = oauth
        .authorize_code(
            "acme-prod",
            AuthorizeCodeInput {
                tenant_id,
                principal_id: principal.id,
                session_id: Some(login.cookie.session.id),
                amr: vec!["pwd".to_owned()],
                client_id: "siam_app1".to_owned(),
                request_uri: Some(par.request_uri),
                response_type: None,
                redirect_uri: None,
                scope: None,
                state: None,
                oidc_nonce: None,
                code_challenge: None,
                code_challenge_method: None,
                dpop_jkt: None,
            },
            now,
        )
        .await
        .unwrap();

    let tok1 = oauth
        .exchange_token(
            "acme-prod",
            TokenGrantInput {
                grant_type: "authorization_code".to_owned(),
                client_id: Some("siam_app1".to_owned()),
                code: Some(code_out.code),
                redirect_uri: Some("https://app.acme.internal/cb".to_owned()),
                code_verifier: Some(verifier.to_owned()),
                ..Default::default()
            },
            now,
        )
        .await
        .unwrap();
    assert_eq!(tok1.access_token.split('.').count(), 3);

    // RFC 8693 Token Exchange -> 4-part Ed25519+ML-DSA-65 with strict scope intersection (`orders:read`)
    let pqc_tok = oauth
        .exchange_token(
            "acme-prod",
            TokenGrantInput {
                grant_type: "urn:ietf:params:oauth:grant-type:token-exchange".to_owned(),
                client_id: Some("siam_app1".to_owned()),
                subject_token: Some(tok1.access_token),
                audience: Some("orders-service".to_owned()),
                scope: Some("orders:read orders:admin".to_owned()),
                requested_token_type: Some(
                    "urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt".to_owned(),
                ),
                ..Default::default()
            },
            now,
        )
        .await
        .unwrap();
    assert_eq!(pqc_tok.access_token.split('.').count(), 4);
    assert_eq!(pqc_tok.scope.as_deref(), Some("orders:read"));

    // Refresh rotation T1 -> T2, then replay T1 kills family + Phantom session
    let rt1 = tok1.refresh_token.unwrap();
    let tok2 = oauth
        .exchange_token(
            "acme-prod",
            TokenGrantInput {
                grant_type: "refresh_token".to_owned(),
                client_id: Some("siam_app1".to_owned()),
                refresh_token: Some(rt1.clone()),
                ..Default::default()
            },
            now,
        )
        .await
        .unwrap();
    let rt2 = tok2.refresh_token.unwrap();

    assert_eq!(
        oauth
            .exchange_token(
                "acme-prod",
                TokenGrantInput {
                    grant_type: "refresh_token".to_owned(),
                    client_id: Some("siam_app1".to_owned()),
                    refresh_token: Some(rt1),
                    ..Default::default()
                },
                now,
            )
            .await
            .unwrap_err()
            .status_code(),
        401
    );
    assert_eq!(
        oauth
            .exchange_token(
                "acme-prod",
                TokenGrantInput {
                    grant_type: "refresh_token".to_owned(),
                    client_id: Some("siam_app1".to_owned()),
                    refresh_token: Some(rt2),
                    ..Default::default()
                },
                now,
            )
            .await
            .unwrap_err()
            .status_code(),
        401
    );
    assert!(
        authn
            .authenticate_phantom_token(&login.cookie.raw_token, now)
            .await
            .is_err()
    );
}

struct ScopedAudienceTenantCtx {
    tenant_id: TenantId,
    signer: Arc<HybridSigner>,
    allowed_audiences: Vec<String>,
}

#[async_trait]
impl TenantOAuthContextPort for ScopedAudienceTenantCtx {
    async fn resolve_client_and_verify_secret(
        &self,
        _tenant_slug: &str,
        client_id: &str,
        _client_secret: Option<&str>,
    ) -> Result<OAuthClientContext, KernelError> {
        Ok(OAuthClientContext {
            tenant_id: self.tenant_id,
            tenant_slug: "acme-prod".to_owned(),
            issuer_url: "https://iam.salus.internal:8460/t/acme-prod".to_owned(),
            client_id: client_id.to_owned(),
            is_confidential: true,
            redirect_uris: Vec::new(),
            allowed_grant_types: vec![
                "client_credentials".to_owned(),
                "urn:ietf:params:oauth:grant-type:token-exchange".to_owned(),
            ],
            allowed_scopes: vec!["orders:read".to_owned(), "cost:read".to_owned()],
            allowed_audiences: self.allowed_audiences.clone(),
            access_token_ttl_seconds: 120,
            refresh_token_ttl_seconds: 3600,
            require_pqc_token_exchange: true,
            require_dpop: false,
            first_party_skip_consent: true,
        })
    }

    async fn resolve_tenant_issuer_and_id(
        &self,
        _tenant_slug: &str,
    ) -> Result<(TenantId, String, i64), KernelError> {
        Ok((
            self.tenant_id,
            "https://iam.salus.internal:8460/t/acme-prod".to_owned(),
            120,
        ))
    }

    async fn load_active_hybrid_signer(
        &self,
        _tenant_id: TenantId,
    ) -> Result<Arc<HybridSigner>, KernelError> {
        Ok(self.signer.clone())
    }

    async fn load_verifying_jwks(
        &self,
        _tenant_id: TenantId,
    ) -> Result<(StandardJwksDocument, PqcJwksDocument), KernelError> {
        let vk = self.signer.verifying_key();
        Ok((
            StandardJwksDocument {
                keys: vec![vk.to_standard_oidc_jwk()],
            },
            PqcJwksDocument::from_verifying_keys(std::slice::from_ref(&vk)),
        ))
    }
}

#[tokio::test]
async fn allowed_audiences_enforced_in_client_credentials_and_token_exchange() {
    let tenant_id = TenantId::new();
    let signer = Arc::new(HybridSigner::generate("acme-aud-01").unwrap());
    let repo = Arc::new(InMemoryAuthnRepository::new());
    let ctx = Arc::new(ScopedAudienceTenantCtx {
        tenant_id,
        signer,
        allowed_audiences: vec!["plugin:cost-explorer".to_owned()],
    });
    let oauth = OAuth21Service::new(repo.clone(), ctx);
    let now = Utc::now();

    // 1. client_credentials requesting disallowed audience -> 400 invalid_target
    let cc_denied = oauth
        .exchange_token(
            "acme-prod",
            TokenGrantInput {
                grant_type: "client_credentials".to_owned(),
                client_id: Some("siam_cost_plugin".to_owned()),
                client_secret: Some("siam_sec_valid".to_owned()),
                scope: Some("cost:read".to_owned()),
                audience: Some("wally-west-api".to_owned()),
                ..Default::default()
            },
            now,
        )
        .await
        .unwrap_err();
    assert_eq!(cc_denied.status_code(), 400);
    assert_eq!(cc_denied.error_code(), "invalid_target");

    // 2. client_credentials omitting audience defaults to client_id (not in allowlist) -> 400 invalid_target
    let cc_default_denied = oauth
        .exchange_token(
            "acme-prod",
            TokenGrantInput {
                grant_type: "client_credentials".to_owned(),
                client_id: Some("siam_cost_plugin".to_owned()),
                client_secret: Some("siam_sec_valid".to_owned()),
                scope: Some("cost:read".to_owned()),
                audience: None,
                ..Default::default()
            },
            now,
        )
        .await
        .unwrap_err();
    assert_eq!(cc_default_denied.status_code(), 400);
    assert_eq!(cc_default_denied.error_code(), "invalid_target");

    // 3. client_credentials requesting allowed audience -> issued with aud=["plugin:cost-explorer"]
    let cc_ok = oauth
        .exchange_token(
            "acme-prod",
            TokenGrantInput {
                grant_type: "client_credentials".to_owned(),
                client_id: Some("siam_cost_plugin".to_owned()),
                client_secret: Some("siam_sec_valid".to_owned()),
                scope: Some("cost:read".to_owned()),
                audience: Some("plugin:cost-explorer".to_owned()),
                ..Default::default()
            },
            now,
        )
        .await
        .unwrap();
    assert_eq!(cc_ok.expires_in, 120);
    let cc_introspected = oauth
        .introspect_token("acme-prod", &cc_ok.access_token, now)
        .await
        .unwrap();
    assert!(cc_introspected.active);
    let cc_payload_b64 = cc_ok.access_token.split('.').nth(1).unwrap();
    let cc_claims: kernel_pqc::JwtClaims =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(cc_payload_b64).unwrap()).unwrap();
    assert_eq!(cc_claims.aud, vec!["plugin:cost-explorer".to_owned()]);

    // 4. Token Exchange RFC 8693 requesting disallowed audience -> 400 invalid_target
    let te_denied = oauth
        .exchange_token(
            "acme-prod",
            TokenGrantInput {
                grant_type: "urn:ietf:params:oauth:grant-type:token-exchange".to_owned(),
                client_id: Some("siam_cost_plugin".to_owned()),
                client_secret: Some("siam_sec_valid".to_owned()),
                subject_token: Some(cc_ok.access_token.clone()),
                audience: Some("wally-west-api".to_owned()),
                scope: Some("cost:read".to_owned()),
                ..Default::default()
            },
            now,
        )
        .await
        .unwrap_err();
    assert_eq!(te_denied.status_code(), 400);
    assert_eq!(te_denied.error_code(), "invalid_target");

    // 5. Token Exchange RFC 8693 requesting allowed audience -> succeeds
    let te_ok = oauth
        .exchange_token(
            "acme-prod",
            TokenGrantInput {
                grant_type: "urn:ietf:params:oauth:grant-type:token-exchange".to_owned(),
                client_id: Some("siam_cost_plugin".to_owned()),
                client_secret: Some("siam_sec_valid".to_owned()),
                subject_token: Some(cc_ok.access_token),
                audience: Some("plugin:cost-explorer".to_owned()),
                scope: Some("cost:read".to_owned()),
                ..Default::default()
            },
            now,
        )
        .await
        .unwrap();
    let te_introspected = oauth
        .introspect_token("acme-prod", &te_ok.access_token, now)
        .await
        .unwrap();
    assert!(te_introspected.active);
    let te_payload_b64 = te_ok.access_token.split('.').nth(1).unwrap();
    let te_claims: kernel_pqc::JwtClaims =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(te_payload_b64).unwrap()).unwrap();
    assert_eq!(te_claims.aud, vec!["plugin:cost-explorer".to_owned()]);
}

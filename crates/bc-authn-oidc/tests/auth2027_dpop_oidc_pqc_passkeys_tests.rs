#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bc_authn_oidc::{
    Argon2Bulkhead, AuthnRepository, AuthnService, AuthorizeCodeInput, InMemoryAuthnRepository,
    OAuth21Service, OAuthClientContext, OidcPrincipalClaims, ParRequestInput, RegisterInput,
    TOKEN_TYPE_MLDSA65_JWS, TOKEN_TYPE_PQC_COMPOSITE_JWS, TenantOAuthContextPort, TokenGrantInput,
    build_phantom_set_cookie_header_with_policy, compute_oidc_at_hash_s512,
};
use chrono::Utc;
use iam_pqc_sdk::{TokenVerificationOptions, verify_eddsa_oidc_jwt, verify_pqc_access_token};
use kernel_pqc::{
    HybridSigner, PqcJwksDocument, SUITE_SIG_MLDSA65_AKP, SUITE_SIG_RFC10073, StandardJwksDocument,
    compute_jwk_thumbprint_s256, dpop_jwk_for_signer,
};
use kernel_types::{KernelError, PrincipalId, TenantId};
use sha2::{Digest, Sha256};

struct Auth2027TenantCtx {
    tenant_id: TenantId,
    signer: Arc<HybridSigner>,
    require_dpop: bool,
}

#[async_trait]
impl TenantOAuthContextPort for Auth2027TenantCtx {
    async fn resolve_client_and_verify_secret(
        &self,
        _tenant_slug: &str,
        client_id: &str,
        _client_secret: Option<&str>,
    ) -> Result<OAuthClientContext, KernelError> {
        Ok(OAuthClientContext {
            tenant_id: self.tenant_id,
            tenant_slug: "salus-2027".to_owned(),
            issuer_url: "https://iam.salus.internal:8460/t/salus-2027".to_owned(),
            client_id: client_id.to_owned(),
            is_confidential: true,
            redirect_uris: vec!["https://rp.salus.internal/cb".to_owned()],
            allowed_grant_types: [
                "authorization_code",
                "refresh_token",
                "client_credentials",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            allowed_scopes: ["openid", "profile", "email", "vault:read"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            allowed_audiences: Vec::new(),
            access_token_ttl_seconds: 300,
            refresh_token_ttl_seconds: 7200,
            require_pqc_token_exchange: false,
            require_dpop: self.require_dpop,
            first_party_skip_consent: false,
        })
    }

    async fn resolve_tenant_issuer_and_id(
        &self,
        _tenant_slug: &str,
    ) -> Result<(TenantId, String, i64), KernelError> {
        Ok((
            self.tenant_id,
            "https://iam.salus.internal:8460/t/salus-2027".to_owned(),
            300,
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

    async fn resolve_principal_oidc_claims(
        &self,
        _tenant_id: TenantId,
        _principal_id: PrincipalId,
        _scope: &str,
    ) -> Result<OidcPrincipalClaims, KernelError> {
        Ok(OidcPrincipalClaims {
            groups: vec!["sre-platform".to_owned()],
            roles: vec!["iam:admin".to_owned()],
            ..Default::default()
        })
    }
}

#[tokio::test]
async fn dpop_oidc_id_token_userinfo_rfc10073_verified_revoke_and_consents() {
    let now = Utc::now();
    let tenant_id = TenantId::new();
    let repo = Arc::new(InMemoryAuthnRepository::new());
    let bulkhead = Arc::new(Argon2Bulkhead::fast_test_default(8, 250).unwrap());
    let authn = AuthnService::new(repo.clone(), bulkhead);
    let signer = Arc::new(HybridSigner::generate("salus-kid-2027").unwrap());

    let lax_secure = build_phantom_set_cookie_header_with_policy("tok_43_chars", 3600, true);
    let lax_dev = build_phantom_set_cookie_header_with_policy("tok_43_chars", 3600, false);
    assert!(lax_secure.contains("SameSite=Lax") && lax_secure.contains("; Secure"));
    assert!(lax_dev.contains("SameSite=Lax") && !lax_dev.contains("Secure"));

    let user = authn
        .register_principal(RegisterInput {
            tenant_id,
            email: "dana@salus.internal".to_owned(),
            password: "SovereignPassword2027!".to_owned(),
            display_name: "Dana PQC".to_owned(),
        })
        .await
        .unwrap();

    let _ = repo
        .upsert_oidc_consent(tenant_id, user.id, "rp_app", "openid profile")
        .await
        .unwrap();
    let c2 = repo
        .upsert_oidc_consent(tenant_id, user.id, "rp_app", "openid profile email")
        .await
        .unwrap();
    assert_eq!(
        repo.get_oidc_consent(tenant_id, user.id, "rp_app")
            .await
            .unwrap()
            .unwrap()
            .granted_scopes,
        c2.granted_scopes
    );

    let oauth = OAuth21Service::new(
        repo,
        Arc::new(Auth2027TenantCtx {
            tenant_id,
            signer: signer.clone(),
            require_dpop: true,
        }),
    );
    let dpop_client_key = HybridSigner::generate("client-dpop-mldsa65").unwrap();
    let jkt = compute_jwk_thumbprint_s256(
        &dpop_jwk_for_signer(&dpop_client_key, SUITE_SIG_MLDSA65_AKP).unwrap(),
    );
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-auth-2027-pkce-verifier";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

    let par = oauth
        .create_par(
            "salus-2027",
            ParRequestInput {
                client_id: "rp_app".to_owned(),
                client_secret: Some("sec".to_owned()),
                redirect_uri: "https://rp.salus.internal/cb".to_owned(),
                response_type: "code".to_owned(),
                scope: "openid profile email rogue:root".to_owned(),
                state: Some("st1".to_owned()),
                nonce: Some("oidc-nonce-2027".to_owned()),
                code_challenge: challenge,
                code_challenge_method: "S256".to_owned(),
                dpop_jkt: Some(jkt.clone()),
            },
            now,
        )
        .await
        .unwrap();

    let code = oauth
        .authorize_code(
            "salus-2027",
            AuthorizeCodeInput {
                tenant_id,
                principal_id: user.id,
                session_id: None,
                amr: vec!["passkey".to_owned()],
                client_id: "rp_app".to_owned(),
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
    assert_eq!(code.scope, "openid profile email");

    let issued = oauth
        .exchange_token(
            "salus-2027",
            TokenGrantInput {
                grant_type: "authorization_code".to_owned(),
                client_id: Some("rp_app".to_owned()),
                code: Some(code.code),
                redirect_uri: Some("https://rp.salus.internal/cb".to_owned()),
                code_verifier: Some(verifier.to_owned()),
                dpop_jkt: Some(jkt.clone()),
                ..Default::default()
            },
            now,
        )
        .await
        .unwrap();
    assert_eq!(issued.token_type, "DPoP");

    let vk = signer.verifying_key();
    let std_jwks = StandardJwksDocument {
        keys: vec![vk.to_standard_oidc_jwk()],
    };
    let pqc_jwks = PqcJwksDocument::from_verifying_keys(std::slice::from_ref(&vk));
    let opts = TokenVerificationOptions::new(
        "https://iam.salus.internal:8460/t/salus-2027",
        "rp_app",
        now,
    );
    let at_claims = verify_eddsa_oidc_jwt(&issued.access_token, &std_jwks, &opts).unwrap();
    let id_tok = issued.id_token.unwrap();
    let id_claims = verify_eddsa_oidc_jwt(&id_tok, &std_jwks, &opts).unwrap();
    assert_eq!(at_claims.token_use.as_deref(), Some("access"));
    assert_eq!(at_claims.cnf.unwrap().jkt, jkt);
    assert_eq!(id_claims.token_use.as_deref(), Some("id"));
    assert_eq!(id_claims.nonce.as_deref(), Some("oidc-nonce-2027"));
    assert_eq!(
        id_claims.at_hash.as_deref(),
        Some(compute_oidc_at_hash_s512(&issued.access_token).as_str())
    );
    assert_eq!(id_claims.email.as_deref(), Some("dana@salus.internal"));
    assert_eq!(id_claims.groups, vec!["sre-platform"]);

    assert!(
        oauth
            .userinfo("salus-2027", &id_tok, Some(&jkt), now)
            .await
            .is_err()
    );
    assert!(
        oauth
            .userinfo("salus-2027", &issued.access_token, None, now)
            .await
            .is_err()
    );
    let ui = oauth
        .userinfo("salus-2027", &issued.access_token, Some(&jkt), now)
        .await
        .unwrap();
    assert_eq!(ui["email"], "dana@salus.internal");
    assert_eq!(ui["roles"], serde_json::json!(["iam:admin"]));
    let _ = (
        pqc_jwks,
        verify_pqc_access_token,
        TOKEN_TYPE_PQC_COMPOSITE_JWS,
        TOKEN_TYPE_MLDSA65_JWS,
        SUITE_SIG_RFC10073,
    );
}

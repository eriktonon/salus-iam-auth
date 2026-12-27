#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use async_trait::async_trait;
use bc_authn_oidc::{
    InMemoryAuthnRepository, OAuth21Service, OAuthClientContext, TOKEN_TYPE_MLDSA65_JWS,
    TOKEN_TYPE_PQC_COMPOSITE_JWS, TenantOAuthContextPort, TokenGrantInput,
};
use chrono::Utc;
use iam_pqc_sdk::{TokenVerificationOptions, verify_pqc_access_token};
use kernel_pqc::{
    HybridSigner, PqcJwksDocument, SUITE_SIG_MLDSA65_AKP, SUITE_SIG_RFC10073, StandardJwksDocument,
    compute_jwk_thumbprint_s256, dpop_jwk_for_signer,
};
use kernel_types::{KernelError, TenantId};

struct PqcClientCtx {
    tenant_id: TenantId,
    signer: Arc<HybridSigner>,
}

#[async_trait]
impl TenantOAuthContextPort for PqcClientCtx {
    async fn resolve_client_and_verify_secret(
        &self,
        _tenant_slug: &str,
        client_id: &str,
        _client_secret: Option<&str>,
    ) -> Result<OAuthClientContext, KernelError> {
        Ok(OAuthClientContext {
            tenant_id: self.tenant_id,
            tenant_slug: "salus-pqc".to_owned(),
            issuer_url: "https://iam.salus.internal:8460/t/salus-pqc".to_owned(),
            client_id: client_id.to_owned(),
            is_confidential: true,
            redirect_uris: Vec::new(),
            allowed_grant_types: vec![
                "client_credentials".to_owned(),
                "urn:ietf:params:oauth:grant-type:token-exchange".to_owned(),
            ],
            allowed_scopes: vec!["vault:read".to_owned()],
            allowed_audiences: Vec::new(),
            access_token_ttl_seconds: 300,
            refresh_token_ttl_seconds: 3600,
            require_pqc_token_exchange: true,
            require_dpop: true,
            first_party_skip_consent: true,
        })
    }

    async fn resolve_tenant_issuer_and_id(
        &self,
        _tenant_slug: &str,
    ) -> Result<(TenantId, String, i64), KernelError> {
        Ok((
            self.tenant_id,
            "https://iam.salus.internal:8460/t/salus-pqc".to_owned(),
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
}

#[tokio::test]
async fn rfc10073_composite_and_mldsa65_akp_jws_with_f03_verified_revocation() {
    let now = Utc::now();
    let tenant_id = TenantId::new();
    let repo = Arc::new(InMemoryAuthnRepository::new());
    let signer = Arc::new(HybridSigner::generate("salus-pqc-kid").unwrap());
    let vk = signer.verifying_key();
    let pqc_jwks = PqcJwksDocument::from_verifying_keys(std::slice::from_ref(&vk));

    let oauth = OAuth21Service::new(repo, Arc::new(PqcClientCtx { tenant_id, signer }));
    let dpop_key = HybridSigner::generate("dpop-comp").unwrap();
    let jkt =
        compute_jwk_thumbprint_s256(&dpop_jwk_for_signer(&dpop_key, SUITE_SIG_RFC10073).unwrap());

    for (req_type, exp_suite) in [
        (TOKEN_TYPE_PQC_COMPOSITE_JWS, SUITE_SIG_RFC10073),
        (TOKEN_TYPE_MLDSA65_JWS, SUITE_SIG_MLDSA65_AKP),
    ] {
        let pqc_out = oauth
            .exchange_token(
                "salus-pqc",
                TokenGrantInput {
                    grant_type: "client_credentials".to_owned(),
                    client_id: Some("s2s_svc".to_owned()),
                    scope: Some("vault:read".to_owned()),
                    audience: Some("vault-api".to_owned()),
                    requested_token_type: Some(req_type.to_owned()),
                    dpop_jkt: Some(jkt.clone()),
                    ..Default::default()
                },
                now,
            )
            .await
            .unwrap();
        assert_eq!(pqc_out.access_token.split('.').count(), 3);
        assert_eq!(pqc_out.token_type, "DPoP");
        assert_eq!(pqc_out.suite_id.as_deref(), Some(exp_suite));

        let v_opts = TokenVerificationOptions::new(
            "https://iam.salus.internal:8460/t/salus-pqc",
            "vault-api",
            now,
        );
        let claims = verify_pqc_access_token(&pqc_out.access_token, &pqc_jwks, &v_opts).unwrap();
        assert_eq!(claims.cnf.unwrap().jkt, jkt);

        // F-03: Forged / unverified JWT returns Ok(()) without poisoning revocation store
        oauth
            .revoke_token("salus-pqc", "eyJhbGciOiJFZERTQSJ9.eyJqdGkiOiIwMDAwMDAwMC0wMDAwLTAwMDAtMDAwMC0wMDAwMDAwMDAwMDEiLCJleHAiOjk5OTk5OTk5OTl9.invalidsig", now)
            .await
            .unwrap();
        assert!(
            oauth
                .introspect_token("salus-pqc", &pqc_out.access_token, now)
                .await
                .unwrap()
                .active
        );

        // Wrong caller_client_id does NOT revoke another client's token
        oauth
            .revoke_token_authenticated(
                "salus-pqc",
                &pqc_out.access_token,
                Some("other_client"),
                None,
                now,
            )
            .await
            .unwrap();
        assert!(
            oauth
                .introspect_token("salus-pqc", &pqc_out.access_token, now)
                .await
                .unwrap()
                .active
        );

        // Authorized caller revokes verified token -> immediately inactive
        oauth
            .revoke_token_authenticated(
                "salus-pqc",
                &pqc_out.access_token,
                Some("s2s_svc"),
                None,
                now,
            )
            .await
            .unwrap();
        assert!(
            !oauth
                .introspect_token("salus-pqc", &pqc_out.access_token, now)
                .await
                .unwrap()
                .active
        );
    }
}

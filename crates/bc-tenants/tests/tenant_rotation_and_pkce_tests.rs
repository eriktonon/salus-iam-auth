#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use bc_tenants::{
    AppKind, InMemoryTenantRepository, ProvisionTenantRequest, RegisterClientAppRequest,
    TenantBotDefenseMode, TenantLifecycleService, TenantRepository, unseal_tenant_hybrid_signer,
    verify_client_secret_argon2id,
};
use kernel_pqc::{CryptoSuiteRegistry, MlKemVariant, SuiteStatus, verify_nist_kats};
use kernel_types::{CorrelationId, TenantId};
use kernel_vault::PqcEnvelopeVault;

#[tokio::test]
async fn tenant_key_rotation_grace_window_and_cross_tenant_aad_rejection() {
    let repo = Arc::new(InMemoryTenantRepository::new());
    let vault = Arc::new(
        PqcEnvelopeVault::generate(
            "kek-01",
            "vault://sovereign-iam/master-kek",
            MlKemVariant::MlKem768,
        )
        .unwrap(),
    );
    let svc = TenantLifecycleService::new(repo.clone(), vault.clone());

    let tenant = svc
        .provision_tenant(ProvisionTenantRequest {
            slug: "acme-prod".to_owned(),
            org_name: "Acme Corp".to_owned(),
            display_name: "Acme Production".to_owned(),
            is_root_tenant: false,
            allow_self_registration: false,
            session_ttl_seconds: 28_800,
            bot_defense_mode: TenantBotDefenseMode::SovereignLanOffline,
        })
        .await
        .unwrap();
    assert_eq!(tenant.active_key_id, "acme-prod-sig-01");

    // Cross-tenant AAD unseal MUST fail closed (`AC-2`)
    let sealed = repo
        .find_active_sealed_key(tenant.id, "token_signing")
        .await
        .unwrap()
        .unwrap();
    let unsealed_ok = unseal_tenant_hybrid_signer(&vault, tenant.id, &sealed).unwrap();
    assert_eq!(unsealed_ok.key_id(), "acme-prod-sig-01");

    let other_tenant = TenantId::new();
    let cross_err = unseal_tenant_hybrid_signer(&vault, other_tenant, &sealed);
    assert!(cross_err.is_err());
    if let Err(err) = cross_err {
        assert_eq!(err.status_code(), 401);
    }

    // Zero-downtime rotation: old key becomes `retiring`, `next` becomes `active`
    let rot = svc
        .rotate_tenant_keys(tenant.id, CorrelationId::new())
        .await
        .unwrap();
    assert_eq!(rot.retiring_key_id, "acme-prod-sig-01");
    assert_eq!(rot.new_active_key_id, "acme-prod-sig-02");

    let std_jwks = svc.serve_standard_jwks("acme-prod").await.unwrap();
    let pqc_jwks = svc.serve_pqc_jwks("acme-prod").await.unwrap();
    assert_eq!(std_jwks.keys.len(), 2);
    assert_eq!(pqc_jwks.keys.len(), 2);
    assert!(
        pqc_jwks
            .keys
            .iter()
            .any(|k| k.status == SuiteStatus::Active)
    );
    assert!(
        pqc_jwks
            .keys
            .iter()
            .any(|k| k.status == SuiteStatus::Retiring)
    );

    let kat = verify_nist_kats().unwrap();
    let cbom = svc
        .export_cbom(&CryptoSuiteRegistry::sovereign_default(true), &kat)
        .await
        .unwrap();
    assert_eq!(cbom.spec_version, "1.6");
}

#[tokio::test]
async fn oauth21_client_app_enforces_pkce_s256_and_blocks_legacy_grants() {
    let repo = Arc::new(InMemoryTenantRepository::new());
    let vault = Arc::new(
        PqcEnvelopeVault::generate(
            "kek-01",
            "vault://sovereign-iam/master-kek",
            MlKemVariant::MlKem768,
        )
        .unwrap(),
    );
    let svc = TenantLifecycleService::new(repo, vault);

    let tenant = svc
        .provision_tenant(ProvisionTenantRequest {
            slug: "bank-core".to_owned(),
            org_name: "Bank Core".to_owned(),
            display_name: "Bank Core Realm".to_owned(),
            is_root_tenant: true,
            allow_self_registration: false,
            session_ttl_seconds: 3600,
            bot_defense_mode: TenantBotDefenseMode::StrictWanFailClosed,
        })
        .await
        .unwrap();

    // PKCE plain or disabled -> rejected 422
    let bad_pkce = svc
        .register_client_app(RegisterClientAppRequest {
            tenant_id: tenant.id,
            name: "Bad Legacy SPA".to_owned(),
            app_kind: AppKind::PublicSpaMobile,
            pkce_required: true,
            pkce_challenge_method: "plain".to_owned(),
            redirect_uris: vec!["https://app.bank.internal/cb".to_owned()],
            allowed_grant_types: vec!["authorization_code".to_owned()],
            allowed_scopes: vec!["openid".to_owned()],
            require_pqc_token_exchange: false,
            require_dpop: false,
            first_party_skip_consent: true,
            allow_http_redirect_uris: false,
        })
        .await
        .unwrap_err();
    assert_eq!(bad_pkce.status_code(), 422);

    // Password grant -> rejected 422
    let bad_grant = svc
        .register_client_app(RegisterClientAppRequest {
            tenant_id: tenant.id,
            name: "Bad ROPC App".to_owned(),
            app_kind: AppKind::ConfidentialWeb,
            pkce_required: true,
            pkce_challenge_method: "S256".to_owned(),
            redirect_uris: Vec::new(),
            allowed_grant_types: vec!["password".to_owned()],
            allowed_scopes: vec!["openid".to_owned()],
            require_pqc_token_exchange: false,
            require_dpop: false,
            first_party_skip_consent: true,
            allow_http_redirect_uris: false,
        })
        .await
        .unwrap_err();
    assert_eq!(bad_grant.status_code(), 422);

    // Valid S2S PQC confidential app -> succeeds with Argon2id hashed secret
    let ok_app = svc
        .register_client_app(RegisterClientAppRequest {
            tenant_id: tenant.id,
            name: "Orders PQC Service".to_owned(),
            app_kind: AppKind::S2sPqcService,
            pkce_required: true,
            pkce_challenge_method: "S256".to_owned(),
            redirect_uris: Vec::new(),
            allowed_grant_types: vec![
                "client_credentials".to_owned(),
                "urn:ietf:params:oauth:grant-type:token-exchange".to_owned(),
            ],
            allowed_scopes: vec!["orders:read".to_owned()],
            require_pqc_token_exchange: true,
            require_dpop: true,
            first_party_skip_consent: false,
            allow_http_redirect_uris: false,
        })
        .await
        .unwrap();
    assert!(ok_app.app.require_dpop);
    assert!(!ok_app.app.first_party_skip_consent);
    let secret = ok_app.client_secret_once.unwrap();
    let hash = ok_app.app.client_secret_hash.unwrap();
    assert!(verify_client_secret_argon2id(&secret, &hash));

    // Strict mode blocks non-loopback http:// redirect URIs, while explicit dev mode allows RFC 1918 / Docker / .internal
    let strict_http_err = svc
        .register_client_app(RegisterClientAppRequest {
            tenant_id: tenant.id,
            name: "Strict Dev App".to_owned(),
            app_kind: AppKind::PublicSpaMobile,
            pkce_required: true,
            pkce_challenge_method: "S256".to_owned(),
            redirect_uris: vec!["http://demo-rp:3000/callback".to_owned()],
            allowed_grant_types: vec!["authorization_code".to_owned()],
            allowed_scopes: vec!["openid".to_owned()],
            require_pqc_token_exchange: false,
            require_dpop: false,
            first_party_skip_consent: false,
            allow_http_redirect_uris: false,
        })
        .await
        .unwrap_err();
    assert_eq!(strict_http_err.status_code(), 400);

    let dev_app = svc
        .register_client_app(RegisterClientAppRequest {
            tenant_id: tenant.id,
            name: "Quickstart Dev App".to_owned(),
            app_kind: AppKind::PublicSpaMobile,
            pkce_required: true,
            pkce_challenge_method: "S256".to_owned(),
            redirect_uris: vec![
                "http://demo-rp:3000/callback".to_owned(),
                "http://10.20.30.40:8080/cb".to_owned(),
                "http://portal.salus.internal:5173/auth/cb".to_owned(),
            ],
            allowed_grant_types: vec!["authorization_code".to_owned()],
            allowed_scopes: vec!["openid".to_owned(), "profile".to_owned()],
            require_pqc_token_exchange: false,
            require_dpop: true,
            first_party_skip_consent: false,
            allow_http_redirect_uris: true,
        })
        .await
        .unwrap();
    assert!(dev_app.app.require_dpop);
    assert!(!dev_app.app.first_party_skip_consent);

    // Even in dev mode, public WAN http:// MUST still be blocked
    let wan_http_err = svc
        .register_client_app(RegisterClientAppRequest {
            tenant_id: tenant.id,
            name: "Evil WAN HTTP App".to_owned(),
            app_kind: AppKind::PublicSpaMobile,
            pkce_required: true,
            pkce_challenge_method: "S256".to_owned(),
            redirect_uris: vec!["http://evil.attacker.example.com/cb".to_owned()],
            allowed_grant_types: vec!["authorization_code".to_owned()],
            allowed_scopes: vec!["openid".to_owned()],
            require_pqc_token_exchange: false,
            require_dpop: false,
            first_party_skip_consent: true,
            allow_http_redirect_uris: true,
        })
        .await
        .unwrap_err();
    assert_eq!(wan_http_err.status_code(), 400);
}

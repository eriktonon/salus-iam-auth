#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use bc_tenants::{
    AppKind, InMemoryTenantRepository, ProvisionTenantRequest, RegisterClientAppRequest,
    TenantBotDefenseMode, TenantLifecycleService, TenantRepository, UpdateClientAppInput,
    unseal_tenant_hybrid_signer, verify_client_secret_argon2id,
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
            allowed_audiences: Vec::new(),
            access_token_ttl_seconds: 300,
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
            allowed_audiences: Vec::new(),
            access_token_ttl_seconds: 300,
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
            allowed_audiences: vec!["orders-api".to_owned()],
            access_token_ttl_seconds: 180,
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
            allowed_audiences: Vec::new(),
            access_token_ttl_seconds: 300,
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
            allowed_audiences: Vec::new(),
            access_token_ttl_seconds: 300,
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
            allowed_audiences: Vec::new(),
            access_token_ttl_seconds: 300,
            require_pqc_token_exchange: false,
            require_dpop: false,
            first_party_skip_consent: true,
            allow_http_redirect_uris: true,
        })
        .await
        .unwrap_err();
    assert_eq!(wan_http_err.status_code(), 400);
}

#[tokio::test]
async fn client_app_lifecycle_audiences_ttl_patch_rotate_and_delete() {
    let repo = Arc::new(InMemoryTenantRepository::new());
    let vault = Arc::new(
        PqcEnvelopeVault::generate(
            "kek-01",
            "vault://sovereign-iam/master-kek",
            MlKemVariant::MlKem768,
        )
        .unwrap(),
    );
    let svc = TenantLifecycleService::new(repo.clone(), vault);

    let tenant = svc
        .provision_tenant(ProvisionTenantRequest {
            slug: "wally-plugins".to_owned(),
            org_name: "Wally Plugins".to_owned(),
            display_name: "Wally Plugins Realm".to_owned(),
            is_root_tenant: true,
            allow_self_registration: false,
            session_ttl_seconds: 3600,
            bot_defense_mode: TenantBotDefenseMode::SovereignLanOffline,
        })
        .await
        .unwrap();

    // Validation: TTL out of bounds (59 and 901) -> 400
    for bad_ttl in [59, 901] {
        let err = svc
            .register_client_app(RegisterClientAppRequest {
                tenant_id: tenant.id,
                name: "Bad TTL Plugin".to_owned(),
                app_kind: AppKind::S2sPqcService,
                pkce_required: true,
                pkce_challenge_method: "S256".to_owned(),
                redirect_uris: Vec::new(),
                allowed_grant_types: vec!["client_credentials".to_owned()],
                allowed_scopes: vec!["plugin:read".to_owned()],
                allowed_audiences: vec!["plugin:cost-explorer".to_owned()],
                access_token_ttl_seconds: bad_ttl,
                require_pqc_token_exchange: true,
                require_dpop: false,
                first_party_skip_consent: true,
                allow_http_redirect_uris: false,
            })
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), 400);
    }

    // Validation: > 16 allowed_audiences -> 400
    let too_many_auds: Vec<String> = (0..17).map(|i| format!("plugin:svc-{i}")).collect();
    let too_many_err = svc
        .register_client_app(RegisterClientAppRequest {
            tenant_id: tenant.id,
            name: "Too Many Auds".to_owned(),
            app_kind: AppKind::S2sPqcService,
            pkce_required: true,
            pkce_challenge_method: "S256".to_owned(),
            redirect_uris: Vec::new(),
            allowed_grant_types: vec!["client_credentials".to_owned()],
            allowed_scopes: vec!["plugin:read".to_owned()],
            allowed_audiences: too_many_auds,
            access_token_ttl_seconds: 120,
            require_pqc_token_exchange: true,
            require_dpop: false,
            first_party_skip_consent: true,
            allow_http_redirect_uris: false,
        })
        .await
        .unwrap_err();
    assert_eq!(too_many_err.status_code(), 400);

    // Validation: unsafe audience characters (wildcard, space, traversal) -> 400
    for bad_aud in ["plugin:*", "plugin bad", "../etc/passwd", "-leading-dash"] {
        let err = svc
            .register_client_app(RegisterClientAppRequest {
                tenant_id: tenant.id,
                name: "Bad Aud".to_owned(),
                app_kind: AppKind::S2sPqcService,
                pkce_required: true,
                pkce_challenge_method: "S256".to_owned(),
                redirect_uris: Vec::new(),
                allowed_grant_types: vec!["client_credentials".to_owned()],
                allowed_scopes: vec!["plugin:read".to_owned()],
                allowed_audiences: vec![bad_aud.to_owned()],
                access_token_ttl_seconds: 120,
                require_pqc_token_exchange: true,
                require_dpop: false,
                first_party_skip_consent: true,
                allow_http_redirect_uris: false,
            })
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), 400, "audience '{bad_aud}' must fail");
    }

    // Valid creation persists allowed_audiences + TTL
    let created = svc
        .register_client_app(RegisterClientAppRequest {
            tenant_id: tenant.id,
            name: "Cost Explorer Plugin".to_owned(),
            app_kind: AppKind::S2sPqcService,
            pkce_required: true,
            pkce_challenge_method: "S256".to_owned(),
            redirect_uris: Vec::new(),
            allowed_grant_types: vec!["client_credentials".to_owned()],
            allowed_scopes: vec!["cost:read".to_owned()],
            allowed_audiences: vec![
                "plugin:cost-explorer".to_owned(),
                "plugin:cost-explorer".to_owned(),
            ],
            access_token_ttl_seconds: 120,
            require_pqc_token_exchange: true,
            require_dpop: false,
            first_party_skip_consent: true,
            allow_http_redirect_uris: false,
        })
        .await
        .unwrap();
    let cid = created.app.client_id.clone();
    let secret_v1 = created.client_secret_once.unwrap();
    assert_eq!(created.app.allowed_audiences, vec!["plugin:cost-explorer"]);
    assert_eq!(created.app.access_token_ttl_seconds, 120);
    assert_eq!(created.app.status, "active");

    // PATCH: disable + update scopes, audiences, ttl
    let patched = svc
        .update_client_app(
            tenant.id,
            &cid,
            UpdateClientAppInput {
                status: Some("disabled".to_owned()),
                allowed_scopes: Some(vec!["cost:read".to_owned(), "cost:export".to_owned()]),
                allowed_audiences: Some(vec!["plugin:cost-explorer-v2".to_owned()]),
                access_token_ttl_seconds: Some(90),
            },
        )
        .await
        .unwrap();
    assert_eq!(patched.status, "disabled");
    assert_eq!(patched.allowed_scopes, vec!["cost:read", "cost:export"]);
    assert_eq!(patched.allowed_audiences, vec!["plugin:cost-explorer-v2"]);
    assert_eq!(patched.access_token_ttl_seconds, 90);

    // Invalid status on PATCH -> 400
    let bad_status = svc
        .update_client_app(
            tenant.id,
            &cid,
            UpdateClientAppInput {
                status: Some("revoked".to_owned()),
                ..UpdateClientAppInput::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(bad_status.status_code(), 400);

    // Rotate secret: old secret immediately invalid, new secret valid
    let rotated = svc.rotate_client_app_secret(tenant.id, &cid).await.unwrap();
    assert!(rotated.client_secret_once.starts_with("siam_sec_"));
    assert_ne!(rotated.client_secret_once.as_str(), secret_v1.as_str());
    let new_hash = rotated.app.client_secret_hash.as_deref().unwrap();
    assert!(verify_client_secret_argon2id(
        &rotated.client_secret_once,
        new_hash
    ));
    assert!(!verify_client_secret_argon2id(&secret_v1, new_hash));

    // Public client cannot rotate secret -> 422
    let spa = svc
        .register_client_app(RegisterClientAppRequest {
            tenant_id: tenant.id,
            name: "Public SPA".to_owned(),
            app_kind: AppKind::PublicSpaMobile,
            pkce_required: true,
            pkce_challenge_method: "S256".to_owned(),
            redirect_uris: vec!["https://spa.example.internal/cb".to_owned()],
            allowed_grant_types: vec!["authorization_code".to_owned()],
            allowed_scopes: vec!["openid".to_owned()],
            allowed_audiences: Vec::new(),
            access_token_ttl_seconds: 300,
            require_pqc_token_exchange: false,
            require_dpop: false,
            first_party_skip_consent: true,
            allow_http_redirect_uris: false,
        })
        .await
        .unwrap();
    let pub_rot_err = svc
        .rotate_client_app_secret(tenant.id, &spa.app.client_id)
        .await
        .unwrap_err();
    assert_eq!(pub_rot_err.status_code(), 422);

    // Cross-tenant delete fails with 404 (isolation)
    let other_tid = TenantId::new();
    let cross_del = svc.delete_client_app(other_tid, &cid).await.unwrap_err();
    assert_eq!(cross_del.status_code(), 404);

    // Delete succeeds and subsequent lookup returns None; second delete -> 404
    svc.delete_client_app(tenant.id, &cid).await.unwrap();
    assert!(
        repo.find_client_app(tenant.id, &cid)
            .await
            .unwrap()
            .is_none()
    );
    let del_again = svc.delete_client_app(tenant.id, &cid).await.unwrap_err();
    assert_eq!(del_again.status_code(), 404);
}

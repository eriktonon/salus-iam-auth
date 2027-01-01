#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use bc_tenants::{PgTenantRepository, TenantRepository, UpdateClientAppInput};
use http::{Method, StatusCode};
use iam_server::{IamAppState, IamServerConfig, build_rest_router};
use kernel_types::{KernelError, TenantId};
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

use crate::common::{bootstrap_and_login, send_json};

fn resolve_test_database_url() -> Option<String> {
    std::env::var("SALUS_TEST_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

#[tokio::test]
async fn pg16_e2e_client_lifecycle_allowed_audiences_and_idor() {
    let Some(database_url) = resolve_test_database_url() else {
        eprintln!(
            "SKIP pg16_e2e_client_lifecycle_allowed_audiences_and_idor: \
             SALUS_TEST_DATABASE_URL/DATABASE_URL not set"
        );
        return;
    };

    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&database_url)
        .await
        .expect("failed to connect to PostgreSQL 16 test database");

    let mut cfg = IamServerConfig::for_test(
        "https://iam.salus.internal:8460",
        "iam.salus.internal",
        "https://iam.salus.internal:8460",
    );
    let seed_hex = std::env::var("IAM_PQC_MASTER_SEED_HEX")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "31".repeat(64));
    cfg.pqc_master_seed_hex = Some(zeroize::Zeroizing::new(seed_hex));
    let state = IamAppState::from_postgres(cfg, pool.clone())
        .expect("IamAppState::from_postgres should initialize cleanly");
    let app = build_rest_router(state);

    let (root_tid, root_cookie) = bootstrap_and_login(&app, "root", "admin@salus.local").await;

    // 1. Create confidential S2S client app with allowed_audiences and custom TTL (120s)
    let (st_create, _, created) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/tenants/{root_tid}/apps"),
        &[("cookie", &root_cookie)],
        Some(json!({
            "name": "Cost Explorer Plugin PG16",
            "app_kind": "s2s_pqc_service",
            "allowed_grant_types": ["client_credentials"],
            "allowed_scopes": ["cost:read"],
            "allowed_audiences": ["plugin:cost-explorer"],
            "access_token_ttl_seconds": 120
        })),
    )
    .await;
    assert_eq!(st_create, StatusCode::CREATED, "create failed: {created}");
    let client_id = created["client_id"].as_str().unwrap().to_owned();
    let secret_v1 = created["client_secret_once"].as_str().unwrap().to_owned();
    assert!(secret_v1.starts_with("siam_sec_"));
    assert_eq!(created["status"], "active");
    assert_eq!(
        created["allowed_audiences"],
        json!(["plugin:cost-explorer"])
    );
    assert_eq!(created["access_token_ttl_seconds"], 120);

    // Verify GET /apps returns persisted values from PostgreSQL 16 without secret
    let (st_list, _, list_body) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/tenants/{root_tid}/apps"),
        &[("cookie", &root_cookie)],
        None,
    )
    .await;
    assert_eq!(st_list, StatusCode::OK, "list failed: {list_body}");
    let listed = list_body["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["client_id"] == client_id)
        .expect("created app must appear in GET /apps");
    assert!(listed.get("client_secret_once").is_none());
    assert_eq!(listed["allowed_audiences"], json!(["plugin:cost-explorer"]));
    assert_eq!(listed["access_token_ttl_seconds"], 120);

    // 2. OAuth2 client_credentials: allowed audience -> 200 OK with TTL 120s
    let (st_ok_aud, _, ok_aud) = send_json(
        &app,
        Method::POST,
        "/t/root/oauth2/token",
        &[],
        Some(json!({
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": secret_v1,
            "scope": "cost:read",
            "audience": "plugin:cost-explorer"
        })),
    )
    .await;
    assert_eq!(st_ok_aud, StatusCode::OK, "token issue failed: {ok_aud}");
    assert_eq!(ok_aud["expires_in"], 120);

    // 3. OAuth2 client_credentials: disallowed audience -> 400 invalid_target
    let (st_denied_aud, _, denied_aud) = send_json(
        &app,
        Method::POST,
        "/t/root/oauth2/token",
        &[],
        Some(json!({
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": secret_v1,
            "scope": "cost:read",
            "audience": "wally-west-api"
        })),
    )
    .await;
    assert_eq!(
        st_denied_aud,
        StatusCode::BAD_REQUEST,
        "expected 400 invalid_target, got: {denied_aud}"
    );
    assert_eq!(denied_aud["error"], "invalid_target");

    // 4. PATCH allowed_audiences + access_token_ttl_seconds: 180 -> verify real PG16 persistence
    let (st_patch, _, patched) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/v1/tenants/{root_tid}/apps/{client_id}"),
        &[("cookie", &root_cookie)],
        Some(json!({
            "allowed_audiences": ["plugin:cost-explorer-v2"],
            "access_token_ttl_seconds": 180
        })),
    )
    .await;
    assert_eq!(st_patch, StatusCode::OK, "patch failed: {patched}");
    assert_eq!(
        patched["allowed_audiences"],
        json!(["plugin:cost-explorer-v2"])
    );
    assert_eq!(patched["access_token_ttl_seconds"], 180);

    let (pg_auds, pg_ttl): (Vec<String>, i32) = sqlx::query_as(
        "SELECT allowed_audiences, access_token_ttl_seconds \
         FROM tenants.client_apps WHERE client_id = $1",
    )
    .bind(&client_id)
    .fetch_one(&pool)
    .await
    .expect("patched row must exist in PostgreSQL 16");
    assert_eq!(pg_auds, vec!["plugin:cost-explorer-v2".to_owned()]);
    assert_eq!(pg_ttl, 180);

    // Old audience now fails with invalid_target; new audience succeeds with TTL 180s
    let (st_old_aud, _, old_aud_err) = send_json(
        &app,
        Method::POST,
        "/t/root/oauth2/token",
        &[],
        Some(json!({
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": secret_v1,
            "scope": "cost:read",
            "audience": "plugin:cost-explorer"
        })),
    )
    .await;
    assert_eq!(st_old_aud, StatusCode::BAD_REQUEST);
    assert_eq!(old_aud_err["error"], "invalid_target");

    let (st_v2_aud, _, v2_tok) = send_json(
        &app,
        Method::POST,
        "/t/root/oauth2/token",
        &[],
        Some(json!({
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": secret_v1,
            "scope": "cost:read",
            "audience": "plugin:cost-explorer-v2"
        })),
    )
    .await;
    assert_eq!(st_v2_aud, StatusCode::OK, "v2 token failed: {v2_tok}");
    assert_eq!(v2_tok["expires_in"], 180);

    // 5. POST :rotate-secret -> old secret returns 401, new secret returns 200
    let (st_rot, _, rot_body) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/tenants/{root_tid}/apps/{client_id}:rotate-secret"),
        &[("cookie", &root_cookie)],
        None,
    )
    .await;
    assert_eq!(st_rot, StatusCode::OK, "rotate-secret failed: {rot_body}");
    let secret_v2 = rot_body["client_secret_once"].as_str().unwrap().to_owned();
    assert!(secret_v2.starts_with("siam_sec_"));
    assert_ne!(secret_v2, secret_v1);

    let (st_old_sec, _, _) = send_json(
        &app,
        Method::POST,
        "/t/root/oauth2/token",
        &[],
        Some(json!({
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": secret_v1,
            "scope": "cost:read",
            "audience": "plugin:cost-explorer-v2"
        })),
    )
    .await;
    assert_eq!(st_old_sec, StatusCode::UNAUTHORIZED);

    let (st_new_sec, _, _) = send_json(
        &app,
        Method::POST,
        "/t/root/oauth2/token",
        &[],
        Some(json!({
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": secret_v2,
            "scope": "cost:read",
            "audience": "plugin:cost-explorer-v2"
        })),
    )
    .await;
    assert_eq!(st_new_sec, StatusCode::OK);

    // 6. PATCH status="disabled" -> client_credentials immediately refused (403)
    let (st_dis, _, dis_body) = send_json(
        &app,
        Method::PATCH,
        &format!("/api/v1/tenants/{root_tid}/apps/{client_id}"),
        &[("cookie", &root_cookie)],
        Some(json!({ "status": "disabled" })),
    )
    .await;
    assert_eq!(st_dis, StatusCode::OK, "disable failed: {dis_body}");
    assert_eq!(dis_body["status"], "disabled");

    let (st_dis_tok, _, _) = send_json(
        &app,
        Method::POST,
        "/t/root/oauth2/token",
        &[],
        Some(json!({
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": secret_v2,
            "scope": "cost:read",
            "audience": "plugin:cost-explorer-v2"
        })),
    )
    .await;
    assert_eq!(st_dis_tok, StatusCode::FORBIDDEN);

    // 7. Cross-tenant IDOR protection (HTTP + PgTenantRepository direct SQL boundary)
    let (st_tb, _, tb_created) = send_json(
        &app,
        Method::POST,
        "/api/v1/tenants",
        &[("cookie", &root_cookie)],
        Some(json!({
            "slug": "tenant-b",
            "display_name": "Tenant B PG16",
            "allow_self_registration": false,
            "bot_defense_mode": "sovereign_lan_offline"
        })),
    )
    .await;
    assert_eq!(
        st_tb,
        StatusCode::CREATED,
        "create tenant-b failed: {tb_created}"
    );
    let tb_id = tb_created["id"].as_str().unwrap().to_owned();

    let (st_tb_u, _, tb_u) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/tenants/{tb_id}/users"),
        &[("cookie", &root_cookie)],
        Some(json!({
            "email": "admin@tenant-b.local",
            "display_name": "Tenant B Admin",
            "password": "TenantB-Admin-Password-2026!",
            "role": "admin"
        })),
    )
    .await;
    assert_eq!(
        st_tb_u,
        StatusCode::CREATED,
        "create tenant-b user failed: {tb_u}"
    );

    let (st_tb_login, tb_hdrs, tb_login_body) = send_json(
        &app,
        Method::POST,
        "/t/tenant-b/authn/login",
        &[],
        Some(json!({
            "email": "admin@tenant-b.local",
            "password": "TenantB-Admin-Password-2026!"
        })),
    )
    .await;
    assert_eq!(
        st_tb_login,
        StatusCode::OK,
        "tenant-b login failed: {tb_login_body}"
    );
    let tb_cookie = tb_hdrs
        .get(http::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    // Cross-tenant attempt targeting root_tid directly -> 403 FORBIDDEN
    for (method, path, body) in [
        (
            Method::PATCH,
            format!("/api/v1/tenants/{root_tid}/apps/{client_id}"),
            Some(json!({ "status": "active" })),
        ),
        (
            Method::POST,
            format!("/api/v1/tenants/{root_tid}/apps/{client_id}:rotate-secret"),
            None,
        ),
        (
            Method::DELETE,
            format!("/api/v1/tenants/{root_tid}/apps/{client_id}"),
            None,
        ),
    ] {
        let (st_idor, _, _) = send_json(&app, method, &path, &[("cookie", &tb_cookie)], body).await;
        assert_eq!(
            st_idor,
            StatusCode::FORBIDDEN,
            "cross-tenant IDOR must be rejected on {path}"
        );
    }

    // Cross-tenant attempt targeting own tb_id with root's client_id -> 404 NOT_FOUND
    for (method, path, body) in [
        (
            Method::PATCH,
            format!("/api/v1/tenants/{tb_id}/apps/{client_id}"),
            Some(json!({ "status": "active" })),
        ),
        (
            Method::POST,
            format!("/api/v1/tenants/{tb_id}/apps/{client_id}:rotate-secret"),
            None,
        ),
        (
            Method::DELETE,
            format!("/api/v1/tenants/{tb_id}/apps/{client_id}"),
            None,
        ),
    ] {
        let (st_idor, _, _) = send_json(&app, method, &path, &[("cookie", &tb_cookie)], body).await;
        assert_eq!(
            st_idor,
            StatusCode::NOT_FOUND,
            "tenant-scoped SQL query must not leak root app on {path}"
        );
    }

    // Direct PgTenantRepository SQL isolation verification
    let pg_repo = PgTenantRepository::new(pool.clone());
    let tb_tid = TenantId::from_uuid(Uuid::parse_str(&tb_id).unwrap());
    assert!(
        pg_repo
            .find_client_app(tb_tid, &client_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        pg_repo
            .update_client_app(
                tb_tid,
                &client_id,
                UpdateClientAppInput {
                    status: Some("active".to_owned()),
                    ..Default::default()
                },
            )
            .await,
        Err(KernelError::NotFound(_))
    ));
    assert!(matches!(
        pg_repo
            .update_client_app_secret_hash(tb_tid, &client_id, "fake-hash".to_owned())
            .await,
        Err(KernelError::NotFound(_))
    ));
    assert!(!pg_repo.delete_client_app(tb_tid, &client_id).await.unwrap());

    // 8. DELETE removes record from PG16; GET no longer lists it; second DELETE returns 404
    let (st_del, _, del_body) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/v1/tenants/{root_tid}/apps/{client_id}"),
        &[("cookie", &root_cookie)],
        None,
    )
    .await;
    assert_eq!(st_del, StatusCode::OK, "delete failed: {del_body}");
    assert_eq!(del_body["deleted"], true);
    assert_eq!(del_body["client_id"], client_id);

    let (st_list_after, _, list_after) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/tenants/{root_tid}/apps"),
        &[("cookie", &root_cookie)],
        None,
    )
    .await;
    assert_eq!(st_list_after, StatusCode::OK);
    assert!(
        !list_after["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["client_id"] == client_id),
        "deleted app must no longer appear in GET /apps"
    );

    let remaining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM tenants.client_apps WHERE client_id = $1")
            .bind(&client_id)
            .fetch_one(&pool)
            .await
            .expect("count query failed");
    assert_eq!(
        remaining, 0,
        "deleted app row must be gone from PostgreSQL 16"
    );

    let (st_del2, _, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/v1/tenants/{root_tid}/apps/{client_id}"),
        &[("cookie", &root_cookie)],
        None,
    )
    .await;
    assert_eq!(st_del2, StatusCode::NOT_FOUND);

    // 9. Regression V10: Enroll real 2,603-byte Base64URL ML-DSA-65 Tier 1 device key in PG16 without B-Tree 2704 B overflow
    let pqc_dev = kernel_pqc::HybridSigner::generate("pg16-tier1-mldsa65-dev-01")
        .expect("HybridSigner::generate");
    let dev_jwk = pqc_dev.verifying_key().to_composite_jwk();
    assert!(
        dev_jwk.mldsa65_pub_b64u.len() >= 2600,
        "ML-DSA-65 Base64URL pubkey must be >= 2600 B"
    );
    let thumb = bc_bot_defense::compute_composite_key_thumbprint(
        &dev_jwk.ed25519_pub_b64u,
        &dev_jwk.mldsa65_pub_b64u,
    );
    let root_uuid = Uuid::parse_str(&root_tid).expect("valid root_tid uuid");
    sqlx::query(
        r#"
        INSERT INTO defense.client_device_keys (
            tenant_id, key_id, attestation_kind, suite_id, device_label,
            ed25519_pub_b64u, mldsa65_pub_b64u, public_key_thumbprint_sha256, status
        ) VALUES ($1, $2, 'pqc_device_ed25519_mldsa65', 'Ed25519+ML-DSA-65', 'CI PG16 Tier1 PQC Workstation', $3, $4, $5, 'active')
        "#,
    )
    .bind(root_uuid)
    .bind("pg16-tier1-mldsa65-dev-01")
    .bind(&dev_jwk.ed25519_pub_b64u)
    .bind(&dev_jwk.mldsa65_pub_b64u)
    .bind(&thumb)
    .execute(&pool)
    .await
    .expect("inserting full 2,603-byte ML-DSA-65 Tier 1 device key must not overflow B-Tree index");

    let def_repo = bc_bot_defense::PgDefenseRepository::new(pool.clone());
    let loaded_dev = bc_bot_defense::DeviceKeyRegistryPort::find_active_by_thumbprint(
        &def_repo,
        TenantId::from_uuid(root_uuid),
        &thumb,
    )
    .await
    .expect("find_active_by_thumbprint query must succeed")
    .expect("enrolled Tier 1 ML-DSA-65 device key must be found");
    assert_eq!(loaded_dev.key_id, "pg16-tier1-mldsa65-dev-01");
    assert_eq!(loaded_dev.mldsa65_pub_b64u, dev_jwk.mldsa65_pub_b64u);
}

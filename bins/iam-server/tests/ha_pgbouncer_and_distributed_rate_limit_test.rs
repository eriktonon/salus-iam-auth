#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bc_bot_defense::{PostgresDistributedRateLimiter, RateLimiterPort, TenantRiskPolicy};
use chrono::Utc;
use http::{Method, StatusCode};
use iam_server::{
    IamAppState, IamServerConfig, SharedInMemoryClusterBacking, build_pg_connect_options,
    build_rest_router,
};
use kernel_pqc::{
    DpopProofClaims, HybridSigner, SUITE_SIG_MLDSA65_AKP, compute_access_token_hash_s256,
    sign_dpop_proof,
};
use kernel_types::TenantId;
use serde_json::json;
use sqlx::ConnectOptions;
use sqlx::postgres::PgPoolOptions;
use tokio::sync::Barrier;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::common::{
    bootstrap_and_login, get_json, mint_control_plane_token, post_json, send_json,
    send_json_with_peer,
};

const CLUSTER_SEED_HEX: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\
                                a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5";
const CLUSTER_HMAC_SECRET: &str =
    "salus-ha-cluster-shared-bot-defense-hmac-secret-32b-minimum-2027!";

fn make_ha_replica_config(tier0_ip_rps_limit: Option<u32>) -> IamServerConfig {
    let mut cfg = IamServerConfig::for_test(
        "https://iam.salus.internal:8460",
        "iam.salus.internal",
        "https://iam.salus.internal:8460",
    );
    cfg.pqc_master_seed_hex = Some(Zeroizing::new(CLUSTER_SEED_HEX.to_owned()));
    cfg.bot_defense_hmac_secret = Some(Zeroizing::new(CLUSTER_HMAC_SECRET.to_owned()));
    cfg.bot_tier0_rps_limit = tier0_ip_rps_limit;
    cfg
}

fn mint_mldsa65_dpop(sig: &HybridSigner, htm: &str, htu: &str, at: Option<&str>) -> String {
    let claims = DpopProofClaims {
        jti: Uuid::now_v7().to_string(),
        htm: htm.to_owned(),
        htu: htu.to_owned(),
        iat: Utc::now().timestamp(),
        ath: at.map(compute_access_token_hash_s256),
        nonce: None,
    };
    sign_dpop_proof(sig, SUITE_SIG_MLDSA65_AKP, &claims).unwrap()
}

fn resolve_test_database_url() -> Option<String> {
    std::env::var("TEST_DATABASE_URL")
        .or_else(|_| std::env::var("SALUS_TEST_DATABASE_URL"))
        .or_else(|_| std::env::var("DATABASE_URL"))
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

/// Test 1: `>= 3` independent `IamAppState` instances behind round-robin dispatch sharing a
/// single distributed rate-limit backend enforce exact `tier0_ip_rps_limit` and
/// `tier0_identifier_burst_limit` budgets without multiplying limits by `3x`.
#[tokio::test]
async fn test1_three_iam_server_replicas_round_robin_enforce_exact_distributed_rate_ceilings() {
    let shared_backing = SharedInMemoryClusterBacking::new();
    let cfg = make_ha_replica_config(Some(6));

    let states: Vec<Arc<IamAppState>> = (0..3)
        .map(|_| {
            IamAppState::new_in_memory_with_shared_backing(cfg.clone(), &shared_backing).unwrap()
        })
        .collect();
    assert_eq!(states.len(), 3);
    assert!(!Arc::ptr_eq(&states[0], &states[1]));
    assert!(!Arc::ptr_eq(&states[1], &states[2]));
    assert!(!Arc::ptr_eq(&states[0], &states[2]));

    let pods: Vec<_> = states.iter().cloned().map(build_rest_router).collect();

    // Bootstrap tenant `ha-corp` through pod 0; pods 1 & 2 immediately observe the tenant.
    let (st_boot, _, _) = send_json(
        &pods[0],
        Method::POST,
        "/api/v1/bootstrap",
        &[],
        Some(json!({
            "org_name": "Salus HA Multi-Replica Cluster",
            "tenant_slug": "ha-corp",
            "admin_email": "admin@ha-corp.internal",
            "admin_password": "Sovereign-PQC-Password-2026!",
            "admin_display_name": "HA Root Admin"
        })),
    )
    .await;
    assert_eq!(st_boot, StatusCode::CREATED);

    // 1A. Enforce global `tier0_ip_rps_limit = 6` across 3 pods round-robin (2 hits per pod = 6 total).
    let attacker_ip = IpAddr::from_str("10.20.30.77").unwrap();
    for i in 0..6_usize {
        let pod = &pods[i % pods.len()];
        let (st, _, body) = send_json_with_peer(
            pod,
            Method::POST,
            "/api/v1/defense/challenge",
            &[],
            Some(json!({
                "tenant_slug": "ha-corp",
                "action": "authn_login",
                "client_capabilities": ["hmac_nonce_v1"]
            })),
            Some(attacker_ip),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::OK,
            "request #{i} on pod {} should be within global IP budget=6: {body}",
            i % 3
        );
    }

    // Requests #7, #8, #9 hitting pod 0, pod 1, pod 2 MUST ALL be rate-limited (429), NOT allowed up to 3*6=18!
    for extra in 6..9_usize {
        let pod = &pods[extra % pods.len()];
        let (st_blocked, _, err_body) = send_json_with_peer(
            pod,
            Method::POST,
            "/api/v1/defense/challenge",
            &[],
            Some(json!({
                "tenant_slug": "ha-corp",
                "action": "authn_login",
                "client_capabilities": ["hmac_nonce_v1"]
            })),
            Some(attacker_ip),
        )
        .await;
        assert_eq!(
            st_blocked,
            StatusCode::TOO_MANY_REQUESTS,
            "request #{extra} on pod {} must be globally blocked at ceiling=6, got: {err_body}",
            extra % 3
        );
    }

    // 1B. Enforce global `tier0_identifier_burst_limit = 5` (sovereign_default) across 3 pods
    // even when a distributed botnet rotates source IPs on every single request:
    //   - Attempts 0..2 (hits 1..=2, utilization <= 0.40): 200 OK (AllowTier0)
    //   - Attempts 2..5 (hits 3..=5, utilization > 0.50 across pods!): 403 BOT_ATTESTATION_REQUIRED
    //   - Attempts 5..8 (hits 6..=8, tokens exhausted at ceiling=5, NOT 3*5=15!): 429 TOO_MANY_REQUESTS
    for attempt in 0..5_usize {
        let pod = &pods[attempt % pods.len()];
        let rotating_ip = IpAddr::from([10, 20, 40, u8::try_from(attempt + 1).unwrap()]);
        let (st_login, _, login_body) = send_json_with_peer(
            pod,
            Method::POST,
            "/t/ha-corp/authn/login",
            &[],
            Some(json!({
                "email": "admin@ha-corp.internal",
                "password": "Sovereign-PQC-Password-2026!"
            })),
            Some(rotating_ip),
        )
        .await;
        if attempt < 2 {
            assert_eq!(
                st_login,
                StatusCode::OK,
                "identifier attempt #{attempt} on pod {} must succeed at Tier 0: {login_body}",
                attempt % 3
            );
        } else {
            assert_eq!(
                st_login,
                StatusCode::FORBIDDEN,
                "identifier attempt #{attempt} on pod {} must elevate to Tier 1 across pods: {login_body}",
                attempt % 3
            );
            assert_eq!(login_body["error"], "BOT_ATTESTATION_REQUIRED");
        }
    }

    for overflow in 5..8_usize {
        let pod = &pods[overflow % pods.len()];
        let fresh_ip = IpAddr::from([10, 20, 40, u8::try_from(overflow + 20).unwrap()]);
        let (st_id_blocked, _, err_body) = send_json_with_peer(
            pod,
            Method::POST,
            "/t/ha-corp/authn/login",
            &[],
            Some(json!({
                "email": "admin@ha-corp.internal",
                "password": "Sovereign-PQC-Password-2026!"
            })),
            Some(fresh_ip),
        )
        .await;
        assert_eq!(
            st_id_blocked,
            StatusCode::TOO_MANY_REQUESTS,
            "identifier burst overflow #{overflow} on pod {} must be blocked at burst=5 (not 3x=15): {err_body}",
            overflow % 3
        );
    }
}

/// Test 2: Validates `PgConnectOptions` under `IAM_DB_POOL_MODE=transaction` / `?pgbouncer=true`
/// (`statement_cache_capacity == 0`) + executes `500+` concurrent async DPoP (ML-DSA-65) and
/// Zanzibar `Check` requests across 3 HA replicas with zero failures or pool/cache exhaustion.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test2_pgbouncer_transaction_mode_connect_options_and_500_plus_concurrent_dpop_zanzibar_load()
 {
    // 2A. Validate PgBouncer transaction-mode PgConnectOptions & config flags.
    let tx_cfg = IamServerConfig::from_lookup(|k| match k {
        "IAM_DB_POOL_MODE" => Some("transaction".to_owned()),
        "DATABASE_URL" => Some(
            "postgres://sovereign_iam:secret@pgbouncer:6432/sovereign_iam?sslmode=prefer"
                .to_owned(),
        ),
        "IAM_READ_REPLICA_DATABASE_URL" => Some(
            "postgres://sovereign_iam:secret@pg-ro:5432/sovereign_iam?sslmode=require".to_owned(),
        ),
        "IAM_RATE_LIMIT_BACKEND" => Some("postgres".to_owned()),
        "IAM_PQC_MASTER_SEED_PREVIOUS_HEX" => Some(CLUSTER_SEED_HEX.to_owned()),
        _ => None,
    });
    assert_eq!(tx_cfg.db_pool_mode, "transaction");
    assert_eq!(tx_cfg.db_statement_cache_capacity, 0);
    assert_eq!(tx_cfg.effective_statement_cache_capacity(), 0);
    assert_eq!(tx_cfg.rate_limit_backend, "postgres");
    assert!(tx_cfg.read_replica_database_url.is_some());
    assert!(tx_cfg.pqc_master_seed_previous_hex.is_some());

    let tx_opts =
        build_pg_connect_options(tx_cfg.database_url.as_deref().unwrap(), &tx_cfg).unwrap();
    let tx_url_str = tx_opts.to_url_lossy().to_string();
    assert!(
        tx_url_str.contains("statement-cache-capacity=0"),
        "expected statement-cache-capacity=0 in {tx_url_str}"
    );
    assert!(format!("{tx_opts:?}").contains("statement_cache_capacity: 0"));

    // Auto-detect `?pgbouncer=true` even when IAM_DB_POOL_MODE is omitted
    let auto_cfg = IamServerConfig::from_lookup(|k| {
        match k {
        "DATABASE_URL" => Some(
            "postgres://sovereign_iam:secret@pgbouncer.salus-iam.svc:6432/sovereign_iam?pgbouncer=true&sslmode=require"
                .to_owned(),
        ),
        _ => None,
    }
    });
    assert_eq!(auto_cfg.db_pool_mode, "transaction");
    assert_eq!(auto_cfg.effective_statement_cache_capacity(), 0);
    let auto_opts =
        build_pg_connect_options(auto_cfg.database_url.as_deref().unwrap(), &auto_cfg).unwrap();
    let auto_url_str = auto_opts.to_url_lossy().to_string();
    assert!(auto_url_str.contains("statement-cache-capacity=0"));
    assert!(auto_url_str.contains("sslmode=require"));
    assert!(!auto_url_str.contains("pgbouncer="));

    // Direct mode preserves default statement cache capacity (100) and None previous seed in for_test
    let direct_cfg = IamServerConfig::for_test(
        "http://127.0.0.1:8460",
        "127.0.0.1",
        "http://127.0.0.1:8460",
    );
    assert_eq!(direct_cfg.db_pool_mode, "direct");
    assert_eq!(direct_cfg.effective_statement_cache_capacity(), 100);
    assert!(direct_cfg.pqc_master_seed_previous_hex.is_none());

    // 2B. 500+ concurrent DPoP (ML-DSA-65) + Zanzibar Check requests across 3 HA replicas.
    let shared_backing = SharedInMemoryClusterBacking::new();
    let load_cfg = make_ha_replica_config(Some(10_000));

    let pods: Arc<Vec<_>> = Arc::new(
        (0..3)
            .map(|_| {
                build_rest_router(
                    IamAppState::new_in_memory_with_shared_backing(
                        load_cfg.clone(),
                        &shared_backing,
                    )
                    .unwrap(),
                )
            })
            .collect(),
    );

    let (tenant_id, admin_cookie) =
        bootstrap_and_login(&pods[0], "ha-load", "sre@ha-load.internal").await;

    // Publish Zanzibar ReBAC schema and tuples on pod 0
    let schema_dsl = r#"
    definition user {}
    definition group { relation member: user }
    definition cluster {
        relation sre_group: group#member
        permission operate = sre_group
    }
    "#;
    let (st_schema, _, _) = send_json(
        &pods[0],
        Method::PUT,
        &format!("/api/v1/tenants/{tenant_id}/authz/schema"),
        &[("cookie", &admin_cookie)],
        Some(json!({ "schema_dsl": schema_dsl })),
    )
    .await;
    assert_eq!(st_schema, StatusCode::OK);

    let (st_tuples, _, wr_body) = send_json(
        &pods[1],
        Method::POST,
        &format!("/api/v1/tenants/{tenant_id}/authz/tuples:write"),
        &[("cookie", &admin_cookie)],
        Some(json!({
            "writes": [
                { "object": "group:platform-sre", "relation": "member", "subject": "user:agent-01" },
                { "object": "cluster:prod-k8s", "relation": "sre_group", "subject": "group:platform-sre#member" }
            ],
            "deletes": [],
            "idempotency_key": "ha-load-seed-1"
        })),
    )
    .await;
    assert_eq!(st_tuples, StatusCode::OK, "write tuples failed: {wr_body}");

    let cp_bearer = format!(
        "Bearer {}",
        mint_control_plane_token(
            &pods[0],
            &tenant_id,
            "ha-load",
            &admin_cookie,
            "openid iam:admin",
            false,
        )
        .await
    );

    // Provision S2S DPoP-mandatory confidential client and mint ML-DSA-65 DPoP-bound PQC token
    let (st_app, _, dpop_app) = post_json(
        &pods[2],
        &format!("/api/v1/tenants/{tenant_id}/apps"),
        &[("cookie", &admin_cookie)],
        json!({
            "name": "HA Load DPoP Agent",
            "app_kind": "confidential_web",
            "redirect_uris": [],
            "allowed_grant_types": ["client_credentials"],
            "allowed_scopes": ["openid", "profile", "email"],
            "require_dpop": true
        }),
    )
    .await;
    assert_eq!(st_app, StatusCode::CREATED);
    let scid = dpop_app["client_id"].as_str().unwrap();
    let ssec = dpop_app["client_secret_once"].as_str().unwrap();

    let dpop_signer = Arc::new(HybridSigner::generate("ha-500-dpop-agent").unwrap());
    let token_proof = mint_mldsa65_dpop(
        &dpop_signer,
        "POST",
        "https://iam.salus.internal:8460/t/ha-load/oauth2/token",
        None,
    );
    let basic_auth = format!("Basic {}", STANDARD.encode(format!("{scid}:{ssec}")));
    let (st_tok, _, tok_body) = post_json(
        &pods[0],
        "/t/ha-load/oauth2/token",
        &[("authorization", &basic_auth), ("dpop", &token_proof)],
        json!({
            "grant_type": "client_credentials",
            "scope": "openid profile email"
        }),
    )
    .await;
    assert_eq!(
        st_tok,
        StatusCode::OK,
        "DPoP token issue failed: {tok_body}"
    );
    assert_eq!(tok_body["token_type"], "DPoP");
    let dpop_access_token = Arc::new(tok_body["access_token"].as_str().unwrap().to_owned());

    // Launch 525 concurrent tasks across the 3 replicas (265 DPoP userinfo + 260 Zanzibar Check = 525 concurrent requests)
    let total_requests: usize = 525;
    let barrier = Arc::new(Barrier::new(total_requests));
    let cp_bearer = Arc::new(cp_bearer);
    let tenant_id = Arc::new(tenant_id);

    let mut handles = Vec::with_capacity(total_requests);
    for idx in 0..total_requests {
        let pods = pods.clone();
        let barrier = barrier.clone();
        let signer = dpop_signer.clone();
        let dpop_at = dpop_access_token.clone();
        let bearer = cp_bearer.clone();
        let tid = tenant_id.clone();

        handles.push(tokio::spawn(async move {
            let pod = &pods[idx % pods.len()];
            if idx % 2 == 0 {
                // Pre-compute unique ML-DSA-65 DPoP proof, then synchronize at barrier for peak concurrency
                let proof = mint_mldsa65_dpop(
                    &signer,
                    "GET",
                    "https://iam.salus.internal:8460/t/ha-load/oauth2/userinfo",
                    Some(dpop_at.as_str()),
                );
                let auth_hdr = format!("DPoP {dpop_at}");
                barrier.wait().await;
                let (st, _, body) = get_json(
                    pod,
                    "/t/ha-load/oauth2/userinfo",
                    &[("authorization", &auth_hdr), ("dpop", &proof)],
                )
                .await;
                assert_eq!(
                    st,
                    StatusCode::OK,
                    "concurrent DPoP request #{idx} failed: {body}"
                );
            } else {
                barrier.wait().await;
                let (st, _, body) = post_json(
                    pod,
                    &format!("/api/v1/tenants/{tid}/authz/check"),
                    &[("authorization", bearer.as_str())],
                    json!({
                        "subject": "user:agent-01",
                        "relation": "operate",
                        "object": "cluster:prod-k8s"
                    }),
                )
                .await;
                assert_eq!(
                    st,
                    StatusCode::OK,
                    "concurrent Zanzibar Check #{idx} failed: {body}"
                );
                assert_eq!(body["allowed"], true);
            }
        }));
    }

    for h in handles {
        h.await.expect("concurrent HA load task panicked");
    }
}

/// Test 3: When PostgreSQL 16 (`TEST_DATABASE_URL` / `SALUS_TEST_DATABASE_URL` / `DATABASE_URL`)
/// is available, validates `PostgresDistributedRateLimiter` against `UNLOGGED defense.distributed_rate_buckets`
/// in transaction-pool mode (`statement_cache_capacity = 0`) across 3 `IamAppState` replicas + read replica pool.
#[tokio::test]
async fn test3_pg16_unlogged_distributed_rate_limiter_across_three_iam_app_state_replicas() {
    let Some(db_url) = resolve_test_database_url() else {
        eprintln!(
            "SKIP test3_pg16_unlogged_distributed_rate_limiter_across_three_iam_app_state_replicas: \
             TEST_DATABASE_URL / SALUS_TEST_DATABASE_URL / DATABASE_URL not set"
        );
        return;
    };

    let mut cfg = make_ha_replica_config(Some(6));
    cfg.db_pool_mode = "transaction".to_owned();
    cfg.db_statement_cache_capacity = 0;
    cfg.rate_limit_backend = "postgres".to_owned();

    let connect_opts = build_pg_connect_options(&db_url, &cfg).unwrap();
    assert!(
        connect_opts
            .to_url_lossy()
            .to_string()
            .contains("statement-cache-capacity=0")
    );

    let write_pool = PgPoolOptions::new()
        .min_connections(6)
        .max_connections(8)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(connect_opts.clone())
        .await
        .expect("failed to connect write_pool to PostgreSQL 16");

    let read_pool = PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(connect_opts)
        .await
        .expect("failed to connect read_pool to PostgreSQL 16");

    // Ensure V11 migration objects exist even if the developer DB only ran V1..V10 prior to this test
    let v11_sql =
        include_str!("../../../migrations/V11__distributed_rate_limits_and_worm_replication.sql");
    sqlx::raw_sql(v11_sql)
        .execute(&write_pool)
        .await
        .expect("V11 migration should apply idempotently on PostgreSQL 16");

    // Verify table is truly UNLOGGED ('u') in pg_class
    let relpersistence: String = sqlx::query_scalar(
        r#"
        SELECT c.relpersistence::TEXT
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'defense' AND c.relname = 'distributed_rate_buckets'
        "#,
    )
    .persistent(false)
    .fetch_one(&write_pool)
    .await
    .expect("defense.distributed_rate_buckets must exist in pg_class");
    assert_eq!(
        relpersistence, "u",
        "distributed_rate_buckets must be UNLOGGED"
    );

    // Direct concurrent atomic UPSERT validation across 3 PostgresDistributedRateLimiter instances
    let limiters = [
        PostgresDistributedRateLimiter::new(write_pool.clone()),
        PostgresDistributedRateLimiter::new(write_pool.clone()),
        PostgresDistributedRateLimiter::new(write_pool.clone()),
    ];
    let direct_tid = TenantId::new();
    let mut policy = TenantRiskPolicy::sovereign_default(direct_tid);
    policy.tier0_ip_rps_limit = 6;
    policy.tier0_identifier_burst_limit = 4;
    let client_ip = IpAddr::from([10, 20, 99, 14]);
    let now = Utc::now();

    for i in 0..6_usize {
        let eval = limiters[i % 3]
            .evaluate_and_consume(direct_tid, client_ip, None, true, &policy, now)
            .await
            .unwrap();
        assert!(
            eval.allowed_within_budget,
            "PG16 distributed hit #{i} should be allowed"
        );
    }
    for extra in 6..9_usize {
        let eval = limiters[extra % 3]
            .evaluate_and_consume(direct_tid, client_ip, None, true, &policy, now)
            .await
            .unwrap();
        assert!(
            !eval.allowed_within_budget,
            "PG16 distributed hit #{extra} must be rate-limited at ceiling=6"
        );
        assert_eq!(eval.computed_risk_score, 100);
    }

    // If full schema (`tenants.tenants`) is migrated, also test 3 full `IamAppState` HTTP pods
    let has_tenants_schema: bool =
        sqlx::query_scalar("SELECT to_regclass('tenants.tenants') IS NOT NULL")
            .persistent(false)
            .fetch_one(&write_pool)
            .await
            .unwrap_or(false);

    if has_tenants_schema {
        let slug = format!("ha-pg-{}", &Uuid::now_v7().simple().to_string()[..8]);
        // Insert an isolated non-root tenant (`is_root_tenant = FALSE`) so we never consume
        // the global `uq_tenants_single_root` slot required by `pg16_client_lifecycle_test`.
        sqlx::query(
            r#"
            INSERT INTO tenants.tenants (slug, org_name, display_name, status, is_root_tenant)
            VALUES ($1, 'Salus PG16 HA Tenant', 'Salus PG16 HA Tenant', 'active', FALSE)
            "#,
        )
        .persistent(false)
        .bind(&slug)
        .execute(&write_pool)
        .await
        .expect("isolated non-root PG16 HA tenant insert should succeed");

        let mut http_cfg = cfg.clone();
        http_cfg.bot_tier0_rps_limit = Some(2);
        let states: Vec<Arc<IamAppState>> = (0..3)
            .map(|_| {
                IamAppState::from_postgres_with_read_replica(
                    http_cfg.clone(),
                    write_pool.clone(),
                    Some(read_pool.clone()),
                )
                .unwrap()
            })
            .collect();
        assert!(states[0].read_pg_pool.is_some());
        let pods: Arc<Vec<_>> = Arc::new(states.into_iter().map(build_rest_router).collect());

        let probe_ip = IpAddr::from([10, 20, 88, 201]);
        let _ = sqlx::query(
            "DELETE FROM defense.distributed_rate_buckets WHERE bucket_key LIKE '%10.20.88.201%'",
        )
        .persistent(false)
        .execute(&write_pool)
        .await;

        let mut tasks = Vec::with_capacity(6);
        for i in 0..6_usize {
            let pods_ref = pods.clone();
            let slug_ref = slug.clone();
            tasks.push(tokio::spawn(async move {
                let (st, _, _) = send_json_with_peer(
                    &pods_ref[i % 3],
                    Method::POST,
                    "/api/v1/defense/challenge",
                    &[],
                    Some(json!({
                        "tenant_slug": slug_ref,
                        "action": "authn_login",
                        "client_capabilities": ["hmac_nonce_v1"]
                    })),
                    Some(probe_ip),
                )
                .await;
                st
            }));
        }

        let mut ok_count = 0_usize;
        let mut rate_limited_count = 0_usize;
        for t in tasks {
            match t.await.unwrap() {
                StatusCode::OK => ok_count += 1,
                StatusCode::TOO_MANY_REQUESTS => rate_limited_count += 1,
                other => unreachable!("unexpected status from PG16 HA replica: {other}"),
            }
        }
        assert_eq!(
            (ok_count, rate_limited_count),
            (2, 4),
            "expected exact global ceiling=2 OK and 4 rate-limited (429) across 3 PG16 pods"
        );

        let _ = sqlx::query("DELETE FROM tenants.tenants WHERE slug = $1")
            .persistent(false)
            .bind(&slug)
            .execute(&write_pool)
            .await;
    }

    // Verify fast GC purge using idx_distributed_rate_buckets_window_started
    let purged = limiters[0]
        .purge_expired_rate_buckets(now.timestamp_millis() + 1_000, 500)
        .await
        .unwrap();
    assert!(purged >= 1);
}

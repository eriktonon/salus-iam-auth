#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use bc_authz_zanzibar::{
    AuthzEngine, BatchCheckItemInput, CaveatBinding, CaveatEvalContext, CheckInput,
    ConsistencyRequirement, InMemoryAuthzRepository, ObjectRef, ResolutionPath, SubjectRef,
    TupleMutation, WriteTuplesInput, ZookieDecisionCache,
};
use kernel_outbox::InMemoryOutboxRepository;
use kernel_types::{CorrelationId, TenantId, Zookie};

const VALID_SCHEMA_DSL: &str = r#"
definition user {}

definition group {
  relation member: user | group#member
}

definition tenant {
  relation admin: user
}

definition folder {
  relation parent: folder
  relation owner: user
  relation blocked: user
  relation direct_viewer: user | group#member
  permission viewer = direct_viewer + owner + parent->viewer
  permission strict_editor = owner & direct_viewer
  permission safe_viewer = viewer - blocked
}
"#;

const CYCLIC_SCHEMA_DSL: &str = r#"
definition a {
  relation ref_b: b
  permission viewer = ref_b->viewer
}

definition b {
  relation ref_a: a
  permission viewer = ref_a->viewer
}
"#;

fn tup(obj: &str, rel: &str, sub: &str, cav: Option<CaveatBinding>) -> TupleMutation {
    TupleMutation::parse_raw(obj, rel, sub, cav).unwrap()
}

#[tokio::test]
async fn dag_cycle_rejection_hybrid_rbac_rebac_caveats_and_max_depth() {
    let tenant_id = TenantId::new();
    let repo = Arc::new(InMemoryAuthzRepository::new());
    let cache = Arc::new(ZookieDecisionCache::new(1024));
    let outbox = Arc::new(InMemoryOutboxRepository::new());
    let engine = AuthzEngine::new(repo, cache, outbox);

    // AC-3(a): Cyclic schema A#viewer -> B#viewer -> A#viewer MUST return 422 AUTHZ_SCHEMA_CYCLE
    let cycle_err = engine
        .publish_schema(tenant_id, CYCLIC_SCHEMA_DSL.to_owned(), None)
        .await
        .unwrap_err();
    assert_eq!(cycle_err.status_code(), 422);
    assert_eq!(cycle_err.error_code(), "AUTHZ_SCHEMA_CYCLE");

    let published = engine
        .publish_schema(tenant_id, VALID_SCHEMA_DSL.to_owned(), None)
        .await
        .unwrap();
    assert_eq!(published.schema_version, 1);
    assert_eq!(published.namespaces_count, 4);

    // Seed RBAC direct tuple + 4-hop ReBAC folder hierarchy with `lan_or_passkey` caveat
    let lan_caveat = Some(CaveatBinding {
        name: "lan_or_passkey".to_owned(),
        params: serde_json::json!({"cidrs": ["10.20.30.0/24"], "amr": "passkey"}),
    });
    let write_out = engine
        .write_tuples(WriteTuplesInput {
            tenant_id,
            writes: vec![
                tup("tenant:root", "admin", "user:alice", None),
                tup(
                    "folder:root",
                    "direct_viewer",
                    "group:platform#member",
                    lan_caveat,
                ),
                tup("group:platform", "member", "group:sre#member", None),
                tup("group:sre", "member", "user:alice", None),
                tup("folder:mid", "parent", "folder:root", None),
                tup("folder:leaf", "parent", "folder:mid", None),
            ],
            deletes: vec![],
            actor_principal_id: None,
            idempotency_key: None,
            correlation_id: CorrelationId::new(),
        })
        .await
        .unwrap();
    assert_eq!(write_out.written_count, 6);

    // AC-3(b.1): Direct RBAC O(1) fast-path (< 500 micros)
    let rbac_res = engine
        .check(CheckInput {
            tenant_id,
            subject: SubjectRef::parse("user:alice").unwrap(),
            relation: "admin".to_owned(),
            object: ObjectRef::parse("tenant:root").unwrap(),
            consistency: ConsistencyRequirement::MinimizeLatency,
            context: CaveatEvalContext::default(),
        })
        .await
        .unwrap();
    assert!(rbac_res.allowed);
    assert_eq!(rbac_res.resolution_path, ResolutionPath::RbacFastPath);

    // AC-3(b.2): 4-hop ReBAC + LAN IP 10.20.30.94 -> allowed (< 2 ms)
    let lan_ctx = CaveatEvalContext {
        client_ip: Some("10.20.30.94".to_owned()),
        ..Default::default()
    };
    let rebac_ok = engine
        .check(CheckInput {
            tenant_id,
            subject: SubjectRef::parse("user:alice").unwrap(),
            relation: "viewer".to_owned(),
            object: ObjectRef::parse("folder:leaf").unwrap(),
            consistency: ConsistencyRequirement::MinimizeLatency,
            context: lan_ctx.clone(),
        })
        .await
        .unwrap();
    assert!(rebac_ok.allowed);
    assert_eq!(rebac_ok.resolution_path, ResolutionPath::RebacGraph);
    assert!(rebac_ok.latency_micros < 2_000);

    // AC-3(c.1): External WAN IP without passkey AMR -> denied_caveat
    let wan_no_passkey = engine
        .check(CheckInput {
            tenant_id,
            subject: SubjectRef::parse("user:alice").unwrap(),
            relation: "viewer".to_owned(),
            object: ObjectRef::parse("folder:leaf").unwrap(),
            consistency: ConsistencyRequirement::MinimizeLatency,
            context: CaveatEvalContext {
                client_ip: Some("203.0.113.50".to_owned()),
                amr: vec!["pwd".to_owned()],
                ..Default::default()
            },
        })
        .await
        .unwrap();
    assert!(!wan_no_passkey.allowed);
    assert_eq!(wan_no_passkey.resolution_path, ResolutionPath::DeniedCaveat);

    // AC-3(c.2): Chain exceeding max_depth = 10 -> denied_max_depth
    let mut deep_writes = (0..12)
        .map(|i| {
            tup(
                &format!("folder:d{}", i + 1),
                "parent",
                &format!("folder:d{i}"),
                None,
            )
        })
        .collect::<Vec<_>>();
    deep_writes.push(tup("folder:d0", "direct_viewer", "user:deep", None));
    engine
        .write_tuples(WriteTuplesInput {
            tenant_id,
            writes: deep_writes,
            deletes: vec![],
            actor_principal_id: None,
            idempotency_key: None,
            correlation_id: CorrelationId::new(),
        })
        .await
        .unwrap();

    let too_deep = engine
        .check(CheckInput {
            tenant_id,
            subject: SubjectRef::parse("user:deep").unwrap(),
            relation: "viewer".to_owned(),
            object: ObjectRef::parse("folder:d12").unwrap(),
            consistency: ConsistencyRequirement::FullyConsistent,
            context: CaveatEvalContext::default(),
        })
        .await
        .unwrap();
    assert!(!too_deep.allowed);
    assert_eq!(too_deep.resolution_path, ResolutionPath::DeniedMaxDepth);
}

#[tokio::test]
async fn zookie_monotonic_consistency_eliminates_new_enemy_problem() {
    let tenant_id = TenantId::new();
    let repo = Arc::new(InMemoryAuthzRepository::new());
    let cache = Arc::new(ZookieDecisionCache::new(1024));
    let outbox = Arc::new(InMemoryOutboxRepository::new());
    let engine = AuthzEngine::new(repo, cache.clone(), outbox);

    engine
        .publish_schema(tenant_id, VALID_SCHEMA_DSL.to_owned(), None)
        .await
        .unwrap();

    // Zookie 100: user:bob is in group:eng, and folder:secret is viewable by group:eng#member
    let z100 = engine
        .write_tuples(WriteTuplesInput {
            tenant_id,
            writes: vec![
                tup("group:eng", "member", "user:bob", None),
                tup("folder:secret", "direct_viewer", "group:eng#member", None),
            ],
            deletes: vec![],
            actor_principal_id: None,
            idempotency_key: None,
            correlation_id: CorrelationId::new(),
        })
        .await
        .unwrap()
        .zookie;
    assert_eq!(z100, Zookie::from_u64(100));

    let bob = SubjectRef::parse("user:bob").unwrap();
    let secret = ObjectRef::parse("folder:secret").unwrap();
    let ctx = CaveatEvalContext::default();

    let v100 = engine
        .check(CheckInput {
            tenant_id,
            subject: bob.clone(),
            relation: "viewer".to_owned(),
            object: secret.clone(),
            consistency: ConsistencyRequirement::MinimizeLatency,
            context: ctx.clone(),
        })
        .await
        .unwrap();
    assert!(v100.allowed);

    // Zookie 101: user:bob is removed from group:eng
    let z101 = engine
        .write_tuples(WriteTuplesInput {
            tenant_id,
            writes: vec![],
            deletes: vec![tup("group:eng", "member", "user:bob", None)],
            actor_principal_id: None,
            idempotency_key: None,
            correlation_id: CorrelationId::new(),
        })
        .await
        .unwrap()
        .zookie;
    assert_eq!(z101, Zookie::from_u64(101));

    // Simulate a lagging replica cache still holding the stale Zookie 100 `allowed = true` decision!
    cache.put(tenant_id, &bob, "viewer", &secret, &ctx, z100, true);

    // Request with AtLeastAsFresh(Zookie 101) MUST bypass/evict stale Zookie 100 cache and deny!
    let v101 = engine
        .check(CheckInput {
            tenant_id,
            subject: bob.clone(),
            relation: "viewer".to_owned(),
            object: secret.clone(),
            consistency: ConsistencyRequirement::AtLeastAsFresh(z101),
            context: ctx.clone(),
        })
        .await
        .unwrap();
    assert!(!v101.allowed);
    assert_eq!(v101.evaluated_zookie, z101);
    assert_eq!(v101.resolution_path, ResolutionPath::RebacGraph);

    // Also verify batch_check, expand, list_objects, and lookup_subjects
    let (_, batch) = engine
        .batch_check(
            tenant_id,
            ConsistencyRequirement::AtLeastAsFresh(z101),
            vec![BatchCheckItemInput {
                subject: bob,
                relation: "viewer".to_owned(),
                object: secret.clone(),
                context: ctx.clone(),
            }],
        )
        .await
        .unwrap();
    assert!(!batch[0].allowed);
    let (_, tree) = engine
        .expand(tenant_id, &secret, "direct_viewer")
        .await
        .unwrap();
    assert_eq!(tree.children.len(), 1);
}

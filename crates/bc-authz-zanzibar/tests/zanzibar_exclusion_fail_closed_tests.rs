#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use bc_authz_zanzibar::{
    AuthzEngine, CaveatBinding, CaveatEvalContext, CheckInput, ConsistencyRequirement,
    InMemoryAuthzRepository, ObjectRef, ResolutionPath, SubjectRef, TupleMutation,
    WriteTuplesInput, ZookieDecisionCache, evaluate_caveat,
};
use kernel_outbox::InMemoryOutboxRepository;
use kernel_types::{CorrelationId, TenantId};

const EXCLUSION_SCHEMA_DSL: &str = r#"
definition user {}

definition group {
  relation member: user | group#member
}

definition document {
  relation viewer: user | group#member
  relation banned: user | group#member
  permission can_read = viewer - banned
}
"#;

fn tup(obj: &str, rel: &str, sub: &str) -> TupleMutation {
    TupleMutation::parse_raw(obj, rel, sub, None).unwrap()
}

#[tokio::test]
async fn f02_exclusion_fails_closed_on_runtime_tuple_cycle_and_max_depth_exhaustion() {
    let tenant_id = TenantId::new();
    let repo = Arc::new(InMemoryAuthzRepository::new());
    let cache = Arc::new(ZookieDecisionCache::new(1024));
    let outbox = Arc::new(InMemoryOutboxRepository::new());
    let engine = AuthzEngine::new(repo, cache, outbox);

    engine
        .publish_schema(tenant_id, EXCLUSION_SCHEMA_DSL.to_owned(), None)
        .await
        .unwrap();

    // Case 1: Normal Exclusion works when banned graph is acyclic and shallow
    engine
        .write_tuples(WriteTuplesInput {
            tenant_id,
            writes: vec![
                tup("document:doc-clean", "viewer", "user:alice"),
                tup("document:doc-clean", "viewer", "user:mallory"),
                tup("document:doc-clean", "banned", "user:mallory"),
            ],
            deletes: vec![],
            actor_principal_id: None,
            idempotency_key: None,
            correlation_id: CorrelationId::new(),
        })
        .await
        .unwrap();

    let clean_alice = engine
        .check(CheckInput {
            tenant_id,
            subject: SubjectRef::parse("user:alice").unwrap(),
            relation: "can_read".to_owned(),
            object: ObjectRef::parse("document:doc-clean").unwrap(),
            consistency: ConsistencyRequirement::FullyConsistent,
            context: CaveatEvalContext::default(),
        })
        .await
        .unwrap();
    assert!(clean_alice.allowed);

    let banned_mallory = engine
        .check(CheckInput {
            tenant_id,
            subject: SubjectRef::parse("user:mallory").unwrap(),
            relation: "can_read".to_owned(),
            object: ObjectRef::parse("document:doc-clean").unwrap(),
            consistency: ConsistencyRequirement::FullyConsistent,
            context: CaveatEvalContext::default(),
        })
        .await
        .unwrap();
    assert!(!banned_mallory.allowed);

    // Case 2 (F-02 Cycle): `banned` traverses a runtime userset cycle `group:cyc1#member <-> group:cyc2#member`
    engine
        .write_tuples(WriteTuplesInput {
            tenant_id,
            writes: vec![
                tup("document:doc-cycle", "viewer", "user:eve"),
                tup("document:doc-cycle", "banned", "group:cyc1#member"),
                tup("group:cyc1", "member", "group:cyc2#member"),
                tup("group:cyc2", "member", "group:cyc1#member"),
            ],
            deletes: vec![],
            actor_principal_id: None,
            idempotency_key: None,
            correlation_id: CorrelationId::new(),
        })
        .await
        .unwrap();

    let cycle_verdict = engine
        .check(CheckInput {
            tenant_id,
            subject: SubjectRef::parse("user:eve").unwrap(),
            relation: "can_read".to_owned(),
            object: ObjectRef::parse("document:doc-cycle").unwrap(),
            consistency: ConsistencyRequirement::MinimizeLatency,
            context: CaveatEvalContext::default(),
        })
        .await
        .unwrap();
    assert!(
        !cycle_verdict.allowed,
        "F-02: Exclusion MUST fail closed when subtract branch hits a runtime tuple cycle"
    );
    assert_eq!(
        cycle_verdict.resolution_path,
        ResolutionPath::DeniedMaxDepth
    );

    // Case 3 (F-02 Max Depth): `banned` exceeds MAX_BFS_DEPTH (12 nested groups) with user:deep_banned at leaf
    let mut deep_writes = vec![
        tup("document:doc-deep", "viewer", "user:deep_banned"),
        tup("document:doc-deep", "banned", "group:g12#member"),
        tup("group:g0", "member", "user:deep_banned"),
    ];
    for i in 0..12 {
        deep_writes.push(tup(
            &format!("group:g{}", i + 1),
            "member",
            &format!("group:g{i}#member"),
        ));
    }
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

    let deep_verdict = engine
        .check(CheckInput {
            tenant_id,
            subject: SubjectRef::parse("user:deep_banned").unwrap(),
            relation: "can_read".to_owned(),
            object: ObjectRef::parse("document:doc-deep").unwrap(),
            consistency: ConsistencyRequirement::MinimizeLatency,
            context: CaveatEvalContext::default(),
        })
        .await
        .unwrap();
    assert!(
        !deep_verdict.allowed,
        "F-02: Exclusion MUST fail closed when subtract branch exceeds MAX_BFS_DEPTH"
    );
    assert_eq!(deep_verdict.resolution_path, ResolutionPath::DeniedMaxDepth);
}

#[test]
fn f26_default_lan_caveat_uses_rfc1918_10_20_30_subnet() {
    let binding = CaveatBinding {
        name: "lan_or_passkey".to_owned(),
        params: serde_json::json!({}),
    };
    let ok_ctx = CaveatEvalContext {
        client_ip: Some("10.20.30.5".to_owned()),
        ..Default::default()
    };
    assert!(evaluate_caveat(&binding, &ok_ctx));

    let explicit_binding = CaveatBinding {
        name: "ip_in_cidr".to_owned(),
        params: serde_json::json!({ "cidr": "10.20.30.0/24" }),
    };
    assert!(evaluate_caveat(&explicit_binding, &ok_ctx));
}

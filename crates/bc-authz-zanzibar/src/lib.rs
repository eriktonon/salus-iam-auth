#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! Hybrid `RBAC O(1)` + Google Zanzibar ReBAC Bounded-BFS (`max_depth = 10`) + ABAC Caveats
//! authorization engine with monotonic `Zookie` causal consistency (`AD-08`, `STORY-3`).

pub mod adapters;
pub mod application;
pub mod domain;

pub use adapters::memory_repo::InMemoryAuthzRepository;
pub use adapters::pg_repo::PostgresAuthzRepository;
pub use application::evaluator::AuthzEngine;
pub use application::graph_walk::{MAX_BFS_DEPTH, MAX_FANOUT_VISITED};
pub use application::zookie_cache::ZookieDecisionCache;
pub use domain::caveats::{evaluate_caveat, ip_matches_cidr};
pub use domain::models::{
    BatchCheckItemInput, CaveatBinding, CaveatEvalContext, CheckInput, CheckVerdict,
    ConsistencyRequirement, ObjectRef, PublishedSchemaRecord, RelationTuple, ResolutionPath,
    SubjectRef, TupleMutation, UsersetTreeNode, WriteTuplesInput, WriteTuplesOutcome,
};
pub use domain::ports::AuthzRepository;
pub use domain::schema_dsl::{CompiledSchemaIr, NamespaceDef, RewriteExpr, compile_schema_dsl};

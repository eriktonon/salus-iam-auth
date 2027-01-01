#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod adapters;
pub mod application;
pub mod domain;

pub use adapters::memory_repo::InMemoryAuditLedgerRepository;
pub use adapters::pg_repo::PgAuditLedgerRepository;
pub use application::hash_chain::{
    GENESIS_PREV_HASH, build_chained_audit_record, compute_event_sha3_256, verify_audit_hash_chain,
};
pub use application::merkle::{
    MerkleInclusionProof, MerkleStep, compute_merkle_root_sha3_256,
    generate_merkle_inclusion_proof, verify_merkle_inclusion_proof,
};
pub use application::worm_anchoring::{
    WormBatchAnchoringService, build_worm_batch_transcript, seal_tenant_worm_anchor_batch,
};
pub use domain::models::{
    AuditEventCategory, AuditOutcome, ChainedAuditRecord, NewAuditEvent, NewSlhDsaWormAnchor,
    WormAnchorRecord, WormAnchorSummary,
};
pub use domain::ports::{
    AuditLedgerRepository, WORM_SINK_RFC5424_SYSLOG, WORM_SINK_S3_OBJECT_LOCK,
    WormReplicationCheckpoint,
};

use chrono::{DateTime, Utc};
use kernel_types::{CorrelationId, KernelError, PrincipalId, TenantId};
use uuid::Uuid;

use crate::domain::models::{
    AuditEventCategory, AuditOutcome, ChainedAuditRecord, WormAnchorRecord,
};

#[derive(sqlx::FromRow)]
pub(crate) struct PgAuditEventRow {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub chain_seq: i64,
    pub event_category: String,
    pub event_action: String,
    pub outcome: String,
    pub actor_principal_id: Option<Uuid>,
    pub actor_client_id: Option<String>,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub client_ip: Option<String>,
    pub transport_pqc_suite: Option<String>,
    pub correlation_id: Uuid,
    pub traceparent: Option<String>,
    pub event_payload: serde_json::Value,
    pub prev_event_hash: String,
    pub event_sha3_256: String,
    pub occurred_at: DateTime<Utc>,
}

impl PgAuditEventRow {
    pub(crate) fn into_domain(self) -> Result<ChainedAuditRecord, KernelError> {
        Ok(ChainedAuditRecord {
            id: self.id,
            tenant_id: TenantId::from_uuid(self.tenant_id),
            chain_seq: self.chain_seq,
            event_category: AuditEventCategory::parse(&self.event_category)?,
            event_action: self.event_action,
            outcome: AuditOutcome::parse(&self.outcome)?,
            actor_principal_id: self.actor_principal_id.map(PrincipalId::from_uuid),
            actor_client_id: self.actor_client_id,
            target_type: self.target_type,
            target_id: self.target_id,
            client_ip: self.client_ip,
            transport_pqc_suite: self.transport_pqc_suite,
            correlation_id: CorrelationId::from_uuid(self.correlation_id),
            traceparent: self.traceparent,
            event_payload: self.event_payload,
            prev_event_hash: self.prev_event_hash,
            event_sha3_256: self.event_sha3_256,
            occurred_at: self.occurred_at,
        })
    }
}

#[derive(sqlx::FromRow)]
pub(crate) struct PgWormAnchorRow {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub first_seq: i64,
    pub last_seq: i64,
    pub event_count: i32,
    pub first_event_sha3_256: String,
    pub last_event_sha3_256: String,
    pub prev_anchor_merkle_root: String,
    pub merkle_root_sha3_256: String,
    pub hybrid_sig_key_id: String,
    pub hybrid_sig_suite: String,
    pub ed25519_sig: Vec<u8>,
    pub mldsa65_sig: Vec<u8>,
    pub slh_dsa_key_id: String,
    pub slh_dsa_suite: String,
    pub slh_dsa_shake_128f_sig: Vec<u8>,
    pub external_worm_object_uri: Option<String>,
    pub anchored_at: DateTime<Utc>,
}

const SLH_PUB_URN_PREFIX: &str = "urn:salus:slh-dsa-pub:";
const SLH_PUB_FRAG_DELIM: &str = "#slh_pub=";

pub(crate) fn encode_worm_uri_with_slh_pub(
    external_uri: Option<&str>,
    slh_dsa_pub_b64u: &str,
) -> Option<String> {
    match (external_uri, slh_dsa_pub_b64u.is_empty()) {
        (None, true) => None,
        (None, false) => Some(format!("{SLH_PUB_URN_PREFIX}{slh_dsa_pub_b64u}")),
        (Some(uri), true) => Some(uri.to_owned()),
        (Some(uri), false) => Some(format!("{uri}{SLH_PUB_FRAG_DELIM}{slh_dsa_pub_b64u}")),
    }
}

fn decode_worm_uri_and_slh_pub(raw: Option<String>) -> (Option<String>, String) {
    let Some(val) = raw else {
        return (None, String::new());
    };
    if let Some(pub_b64u) = val.strip_prefix(SLH_PUB_URN_PREFIX) {
        return (None, pub_b64u.to_owned());
    }
    if let Some((uri, pub_b64u)) = val.split_once(SLH_PUB_FRAG_DELIM) {
        return (Some(uri.to_owned()), pub_b64u.to_owned());
    }
    (Some(val), String::new())
}

impl From<PgWormAnchorRow> for WormAnchorRecord {
    fn from(r: PgWormAnchorRow) -> Self {
        let (external_worm_object_uri, slh_dsa_pub_b64u) =
            decode_worm_uri_and_slh_pub(r.external_worm_object_uri);
        Self {
            id: r.id,
            tenant_id: TenantId::from_uuid(r.tenant_id),
            first_seq: r.first_seq,
            last_seq: r.last_seq,
            event_count: r.event_count,
            first_event_sha3_256: r.first_event_sha3_256,
            last_event_sha3_256: r.last_event_sha3_256,
            prev_anchor_merkle_root: r.prev_anchor_merkle_root,
            merkle_root_sha3_256: r.merkle_root_sha3_256,
            hybrid_sig_key_id: r.hybrid_sig_key_id,
            hybrid_sig_suite: r.hybrid_sig_suite,
            ed25519_sig: r.ed25519_sig,
            mldsa65_sig: r.mldsa65_sig,
            slh_dsa_key_id: r.slh_dsa_key_id,
            slh_dsa_pub_b64u,
            slh_dsa_suite: r.slh_dsa_suite,
            slh_dsa_shake_128f_sig: r.slh_dsa_shake_128f_sig,
            external_worm_object_uri,
            anchored_at: r.anchored_at,
        }
    }
}

use kernel_types::KernelError;
use sha3::{Digest, Sha3_256};
use uuid::Uuid;

use crate::domain::models::{ChainedAuditRecord, NewAuditEvent};

pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Computes canonical domain-separated `SHA3-256` hash linking `prev_event_hash -> event_sha3_256` (`AD-10`).
pub fn compute_event_sha3_256(
    chain_seq: i64,
    prev_event_hash: &str,
    event: &NewAuditEvent,
) -> Result<String, KernelError> {
    if chain_seq < 1 {
        return Err(KernelError::validation("chain_seq must be >= 1"));
    }
    if prev_event_hash.len() != 64
        || !prev_event_hash
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(KernelError::validation(
            "prev_event_hash must be 64 lowercase hex characters",
        ));
    }
    if chain_seq == 1 && prev_event_hash != GENESIS_PREV_HASH {
        return Err(KernelError::validation(
            "chain_seq 1 must link to GENESIS_PREV_HASH (64 zeros)",
        ));
    }
    if chain_seq > 1 && prev_event_hash == GENESIS_PREV_HASH {
        return Err(KernelError::validation(
            "chain_seq > 1 must link to previous non-genesis event hash",
        ));
    }
    let action_len = event.event_action.trim().len();
    if !(3..=120).contains(&action_len) {
        return Err(KernelError::validation_field(
            "event_action",
            "must be between 3 and 120 chars",
        ));
    }

    let payload_canonical = serde_json::to_string(&event.event_payload)
        .map_err(|e| KernelError::Internal(format!("audit payload serialize: {e}")))?;

    let mut hasher = Sha3_256::new();
    hasher.update(b"sovereign-iam-audit-chain-v1|");
    hasher.update(event.tenant_id.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(chain_seq.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(prev_event_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(event.event_category.as_str().as_bytes());
    hasher.update(b"|");
    hasher.update(event.event_action.as_bytes());
    hasher.update(b"|");
    hasher.update(event.outcome.as_str().as_bytes());
    hasher.update(b"|");
    if let Some(pid) = event.actor_principal_id {
        hasher.update(pid.to_string().as_bytes());
    }
    hasher.update(b"|");
    if let Some(cid) = &event.actor_client_id {
        hasher.update(cid.as_bytes());
    }
    hasher.update(b"|");
    if let Some(tt) = &event.target_type {
        hasher.update(tt.as_bytes());
    }
    hasher.update(b"|");
    if let Some(tid) = &event.target_id {
        hasher.update(tid.as_bytes());
    }
    hasher.update(b"|");
    hasher.update(event.correlation_id.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(event.occurred_at.timestamp_micros().to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(payload_canonical.as_bytes());

    Ok(hex::encode(hasher.finalize()))
}

pub fn build_chained_audit_record(
    chain_seq: i64,
    prev_event_hash: String,
    event: NewAuditEvent,
) -> Result<ChainedAuditRecord, KernelError> {
    let event_sha3_256 = compute_event_sha3_256(chain_seq, &prev_event_hash, &event)?;
    Ok(ChainedAuditRecord {
        id: Uuid::now_v7(),
        tenant_id: event.tenant_id,
        chain_seq,
        event_category: event.event_category,
        event_action: event.event_action,
        outcome: event.outcome,
        actor_principal_id: event.actor_principal_id,
        actor_client_id: event.actor_client_id,
        target_type: event.target_type,
        target_id: event.target_id,
        client_ip: event.client_ip,
        transport_pqc_suite: event.transport_pqc_suite,
        correlation_id: event.correlation_id,
        traceparent: event.traceparent,
        event_payload: event.event_payload,
        prev_event_hash,
        event_sha3_256,
        occurred_at: event.occurred_at,
    })
}

/// Verifies contiguous `chain_seq` and cryptographic `prev_event_hash -> event_sha3_256` integrity.
pub fn verify_audit_hash_chain(records: &[ChainedAuditRecord]) -> Result<(), KernelError> {
    let mut expected_prev: Option<&str> = None;
    let mut expected_seq: Option<i64> = None;

    for rec in records {
        if let Some(seq) = expected_seq
            && rec.chain_seq != seq
        {
            return Err(KernelError::Unauthorized(format!(
                "audit chain sequence gap: expected {seq}, found {}",
                rec.chain_seq
            )));
        }
        if let Some(prev) = expected_prev
            && rec.prev_event_hash != prev
        {
            return Err(KernelError::Unauthorized(format!(
                "audit chain prev_event_hash broken at seq {}",
                rec.chain_seq
            )));
        }
        let reconstructed = NewAuditEvent {
            tenant_id: rec.tenant_id,
            event_category: rec.event_category,
            event_action: rec.event_action.clone(),
            outcome: rec.outcome,
            actor_principal_id: rec.actor_principal_id,
            actor_client_id: rec.actor_client_id.clone(),
            target_type: rec.target_type.clone(),
            target_id: rec.target_id.clone(),
            client_ip: rec.client_ip.clone(),
            transport_pqc_suite: rec.transport_pqc_suite.clone(),
            correlation_id: rec.correlation_id,
            traceparent: rec.traceparent.clone(),
            event_payload: rec.event_payload.clone(),
            occurred_at: rec.occurred_at,
        };
        let recomputed =
            compute_event_sha3_256(rec.chain_seq, &rec.prev_event_hash, &reconstructed)?;
        if recomputed != rec.event_sha3_256 {
            return Err(KernelError::Unauthorized(format!(
                "audit event SHA3-256 tamper detected at seq {}",
                rec.chain_seq
            )));
        }
        expected_prev = Some(&rec.event_sha3_256);
        expected_seq = Some(rec.chain_seq + 1);
    }
    Ok(())
}

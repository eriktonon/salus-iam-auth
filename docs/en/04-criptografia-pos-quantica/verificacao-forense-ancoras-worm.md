---
title: "Forensic verification of WORM anchors"
slug: "verificacao-forense-ancoras-worm"
sidebar_position: 5
category: "criptografia-pos-quantica"
order: 5
version: "1.1.0"
---

# Forensic verification of WORM anchors

An auditor reads anchors at `GET /api/v1/tenants/{tenant_id}/audit/anchors` and checks the chain in PostgreSQL. Crate `iam-pqc-sdk` verifies a receipt offline with `verify_worm_batch_anchor_proof` and `verify_worm_payload_receipt`. Test: `sdk_verifies_worm_slh_dsa_receipts_and_zookie_causal_routes`.

GET returns `WormAnchorSummary`, not the full proof used by the SDK. Summary fields: `anchor_id`, `tenant_id`, `first_seq`, `last_seq`, `merkle_root_sha3_256`, `hybrid_sig_key_id`, `slh_dsa_suite`, `slh_dsa_sig_b64u`, `anchored_at`. Hybrid Ed25519/ML-DSA signatures and the SLH-DSA public key are not in that DTO. Full cryptographic verification needs the persisted row or an export that builds `WormBatchAnchorProof`.

S3 Object Lock does not replicate anchors in this release. See [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md).

## 1. List anchors through the API

```bash
curl -fsS "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/audit/anchors?page=1&limit=50" \
  -H "Authorization: Bearer ${AUDIT_TOKEN}" | jq .
```

Auth: the handler calls `authorize_tenant_scope` with `require_hybrid_pqc=true`. Use a 4-part hybrid Bearer with `iam:audit:read` or `iam:admin`. A Phantom cookie alone does not satisfy this route. Missing scope: `403`. Missing auth: `401`. A classic 3-part token also fails when the handler requires hybrid.

Paginated response: `{ data, total, page, limit }`.

## 2. Check the SHA3-256 chain

Use the auditor role or the database user in a read-only session:

```sql
WITH ordered AS (
    SELECT
        tenant_id,
        chain_seq,
        prev_event_hash,
        event_sha3_256,
        LAG(chain_seq) OVER (PARTITION BY tenant_id ORDER BY chain_seq ASC) AS expected_prev_seq,
        LAG(event_sha3_256) OVER (PARTITION BY tenant_id ORDER BY chain_seq ASC) AS expected_prev_hash
    FROM audit.events
)
SELECT tenant_id, chain_seq, prev_event_hash, expected_prev_hash
FROM ordered
WHERE (chain_seq = 1 AND prev_event_hash <> repeat('0', 64))
   OR (chain_seq > 1 AND (expected_prev_seq IS DISTINCT FROM chain_seq - 1
        OR prev_event_hash IS DISTINCT FROM expected_prev_hash));
```

Intact chain: 0 rows.

Events still without an anchor:

```sql
SELECT MIN(chain_seq) AS first_unanchored, MAX(chain_seq) AS last_event, COUNT(*) AS total
FROM audit.events e
WHERE tenant_id = '<tenant-uuid>'
  AND chain_seq > COALESCE((
        SELECT MAX(last_seq) FROM audit.worm_anchors a WHERE a.tenant_id = e.tenant_id
      ), 0);
```

## 3. Check the anchor row

```sql
SELECT id, first_seq, last_seq, event_count,
       first_event_sha3_256, last_event_sha3_256,
       prev_anchor_merkle_root, merkle_root_sha3_256,
       hybrid_sig_key_id, slh_dsa_suite, anchored_at
FROM audit.worm_anchors
WHERE tenant_id = '<tenant-uuid>'
ORDER BY last_seq ASC;
```

`last_seq` of one anchor must be the next `first_seq` minus 1, with no gap. `event_count` must equal `last_seq - first_seq + 1`.

Immutability:

```sql
BEGIN;
UPDATE audit.worm_anchors SET merkle_root_sha3_256 = merkle_root_sha3_256;
-- ERROR: WORM_IMMUTABILITY_VIOLATION
ROLLBACK;
```

## 4. Offline verification with the SDK

Canonical transcript (`build_canonical_worm_batch_transcript`):

```text
sovereign-iam-worm-batch-v1|<tenant_id>|<first_seq>|<last_seq>|<event_count>|<first_event_sha3_256>|<last_event_sha3_256>|<prev_anchor_merkle_root>|<merkle_root_sha3_256>
```

```rust
use iam_pqc_sdk::{WormBatchAnchorProof, verify_worm_batch_anchor_proof};
use kernel_pqc::PqcCompositeJwk;

pub fn audit_exported_worm_anchor(
    proof: &WormBatchAnchorProof,
    tenant_composite_jwk: &PqcCompositeJwk,
    expected_slh_dsa_pub_b64u: &str,
) -> Result<(), String> {
    verify_worm_batch_anchor_proof(proof, tenant_composite_jwk, expected_slh_dsa_pub_b64u)
        .map_err(|err| format!("WORM_VERIFICATION_FAILED: {err}"))
}
```

`WormBatchAnchorProof` requires: `tenant_id`, `first_seq`, `last_seq`, `event_count`, first and last event hashes, `prev_anchor_merkle_root`, `merkle_root_sha3_256`, `hybrid_sig_key_id`, `ed25519_sig_b64u`, `mldsa65_sig_b64u`, `slh_dsa_key_id`, `slh_dsa_pub_b64u`, `slh_dsa_sig_b64u`.

Fails closed if Ed25519, ML-DSA-65 or SLH-DSA diverges, or if the SLH-DSA public key is not the expected one.

`verify_worm_payload_receipt` covers an isolated payload receipt. A tampered payload fails.

## 5. What GET does not replace

Do not treat the GET JSON as an SDK proof. Hybrid signatures and the SLH public key are missing. For full forensics, read `audit.worm_anchors` (including persisted signature material) and build the proof. Backup: [Backup, restore, upgrade and rotation](../02-operacao-e-deploy/backup-restore-upgrade-e-rotacao.md).

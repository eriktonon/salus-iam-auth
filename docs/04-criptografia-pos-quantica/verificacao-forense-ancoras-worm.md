---
title: "Verificação forense de âncoras WORM"
slug: "verificacao-forense-ancoras-worm"
sidebar_position: 5
category: "criptografia-pos-quantica"
order: 5
version: "1.0.0"
---

# Verificação forense de âncoras WORM

Auditor lê âncoras em `GET /api/v1/tenants/{tenant_id}/audit/anchors` e confere a cadeia no PostgreSQL. A crate `iam-pqc-sdk` verifica o recibo offline com `verify_worm_batch_anchor_proof` e `verify_worm_payload_receipt`. Teste: `sdk_verifies_worm_slh_dsa_receipts_and_zookie_causal_routes`.

O GET devolve `WormAnchorSummary`, não o proof completo usado pelo SDK. Campos do summary: `anchor_id`, `tenant_id`, `first_seq`, `last_seq`, `merkle_root_sha3_256`, `hybrid_sig_key_id`, `slh_dsa_suite`, `slh_dsa_sig_b64u`, `anchored_at`. Assinaturas híbridas Ed25519/ML-DSA e a chave pública SLH-DSA não saem nesse DTO. A verificação criptográfica completa exige o registro persistido ou um export que monte `WormBatchAnchorProof`.

S3 Object Lock não replica âncoras nesta release. Ver [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md).

## 1. Listar âncoras pela API

```bash
curl -fsS "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/audit/anchors?page=1&limit=50" \
  -H "Authorization: Bearer ${AUDIT_TOKEN}" | jq .
```

Auth: o handler chama `authorize_tenant_scope` com `require_hybrid_pqc=true`. Use Bearer híbrido de 4 partes com `iam:audit:read` ou `iam:admin`. Cookie Phantom sozinho não satisfaz essa rota. Sem escopo: `403`. Sem auth: `401`. Token clássico de 3 partes também falha quando o handler exige híbrido.

Resposta paginada: `{ data, total, page, limit }`.

## 2. Conferir a cadeia SHA3-256

Use a role de auditoria ou o usuário do banco em sessão read-only:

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

Cadeia íntegra: 0 linhas.

Eventos ainda sem âncora:

```sql
SELECT MIN(chain_seq) AS first_unanchored, MAX(chain_seq) AS last_event, COUNT(*) AS total
FROM audit.events e
WHERE tenant_id = '<tenant-uuid>'
  AND chain_seq > COALESCE((
        SELECT MAX(last_seq) FROM audit.worm_anchors a WHERE a.tenant_id = e.tenant_id
      ), 0);
```

## 3. Conferir o registro da âncora

```sql
SELECT id, first_seq, last_seq, event_count,
       first_event_sha3_256, last_event_sha3_256,
       prev_anchor_merkle_root, merkle_root_sha3_256,
       hybrid_sig_key_id, slh_dsa_suite, anchored_at
FROM audit.worm_anchors
WHERE tenant_id = '<tenant-uuid>'
ORDER BY last_seq ASC;
```

`last_seq` de uma âncora deve ser `first_seq` da seguinte menos 1, sem buraco. `event_count` deve ser `last_seq - first_seq + 1`.

Imutabilidade:

```sql
BEGIN;
UPDATE audit.worm_anchors SET merkle_root_sha3_256 = merkle_root_sha3_256;
-- ERROR: WORM_IMMUTABILITY_VIOLATION
ROLLBACK;
```

## 4. Verificação offline com o SDK

Transcript canônico (`build_canonical_worm_batch_transcript`):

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

`WormBatchAnchorProof` exige: `tenant_id`, `first_seq`, `last_seq`, `event_count`, hashes do primeiro e do último evento, `prev_anchor_merkle_root`, `merkle_root_sha3_256`, `hybrid_sig_key_id`, `ed25519_sig_b64u`, `mldsa65_sig_b64u`, `slh_dsa_key_id`, `slh_dsa_pub_b64u`, `slh_dsa_sig_b64u`.

Falha fechado se Ed25519, ML-DSA-65 ou SLH-DSA divergir, ou se a chave pública SLH-DSA não for a esperada.

`verify_worm_payload_receipt` cobre recibo de payload isolado. Payload adulterado falha.

## 5. O que o GET não substitui

Não trate o JSON do GET como proof SDK. Faltam assinaturas híbridas e a chave pública SLH. Para perícia completa, leia `audit.worm_anchors` (incluindo material de assinatura persistido) e monte o proof. Backup: [backup-restore-upgrade-e-rotacao](../02-operacao-e-deploy/backup-restore-upgrade-e-rotacao.md).

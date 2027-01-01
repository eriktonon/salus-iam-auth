# SRE Day-2 Operational Runbook: Salus IAM Auth

This runbook follows the **Build-to-Manage** pattern for production operation, host preflight validation, database migration with a verified snapshot, cryptographic rotation on HTTP KV v2 Vault (HashiCorp Vault / OpenBao), emergency SCIM 2.0 shutdown, Prometheus alert response, and WORM `SLH-DSA` forensic audit of **Salus IAM Auth** (runtime `sovereign-iam`, ports `:8460..8469`).

> **Linked artifacts:** [docker-compose.yml](../../docker-compose.yml) · [deploy/preflight-check.sh](../../deploy/preflight-check.sh) · [deploy/prometheus-alerts.yml](../../deploy/prometheus-alerts.yml) · [scripts/db-backup.sh](../../scripts/db-backup.sh) · [database-model.md](database-model.md)

---

## 1. Host Requirements, Resource Limits and SLOs

### 1.1. Linux Host Memory and Swap Posture

| Host Profile | Physical Memory & Swap | Status in `deploy/preflight-check.sh` |
|---|---|---|
| Undersized Zero-Swap host | `< 16,000 MiB` total RAM with `SwapTotal == 0` | Blocked (`EXIT_INSUFFICIENT_RAM = 71`) |
| Host with little free memory | `MemAvailable < 2,560 MiB` | Blocked (`EXIT_INSUFFICIENT_RAM = 71`) |
| Recommended production host | `>= 4 GiB` RAM with swap configured (or `>= 16 GiB` RAM on Zero-Swap) and `>= 2,560 MiB` free | Approved (`:8460..8469`) |

### 1.2. Memory Budget, PostgreSQL 16 Pools and SLOs

| Container | Host Port(s) | RAM / CPU Ceiling | PG16 Pool | Operational Invariant |
|---|---|---|---|---|
| `sovereign_iam_db` | `127.0.0.1:8469` | `1024 MiB` / `1.50` | `max_connections = 60` | `scram-sha-256`, `statement_timeout = 5000ms`, `idle_in_transaction_session_timeout = 3000ms` |
| `sovereign_iam_server` | `:8460`, `:8461`, `127.0.0.1:8462` | `768 MiB` / `2.00` | `max_conns = 20` | UID `10001`, `read_only: true`, Argon2id semaphore `8 * 64 MiB = 512 MiB` + `256 MiB` runtime |
| `sovereign_iam_worker` | *(none)* | `256 MiB` / `1.00` | `max_conns = 8` | UID `10001`, `read_only: true`, Outbox `SKIP LOCKED` (`500 ms`) and `SLH-DSA` anchor (`60 s` / `1000` events) |

**Monitored SLOs (`127.0.0.1:8462/metrics`):**
- Monthly availability: `>= 99.95%`
- `AuthzService/Check`: `p95 < 0.5 ms` (`Zookie` cache) and `p95 < 2.0 ms` (4 cold PG16 hops)
- `BotDefensePort` Tier 0 / Tier 1: `< 0.3 ms` (`0` retained PG16 connections)
- RFC 8693 `Ed25519 + ML-DSA-65` issuance: `p95 < 5.0 ms`
- Atomic SCIM 2.0 offboarding: `p95 < 15.0 ms`

```mermaid
flowchart LR
    PRE["1. preflight-check.sh (RAM, Swap, Ports, Secrets, TLS)"] --> BKP["2. db-backup.sh (Dump + DDL + SHA-256 umask 077)"]
    BKP --> UP["3. docker compose up -d (UID 10001 Read-Only Rootfs)"]
    UP --> KAT["4. Probe /health and /ready (FIPS 203/204/205 KATs + Vault KV v2)"]
    KAT --> PROM["5. Prometheus :8462/metrics + S3 WORM / SIEM"]
```

---

## 2. Deploy and Rolling Upgrade (`deploy/preflight-check.sh`)

### 2.1. Preflight Block Code Table

Always run `./deploy/preflight-check.sh` before `docker compose up -d`:

| Exit Code | Violated Gate | Cause and Corrective Action |
|---|---|---|
| `0` | `PASS` | Memory, swap, ports `:8460..8469`, `.env` hygiene and TLS certificate approved. |
| `71` | `EXIT_INSUFFICIENT_RAM` | `MemAvailable < 2,560 MiB` (required for `1024M` DB + `768M` server + `256M` worker + `512M` OS) or Zero-Swap host with `< 16,000 MiB` total RAM. |
| `72` | `EXIT_PORT_CONFLICT` | Some port between `:8460..8469` is already occupied (when updating the same stack, pass `--upgrade`). |
| `73` | `EXIT_ENV_UNSAFE` | The `.env` file still contains `CHANGE_ME_*` markers. Inject real CSPRNG secrets from the secrets vault. |
| `74` | `EXIT_TLS_INVALID` | `IAM_TLS_ENABLED=true` but the certificate/key is missing, unreadable, or expires in `< 7 days` (`604,800 s`). Rotate the certificate before deploy. |

### 2.2. Initial Deploy Procedure (Day 0)

```bash
cd /opt/salus-iam-auth

# 1. Validate RAM, swap, range :8460..8469, .env and X.509 certificate
./deploy/preflight-check.sh

# 2. Validate fail-closed Compose interpolation (${VAR:?}) and start containers
docker compose config -q
docker compose up -d --build

# 3. Audit PQC self-test and critical dependencies (example with TLS enabled)
curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  --resolve iam.example.internal:8460:127.0.0.1 \
  https://iam.example.internal:8460/health | jq .

curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  --resolve iam.example.internal:8460:127.0.0.1 \
  https://iam.example.internal:8460/ready | jq .
```

### 2.3. Rolling Upgrade Procedure (With Active Stack)

```bash
cd /opt/salus-iam-auth

# 1. Preflight in --upgrade mode (allows ports :8460..8469 already bound by the stack)
./deploy/preflight-check.sh --upgrade

# 2. If there is a new SQL migration, run the snapshot first (Section 3)
DATABASE_URL="postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@127.0.0.1:8469/${POSTGRES_DB}?sslmode=prefer" \
  ./scripts/db-backup.sh --tag "pre-upgrade-$(date -u +%Y%m%d)"

# 3. Update iam-server and iam-worker binaries while preserving the sovereign_iam_pgdata volume
docker compose pull || docker compose build --pull
docker compose up -d --no-deps iam-server iam-worker

# 4. Confirm metric iam_pqc_kat_verified == 1 on the Prometheus loopback endpoint
curl -fsS http://127.0.0.1:8462/metrics | grep -E '^iam_(pqc_kat_verified|db_pool_connections|outbox_pending_events)'
```

### 2.4. Graceful Shutdown Before Host Maintenance

Before rebooting the Linux server:
1. Drain application processes before the database: `docker compose stop -t 30 iam-server iam-worker`.
2. Stop PostgreSQL 16 ensuring a full WAL flush: `docker compose stop -t 30 sovereign-iam-db`.
3. After the host returns, confirm `/health`, `/ready` and `iam_pqc_kat_verified == 1` on `127.0.0.1:8462/metrics`.

---

## 3. Pre-Migration Backup and Rollback (`scripts/db-backup.sh`)

No DDL change (`migrations/V1..V9` or future `V10+`) and no rollback script should be applied on `:8469` without generating and verifying a prior snapshot.

### 3.1. Pre-Migration Snapshot Execution (`umask 077`)

The utility [scripts/db-backup.sh](../../scripts/db-backup.sh) archives all **7 schemas** (`kernel`, `tenants`, `defense`, `authn`, `federation`, `authz`, `audit`), generates the binary dump `--format=custom` (`--compress=6`), exports the pure DDL contract (`.schema.sql`), signs `.sha256` manifests with permission `0600` in `${BACKUP_DIR:-./backups}` and validates the table of contents via `pg_restore --list`:

```bash
export DATABASE_URL="postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@127.0.0.1:8469/sovereign_iam?sslmode=prefer"

# 1. Generate full snapshot + automatic SHA-256 and pg_restore --list validation
./scripts/db-backup.sh --tag pre-v9-migration

# 2. Audit integrity of an existing file on demand (without connecting to the database)
./scripts/db-backup.sh --verify-only ./backups/sovereign-iam-pre-v9-migration-<TIMESTAMP>.dump
```

> **Rule for Future Migrations (`V9+`) on Hot Tables:** Any new index on `authn.sessions`, `authz.tuples`, `defense.consumed_nonces` or `kernel.outbox_events` must use `CREATE INDEX CONCURRENTLY IF NOT EXISTS` outside a transactional block so it does not acquire a `SHARE` lock on active logins.

### 3.2. Controlled Migration Reversal and Physical Restore

```bash
# Option A: Revert a specific migration via deterministic rollback script
psql "${DATABASE_URL}" --single-transaction -v ON_ERROR_STOP=1 \
  -f migrations/rollback/V8__rollback.sql

# Option B: Full restore from a verified dump
./scripts/db-backup.sh --verify-only "${DUMP_PATH}"
docker compose stop iam-server iam-worker
pg_restore --clean --if-exists --no-owner --no-privileges \
  --dbname="${DATABASE_URL}" "${DUMP_PATH}"
docker compose start iam-server iam-worker
```

---

## 4. HTTP KV v2 Vault (HashiCorp Vault / OpenBao), PQC Master Seed and Key Rotation (`keys:rotate`)

### 4.1. KEK / Master Seed Architecture and Per-Tenant AAD (`AD-02`)

- `HttpKvVaultAdapter` (`HttpKvVaultConfig`) talks to the endpoint configured in `IAM_VAULT_URL` (e.g. `https://iam.example.internal:8200`, routes `/v1/secret/data/<vault_path>` and `/v1/sys/health`) through `SovereignLanClient` (allowlist `IAM_LAN_ALLOWLIST_CIDR=10.20.30.0/24` + Root CA `/etc/sovereign-iam/certs/internal-root-ca.crt`, timeout `1,500 ms`).
- The PQC Master Seed (`IAM_PQC_MASTER_SEED_HEX`) requires at least **`64 bytes` (`128` hex chars)** in production (or `>= 32 bytes` expanded deterministically via `HKDF-SHA3-256`) loaded into `Zeroizing<Vec<u8>>` with explicit domain separation (`sovereign-iam-sig-master-v1`).
- All private material in `tenants.signing_keys` is encrypted via **Hybrid Envelope Encryption** (`X25519 3.0.0 + ML-KEM-768 -> HKDF-SHA3-256 -> AES-256-GCM`) bound to the canonical AAD `tenant_id || key_purpose || kid`. Any attempt to decrypt a key using a divergent `tenant_id` fails closed (`PqcError::DecryptionFailed`).

### 4.2. Zero-Downtime Rotation of Per-Tenant Signing Keys (`POST .../keys:rotate`)

Run quarterly or immediately on suspicion of tenant credential exposure:

```bash
export IAM_URL="https://iam.example.internal:8460"

# 1. Trigger atomic rotation (requires Hybrid PQC Bearer with scope keys:rotate or iam:admin)
ROTATE_RESP="$(curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X POST "${IAM_URL}/api/v1/tenants/${TENANT_ID}/keys:rotate" \
  -H "Authorization: Bearer ${HYBRID_ADMIN_TOKEN}" \
  -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json")"

printf '%s\n' "${ROTATE_RESP}" | jq .
# Expected return: { "tenant_id": "...", "new_active_key_id": "...", "retiring_key_id": "...", "rotated_at": "..." }
```

**Lifecycle and Post-Rotation Verification:**
1. The previous key moves from `active` to `retiring`; the new key assumes `active` and starts signing all new `EdDSA` JWTs and composite `Ed25519 + ML-DSA-65` tokens.
2. During the grace window (`SuiteStatus::Retiring` returns `is_verifiable() == true`), both endpoints `/t/{slug}/.well-known/jwks.json` and `/t/{slug}/.well-known/pqc-jwks.json` publish `active` + `retiring`, avoiding false `401` on tokens still within TTL (`<= 900 s`).
3. Event `iam.keys.rotated.v1` is written to `kernel.outbox_events` to invalidate downstream JWKS caches.
4. Confirm the update in the **CycloneDX 1.6 CBOM** inventory:
   ```bash
   curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
     -H "Authorization: Bearer ${HYBRID_ADMIN_TOKEN}" \
     "${IAM_URL}/api/v1/pqc/cbom" | jq '.components[] | {name, version}'
   ```

### 4.3. Renewal of `IAM_VAULT_TOKEN` and TLS Certificates

1. Issue a new ephemeral AppRole token on the HTTP KV v2 Vault (HashiCorp Vault / OpenBao) with access restricted to the `sovereign-iam/pqc-kek` mount.
2. If the X.509 certificate of `:8460`/`:8461` is `< 21 days` from expiry, replace `/etc/sovereign-iam/certs/iam-server.{crt,key}` (`chmod 0400` for UID `10001`).
3. Validate with `./deploy/preflight-check.sh --upgrade` (confirms validity `>= 7 days`) and recreate the application containers with `docker compose up -d --force-recreate --no-deps iam-server iam-worker`.

### 4.4. Zero-Downtime Online Root Master-Seed Rotation (`salus keys rewrap-master`)

When cryptographic governance requires rotating the root KEK (`IAM_PQC_MASTER_SEED_HEX`) without interrupting logins, OAuth 2.1/DPoP token issuance, or JWKS verification:

```bash
# 1. Generate a fresh 64-byte (128 hex chars) CSPRNG master seed and capture a pre-rewrap backup
NEW_MASTER_SEED_HEX="$(openssl rand -hex 64)"
./scripts/db-backup.sh --tag "pre-master-rewrap-$(date -u +%Y%m%d)"

# 2. Roll out dual-seed configuration to iam-server:
#    - Set IAM_PQC_MASTER_SEED_PREVIOUS_HEX to the retiring seed
#    - Set IAM_PQC_MASTER_SEED_HEX to NEW_MASTER_SEED_HEX
#    New writes seal under the new primary KEK while legacy envelopes unseal via previous_kek.

# 3. Verify 100% of envelopes with --dry-run (zero mutations on disk or PostgreSQL)
salus keys rewrap-master \
  --old-seed-hex "${OLD_MASTER_SEED_HEX}" \
  --new-seed-hex "${NEW_MASTER_SEED_HEX}" \
  --database-url "${DATABASE_URL}" \
  --local-vault-dir /var/lib/salus/vault \
  --dry-run | jq .

# 4. Execute atomic re-wrap (single PostgreSQL BEGIN ... FOR UPDATE ... COMMIT transaction
#    over tenants.signing_keys + 0600 fsync and pre-rename verification on disk)
salus keys rewrap-master \
  --old-seed-hex "${OLD_MASTER_SEED_HEX}" \
  --new-seed-hex "${NEW_MASTER_SEED_HEX}" \
  --database-url "${DATABASE_URL}" \
  --local-vault-dir /var/lib/salus/vault | jq .
# Expected output: {"status":"ok","local_files_rewrapped":N,"db_rows_rewrapped":M,"dry_run":false}

# 5. Unset IAM_PQC_MASTER_SEED_PREVIOUS_HEX and complete a rolling restart of pods/containers
```

---

## 5. Emergency Corporate Offboarding via SCIM 2.0

In case of immediate employee termination, workstation compromise, or S2S agent revocation, call the tenant SCIM 2.0 endpoint. The mutation cuts every session vector in the same ACID transaction (`p95 < 15 ms`):

```bash
# 1. Deactivate principal via SCIM 2.0 PATCH (active = false)
curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X PATCH "https://iam.example.internal:8460/t/${TENANT_SLUG}/scim/v2/Users/${PRINCIPAL_ID}" \
  -H "Authorization: Bearer ${SCIM_PROVISIONING_TOKEN}" \
  -H "Content-Type: application/scim+json" \
  -d '{
    "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
    "Operations": [
      { "op": "replace", "path": "active", "value": false }
    ]
  }' | jq .
```

**Post-Offboarding Verification Checklist (`:8469`):**
```sql
-- Confirm that zero Phantom sessions or Refresh Tokens remain active for the principal:
SELECT
  (SELECT status FROM authn.principals WHERE tenant_id = $1 AND id = $2) AS principal_status,
  (SELECT COUNT(*) FROM authn.sessions WHERE tenant_id = $1 AND principal_id = $2 AND revoked_at IS NULL) AS active_phantom_sessions,
  (SELECT COUNT(*) FROM authn.refresh_tokens WHERE tenant_id = $1 AND principal_id = $2 AND revoked_at IS NULL AND consumed_at IS NULL) AS active_refresh_tokens,
  (SELECT COUNT(*) FROM kernel.outbox_events WHERE tenant_id = $1 AND event_type = 'iam.principal.offboarded.v1' AND payload->>'principal_id' = $2::text) AS outbox_offboard_events;
-- Expected: principal_status = 'offboarded', active_phantom_sessions = 0, active_refresh_tokens = 0, outbox_offboard_events >= 1
```

---

## 6. Incident Response Playbooks ([deploy/prometheus-alerts.yml](../../deploy/prometheus-alerts.yml))

All alerts below are evaluated from `127.0.0.1:8462/metrics`.

### 6.1. `SovereignIamPqcKatVerificationFailed` (`critical` · `AD-02`)
PromQL trigger: `iam_pqc_kat_verified < 1` (`for: 0m`). Indicates failure in the NIST FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA-65`) or FIPS 205 (`SLH-DSA`) self-test; the instance remains isolated and fail-closed.

1. Immediately remove the instance from the edge balancer/proxy (`:8460` / `:8461`).
2. Compare the SHA-256 digest of the running image with the official artifact published by CI (`docker inspect --format='{{index .RepoDigests 0}}' sovereign_iam_server`).
3. Check OS entropy integrity and HTTP KV v2 Vault health (`curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt https://iam.example.internal:8200/v1/sys/health`), then redeploy a verified release.

### 6.2. `SovereignIamRefreshTokenReuseAttackDetected` (`critical` · `AD-06`)
PromQL trigger: `increase(iam_refresh_token_reuse_detected_total[5m]) > 0` (`for: 0m`). Indicates re-presentation of a single-use `refresh_token` that was already consumed; the server has already automatically revoked the entire `family_id` and the associated Phantom session.

1. Query the forensic event in `audit.events`:
   ```sql
   SELECT tenant_id, actor_principal_id, client_ip, correlation_id, event_payload, occurred_at
   FROM audit.events
   WHERE event_action = 'REFRESH_TOKEN_REUSE_DETECTED'
   ORDER BY occurred_at DESC LIMIT 20;
   ```
2. Correlate `client_ip` and `correlation_id` in the central SIEM (`IAM_WAZUH_SYSLOG_ENDPOINT`) to distinguish a race condition in a BFF without mutex (same IP/session in `< 50 ms`) from real exfiltration (divergent IP/ASN).
3. If token theft is confirmed, run SCIM offboarding/lockout (Section 5) and require FIDO2 Passkey re-enrollment.

### 6.3. `SovereignIamTlsCertificateExpiringSoon` (`warning` `< 21d`) and `SovereignIamTlsCertificateExpiryCritical` (`critical` `< 7d`)
PromQL trigger: `((iam_tls_certificate_not_after_timestamp_seconds - time()) / 86400) < 21` (warning) or `< 7` (critical).

1. Issue a new TLS 1.3 leaf certificate via internal PKI or ACME DNS-01.
2. Replace the pair at `IAM_TLS_CERT_PATH` / `IAM_TLS_KEY_PATH`, run `./deploy/preflight-check.sh --upgrade` and recreate `iam-server`.
3. Confirm the new `not_after` via `GET /api/v1/pqc/cbom` and handshake `openssl s_client -connect 127.0.0.1:8460 -tls1_3`.

### 6.4. `SovereignIamArgon2BulkheadSaturated` (`warning`) and `SovereignIamArgon2BulkheadRejectingLogins` (`critical` · `AD-03`)
PromQL trigger: `iam_argon2_semaphore_available == 0` for `1m` (warning) or `rate(iam_argon2_semaphore_rejected_total[2m]) > 0.5` (critical). The `8` concurrent Argon2id slots (`512 MiB` ceiling) are occupied and requests waiting `> 250 ms` receive `429 RATE_LIMITED` to protect the container against OOM.

1. Inspect `iam_bot_defense_decisions_total{tier,verdict}` on `:8462/metrics` to identify the tenant targeted by credential stuffing.
2. Lower `tier1_elevation_score` in `defense.risk_policies` of the affected tenant to require offline Tier 1 cryptographic attestation (`Ed25519+ML-DSA-65` or Passkey) before Argon2id.
3. If the peak is legitimate human traffic (e.g. corporate shift start), scale horizontally a second stateless `iam-server` instance.

### 6.5. `SovereignIamPostgresPoolExhaustionRisk` (`critical` · `AD-03`)
PromQL trigger: Pool utilization `> 85%` (`iam-server=20`, `iam-worker=8`) or `iam_db_pool_connections_wait_ms > 50` for `2m`.

1. Inspect active sessions and locks on PostgreSQL 16 (`127.0.0.1:8469`):
   ```sql
   SELECT pid, usename, state, wait_event_type, wait_event,
          NOW() - query_start AS duration, left(query, 140) AS query_preview
   FROM pg_stat_activity
   WHERE datname = 'sovereign_iam' AND state <> 'idle'
   ORDER BY duration DESC;
   ```
2. Confirm that `idle_in_transaction_session_timeout = 3000ms` and `statement_timeout = 5000ms` are active (`SHOW statement_timeout;`).
3. If an anomalous query is blocking rows, terminate the PID (`SELECT pg_terminate_backend(<pid>);`) and investigate traces if there is any suspicion of connection retention during external I/O.

### 6.6. `SovereignIamOutboxLagHigh` (`warning` `> 250`) and `SovereignIamOutboxLagCritical` (`critical` `> 1000` · `AD-09`)
PromQL trigger: `iam_outbox_pending_events > 250` (`2m`) or `> 1000` (`5m`), indicating delay in propagating `Zookie` invalidations, outbound SCIM offboarding and signed webhooks.

1. Check health and logs of the background daemon: `docker compose ps iam-worker && docker compose logs --tail=200 iam-worker`.
2. Audit delivery failures and events moved to the Dead-Letter Queue (`kernel.dlq_events`):
   ```sql
   SELECT event_type, failure_reason, COUNT(*) AS total
   FROM kernel.dlq_events
   WHERE resolution_status = 'quarantined'
   GROUP BY event_type, failure_reason
   ORDER BY total DESC;
   ```
3. If a slow external webhook endpoint is exhausting retries, the `PublicWanClient` Circuit Breaker will open; temporarily disable the degraded subscriber and restart `iam-worker` if needed (`docker compose restart iam-worker`).

### 6.7. `SovereignIamWormAnchorStalled` (`warning` · `AD-10`)
PromQL trigger: `iam_outbox_pending_events > 0 and increase(iam_worm_anchors_sealed_total[15m]) == 0` for `5m`.

1. Check `iam-worker` logs for communication failures with the HTTP KV v2 Vault (`IAM_VAULT_URL`) when unwrapping the `SLH-DSA-SHAKE-128f` key, or unavailability of WORM Object Storage (`IAM_WORM_S3_ENDPOINT`, bucket `sovereign-iam-worm`).
2. Confirm that unanchored events are waiting for sealing (query in Section 7.1). Once Vault and WORM storage normalize, `iam-worker` seals the accumulated batches in blocks of `1,000` events with no loss in the chain.

### 6.8. `SovereignIamZanzibarCheckLatencySloBurn` (`warning` · `AD-08`)
PromQL trigger: `p95` of `iam_authz_check_duration_seconds_bucket` `> 0.002` (`2.0 ms`) for `3m`.

1. Identify the affected `path` label (`rbac`, `rebac_cache` or `rebac_pg`).
2. If `rebac_pg` is high, check `iam_authz_zookie_lag` and confirm that PostgreSQL 16 is running `Index Only Scan` with `Heap Fetches: 0` on `authz.tuples`:
   ```sql
   SELECT relname, idx_scan, seq_scan, n_dead_tup, last_autovacuum
   FROM pg_stat_user_tables
   WHERE schemaname = 'authz';
   ```
3. If `n_dead_tup` is elevated after a massive tuple deletion load, run `VACUUM (ANALYZE) authz.tuples;` to restore the Visibility Map of the covering indexes.

---

## 7. Forensic Verification of Hash-Chained Audit and WORM `SLH-DSA` Anchors

### 7.1. Read-Only SQL Audit of the `SHA3-256` Chain (`audit.events`)

Tables `audit.events` and `audit.worm_anchors` have `BEFORE UPDATE OR DELETE` and `BEFORE TRUNCATE` triggers (`audit.prevent_worm_mutation()`), plus exclusive `SELECT` permissions on role `sovereign_iam_auditor_ro_role`. Run the query below to detect any `chain_seq` gap or broken link `prev_event_hash -> event_sha3_256`:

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
   OR (chain_seq > 1 AND (expected_prev_seq IS DISTINCT FROM chain_seq - 1 OR prev_event_hash IS DISTINCT FROM expected_prev_hash));
-- Mandatory result on an intact chain: 0 rows returned.
```

### 7.2. Offline Cryptographic Verification of `SLH-DSA-SHAKE-128f` Anchors (FIPS 205)

Each record returned by `GET /api/v1/tenants/{tenant_id}/audit/anchors` (and replicated in the WORM bucket `s3://sovereign-iam-worm` at `IAM_WORM_S3_ENDPOINT`) carries a dual signature: `Ed25519 (64 B) + ML-DSA-65 (3,309 B)` (FIPS 204) combined with `SLH-DSA-SHAKE-128f (17,088 B)` (FIPS 205, security based purely on SHAKE-128 hash functions, resistant both to quantum computers and to possible cryptanalytic advances on lattices).

External auditors verify the receipt fully offline using the `verify_worm_batch_anchor_proof` function of crate [crates/iam-pqc-sdk](../../crates/iam-pqc-sdk/src/lib.rs):

```rust
use iam_pqc_sdk::{WormBatchAnchorProof, verify_worm_batch_anchor_proof};
use kernel_pqc::PqcCompositeJwk;

/// Offline verification of the canonical transcript:
/// "sovereign-iam-worm-batch-v1|<tenant_id>|<first_seq>|<last_seq>|<event_count>|..."
/// Fails closed if Ed25519, ML-DSA-65 OR SLH-DSA-SHAKE-128f (17,088 B) diverges.
pub fn audit_exported_worm_anchor(
    proof: &WormBatchAnchorProof,
    tenant_composite_jwk: &PqcCompositeJwk,
    expected_slh_dsa_pub_b64u: &str,
) -> Result<(), String> {
    verify_worm_batch_anchor_proof(proof, tenant_composite_jwk, expected_slh_dsa_pub_b64u)
        .map_err(|err| format!("WORM_VERIFICATION_FAILED: {err}"))
}
```

### 7.3. WORM Immutability Non-Regression Test

In homologation or periodic audit, confirm that trigger `audit.prevent_worm_mutation()` remains active without mutating data (using an explicit `ROLLBACK`):

```sql
BEGIN;
DELETE FROM audit.events WHERE chain_seq = 1;
-- Must abort immediately with:
-- ERROR: WORM_IMMUTABILITY_VIOLATION: DELETE on audit.events is strictly prohibited (AD-10)
ROLLBACK;
```

### 7.4. Auditing S3 Object Lock and RFC 5424 Syslog WORM Replication Watermarks

When `IAM_WORM_S3_ACCESS_KEY`/`IAM_WORM_S3_SECRET_KEY` and/or `IAM_WAZUH_SYSLOG_ENDPOINT` (`tls://...:6514` or `tcp://...:1514`) are configured on `iam-worker`, compare the persisted `(sink_kind, tenant_id)` cursor against the latest sealed `last_seq`:

```sql
SELECT
    w.tenant_id,
    MAX(w.last_seq) AS max_anchored_seq,
    COALESCE(MAX(cp.last_sequence_num) FILTER (WHERE cp.sink_kind = 's3_object_lock'), 0) AS s3_replicated_seq,
    COALESCE(MAX(cp.last_sequence_num) FILTER (WHERE cp.sink_kind = 'rfc5424_syslog'), 0) AS syslog_exported_seq,
    COALESCE(MAX(cp.retry_count), 0) AS max_retry_count
FROM audit.worm_anchors w
LEFT JOIN audit.worm_replication_checkpoints cp
    ON cp.tenant_id = w.tenant_id
GROUP BY w.tenant_id
ORDER BY w.tenant_id ASC;
```

Full Kubernetes HA, PgBouncer, Distributed Rate-Limiting, and WORM S3 guide: [docs/en/ha-pgbouncer-worm-s3-guide.md](ha-pgbouncer-worm-s3-guide.md).

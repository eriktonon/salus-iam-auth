# Multi-Replica HA Operations Guide: Kubernetes Restricted, PgBouncer, Distributed Rate Limiting, S3 WORM and Online Master-Seed Re-Wrap (`v1.3.0`)

This operational guide covers horizontal scaling and external forensic hardening of Salus IAM Auth `v1.3.0` across multi-replica Kubernetes clusters. Topics include `PodSecurity: restricted` manifests, PgBouncer transaction pooling, deterministic multi-pod rate limiting, automated S3 Object Lock and TLS 1.3 RFC 5424 Syslog WORM replication, and zero-downtime root KEK rotation via `salus keys rewrap-master`.

See also [runbook-sre.md](runbook-sre.md), [database-model.md](database-model.md), [02-operacao-e-deploy/roadmap-limites-e-features.md](02-operacao-e-deploy/roadmap-limites-e-features.md), and [04-criptografia-pos-quantica/worm-hash-chain-e-slh-dsa.md](04-criptografia-pos-quantica/worm-hash-chain-e-slh-dsa.md).

## 1. High-Availability Reference Topology

```mermaid
flowchart LR
    LB["L7 Ingress / Envoy TLS 1.3"] --> S1["iam-server Pod 1 (UID 10001, scratch)"]
    LB --> S2["iam-server Pod 2..N (UID 10001, scratch)"]
    S1 --> PGB["PgBouncer (pool_mode = transaction)"]
    S2 --> PGB
    W["iam-worker Singleton / Leased"] --> PGB
    PGB --> PG["PostgreSQL 16 Primary (7 Schemas + V11)"]
    S1 -. "Optional Read-Only" .-> PGR["PostgreSQL 16 Read Replica"]
    W --> S3["S3 Object Lock (COMPLIANCE / SigV4)"]
    W --> SIEM["TLS 1.3 RFC 5424 / 6587 Syslog SIEM"]
```

## 2. Kubernetes `PodSecurity: restricted` Deployment (`k8s/`)

Both `iam-server` and `iam-worker` ship as zero-OpenSSL, shell-less (`FROM scratch`) OCI images executing as UID/GID `10001:10001` with `readOnlyRootFilesystem: true`. Because `/bin/sh` and `curl` do not exist inside the runtime container, liveness and readiness probes invoke `/usr/local/bin/salus healthcheck` directly:

| Component | Replicas | Security Context (`restricted`) | Probe Command | Resource Ceiling |
| :--- | :--- | :--- | :--- | :--- |
| `iam-server` | `2..N` (`HPA` + `PDB minAvailable: 1`) | `runAsNonRoot: true`, `runAsUser: 10001`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `seccompProfile: RuntimeDefault`, `drop: ["ALL"]` | `["/usr/local/bin/salus", "healthcheck"]` | `768Mi` RAM (`512Mi` Argon2id semaphore + `256Mi` runtime), `2000m` CPU |
| `iam-worker` | `1` (`SKIP LOCKED` + checkpoint cursor) | Same restricted profile; zero `Service` or `hostPort` exposure | `["/usr/local/bin/salus", "healthcheck", "--worker"]` | `256Mi` RAM, `1000m` CPU |

Apply and verify compliance against the built-in Kubernetes `restricted` admission controller:

```bash
kubectl apply -k k8s/
kubectl rollout status -n salus-iam deployment/salus-pgbouncer
kubectl rollout status -n salus-iam deployment/salus-iam-server
kubectl rollout status -n salus-iam deployment/salus-iam-worker
```

## 3. PgBouncer Transaction Pooling and Read-Replica Routing

Without a transaction pooler, scaling `iam-server` to `10` replicas at `IAM_SERVER_DB_MAX_CONNS=20` consumes `200` direct PostgreSQL backend processes. Routing through PgBouncer (`pool_mode = transaction`) multiplexes hundreds of stateless `iam-server` pod connections onto a fixed backend pool (`default_pool_size = 32`) on PostgreSQL 16.

### 3.1. Required PgBouncer and `sqlx` Parameters

1. Set `pool_mode = transaction`, `auth_type = scram-sha-256`, `max_client_conn = 500`, `default_pool_size = 32`, and `ignore_startup_parameters = extra_float_digits,options` in `pgbouncer.ini`.
2. Set `IAM_DB_POOL_MODE=transaction` (or `IAM_DB_STATEMENT_CACHE_CAPACITY=0`) on `iam-server` when connecting through transaction-mode PgBouncer. Disabling per-session prepared-statement caching prevents `prepared statement "sqlx_s_1" does not exist` errors across multiplexed backend connections.
3. Configure `IAM_READ_REPLICA_DATABASE_URL` when offloading `GET /t/{slug}/.well-known/jwks.json`, `GET /t/{slug}/oauth2/userinfo`, and read-only Zanzibar `Check` evaluations to a read replica while keeping OAuth 2.1 PAR/code/refresh mutations and `Zookie`-pinned consistency checks on the primary writer.

## 4. Distributed Multi-Pod Rate Limiting

In single-node deployments, `SlidingWindowRateLimiter` tracks sliding windows in pod-local memory. Across `N` stateless `iam-server` replicas behind a round-robin load balancer, enable shared distributed rate limiting backed by the `UNLOGGED` `defense.distributed_rate_buckets` table (`Migration V11`) or consistent client-IP hashing at the Envoy ingress layer. This enforces the exact `IAM_BOT_TIER0_RPS_LIMIT` threshold cluster-wide rather than `N * limit` while incurring zero PostgreSQL WAL amplification.

## 5. Automated S3 Object Lock WORM Replicator and TLS 1.3 RFC 5424 Syslog (`iam-worker`)

Every `IAM_WORM_ANCHOR_INTERVAL_SECS` (default `60 s`), `iam-worker` seals unanchored `audit.events` batches into `audit.worm_anchors` using dual `Ed25519 + ML-DSA-65` and NIST FIPS 205 `SLH-DSA-SHAKE-128f` (`17,088 B`) signatures, then replicates committed anchors out-of-band via `WormReplicationService`.

### 5.1. Environment Variables (`iam-worker`)

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `IAM_WORM_S3_ENDPOINT` | `https://s3-worm.salus.internal:9000` | S3-compatible Object Lock endpoint (AWS S3, MinIO, Ceph RGW). |
| `IAM_WORM_BUCKET` | `sovereign-iam-worm` | Target bucket pre-created with Object Lock enabled. |
| `IAM_WORM_S3_REGION` | `us-east-1` | Region bound into the `AWS4-HMAC-SHA256` credential scope. |
| `IAM_WORM_S3_ACCESS_KEY` | *(empty = disabled)* | S3 access key ID (`s3:PutObject`, `s3:PutObjectRetention`). |
| `IAM_WORM_S3_SECRET_KEY` | *(empty = disabled)* | S3 secret key held in `Zeroizing<String>` (`[REDACTED]` in `Debug`). |
| `IAM_WORM_S3_CA_CERT_PATH` | *(optional)* | Custom PEM Root CA bundle for internal TLS 1.3 S3 endpoints. |
| `IAM_WORM_OBJECT_LOCK_MODE` | `COMPLIANCE` | `COMPLIANCE` (immutable even by root) or `GOVERNANCE`. |
| `IAM_WORM_RETENTION_DAYS` | `365` | Retention horizon (`1..36500` days) emitted in `x-amz-object-lock-retain-until-date`. |
| `IAM_WORM_RETRY_BASE_MS` | `500` | Exponential backoff base delay (`10..30000 ms`, capped at `60 s`). |
| `IAM_WAZUH_SYSLOG_ENDPOINT` | *(optional)* | `tls://siem.corp.internal:6514` (TLS 1.3 `X25519MLKEM768`) or `tcp://127.0.0.1:1514`. |
| `IAM_WAZUH_SYSLOG_CA_CERT_PATH` | *(optional)* | Custom PEM Root CA bundle verifying the TLS Syslog collector. |

### 5.2. Wire Format and Delivery Guarantees

The S3 Object Lock exporter signs pure-Rust `AWS4-HMAC-SHA256` requests and uploads canonical JSON receipts to `PUT /{bucket}/worm-anchors/{tenant_id}/seq-{last_seq:012}-{anchor_id}.json` with `x-amz-content-sha256` (hex), `x-amz-checksum-sha256` (Base64), `x-amz-object-lock-mode`, and `x-amz-object-lock-retain-until-date`. Whenever the S3 server echoes `x-amz-checksum-sha256`, `iam-worker` verifies exact digest equality before advancing `last_sequence_num` in `audit.worm_replication_checkpoints`.

The RFC 5424 Syslog exporter uses RFC 6587 octet-counted framing (`<byte_len> <134>1 <iso8601_ms> salus-iam iam-worker - WORM_ANCHOR [salusWorm@49300 tenant_id="..." anchor_id="..." first_seq="..." seq="..." merkle_sha3="..." slh_dsa_alg="SLH-DSA-SHAKE-128f" payload_sha256="..."] <json_summary>`).

S3 and Syslog maintain independent `(sink_kind, tenant_id)` watermarks, `retry_count`, `last_error`, and backoff timers. An external S3 `503` response or SIEM maintenance window never rolls back local PostgreSQL WORM anchors and never duplicates already-confirmed sequence numbers upon recovery.

## 6. Online Root Master-Seed Rotation (`salus keys rewrap-master`)

Rotating per-tenant signing keys uses `POST /api/v1/tenants/{id}/keys:rotate`. When security policy requires rotating the root KEK seed (`IAM_PQC_MASTER_SEED_HEX`) that encrypts all `MAL-BIND` v2 envelopes in `tenants.signing_keys` and `LocalSealedVaultAdapter`, execute the four-phase zero-downtime procedure below.

### Step 1: Generate New 64-Byte Master Seed and Snapshot PostgreSQL

```bash
NEW_SEED_HEX="$(openssl rand -hex 64)"
./scripts/db-backup.sh --tag "pre-kek-rewrap-$(date -u +%Y%m%d)"
```

### Step 2: Deploy Dual-Seed Rolling Update on `iam-server`

Inject both seeds into the `iam-server` Secret or environment and perform a rolling restart:
- `IAM_PQC_MASTER_SEED_HEX="${NEW_SEED_HEX}"` sets the primary KEK used for all new seals.
- `IAM_PQC_MASTER_SEED_PREVIOUS_HEX="${OLD_SEED_HEX}"` sets the fallback KEK used transparently whenever `unseal` opens a pre-rotation envelope.

Active sessions, token exchanges, and JWKS endpoints experience zero downtime during the rolling rollout.

### Step 3: Dry-Run and Atomic Re-Wrap via `salus keys rewrap-master`

```bash
# 1. Dry-run verification (decrypts and round-trip verifies every row/file without writing)
salus keys rewrap-master \
  --old-seed-hex "${OLD_SEED_HEX}" \
  --new-seed-hex "${NEW_SEED_HEX}" \
  --database-url "${DATABASE_URL}" \
  --local-vault-dir /var/lib/salus/vault \
  --dry-run

# 2. Live atomic execution (single BEGIN ... FOR UPDATE ... COMMIT SQL transaction + 0600 atomic rename)
salus keys rewrap-master \
  --old-seed-hex "${OLD_SEED_HEX}" \
  --new-seed-hex "${NEW_SEED_HEX}" \
  --database-url "${DATABASE_URL}" \
  --local-vault-dir /var/lib/salus/vault
```

Audit the JSON stdout report:

```json
{"status":"ok","local_files_rewrapped":2,"db_rows_rewrapped":6,"dry_run":false}
```

Every row in `tenants.signing_keys` is unsealed, re-sealed under the new primary KEK, updated inside a single `BEGIN ... COMMIT` block, and read back + unsealed inside the transaction before commit (rolling back all rows if any single record fails constant-time plaintext verification). Every `.json`/`.seal` file in `--local-vault-dir` is staged as `0600`, `fsync`ed, re-read from disk, and unseal-verified before `rename`.

### Step 4: Retire `IAM_PQC_MASTER_SEED_PREVIOUS_HEX`

Remove `IAM_PQC_MASTER_SEED_PREVIOUS_HEX` from Kubernetes Secrets and `.env`, roll `iam-server` and `iam-worker`, and destroy the retired seed in your secret manager.

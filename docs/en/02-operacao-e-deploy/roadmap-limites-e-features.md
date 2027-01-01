---
title: "Roadmap, limits and unsupported features"
slug: "roadmap-limites-e-features"
sidebar_position: 7
category: "operacao-e-deploy"
order: 7
version: "1.3.0"
---

# Roadmap, limits and unsupported features

`v1.3.0` extends the **Auth 2027** profile (`v1.1.0`/`v1.2.1`) for multi-replica high-availability clusters and external forensic compliance: `PodSecurity: restricted` Kubernetes manifests (`k8s/`), PgBouncer transaction pooling (`pool_mode = transaction` with `sqlx` statement-cache compatibility), distributed rate limiting across replicas, automated S3 Object Lock WORM replication (`AWS4-HMAC-SHA256`, `COMPLIANCE`/`GOVERNANCE`, `x-amz-checksum-sha256`, and idempotent watermarks in `audit.worm_replication_checkpoints`), TLS 1.3 / TCP RFC 5424 Syslog streaming (`RFC 6587` octet-counted) in `iam-worker`, and zero-downtime root master-seed rotation (`IAM_PQC_MASTER_SEED_PREVIOUS_HEX` + `salus keys rewrap-master`).

This page inventories only what remains out of scope, disabled by default in local templates, or scheduled for future releases.

## Open limits and roadmap in `v1.3.0`

| Item | State | Reason |
| :--- | :--- | :--- |
| TLS enabled by default in local templates | Limit | `.env.example` and `docker-compose.quickstart.yml` ship with `IAM_TLS_ENABLED=false` for immediate local evaluation. Native TLS 1.3 `X25519MLKEM768` activates when `IAM_TLS_ENABLED=true` and valid certificates are mounted. |
| Default certificate volume in `docker-compose.yml` | Gap | `docker-compose.yml` leaves the certificate bind mount commented out so fresh hosts without `/etc/sovereign-iam/certs` do not fail. Container TLS in Compose requires uncommenting the mount. |
| Browser-redirect upstream federated login (`idp_hint` + OAuth callback) | Roadmap | Plan in [docs/en/plans/2026-12-20-federated-login-oidc-and-http3.md](../plans/2026-12-20-federated-login-oidc-and-http3.md). Hosted Login UI covers local Argon2id, FIDO2 Passkeys, TOTP, and OIDC consent; upstream federation runs via `POST /t/{slug}/federation/{idp_id}/exchange`. |
| Live network HTTP/LDAPS upstream verifier in default composition root | Gap | `iam-server` wires `DeterministicUpstreamVerifier` by default; live outbound Entra ID / AD LDAPS `:636` network adapters require explicit wiring. |
| Multi-Tenant Admin Web Console (SPA) | Roadmap | The stack ships server-rendered Hosted Login & Consent UI (`/t/{slug}/login` and `/t/{slug}/consent`) plus the Interactive API Portal (`GET /docs` and `GET /openapi.yaml`), while tenant, app, user, SCIM, and Zanzibar schema administration runs via REST/gRPC and `salus-cli`. |
| External NIST ACVP JSON vector file ingestion | Limit | `verify_nist_kats()` asserts pinned deterministic `SHA3-256` Known-Answer Digests (`kat_vectors.rs`, zero `OsRng` calls) at startup rather than parsing external NIST ACVP JSON vector files. |
| Declarative `.env.example` variables not read directly in `.rs` | Gap | `IAM_PQC_STRICT_KAT` (KATs always execute fail-closed), `IAM_TLS_HYBRID_GROUP` (`X25519MLKEM768` hardcoded primary in `rustls`), and `IAM_TLS_MIN_VERSION` (TLS 1.3 enforced) remain declarative template hints. |
| HTTP/3 (QUIC) and PKCS#11 HSM adapter | Roadmap | Transport runs HTTP/1.1 and HTTP/2 gRPC over TLS 1.3 `X25519MLKEM768`; `SecretStorePort` provides `HttpKvVaultAdapter` and `LocalSealedVaultAdapter`, without a PKCS#11 driver. |

## Gaps closed in `v1.3.0`

The `PodSecurity: restricted` Kubernetes manifests (`k8s/`) deliver multi-replica `iam-server` deployments (`replicas: 2..N` with `PodDisruptionBudget`, `HorizontalPodAutoscaler`, `NetworkPolicy`, and native `salus healthcheck` probes), PgBouncer in `pool_mode = transaction` bounding physical PostgreSQL 16 connections, and shared distributed rate limiting on `defense.distributed_rate_buckets` ([docs/en/ha-pgbouncer-worm-s3-guide.md](../ha-pgbouncer-worm-s3-guide.md)).

`iam-worker` now streams every `audit.worm_anchors` receipt (`SLH-DSA-SHAKE-128f` + `Ed25519+ML-DSA-65`) via `AWS4-HMAC-SHA256` S3 Object Lock `PUT` (`COMPLIANCE`/`GOVERNANCE`, `x-amz-object-lock-retain-until-date`, `x-amz-checksum-sha256` Base64, and `x-amz-content-sha256` Hex) and RFC 5424 / RFC 6587 Syslog over TLS 1.3 (`X25519MLKEM768`) or TCP, persisting exponential-backoff watermarks in `audit.worm_replication_checkpoints`.

Zero-downtime online root master-seed rotation combines dual-seed fallback (`IAM_PQC_MASTER_SEED_HEX` + `IAM_PQC_MASTER_SEED_PREVIOUS_HEX`) in `PqcEnvelopeVault` with `salus keys rewrap-master`, re-encrypting `tenants.signing_keys` inside a single `BEGIN ... FOR UPDATE ... COMMIT` SQL transaction and `0600` `LocalSealedVaultAdapter` files with constant-time round-trip verification. CI continuously scans `Cargo.lock` and final Distroless `FROM scratch` OCI images with `OSV-Scanner` and `Trivy`.

## `v1.0.0` gaps closed in `v1.1.0` / `v1.2.1`

- Zero-CDN Interactive API Portal (`GET /docs` & `GET /openapi.yaml`) and `32` bilingual guides (`docs/` and `docs/en/`).
- Zero-CDN WCAG 2.1 AA Hosted Login & OIDC Consent UI (`/t/{slug}/login`, `/t/{slug}/consent`, Passkeys, atomic TOTP anti-replay `totp_last_used_step`).
- `< 60 s` Quickstart without external Vault (`LocalSealedVaultAdapter`, `docker-compose.quickstart.yml`, and `salus-cli`).
- Fail-closed restore verifier (`scripts/db-restore.sh`) asserting all `7` schemas and `4` active WORM triggers.
- Auth 2027 PQC Suites (CFRG X-Wing + `MAL-BIND` v2, RFC 10073, RFC 9964 `AKP`, RFC 9864 `Ed25519`, RFC 9449 `< 8 KB` DPoP) and complete OAuth 2.1 client-app lifecycle (`allowed_audiences`, `:rotate-secret`).

## How to read the rest of the documentation

The `32` numbered guides and the HA operational guide ([docs/en/ha-pgbouncer-worm-s3-guide.md](../ha-pgbouncer-worm-s3-guide.md)) document procedures backed by `v1.3.0` code and tests. Whenever an external note suggests browser-redirect upstream federation, an admin SPA console, HTTP/3, or PKCS#11 HSM support as already implemented, the open table above takes precedence.

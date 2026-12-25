---
title: "Roadmap, limits and unsupported features"
slug: "roadmap-limites-e-features"
sidebar_position: 7
category: "operacao-e-deploy"
order: 7
version: "1.0.0"
---

# Roadmap, limits and unsupported features

`v1.0.0` ships the headless control plane, Compose, KATs, Split-Token, BotDefense, SCIM, Zanzibar, verified backup and the `docs/` + `docs/en/` tree. This page is the only inventory of what is still unsupported, what the template does not turn on by default, and what has not been rehearsed end to end.

Do not treat an item on this list as a production procedure.

Other guides describe current behavior and link here. Long contracts, the ER model, the SDK guide, the SRE runbook, the audit report, the ADR and the plans stay in the canonical files. This page does not duplicate OpenAPI.

## Features and roadmap

| Item | State | Reason |
| :--- | :--- | :--- |
| TLS on by default in the template | Limit | `.env.example` has `IAM_TLS_ENABLED=false`. TLS 1.3 `X25519MLKEM768` exists in code. An HTTP instance does not negotiate TLS. |
| Certificate volume in Compose | Gap | `docker-compose.yml` does not mount `./certs` or another bind at `/etc/sovereign-iam/certs`. TLS in the container needs an explicit mount. |
| Restore script and end-to-end rehearsal | Gap | Backup: `scripts/db-backup.sh`. Restore: manual `pg_restore` in the runbook. No `db-restore.sh` and no restore test. |
| Rotation and reencrypt of `IAM_PQC_MASTER_SEED_HEX` | Feature | The code reads the seed. There is no rotation API or script. |
| S3 Object Lock export (`IAM_WORM_S3_ENDPOINT`, `IAM_WORM_BUCKET`) | Feature | Variables exist in the template and Compose. No `.rs` file reads them. SLH-DSA anchors persist in `audit.worm_anchors`. |
| Browser-redirect federated login | Roadmap | Plan in [docs/plans/2026-12-20-federated-login-oidc-and-http3.md](../plans/2026-12-20-federated-login-oidc-and-http3.md). `POST .../federation/{idp_id}/exchange` accepts JSON. There is no `idp_hint` + callback flow. |
| Live HTTP/LDAPS upstream verifier in the composition root | Gap | `iam-server` mounts `DeterministicUpstreamVerifier`. Assertions must be pre-registered on that adapter. A production network connector is not in the default process. |
| HTTP/3 | Roadmap | The plan records the decision not to adopt it now. Current transport is HTTP/1.1, or TLS 1.3 when the flag is on. |
| PKCS#11 HSM | Roadmap | `ARCHITECTURE-SPINE.md` defers the adapter. `SecretStorePort` isolates the vault. |
| Hosted Login UI and multi-tenant web console | Roadmap | `GET /oauth2/authorize` requires a Phantom session and returns JSON `401` without it. |
| `#/docs` portal | Limit | Salus is headless. Public documentation lives in `docs/` and `docs/en/`, indexed by the manifests. There is no web portal. |
| Published ACVP/NIST test vectors | Gap | `verify_nist_kats()` runs an internal roundtrip with fixed seeds and fault injection. It does not consume ACVP vectors. |
| Runtime reads `IAM_PQC_STRICT_KAT` and `IAM_TLS_HYBRID_GROUP` | Gap | Both variables are in the template. No `.rs` file reads them. Boot always runs the KAT. TLS uses `IAM_TLS_ENABLED` and the certificate paths. |
| Other template variables with no Rust reader | Gap | No `.rs` reader: `IAM_TLS_MIN_VERSION`, `IAM_WORM_ANCHOR_INTERVAL_SECS`, `IAM_WORM_ANCHOR_BATCH_EVENTS`, `IAM_WAZUH_SYSLOG_ENDPOINT`, `IAM_ARGON2_*`, `IAM_SERVER_DB_MAX_CONNS`, `IAM_WORKER_DB_MAX_CONNS`, `IAM_LAN_ALLOWLIST_CIDR`, `IAM_BOT_TIER0_RPS_LIMIT`, `IAM_BOT_TIER2_TIMEOUT_MS`. Pools stay fixed at 20 and 8. Argon2id uses `production_default()`. The worker anchors on every outbox tick with internal batch 256. |
| `/health` omit `X25519MLKEM768` when TLS is off | Gap | Health announces the compiled TLS suite even on HTTP. |
| BotDefense bind `required_tier` on verify | Gap | Challenge returns `required_tier`. Verify accepts a Tier 0 HMAC proof even when the challenge asked for Tier 1. |
| Prometheus series required by alerts and missing from `/metrics` | Gap | `deploy/prometheus-alerts.yml` references refresh reuse, TLS `not_after`, pool wait and Check histogram. The current renderer does not export those series. |
| `fips204` on the RustSec patch | Dependency | `Cargo.lock` resolves `fips204 0.5.1`. Advisory RUSTSEC-2026-0707 asks for `>= 0.5.2`. |
| `CHANGELOG.md` and `CONTRIBUTING.md` in the same language | Documentation | This release changelog is in Portuguese. `CONTRIBUTING.md` remains in English. |
| Kubernetes manifests | Gap | There is no Deployment/Service/Ingress YAML in this repository. |
| systemd unit | Gap | There is no unit file. The documented runtime is Docker Compose. |
| Multi-server HA | Gap | There is no replica recipe, Phantom sticky session, or worker failover. One `iam-server` and one `iam-worker` per Compose stack. |
| `cargo audit` in CI | Gap | `.github/workflows/ci.yml` and `.gitlab-ci.yml` do not run `cargo audit` in this tree. |

## What is already supported

These paths have code and, where noted, tests:

- Compose bring-up, preflight and bootstrap with an operator-chosen slug
- `/health` with `pqc_kat_verified`, JWKS `EdDSA`/`OKP`/`Ed25519`, JWKS `PQC-COMPOSITE`
- BotDefense challenge/verify with HMAC nonce; Privacy Pass and Passkeys with tests in `bc-bot-defense` and `bc-authn-oidc`
- Split-Token, RFC 8693, `iam-pqc-sdk`, Zanzibar and Zookie
- `POST /api/v1/tenants/{id}/keys:rotate` with an e2e test
- Backup `db-backup.sh` with SHA-256 verification and `pg_restore --list`
- SLH-DSA WORM anchors in `iam-worker`, read via `GET /api/v1/tenants/{id}/audit/anchors`
- Offline anchor verification with `verify_worm_batch_anchor_proof` in `iam-pqc-sdk`
- PQC TLS when `IAM_TLS_ENABLED=true` and certificates are readable in the process
- Admin directory `/api/v1/tenants/{id}/users`, SCIM 2.0 and IdP registration with anti-auto-merge

## How to read the rest of the documentation

Guides in this tree describe current behavior. When an older text presents S3 WORM, automated restore, Hosted Login UI, a live LDAPS connector or master seed rotation as a ready path, this page wins.

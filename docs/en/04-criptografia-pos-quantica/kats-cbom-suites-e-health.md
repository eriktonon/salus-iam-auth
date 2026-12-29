---
title: "KATs, CBOM, suites and health"
slug: "kats-cbom-suites-e-health"
sidebar_position: 1
category: "criptografia-pos-quantica"
order: 1
version: "1.1.0"
---

# KATs, CBOM, suites and health

`iam-server` and `iam-worker` call `kernel_pqc::verify_nist_kats()` before opening any TCP listener. Failure aborts startup. In `v1.1.0`, these self-tests run with **zero OS-random calls**, comparing FIPS 203 (`ML-KEM-768` including `FO` implicit rejection and `ML-KEM-1024`), **CFRG X-Wing**, FIPS 204 (`ML-DSA-65` via `fips204 0.5.2`), **RFC 10073** (`MLDSA65-Ed25519-SHA512`), and FIPS 205 (`SLH-DSA-SHAKE-128f`) against pinned `SHA3-256` Known-Answer Digests in `kat_vectors.rs` (plus negative fault injection). External NIST ACVP JSON file ingestion remains on the [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md).

`IAM_PQC_STRICT_KAT=true` remains in `.env.example` as a declarative preflight invariant; the binary always executes `verify_nist_kats()` fail-closed.

## `/health`

```bash
curl -fsS http://127.0.0.1:8460/health | jq .
curl -fsS http://127.0.0.1:8462/health | jq .
```

Fields: `status`, `service` (`sovereign-iam`), `version`, `pqc_kat_verified`, `active_suites`.

Suites announced in `active_suites`:

- `X25519MLKEM768` *(included only when `IAM_TLS_ENABLED=true`)*
- `X25519+ML-KEM-768+AES-256-GCM`
- `X-Wing-Draft11+AES-256-GCM` (CFRG X-Wing + `MAL-BIND` v2)
- `Ed25519+ML-DSA-65`
- `MLDSA65-Ed25519-SHA512` (RFC 10073)
- `SLH-DSA-SHAKE-128f`

When `IAM_TLS_ENABLED=false`, `/health` omits `X25519MLKEM768` from `active_suites` and `GET /api/v1/pqc/posture` reports `"tls_group": "disabled"`, accurately reflecting socket transport.

A false KAT makes `/health` return `503`. Compose healthcheck requires `pqc_kat_verified: true` and `status: ok`.

Test `e2e_story1_health_metrics_pqc_cbom_and_bot_defense_nonce_replay` asserts `pqc_kat_verified == true` and `iam_pqc_kat_verified 1` on `/metrics`.

## Posture and CBOM

`GET /api/v1/pqc/posture` requires authentication and returns `tls_group`, `kem_suite`, `hybrid_sig_suite`, `worm_anchor_suite`, `dalek_version` (`3.0.0`) and `pqc_kat_verified`.

`GET /api/v1/pqc/cbom` requires a session or Bearer with `iam:admin` or `iam:audit:read`. The document is CycloneDX 1.6.

```bash
curl -fsS -b /tmp/salus-cookie.jar http://127.0.0.1:8460/api/v1/pqc/posture | jq .
curl -fsS -b /tmp/salus-cookie.jar http://127.0.0.1:8460/api/v1/pqc/cbom | jq .
```

The CBOM includes `pqc_kat_verified`. Use it after `keys:rotate` to check the key inventory.

| HTTP | Code | Cause |
| :--- | :--- | :--- |
| `401` | `UNAUTHORIZED` | Posture or CBOM without authentication |
| `403` | `FORBIDDEN` | CBOM without `iam:admin` or `iam:audit:read` |
| `503` | `DEPENDENCY_UNAVAILABLE` | KAT failed on `/health` |

## `/ready`

```bash
curl -fsS http://127.0.0.1:8460/ready | jq .
```

`/ready` combines KAT, `SELECT 1` on PostgreSQL and vault `health_check`. `outbox_lag_events` is in the JSON. The handler treats `ready` as true when KAT, Postgres and Vault are ok.

An unreachable vault fails `/ready` even when `/health` is ok.

## What the TLS KAT does not mean

The TLS KAT flag means the `aws-lc-rs` provider passed the self-test. With `IAM_TLS_ENABLED=false` the `:8460` socket stays HTTP. See [PQC TLS, preflight and probes](../02-operacao-e-deploy/tls-pqc-preflight-e-probes.md).

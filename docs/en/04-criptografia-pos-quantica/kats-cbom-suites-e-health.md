---
title: "KATs, CBOM, suites and health"
slug: "kats-cbom-suites-e-health"
sidebar_position: 1
category: "criptografia-pos-quantica"
order: 1
version: "1.0.0"
---

# KATs, CBOM, suites and health

`iam-server` and `iam-worker` call `kernel_pqc::verify_nist_kats()` before opening a listener. Failure aborts boot. The report marks FIPS 203 (`ML-KEM-768/1024`), FIPS 204 (`ML-DSA-65`), FIPS 205 (`SLH-DSA-SHAKE-128f`), hybrid envelope and TLS `X25519MLKEM768`.

These self-tests are internal roundtrips with fixed seeds and fault injection (`CorruptMlKem768Ciphertext`, `CorruptMlDsa65Signature`, `CorruptSlhDsaSignature`). They are not published ACVP/NIST vectors. The function name in code remains `verify_nist_kats`. That limit is on the [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md).

`IAM_PQC_STRICT_KAT` appears in `.env.example` as `true`. No `.rs` file reads that variable. Boot always runs `verify_nist_kats()`.

## `/health`

```bash
curl -fsS http://127.0.0.1:8460/health | jq .
curl -fsS http://127.0.0.1:8462/health | jq .
```

Fields: `status`, `service` (`sovereign-iam`), `version`, `pqc_kat_verified`, `active_suites`.

Suites announced on health:

- `X25519MLKEM768`
- `X25519+ML-KEM-768+AES-256-GCM`
- `Ed25519+ML-DSA-65`
- `SLH-DSA-SHAKE-128f`

`/health` lists `X25519MLKEM768` even with `IAM_TLS_ENABLED=false`. The list describes compiled suites and the provider KAT result. It does not describe socket transport. With TLS off, `:8460` stays HTTP.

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

The TLS KAT flag means the `aws-lc-rs` provider passed the self-test. With `IAM_TLS_ENABLED=false` the `:8460` socket stays HTTP. See [tls-pqc-preflight-e-probes](../02-operacao-e-deploy/tls-pqc-preflight-e-probes.md).

---
title: "KATs, CBOM, suítes e health"
slug: "kats-cbom-suites-e-health"
sidebar_position: 1
category: "criptografia-pos-quantica"
order: 1
version: "1.1.0"
---

# KATs, CBOM, suítes e health

`iam-server` e `iam-worker` chamam `kernel_pqc::verify_nist_kats()` antes de abrir listener. Falha aborta o boot. Na `v1.1.0`, os autotestes executam com **zero chamadas ao CSPRNG do SO**, comparando FIPS 203 (`ML-KEM-768` incluindo rejeição implícita `FO` e `ML-KEM-1024`), **CFRG X-Wing**, FIPS 204 (`ML-DSA-65` em `fips204 0.5.2`), **RFC 10073** (`MLDSA65-Ed25519-SHA512`) e FIPS 205 (`SLH-DSA-SHAKE-128f`) contra digests `SHA3-256` determinísticos cravados em `kat_vectors.rs` (com injeção de falha negativa). Ingestão de arquivos JSON externos do servidor ACVP permanece no [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md).

`IAM_PQC_STRICT_KAT=true` permanece no `.env.example` como constante declarativa do preflight; o binário executa `verify_nist_kats()` sempre em modo fail-closed.

## `/health`

```bash
curl -fsS http://127.0.0.1:8460/health | jq .
curl -fsS http://127.0.0.1:8462/health | jq .
```

Campos: `status`, `service` (`sovereign-iam`), `version`, `pqc_kat_verified`, `active_suites`.

Suítes anunciadas em `active_suites`:

- `X25519MLKEM768` *(incluída somente quando `IAM_TLS_ENABLED=true`)*
- `X25519+ML-KEM-768+AES-256-GCM`
- `X-Wing-Draft11+AES-256-GCM` (CFRG X-Wing + `MAL-BIND` v2)
- `Ed25519+ML-DSA-65`
- `MLDSA65-Ed25519-SHA512` (RFC 10073)
- `SLH-DSA-SHAKE-128f`

Com `IAM_TLS_ENABLED=false`, `/health` omite `X25519MLKEM768` de `active_suites` e `GET /api/v1/pqc/posture` reporta `"tls_group": "disabled"`, refletindo fielmente o transporte real do socket.

KAT falso faz `/health` responder `503`. O Compose healthcheck exige `pqc_kat_verified: true` e `status: ok`.

O teste `e2e_story1_health_metrics_pqc_cbom_and_bot_defense_nonce_replay` afirma `pqc_kat_verified == true` e `iam_pqc_kat_verified 1` em `/metrics`.

## Postura e CBOM

`GET /api/v1/pqc/posture` exige autenticação e devolve `tls_group`, `kem_suite`, `hybrid_sig_suite`, `worm_anchor_suite`, `dalek_version` (`3.0.0`) e `pqc_kat_verified`.

`GET /api/v1/pqc/cbom` exige sessão ou Bearer com `iam:admin` ou `iam:audit:read`. O documento é CycloneDX 1.6.

```bash
# Depois do login com BotDefense
curl -fsS -b /tmp/salus-cookie.jar http://127.0.0.1:8460/api/v1/pqc/posture | jq .
curl -fsS -b /tmp/salus-cookie.jar http://127.0.0.1:8460/api/v1/pqc/cbom | jq .
```

O CBOM inclui `pqc_kat_verified`. Use-o depois de `keys:rotate` para conferir o inventário de chaves.

| HTTP | Código | Causa |
| :--- | :--- | :--- |
| `401` | `UNAUTHORIZED` | Postura ou CBOM sem autenticação |
| `403` | `FORBIDDEN` | CBOM sem `iam:admin` nem `iam:audit:read` |
| `503` | `DEPENDENCY_UNAVAILABLE` | KAT falhou no `/health` |

## `/ready`

```bash
curl -fsS http://127.0.0.1:8460/ready | jq .
```

`/ready` combina KAT, `SELECT 1` no PostgreSQL e `health_check` do cofre. `outbox_lag_events` entra no JSON. O handler considera `ready` quando KAT, Postgres e Vault estão ok.

Vault inacessível derruba `/ready` mesmo com `/health` ok.

## O que o KAT TLS não significa

O flag de KAT TLS indica que o provider `aws-lc-rs` passou no autoteste. Com `IAM_TLS_ENABLED=false` o socket `:8460` continua HTTP. Ver [tls-pqc-preflight-e-probes](../02-operacao-e-deploy/tls-pqc-preflight-e-probes.md).

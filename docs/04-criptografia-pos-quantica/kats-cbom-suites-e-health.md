---
title: "KATs, CBOM, suítes e health"
slug: "kats-cbom-suites-e-health"
sidebar_position: 1
category: "criptografia-pos-quantica"
order: 1
version: "1.0.0"
---

# KATs, CBOM, suítes e health

`iam-server` e `iam-worker` chamam `kernel_pqc::verify_nist_kats()` antes de abrir listener. Falha aborta o boot. O relatório marca FIPS 203 (`ML-KEM-768/1024`), FIPS 204 (`ML-DSA-65`), FIPS 205 (`SLH-DSA-SHAKE-128f`), envelope híbrido e TLS `X25519MLKEM768`.

Esses autotestes são roundtrips internos com seeds fixos e injeção de falha (`CorruptMlKem768Ciphertext`, `CorruptMlDsa65Signature`, `CorruptSlhDsaSignature`). Não são vetores ACVP/NIST publicados. O nome da função no código permanece `verify_nist_kats`. Esse limite está no [roadmap](../02-operacao-e-deploy/roadmap-limites-e-features.md).

`IAM_PQC_STRICT_KAT` aparece no `.env.example` como `true`. Nenhum arquivo `.rs` lê essa variável. O boot sempre executa `verify_nist_kats()`.

## `/health`

```bash
curl -fsS http://127.0.0.1:8460/health | jq .
curl -fsS http://127.0.0.1:8462/health | jq .
```

Campos: `status`, `service` (`sovereign-iam`), `version`, `pqc_kat_verified`, `active_suites`.

Suítes anunciadas no health:

- `X25519MLKEM768`
- `X25519+ML-KEM-768+AES-256-GCM`
- `Ed25519+ML-DSA-65`
- `SLH-DSA-SHAKE-128f`

`/health` lista `X25519MLKEM768` mesmo com `IAM_TLS_ENABLED=false`. A lista descreve suítes compiladas e o resultado do KAT do provider. Não descreve o transporte do socket. Com TLS desligado, `:8460` continua HTTP.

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

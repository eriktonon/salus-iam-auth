---
title: "BotDefense: tiers e atestação"
slug: "botdefense-tiers-e-attestacao"
sidebar_position: 2
category: "referencia-api-e-seguranca"
order: 2
version: "1.1.0"
---

# BotDefense: tiers e atestação

Login, registro, exchange federado e recovery passam pelo `BotDefensePort` antes do PostgreSQL e do Argon2id. A Receita 4 do [guia SDK](../sdk-integration-guide.md) traz os JSON de prova. Passkeys de login: [passkeys-webauthn-fido2](../03-autenticacao-oauth-e-diretorio/passkeys-webauthn-fido2.md). SCIM: [scim-provisioning-e-offboarding](../03-autenticacao-oauth-e-diretorio/scim-provisioning-e-offboarding.md).

Na `v1.1.0`, o `hmac_tag_b64u` do challenge vincula criptograficamente o `required_tier` exigido: submeter uma prova `hmac_nonce_v1` Tier 0 contra um challenge que exigiu `tier1_offline_attest` é recusado em modo fail-closed. Rotas de navegador na Hosted Login UI (`/t/{slug}/login`) gerenciam CSRF e BotDefense internamente no SSR.

## Tiers

| Tier | `required_tier` | Prova | Onde está o código |
| :--- | :--- | :--- | :--- |
| 0 | `tier0_nonce` | `hmac_nonce_v1` | challenge/verify + nonce single-use |
| 1 | `tier1_offline_attest` | `pqc_device_attest_v1`, Passkey, `privacy_pass_v1` | `bc-bot-defense` testes de tiers |
| 2 | `tier2_external_opt` | `external_tier2_v1` | circuit breaker; verificador externo opcional |

O composition root sobe BotDefense com `SlidingWindowRateLimiter`, store de nonce, registro de device e `Tier2CircuitBreaker` (3 falhas / 30). O verificador Tier 2 externo entra como `None` no `BotDefenseService::new` padrão. Sem verificador, risco alto cai para Tier 1 (`tier2_circuit_breaker_tests`).

Capabilities no challenge: `hmac_nonce_v1`, `pqc_device_attest_v1`, `webauthn_passkey_v1`, `privacy_pass_v1`, `external_tier2_v1`.

Actions aceitas pelo parser: `authn_login`, `authn_register`, `federation_exchange`, `password_recovery`. O router `:8460` atual não expõe rota de password recovery. O action existe no BotDefense e no CHECK do banco.

Modos de tenant no bootstrap: `sovereign_lan_offline`. Outros valores do enum de tenant existem no OpenAPI; o bootstrap raiz usa LAN offline.

## Challenge e verify (Tier 0)

```bash
CHALLENGE="$(curl -fsS -X POST http://127.0.0.1:8460/api/v1/defense/challenge \
  -H "Content-Type: application/json" \
  -d "{\"tenant_slug\":\"${TENANT_SLUG}\",\"action\":\"authn_login\",\"client_capabilities\":[\"hmac_nonce_v1\"]}")"
printf '%s\n' "${CHALLENGE}" | jq .

curl -fsS -X POST http://127.0.0.1:8460/api/v1/defense/verify \
  -H "Content-Type: application/json" \
  -d "{
    \"challenge_id\": $(printf '%s' "$CHALLENGE" | jq '.challenge_id'),
    \"tenant_slug\": \"${TENANT_SLUG}\",
    \"action\": \"authn_login\",
    \"proof\": {
      \"kind\": \"hmac_nonce_v1\",
      \"nonce_b64u\": $(printf '%s' "$CHALLENGE" | jq '.nonce_b64u'),
      \"hmac_tag_b64u\": $(printf '%s' "$CHALLENGE" | jq '.hmac_tag_b64u')
    }
  }" | jq .
```

Challenge devolve `challenge_id`, `required_tier`, `nonce_b64u`, `hmac_tag_b64u`, `accessible_instructions`, `expires_at`. Verify devolve `attestation_token`, `verified_tier`, `single_use`, `expires_at`. TTL do ticket: até 120 s.

Use o slug criado no bootstrap. Envie o ticket em `X-Bot-Attestation` na rota protegida. O ticket é de uso único.

```bash
curl -fsS -c /tmp/salus-cookie.jar -X POST \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/authn/login" \
  -H "Content-Type: application/json" \
  -H "X-Bot-Attestation: ${ATTEST}" \
  -d "{\"email\":\"admin@example.internal\",\"password\":\"${ADMIN_PASS}\"}" | jq .
```

## Replay

Repetir o mesmo `attestation_token` ou o mesmo nonce devolve `409 NONCE_REPLAY_DETECTED`. O teste e2e da story 1 cobre health, CBOM e replay de nonce.

```sql
SELECT nonce_jti_sha256, nonce_kind, protected_action, consumed_at, expires_at
FROM defense.consumed_nonces
WHERE tenant_id = '<tenant-uuid>'
ORDER BY consumed_at DESC
LIMIT 10;
```

## Tier 1

`crates/bc-bot-defense/tests/bot_defense_tiers_tests.rs` cobre Tier 0, replay, atestação PQC de dispositivo e Privacy Pass RFC 9578 offline.

Prova de dispositivo (campos do DTO): `kind=pqc_device_attest_v1`, nonce, HMAC, `timestamp_unix`, chaves públicas Ed25519 e ML-DSA-65, assinaturas. A chave precisa estar em `defense.client_device_keys`. Chave não registrada: `401`.

Privacy Pass: `kind=privacy_pass_v1` com `issuer_key_id` e assinaturas do token.

Passkey de login é cerimônia separada em `/authn/passkeys/*`. Não substitui o ticket BotDefense nas rotas que o gate exige.

## Quando a rota protegida recusa

Sem ticket válido, `enforce_bot_defense_gate` devolve `403` com código `BOT_ATTESTATION_REQUIRED` e a mensagem inclui o tier pedido e o `risk_score`.

| HTTP | Código | Ação |
| :--- | :--- | :--- |
| `400` | `VALIDATION_ERROR` | `action` ou `kind` desconhecido |
| `401` | `UNAUTHORIZED` | prova Tier 1 inválida ou device não registrado |
| `403` | `BOT_ATTESTATION_REQUIRED` | Novo challenge e novo ticket |
| `404` | `NOT_FOUND` | `tenant_slug` inexistente |
| `409` | `NONCE_REPLAY_DETECTED` | Não reutilizar ticket |
| `429` | `RATE_LIMITED` | Respeitar `Retry-After` |

Métrica: `iam_bot_defense_decisions_total{verdict="allow|elevate|block"}` em `:8462/metrics`.

`IAM_BOT_TIER0_RPS_LIMIT` e `IAM_BOT_TIER2_TIMEOUT_MS` são lidos por `bins/iam-server/src/config.rs` e aplicados sobre a política de risco do tenant (`ConfiguredRiskPolicyAdapter`).

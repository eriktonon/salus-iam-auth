---
title: "BotDefense: tiers and attestation"
slug: "botdefense-tiers-e-attestacao"
sidebar_position: 2
category: "referencia-api-e-seguranca"
order: 2
version: "1.1.0"
---

# BotDefense: tiers and attestation

Login, registration, federated exchange, and recovery go through `BotDefensePort` before PostgreSQL and Argon2id. Recipe 4 of the [SDK guide](../sdk-integration-guide.md) has the proof JSON. Login Passkeys: [WebAuthn FIDO2 Passkeys](../03-autenticacao-oauth-e-diretorio/passkeys-webauthn-fido2.md). SCIM: [SCIM 2.0: provisioning and offboarding](../03-autenticacao-oauth-e-diretorio/scim-provisioning-e-offboarding.md).

In `v1.1.0`, `hmac_tag_b64u` cryptographically binds the issued `required_tier`: submitting a Tier-0 `hmac_nonce_v1` proof against a challenge that demanded `tier1_offline_attest` fails closed. Browser users authenticating through the Hosted Login UI (`/t/{slug}/login`) have CSRF and BotDefense handled transparently server-side.

## Tiers

| Tier | `required_tier` | Proof | Where the code lives |
| :--- | :--- | :--- | :--- |
| 0 | `tier0_nonce` | `hmac_nonce_v1` | challenge/verify + single-use nonce |
| 1 | `tier1_offline_attest` | `pqc_device_attest_v1`, Passkey, `privacy_pass_v1` | `bc-bot-defense` tier tests |
| 2 | `tier2_external_opt` | `external_tier2_v1` | circuit breaker; optional external verifier |

The composition root starts BotDefense with `SlidingWindowRateLimiter`, nonce store, device registry and `Tier2CircuitBreaker` (3 failures / 30). The external Tier 2 verifier is `None` in default `BotDefenseService::new`. Without a verifier, high risk falls back to Tier 1 (`tier2_circuit_breaker_tests`).

Challenge capabilities: `hmac_nonce_v1`, `pqc_device_attest_v1`, `webauthn_passkey_v1`, `privacy_pass_v1`, `external_tier2_v1`.

Parser actions: `authn_login`, `authn_register`, `federation_exchange`, `password_recovery`. The current `:8460` router has no password recovery route. The action exists in BotDefense and in the database CHECK.

Root bootstrap tenant mode: `sovereign_lan_offline`. Other tenant enum values exist in OpenAPI; root bootstrap uses LAN offline.

## Challenge and verify (Tier 0)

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

Challenge returns `challenge_id`, `required_tier`, `nonce_b64u`, `hmac_tag_b64u`, `accessible_instructions`, `expires_at`. Verify returns `attestation_token`, `verified_tier`, `single_use`, `expires_at`. Ticket TTL: up to 120 s.

Use the slug created at bootstrap. Send the ticket in `X-Bot-Attestation` on the protected route. The ticket is single-use.

```bash
curl -fsS -c /tmp/salus-cookie.jar -X POST \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/authn/login" \
  -H "Content-Type: application/json" \
  -H "X-Bot-Attestation: ${ATTEST}" \
  -d "{\"email\":\"admin@example.internal\",\"password\":\"${ADMIN_PASS}\"}" | jq .
```

## Replay

Repeating the same `attestation_token` or nonce returns `409 NONCE_REPLAY_DETECTED`. The story 1 e2e test covers health, CBOM and nonce replay.

```sql
SELECT nonce_jti_sha256, nonce_kind, protected_action, consumed_at, expires_at
FROM defense.consumed_nonces
WHERE tenant_id = '<tenant-uuid>'
ORDER BY consumed_at DESC
LIMIT 10;
```

## Tier 1

`crates/bc-bot-defense/tests/bot_defense_tiers_tests.rs` covers Tier 0, replay, device PQC attestation and offline RFC 9578 Privacy Pass.

Device proof (DTO fields): `kind=pqc_device_attest_v1`, nonce, HMAC, `timestamp_unix`, Ed25519 and ML-DSA-65 public keys, signatures. The key must be in `defense.client_device_keys`. Unregistered key: `401`.

Privacy Pass: `kind=privacy_pass_v1` with `issuer_key_id` and token signatures.

Login Passkey is a separate ceremony at `/authn/passkeys/*`. It does not replace the BotDefense ticket on routes the gate protects.

## When the protected route refuses

Without a valid ticket, `enforce_bot_defense_gate` returns `403` with code `BOT_ATTESTATION_REQUIRED` and a message that includes the requested tier and `risk_score`.

| HTTP | Code | Action |
| :--- | :--- | :--- |
| `400` | `VALIDATION_ERROR` | unknown `action` or `kind` |
| `401` | `UNAUTHORIZED` | invalid Tier 1 proof or unregistered device |
| `403` | `BOT_ATTESTATION_REQUIRED` | New challenge and new ticket |
| `404` | `NOT_FOUND` | unknown `tenant_slug` |
| `409` | `NONCE_REPLAY_DETECTED` | Do not reuse the ticket |
| `429` | `RATE_LIMITED` | Honor `Retry-After` |

Metric: `iam_bot_defense_decisions_total{verdict="allow|elevate|block"}` on `:8462/metrics`.

`IAM_BOT_TIER0_RPS_LIMIT` and `IAM_BOT_TIER2_TIMEOUT_MS` are read by `bins/iam-server/src/config.rs` and applied via `ConfiguredRiskPolicyAdapter`.

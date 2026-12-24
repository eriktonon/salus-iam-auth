# Contrato de Consumidor Salus IAM Auth v1

> Facade de produto da API `sovereign-iam` ([Apache-2.0](../../LICENSE)). Identificadores de runtime inalterados.

## Descoberta

- `GET {SALUS}/t/{tenant}/.well-known/openid-configuration`
- `GET {SALUS}/t/{tenant}/.well-known/jwks.json`
- `GET {SALUS}/t/{tenant}/.well-known/pqc-jwks.json`

Issuer padrão por tenant: `https://iam.example.internal:8460/t/{tenant}` (ou `https://localhost:8460/t/{tenant}` em ambiente local).

## Exemplo de Aplicações Consumidoras (tenant `acme-prod`)

| App | `app_kind` | Uso |
|---|---|---|
| `aegis-adp-bff` | `confidential_web` | Portal web via BFF same-origin |
| `aegis-execution-runner` | `s2s_pqc_service` | Pull API S2S `runner:execute` |
| `wally-west-ci` | `confidential_web` | Plano de controle CI/CD (`WALLY_SALUS_ISSUER_URL`) |

## Credenciais

1. Browser/BFF: cookie Phantom `sovereign_iam_sid` (`~135 B`) no **host Salus**; o BFF consumidor mantém sua própria sessão opaca same-origin.
2. API humana / OIDC padrão: JWT RFC 7519 `EdDSA` de 3 partes (`~620 B`).
3. S2S: RFC 8693 Token Exchange, token composto de 4 partes `typ=SovereignHybridPQC`, contexto `sovereign-iam-hybrid-jwt-v1`, TTL `60..900 s`. Falha fechado se **qualquer uma** das duas assinaturas (`Ed25519` ou `ML-DSA-65`) falhar.

## Verificação Offline (contrato [iam-pqc-sdk](../../crates/iam-pqc-sdk/src/lib.rs))

- `verify_eddsa_oidc_jwt`
- `verify_hybrid_pqc_token`
- `TokenVerificationOptions { expected_issuer, expected_audience, clock_skew }`

## AuthZ

- REST `POST /api/v1/tenants/{tenant_id}/authz/check` ou gRPC `:8461` `sovereign.iam.authz.v1.AuthzService/Check`
- Header `X-Authz-Zookie` (string decimal representando `u64` monotônico)

## BotDefense

Rotas públicas de login e registro exigem `X-Bot-Attestation` emitido após `/api/v1/defense/{challenge,verify}` (`hmac_nonce_v1` no Tier 0 ou atestação offline `Ed25519 + ML-DSA-65` / Passkey / Privacy Pass no Tier 1).

## Proibido no Consumidor

Armazenar senha local atuando como IdP paralelo da aplicação, persistir JWT em `localStorage`, habilitar auto-merge por e-mail mutável ou serializar assinatura `ML-DSA-65` dentro de cookie HTTP.

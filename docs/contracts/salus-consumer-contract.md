# Contrato de Consumidor Salus IAM Auth v1.1 (Auth 2027)

> Facade de produto da API `sovereign-iam` ([Apache-2.0](../../LICENSE)). Identificadores de runtime (`sovereign_iam_sid`, `:8460..8469`, `iam-pqc-sdk`) inalterados.

## Descoberta e Endpoints OIDC

- `GET {SALUS}/t/{tenant}/.well-known/openid-configuration`
- `GET {SALUS}/t/{tenant}/.well-known/jwks.json` (`OKP` `Ed25519` — RFC 9864 `"Ed25519"` / RFC 8037 `"EdDSA"`)
- `GET {SALUS}/t/{tenant}/.well-known/pqc-jwks.json` (`PQC-COMPOSITE` + `akp_keys` RFC 9964 `kty: "AKP"` para `ML-DSA-65` e RFC 10073 `MLDSA65-Ed25519-SHA512`)
- `GET|POST {SALUS}/t/{tenant}/login` e `GET {SALUS}/t/{tenant}/oauth2/authorize` (Hosted Login & Consent UI Zero-CDN WCAG 2.1 AA, PKCE `S256` + `nonce`)
- `GET|POST {SALUS}/t/{tenant}/oauth2/userinfo` (OIDC Core §5.3 UserInfo compatível com `Bearer` e `DPoP`)

Issuer padrão por tenant: `https://iam.example.internal:8460/t/{tenant}` (ou `http://127.0.0.1:8460/t/{tenant}` no quickstart local).

## Exemplo de Aplicações Consumidoras

| App | `app_kind` | `require_dpop` | Uso |
|---|---|:-:|---|
| `Lastro Web Console & BFF` | `confidential_web` | `false` | Governança Four-Eyes OIDC PKCE `S256` + `nonce` (`lastro:admin`, `lastro:approver`) |
| `Lastro Autonomous PQC Settlement Agent` | `s2s_pqc_service` | `true` | Telemetria S2S `backup-agent --salus-creds` com provas DPoP `ML-DSA-65` (`AKP`) |
| `wally-west-ci` | `confidential_web` | `false` | Plano de controle CI/CD (`WALLY_SALUS_ISSUER_URL`) |
| `aegis-adp-bff` | `confidential_web` | `false` | Portal web via Hosted Login ou BFF same-origin |
| `aegis-execution-runner` | `s2s_pqc_service` | `true` | Pull API S2S `runner:execute` |

## Modalidades de Credenciais e Orçamento DPoP (`< 8.192 B`)

1. **Browser / Hosted Login / BFF:** cookie opaco Phantom `sovereign_iam_sid` (`256` bits, `~135 B`) no **host Salus**; o BFF consumidor mantém sessão opaca same-origin própria.
2. **OIDC Padrão / Compact `at+jwt`:** JWS RFC 7519 / RFC 9068 de 3 partes assinado em `Ed25519` / `EdDSA` (`~620..680 B`, opcionalmente carregando `cnf.jkt` pós-quântico).
3. **S2S & Agentes PQC (3 partes Auth 2027 ou 4 partes legado, TTL `60..900 s`):**
   - **RFC 10073 Composto Não-Separável (3 partes):** `alg: "MLDSA65-Ed25519-SHA512"`, `typ: "at+jwt"`, assinatura `3.373 B` sobre representante `SHA-512` com subchave `Ed25519` isolada (`requested_token_type = "urn:ietf:params:oauth:token-type:pqc-composite-jws"`).
   - **RFC 9964 Puro PQC `AKP` (3 partes):** `alg: "ML-DSA-65"`, `typ: "at+jwt"`, assinatura `3.309 B` (`requested_token_type = "urn:ietf:params:oauth:token-type:mldsa65-jws"`).
   - **Composto Híbrido v1.0 (4 partes):** `typ: "SovereignHybridPQC"`, contexto `sovereign-iam-hybrid-jwt-v1` (`requested_token_type = "urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt"`).
4. **Sender-Constrained RFC 9449 DPoP (`AD-11`):** vínculo `dpop_jkt` de `PAR -> Code -> Refresh -> cnf.jkt`, mantendo `len(Authorization) + len(DPoP) < 8.192 B` (pareando `at+jwt` composto PQC com `DPoP` `Ed25519` em `~5,6 KB`, ou `at+jwt` compacto `~680 B` com `DPoP` `ML-DSA-65` `AKP`).

## Verificação Offline Zero-DB

- **Rust ([iam-pqc-sdk](../../crates/iam-pqc-sdk/src/lib.rs)):** `verify_pqc_access_token`, `verify_eddsa_oidc_jwt`, `verify_hybrid_pqc_token`, `verify_dpop_proof` (`< 0,25 ms`, zero `sqlx`).
- **Go Puro (referência Lastro `internal/salus` com `cloudflare/circl`):** verificação multi-modal (`Ed25519`, `ML-DSA-65`, `MLDSA65-Ed25519-SHA512`, `Ed25519+ML-DSA-65`) + `DPoPVerifier` com cache bounded de `8.192` slots `jti` em **`28,4 µs`** (zero CGO).

## AuthZ e BotDefense

- **AuthZ Zanzibar:** REST `POST /api/v1/tenants/{tenant_id}/authz/check` ou gRPC `:8461` `sovereign.iam.authz.v1.AuthzService/Check` propagando `X-Authz-Zookie` (string decimal `u64`).
- **BotDefense:** rotas headless públicas exigem `X-Bot-Attestation` single-use emitido após `/api/v1/defense/{challenge,verify}` com binding criptográfico do `required_tier` (`hmac_nonce_v1` Tier 0 ou atestação offline `pqc_device_attest_v1` / Passkey / `privacy_pass_v1` Tier 1).

## Proibido no Consumidor

Armazenar senha local atuando como IdP paralelo, persistir JWT em `localStorage`, habilitar auto-merge por e-mail mutável, aceitar `id_token` como token de acesso de API, serializar assinatura `ML-DSA-65` em cookie HTTP ou empilhar simultaneamente `at+jwt` `ML-DSA-65` e `DPoP` `ML-DSA-65` estourando `8.192 B` em proxies L7.

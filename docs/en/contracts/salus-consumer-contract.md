# Salus IAM Auth v1.1 Consumer Contract (Auth 2027)

> Product facade of the `sovereign-iam` API ([Apache-2.0](../../../LICENSE)). Runtime identifiers (`sovereign_iam_sid`, `:8460..8469`, `iam-pqc-sdk`) remain stable.

## Discovery and OIDC Endpoints

- `GET {SALUS}/t/{tenant}/.well-known/openid-configuration`
- `GET {SALUS}/t/{tenant}/.well-known/jwks.json` (`OKP` `Ed25519` — RFC 9864 `"Ed25519"` / RFC 8037 `"EdDSA"`)
- `GET {SALUS}/t/{tenant}/.well-known/pqc-jwks.json` (`PQC-COMPOSITE` + RFC 9964 `akp_keys` `kty: "AKP"` for `ML-DSA-65` and RFC 10073 `MLDSA65-Ed25519-SHA512`)
- `GET|POST {SALUS}/t/{tenant}/login` and `GET {SALUS}/t/{tenant}/oauth2/authorize` (Zero-CDN WCAG 2.1 AA Hosted Login & Consent UI, PKCE `S256` + `nonce`)
- `GET|POST {SALUS}/t/{tenant}/oauth2/userinfo` (OIDC Core §5.3 UserInfo supporting `Bearer` and `DPoP` tokens)

Default issuer per tenant: `https://iam.example.internal:8460/t/{tenant}` (or `http://127.0.0.1:8460/t/{tenant}` in local quickstart).

## Example Consumer Applications

| App | `app_kind` | `require_dpop` | Use |
|---|---|:-:|---|
| `Lastro Web Console & BFF` | `confidential_web` | `false` | Four-Eyes governance via OIDC PKCE `S256` + `nonce` (`lastro:admin`, `lastro:approver`) |
| `Lastro Autonomous PQC Settlement Agent` | `s2s_pqc_service` | `true` | `backup-agent --salus-creds` S2S telemetry with `ML-DSA-65` (`AKP`) DPoP proofs |
| `wally-west-ci` | `confidential_web` | `false` | CI/CD control plane (`WALLY_SALUS_ISSUER_URL`) |
| `aegis-adp-bff` | `confidential_web` | `false` | Web portal via Hosted Login or same-origin BFF |
| `aegis-execution-runner` | `s2s_pqc_service` | `true` | S2S Pull API `runner:execute` |

## Credential Modalities and `< 8,192 B` DPoP Budget

1. **Browser / Hosted Login / BFF:** opaque 256-bit Phantom cookie `sovereign_iam_sid` (`~135 B`) on the **Salus host**; the consumer BFF maintains its own opaque same-origin session.
2. **Standard OIDC / Compact `at+jwt`:** 3-part RFC 7519 / RFC 9068 `Ed25519` / `EdDSA` JWS (`~620..680 B`, optionally carrying a post-quantum `cnf.jkt` binding).
3. **S2S & PQC Agents (3-part Auth 2027 or 4-part legacy, TTL `60..900 s`):**
   - **RFC 10073 Non-Separable Composite (3-part JWS):** `alg: "MLDSA65-Ed25519-SHA512"`, `typ: "at+jwt"`, `3,373 B` signature over `SHA-512` message representative with an isolated `Ed25519` subkey (`requested_token_type = "urn:ietf:params:oauth:token-type:pqc-composite-jws"`).
   - **RFC 9964 Pure PQC `AKP` (3-part JWS):** `alg: "ML-DSA-65"`, `typ: "at+jwt"`, `3,309 B` signature (`requested_token_type = "urn:ietf:params:oauth:token-type:mldsa65-jws"`).
   - **Legacy v1.0 Hybrid Composite (4-part):** `typ: "SovereignHybridPQC"`, context `sovereign-iam-hybrid-jwt-v1` (`requested_token_type = "urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt"`).
4. **Sender-Constrained RFC 9449 DPoP (`AD-11`):** binds `dpop_jkt` across `PAR -> Code -> Refresh -> cnf.jkt` while keeping `len(Authorization) + len(DPoP) < 8,192 B` (pairing a PQC composite `at+jwt` with an `Ed25519` `DPoP` proof at `~5.6 KB`, or a compact `~680 B` `at+jwt` with an `ML-DSA-65` `AKP` `DPoP` proof).

## Zero-DB Offline Verification

- **Rust ([iam-pqc-sdk](../../../crates/iam-pqc-sdk/src/lib.rs)):** `verify_pqc_access_token`, `verify_eddsa_oidc_jwt`, `verify_hybrid_pqc_token`, `verify_dpop_proof` (`< 0.25 ms`, zero `sqlx`).
- **Pure Go (Lastro `internal/salus` reference using `cloudflare/circl`):** multi-modal verifier (`Ed25519`, `ML-DSA-65`, `MLDSA65-Ed25519-SHA512`, `Ed25519+ML-DSA-65`) + `DPoPVerifier` with an `8,192`-slot bounded JTI replay cache in **`28.4 µs`** (zero CGO).

## AuthZ and BotDefense

- **Zanzibar AuthZ:** REST `POST /api/v1/tenants/{tenant_id}/authz/check` or gRPC `:8461` `sovereign.iam.authz.v1.AuthzService/Check` propagating `X-Authz-Zookie` (`u64` decimal string).
- **BotDefense:** public headless routes require single-use `X-Bot-Attestation` issued after `/api/v1/defense/{challenge,verify}` with cryptographic `required_tier` binding (`hmac_nonce_v1` at Tier 0 or offline `pqc_device_attest_v1` / Passkey / `privacy_pass_v1` at Tier 1).

## Forbidden on the Consumer

Storing parallel local passwords, persisting JWTs in `localStorage`, enabling mutable-email auto-merge, accepting an `id_token` as an API access token, serializing `ML-DSA-65` signatures inside HTTP cookies, or naively stacking an `ML-DSA-65` `at+jwt` with an `ML-DSA-65` `DPoP` proof above the `8,192 B` L7 proxy header budget.

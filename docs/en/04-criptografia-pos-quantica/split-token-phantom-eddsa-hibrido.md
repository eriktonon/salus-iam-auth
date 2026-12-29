---
title: "Split-Token: Phantom, EdDSA and hybrid PQC"
slug: "split-token-phantom-eddsa-hibrido"
sidebar_position: 2
category: "criptografia-pos-quantica"
order: 2
version: "1.1.0"
---

# Split-Token: Phantom, EdDSA, RFC 10073 / AKP, and PQC DPoP

An `ML-DSA-65` signature measures `3,309` bytes (`4,412` Base64URL chars) and an **RFC 10073** composite signature measures `3,373` bytes (`4,498` Base64URL chars). HTTP cookies have a `4,096`-byte ceiling (`rfc6265bis-22`), while L7 reverse proxies (NGINX, Envoy, ALB) enforce an `8,192`-byte HTTP header ceiling. To match the physical limits of every transport channel, Salus coordinates four modalities in `v1.1.0` (`AD-04`, `AD-11`, `AD-12`).

Normative detail: [Auth 2027 Standard: X-Wing, RFC 10073, RFC 9964 and Post-Quantum DPoP](padrao-auth-2027-xwing-rfc10073-e-dpop.md). Runnable code recipes: [Plug Salus in 5 Minutes: Node.js, Python, Go, and Rust](../05-integracao-de-produtos/plugar-salus-em-5-minutos-nodejs-python-go-rust.md).

## 1. Phantom Session Cookie

Opaque 256-bit CSPRNG token, roughly `135` bytes in `Set-Cookie: sovereign_iam_sid` (`HttpOnly; [Secure;] SameSite=Lax`, enabling `Secure` automatically when `IAM_TLS_ENABLED=true` or `IAM_ISSUER_BASE_URL` uses `https://`). Only the `SHA-256` hash is stored in `authn.sessions`.

Use: Hosted Login UI (`/t/{slug}/login`), Consent UI (`/t/{slug}/consent`), and same-origin BFFs.

```bash
curl -fsS -b /tmp/salus-cookie.jar \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/authn/me" | jq .
```

## 2. Classic OIDC JWT / Compact `at+jwt` (`Ed25519` / `EdDSA`)

3-part JWS (`alg: "Ed25519"` RFC 9864 or `"EdDSA"`, `typ: "at+jwt"` for access tokens and `token_use: "id"` for ID tokens), roughly `620..680` bytes (optionally carrying post-quantum `cnf.jkt`). RFC 7519 Relying Parties (GitLab, Grafana, Kubernetes, Node.js, Python, Go) verify against:

```bash
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/jwks.json" | jq .
```

Never send an `id_token` (`token_use: "id"`) as an API `Bearer` token; always send the `access_token` (`typ: "at+jwt"`). Offline verification in Rust: `iam_pqc_sdk::verify_eddsa_oidc_jwt` or `verify_pqc_access_token`.

## 3. Auth 2027 Post-Quantum JWS (3-part) and Legacy Hybrid (4-part)

Issued at `POST /t/{slug}/oauth2/token` (`client_credentials` or RFC 8693 `token-exchange`, TTL `60..900` s) and verified offline against `/.well-known/pqc-jwks.json` (RFC 9964 `akp_keys` + composite `keys`):

- **RFC 10073 Non-Separable Composite (3-part JWS):** `alg: "MLDSA65-Ed25519-SHA512"`, `typ: "at+jwt"`, `requested_token_type = "urn:ietf:params:oauth:token-type:pqc-composite-jws"` (`~5.0 KB`).
- **RFC 9964 Pure `AKP` (3-part JWS):** `alg: "ML-DSA-65"`, `typ: "at+jwt"`, `requested_token_type = "urn:ietf:params:oauth:token-type:mldsa65-jws"` (`~4.9 KB`).
- **Legacy v1.0 Hybrid (4-part):** `alg: "Ed25519+ML-DSA-65"`, `typ: "SovereignHybridPQC"`, `requested_token_type = "urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt"` (`~5.2 KB`).

```bash
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/pqc-jwks.json" | jq .
```

Offline verification: `iam_pqc_sdk::verify_pqc_access_token` (`< 0.25 ms` in Rust) or `cloudflare/circl` `mldsa65` (`28.4 µs` in Go).

## 4. Sender-Constrained RFC 9449 `DPoP` (`< 8,192 B`)

For `require_dpop = true` clients, keep `Authorization: DPoP <at+jwt>` + `DPoP: <dpop+jwt>` strictly below `8,192 B`:
- **Profile 1 (`~5.7 KB`):** 3-part **RFC 10073** `at+jwt` + `Ed25519` `DPoP` proof.
- **Profile 2 (`~7.9 KB`):** compact `EdDSA` `at+jwt` (`~680 B` with `cnf.jkt`) + **`ML-DSA-65` `AKP`** `DPoP` proof.

## Which modality to choose

| Channel | Modality |
| :--- | :--- |
| Browser Hosted Login / BFF | Phantom (`SameSite=Lax`) |
| GitLab, Grafana, kube-apiserver, classic APIs | 3-part `Ed25519` / `EdDSA` JWS (`at+jwt`) |
| S2S microservice / runner without DPoP | 3-part **RFC 10073** (`MLDSA65-Ed25519-SHA512`) |
| Autonomous agent / Zero-Trust S2S (`require_dpop`) | **Profile 1** or **Profile 2** `DPoP` (`< 8,192 B`) |

Tenant key rotation keeps `active` and `retiring` on both JWKS documents. See [Vault envelope, master seed and key rotation](envelope-vault-master-seed-e-rotacao-de-chaves.md).

## Check cookie size

After login, `Set-Cookie` must fit well under the 4096-byte ceiling. The Passkey/cookie test in `bc-authn-oidc` asserts Phantom size.

Capture `Set-Cookie` on `POST /authn/login`. Authenticated `/me` does not reissue the cookie.

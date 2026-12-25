---
title: "Split-Token: Phantom, EdDSA and hybrid PQC"
slug: "split-token-phantom-eddsa-hibrido"
sidebar_position: 2
category: "criptografia-pos-quantica"
order: 2
version: "1.0.0"
---

# Split-Token: Phantom, EdDSA and hybrid PQC

An `ML-DSA-65` signature is `3309` bytes. An HTTP cookie ceiling is `4096` bytes (RFC 6265). RFC 7519 JWT has 3 parts. Salus issues three formats, one per channel.

Issuance and PAR/PKCE detail: [docs/sdk-integration-guide.md](../sdk-integration-guide.md). Invariant `AD-04`: [ARCHITECTURE-SPINE.md](../../../ARCHITECTURE-SPINE.md). Login: [login-phantom-argon2-e-sessoes](../03-autenticacao-oauth-e-diretorio/login-phantom-argon2-e-sessoes.md).

## 1. Phantom Session Cookie

Opaque 256-bit CSPRNG token, about `135` bytes in `Set-Cookie: sovereign_iam_sid` (`HttpOnly; Secure; SameSite=Strict`). The database stores the `SHA-256` hash in `authn.sessions`.

Use: browser and same-origin BFF. The product BFF keeps its own session. The Phantom cookie lives on the Salus host.

```bash
curl -fsS -b /tmp/salus-cookie.jar \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/authn/me" | jq .
```

`Secure` requires HTTPS in the browser. The local HTTP template is for `curl` and healthcheck, not for a browser cookie.

## 2. Classic OIDC JWT (`EdDSA`)

3-part JWS, `alg: EdDSA`, about `620` bytes. RFC 7519 Relying Parties (GitLab, Grafana, Kubernetes) validate with:

```bash
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/jwks.json" | jq .
```

JWK: `kty=OKP`, `crv=Ed25519`, `alg=EdDSA`. Discovery announces `id_token_signing_alg_values_supported: ["EdDSA"]`.

Typical issuance: authorization_code at `/oauth2/token`. See [oauth21-par-pkce-refresh-e-introspect](../03-autenticacao-oauth-e-diretorio/oauth21-par-pkce-refresh-e-introspect.md).

Offline verification: `iam_pqc_sdk::verify_eddsa_oidc_jwt`. Without the SDK: introspect.

## 3. Hybrid PQC token (4 parts)

Format: `b64u(hdr).b64u(claims).b64u(ed25519).b64u(mldsa65)`. `alg: Ed25519+ML-DSA-65`, `typ: SovereignHybridPQC`, about `5.2` KB, TTL `60..900` s.

Issuance: RFC 8693 at `POST /t/{slug}/oauth2/token` with `grant_type=urn:ietf:params:oauth:grant-type:token-exchange` and `requested_token_type=urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt`.

```bash
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/pqc-jwks.json" | jq .
```

JWK: `kty=PQC-COMPOSITE`, `alg=Ed25519+ML-DSA-65`. Offline verification: `iam_pqc_sdk::verify_hybrid_pqc_token`. Fails closed if `Ed25519` or `ML-DSA-65` fails.

Do not send the 4-part token to a classic OIDC RP. Do not store the hybrid token in a cookie.

## Which modality to choose

| Channel | Modality |
| :--- | :--- |
| Browser login via BFF | Phantom |
| GitLab, Grafana, kube-apiserver | `EdDSA` JWT |
| Microservice, runner, agent | 4-part hybrid |

Tenant key rotation keeps `active` and `retiring` on both JWKS documents. See [envelope-vault-master-seed-e-rotacao-de-chaves](envelope-vault-master-seed-e-rotacao-de-chaves.md).

## Check cookie size

After login, `Set-Cookie` must fit well under the 4096-byte ceiling. The Passkey/cookie test in `bc-authn-oidc` asserts Phantom size.

Capture `Set-Cookie` on `POST /authn/login`. Authenticated `/me` does not reissue the cookie.

---
title: "Split-Token: Phantom, EdDSA e híbrido PQC"
slug: "split-token-phantom-eddsa-hibrido"
sidebar_position: 2
category: "criptografia-pos-quantica"
order: 2
version: "1.1.0"
---

# Split-Token: Phantom, EdDSA, RFC 10073 / AKP e DPoP PQC

Uma assinatura `ML-DSA-65` ocupa `3.309` bytes (`4.412` chars Base64URL) e uma assinatura composta **RFC 10073** ocupa `3.373` bytes (`4.498` chars Base64URL). Cookies HTTP têm teto de `4.096` bytes (`rfc6265bis-22`) e proxies reversos (NGINX, Envoy, ALB) aplicam orçamento de `8.192` bytes nos headers HTTP. Para respeitar os limites físicos de cada canal, o Salus coordena quatro modalidades na `v1.1.0` (`AD-04`, `AD-11`, `AD-12`).

Detalhe normativo: [padrao-auth-2027-xwing-rfc10073-e-dpop](padrao-auth-2027-xwing-rfc10073-e-dpop.md). Receitas de código: [plugar-salus-em-5-minutos-nodejs-python-go-rust](../05-integracao-de-produtos/plugar-salus-em-5-minutos-nodejs-python-go-rust.md).

## 1. Phantom Session Cookie

Token opaco CSPRNG de 256 bits, cerca de `135` bytes em `Set-Cookie: sovereign_iam_sid` (`HttpOnly; [Secure;] SameSite=Lax`, ativando `Secure` automaticamente quando `IAM_TLS_ENABLED=true` ou `IAM_ISSUER_BASE_URL` usa `https://`). O banco guarda apenas o hash `SHA-256` em `authn.sessions`.

Uso: Hosted Login UI (`/t/{slug}/login`), Consent UI (`/t/{slug}/consent`) e BFF same-origin.

```bash
curl -fsS -b /tmp/salus-cookie.jar \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/authn/me" | jq .
```

## 2. JWT OIDC Clássico / Compact `at+jwt` (`Ed25519` / `EdDSA`)

JWS de 3 partes (`alg: "Ed25519"` RFC 9864 ou `"EdDSA"`, `typ: "at+jwt"` para access tokens e `token_use: "id"` para ID tokens), cerca de `620..680` bytes (podendo incluir `cnf.jkt` pós-quântico). Relying Parties RFC 7519 (GitLab, Grafana, Kubernetes, Node.js, Python, Go) validam via:

```bash
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/jwks.json" | jq .
```

Nunca envie o `id_token` (`token_use: "id"`) como `Bearer` de API; utilize sempre o `access_token` (`typ: "at+jwt"`). Verificação offline em Rust: `iam_pqc_sdk::verify_eddsa_oidc_jwt` ou `verify_pqc_access_token`.

## 3. JWS Pós-Quântico Auth 2027 (3 partes) e Híbrido Legado (4 partes)

Emitidos em `POST /t/{slug}/oauth2/token` (`client_credentials` ou RFC 8693 `token-exchange`, TTL `60..900` s) e verificados contra `/.well-known/pqc-jwks.json` (`akp_keys` RFC 9964 + `keys` compostas):

- **RFC 10073 Composto Não-Separável (3 partes):** `alg: "MLDSA65-Ed25519-SHA512"`, `typ: "at+jwt"`, `requested_token_type = "urn:ietf:params:oauth:token-type:pqc-composite-jws"` (`~5,0 KB`).
- **RFC 9964 Puro `AKP` (3 partes):** `alg: "ML-DSA-65"`, `typ: "at+jwt"`, `requested_token_type = "urn:ietf:params:oauth:token-type:mldsa65-jws"` (`~4,9 KB`).
- **Híbrido Legado v1.0 (4 partes):** `alg: "Ed25519+ML-DSA-65"`, `typ: "SovereignHybridPQC"`, `requested_token_type = "urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt"` (`~5,2 KB`).

```bash
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/pqc-jwks.json" | jq .
```

Verificação offline: `iam_pqc_sdk::verify_pqc_access_token` (`< 0,25 ms` em Rust) ou `cloudflare/circl` `mldsa65` (`28,4 µs` em Go).

## 4. Sender-Constrained RFC 9449 `DPoP` (`< 8.192 B`)

Para clientes `require_dpop = true`, mantenha a soma `Authorization: DPoP <at+jwt>` + `DPoP: <dpop+jwt>` abaixo de `8.192 B`:
- **Perfil 1 (`~5,7 KB`):** `at+jwt` 3 partes **RFC 10073** + prova `DPoP` `Ed25519`.
- **Perfil 2 (`~7,9 KB`):** `at+jwt` compacto `EdDSA` (`~680 B` com `cnf.jkt`) + prova `DPoP` **`ML-DSA-65` `AKP`**.

## Qual modalidade escolher

| Canal | Modalidade |
| :--- | :--- |
| Hosted Login no navegador / BFF | Phantom (`SameSite=Lax`) |
| GitLab, Grafana, kube-apiserver, APIs clássicas | JWS 3 partes `Ed25519` / `EdDSA` (`at+jwt`) |
| Microsserviço S2S / runner sem DPoP | JWS 3 partes **RFC 10073** (`MLDSA65-Ed25519-SHA512`) |
| Agente autônomo / Zero-Trust S2S (`require_dpop`) | **Perfil 1** ou **Perfil 2** `DPoP` (`< 8.192 B`) |

Rotação de chave de tenant mantém `active` e `retiring` nos dois JWKS. Ver [envelope-vault-master-seed-e-rotacao-de-chaves](envelope-vault-master-seed-e-rotacao-de-chaves.md).

## Conferir tamanho do cookie

Depois do login, o header `Set-Cookie` deve caber folgado no teto de 4096 bytes. O teste de Passkey/cookie em `bc-authn-oidc` afirma o tamanho do Phantom.

```bash
curl -fsS -D - -o /dev/null -b /tmp/salus-cookie.jar \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/authn/me" | grep -i set-cookie || true
```

`/me` autenticado por cookie não reemite o cookie. Capture `Set-Cookie` no `POST /authn/login`.

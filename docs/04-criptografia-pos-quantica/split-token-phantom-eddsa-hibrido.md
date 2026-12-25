---
title: "Split-Token: Phantom, EdDSA e híbrido PQC"
slug: "split-token-phantom-eddsa-hibrido"
sidebar_position: 2
category: "criptografia-pos-quantica"
order: 2
version: "1.0.0"
---

# Split-Token: Phantom, EdDSA e híbrido PQC

Uma assinatura `ML-DSA-65` ocupa `3309` bytes. Cookie HTTP tem teto de `4096` bytes (RFC 6265). JWT RFC 7519 tem 3 partes. O Salus emite três formatos, um por canal.

Detalhe de emissão e PAR/PKCE está em [docs/sdk-integration-guide.md](../sdk-integration-guide.md). Invariante `AD-04` está em [ARCHITECTURE-SPINE.md](../../ARCHITECTURE-SPINE.md). Login: [login-phantom-argon2-e-sessoes](../03-autenticacao-oauth-e-diretorio/login-phantom-argon2-e-sessoes.md).

## 1. Phantom Session Cookie

Token opaco CSPRNG de 256 bits, cerca de `135` bytes em `Set-Cookie: sovereign_iam_sid` (`HttpOnly; Secure; SameSite=Strict`). O banco guarda o hash `SHA-256` em `authn.sessions`.

Uso: browser e BFF same-origin. O BFF do produto mantém a própria sessão. O cookie Phantom vive no host do Salus.

```bash
curl -fsS -b /tmp/salus-cookie.jar \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/authn/me" | jq .
```

`Secure` exige HTTPS no browser. O template local em HTTP serve para `curl` e healthcheck, não para cookie de browser.

## 2. JWT OIDC clássico (`EdDSA`)

JWS de 3 partes, `alg: EdDSA`, cerca de `620` bytes. Relying Parties RFC 7519 (GitLab, Grafana, Kubernetes) validam com:

```bash
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/jwks.json" | jq .
```

JWK: `kty=OKP`, `crv=Ed25519`, `alg=EdDSA`. Discovery anuncia `id_token_signing_alg_values_supported: ["EdDSA"]`.

Emissão típica: authorization_code em `/oauth2/token`. Ver [oauth21-par-pkce-refresh-e-introspect](../03-autenticacao-oauth-e-diretorio/oauth21-par-pkce-refresh-e-introspect.md).

Verificação offline: `iam_pqc_sdk::verify_eddsa_oidc_jwt`. Sem SDK: introspect.

## 3. Token híbrido PQC (4 partes)

Formato: `b64u(hdr).b64u(claims).b64u(ed25519).b64u(mldsa65)`. `alg: Ed25519+ML-DSA-65`, `typ: SovereignHybridPQC`, cerca de `5.2` KB, TTL `60..900` s.

Emissão: RFC 8693 em `POST /t/{slug}/oauth2/token` com `grant_type=urn:ietf:params:oauth:grant-type:token-exchange` e `requested_token_type=urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt`.

```bash
curl -fsS "http://127.0.0.1:8460/t/${TENANT_SLUG}/.well-known/pqc-jwks.json" | jq .
```

JWK: `kty=PQC-COMPOSITE`, `alg=Ed25519+ML-DSA-65`. Verificação offline: `iam_pqc_sdk::verify_hybrid_pqc_token`. Falha fechado se `Ed25519` ou `ML-DSA-65` falhar.

Não envie o token de 4 partes para um RP OIDC clássico. Não grave o token híbrido em cookie.

## Qual modalidade escolher

| Canal | Modalidade |
| :--- | :--- |
| Login browser via BFF | Phantom |
| GitLab, Grafana, kube-apiserver | JWT `EdDSA` |
| Microsserviço, runner, agente | Híbrido 4 partes |

Rotação de chave de tenant mantém `active` e `retiring` nos dois JWKS. Ver [envelope-vault-master-seed-e-rotacao-de-chaves](envelope-vault-master-seed-e-rotacao-de-chaves.md).

## Conferir tamanho do cookie

Depois do login, o header `Set-Cookie` deve caber folgado no teto de 4096 bytes. O teste de Passkey/cookie em `bc-authn-oidc` afirma o tamanho do Phantom.

```bash
curl -fsS -D - -o /dev/null -b /tmp/salus-cookie.jar \
  "http://127.0.0.1:8460/t/${TENANT_SLUG}/authn/me" | grep -i set-cookie || true
```

`/me` autenticado por cookie não reemite o cookie. Capture `Set-Cookie` no `POST /authn/login`.

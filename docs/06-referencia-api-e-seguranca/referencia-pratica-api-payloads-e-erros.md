---
title: "Referência Prática da API: Payloads, Fluxos e Diagnóstico de Erros"
slug: "referencia-pratica-api-payloads-e-erros"
sidebar_position: 0
category: "referencia-api-e-seguranca"
order: 0
version: "1.1.0"
---

# Referência Prática da API: Payloads, Fluxos e Diagnóstico de Erros

Este guia reúne exemplos prontos de `curl`, payloads JSON de entrada e saída, regras de autenticação e uma tabela de resolução rápida para os erros mais comuns ao integrar um produto ao Salus IAM Auth (`v1.1.0`).

- **Portal Interativo Integrado (Zero-CDN HTML):** `http://127.0.0.1:8460/docs`
- **Contrato OpenAPI 3.1 ao vivo:** `http://127.0.0.1:8460/openapi.yaml` (alias `/api/v1/openapi.yaml`)
- **Receitas de código em Node.js, Python, Go e Rust:** [plugar-salus-em-5-minutos-nodejs-python-go-rust](../05-integracao-de-produtos/plugar-salus-em-5-minutos-nodejs-python-go-rust.md)
- **Mapa completo de portas, gRPC `:8461` e métricas `:8462`:** [contrato-http-grpc-probes-e-metricas](contrato-http-grpc-probes-e-metricas.md)

---

## 1. Cola Rápida de Autenticação (Cheat-Sheet)

Cada grupo de rotas aceita um mecanismo específico de credencial:

| Cabeçalho / Esquema | Quando Usar | Formato Exato e Observações |
| :--- | :--- | :--- |
| `Cookie: sovereign_iam_sid=<43-chars>` | Navegador (Hosted Login/Consent) e BFF same-origin | Token opaco Phantom CSPRNG de 256 bits (`~135 B` em `Set-Cookie`, `HttpOnly; [Secure;] SameSite=Lax`). `Secure` ativa automaticamente quando `IAM_TLS_ENABLED=true` ou `IAM_ISSUER_BASE_URL` usa `https://`. |
| `Authorization: Basic <base64>` | Clientes confidenciais em `/oauth2/par`, `/token`, `/introspect`, `/revoke` | `base64(urlencode(client_id) + ":" + urlencode(client_secret))` (`client_secret_basic` RFC 6749 §2.3.1). **Não** repita `client_secret` no body quando enviar `Basic`. |
| `Authorization: Bearer <at+jwt>` | Chamadas REST e gRPC `:8461` sem vínculo DPoP | JWS de 3 partes (`Ed25519`/`EdDSA`, `RFC 10073` `MLDSA65-Ed25519-SHA512` ou `RFC 9964` `ML-DSA-65` `AKP`) ou híbrido legado de 4 partes (`SovereignHybridPQC`). Nunca envie `id_token`. |
| `Authorization: DPoP <at+jwt>` + `DPoP: <dpop+jwt>` | Microsserviços S2S e agentes (`require_dpop = true` ou tokens com `cnf.jkt`) | Token vinculado ao thumbprint JWK (`cnf.jkt`) acompanhado de prova `dpop+jwt` single-use (`jti`, `htm`, `htu`, `iat`, `ath`). Orçamento somado de headers `< 8.192 B`. |
| `X-Bootstrap-Token: <token>` | Apenas no Day-0 em `POST /api/v1/bootstrap` | Comparado em tempo constante contra `IAM_BOOTSTRAP_SETUP_TOKEN`. |
| `X-Bot-Attestation: sat_v1...` | Rotas públicas headless (`/authn/login`, `/authn/register`, `/federation/{id}/exchange`) | Ticket single-use (`TTL <= 120 s`) emitido por `POST /api/v1/defense/verify`. Rotas SSR de browser (`/t/{slug}/login`) gerenciam CSRF + BotDefense internamente. |
| `Authorization: Bearer <scim_token>` | Provisionamento e offboarding SCIM 2.0 (`/t/{slug}/scim/v2/*`) | Token SCIM com escopos `scim:users:*` / `scim:groups:*` emitido em `POST /api/v1/tenants/{id}/scim/tokens`. |

---

## 2. Bootstrap e Registro de Aplicações Cliente

> **Atalho recomendado:** Em vez de encadear chamadas `curl` manuais, rode `salus bootstrap apply --file my-app-bootstrap.json --out-creds ./out-creds` ([Passo 0 do Cookbook](../05-integracao-de-produtos/plugar-salus-em-5-minutos-nodejs-python-go-rust.md)). Abaixo estão os contratos HTTP subjacentes.

### 2.1. Bootstrap do Tenant Raiz (`POST /api/v1/bootstrap`)

```bash
export SALUS_URL="http://127.0.0.1:8460"

curl -fsS -X POST "${SALUS_URL}/api/v1/bootstrap" \
  -H "Content-Type: application/json" \
  -H "X-Bootstrap-Token: ${IAM_BOOTSTRAP_SETUP_TOKEN}" \
  -d '{
    "org_name": "Acme Platform",
    "tenant_slug": "root",
    "admin_email": "root-admin@acme.example.internal",
    "admin_password": "Correct-Horse-Battery-99!",
    "admin_display_name": "Platform Root Admin"
  }' | jq .
```

### 2.2. Criar Tenant do Produto e Registrar Aplicação (`POST /api/v1/tenants` & `/apps`)

Após autenticar como administrador raiz (`Cookie` ou `Bearer` com `iam:admin`):

```bash
# 1. Provisionar tenant isolado (gera e sela chaves Ed25519 + ML-DSA-65 + X-Wing MAL-BIND v2)
TENANT_JSON="$(curl -fsS -b /tmp/root.jar -X POST "${SALUS_URL}/api/v1/tenants" \
  -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d '{
    "slug": "orders",
    "display_name": "Orders Product Realm",
    "allow_self_registration": false,
    "session_ttl_seconds": 28800,
    "bot_defense_mode": "sovereign_lan_offline"
  }')"
export TENANT_ID="$(printf '%s' "${TENANT_JSON}" | jq -r '.id')"

# 2. Registrar cliente OIDC ou S2S (suporta prefix-wildcard seguro como "orders:region:*")
curl -fsS -b /tmp/root.jar -X POST "${SALUS_URL}/api/v1/tenants/${TENANT_ID}/apps" \
  -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "orders-worker-pqc",
    "app_kind": "s2s_pqc_service",
    "redirect_uris": [],
    "allowed_grant_types": [
      "client_credentials",
      "urn:ietf:params:oauth:grant-type:token-exchange"
    ],
    "allowed_scopes": ["orders:read", "orders:region:*", "iam:authz:check"],
    "require_dpop": true,
    "first_party_skip_consent": true
  }' | jq .
```

Resposta `201 Created` (salve `client_secret_once` imediatamente; ele nunca é reexibido):

```json
{
  "id": "0193d020-1100-7000-8a00-112233445566",
  "tenant_id": "0193d01f-aa00-7000-8b00-001122334455",
  "client_id": "cli_0193d020110070009c11aabbccddeeff",
  "client_secret_once": "sec_8fK9mN2pQ4rS6tU8vW0xY2zA4bC6dE8fG0hI2jK4lM",
  "name": "orders-worker-pqc",
  "app_kind": "s2s_pqc_service",
  "require_dpop": true,
  "first_party_skip_consent": true
}
```

---

## 3. Login Humano: Hosted Login UI vs Login Headless via API

### 3.1. Caminho Padrão Web / SPA: Hosted Login & Consent UI (`/t/{slug}/login` & `/consent`)

Em aplicações web, **não** chame `/authn/login` diretamente do frontend. Redirecione o navegador do usuário para:

```text
GET /t/orders/oauth2/authorize?client_id=<CLIENT_ID>&redirect_uri=<URI>&response_type=code&scope=openid+profile+email&state=<STATE>&nonce=<NONCE>&code_challenge=<S256>&code_challenge_method=S256
```

- Quando o navegador envia `Accept: text/html` sem sessão ativa, o Salus cria internamente um `request_uri` PAR de 300s e responde `302 Found -> /t/orders/login?client_id=...&request_uri=...`.
- Após autenticar (senha Argon2id + TOTP atômico ou Passkey FIDO2 COSE `-8`/`-49`), o servidor grava `Set-Cookie: sovereign_iam_sid=<43-chars>; Path=/; Max-Age=28800; HttpOnly; SameSite=Lax` (acrescentando `; Secure` em HTTPS).
- Se `first_party_skip_consent = false` e o usuário ainda não aprovou os escopos em `authn.oidc_consents`, o Salus exibe `/t/orders/consent` antes de devolver `302 -> redirect_uri?code=...&state=...&iss=...`.

### 3.2. Caminho Headless API / CLI (2 Passos Tier-0 BotDefense + `POST /t/{slug}/authn/login`)

Chamadas diretas JSON para `POST /t/{slug}/authn/login` exigem um ticket single-use `X-Bot-Attestation`:

```bash
# Passo 1: Obter challenge HMAC stateless Tier 0 (< 0.1 ms)
CHAL="$(curl -fsS -X POST "${SALUS_URL}/api/v1/defense/challenge" \
  -H "Content-Type: application/json" \
  -d '{
    "tenant_slug": "orders",
    "action": "authn_login",
    "client_capabilities": ["hmac_nonce_v1"]
  }')"

# Passo 2: Trocar prova Tier 0 por ticket single-use sat_v1...
ATTEST="$(curl -fsS -X POST "${SALUS_URL}/api/v1/defense/verify" \
  -H "Content-Type: application/json" \
  -d "{
    \"challenge_id\": $(printf '%s' "${CHAL}" | jq '.challenge_id'),
    \"tenant_slug\": \"orders\",
    \"action\": \"authn_login\",
    \"proof\": {
      \"kind\": \"hmac_nonce_v1\",
      \"nonce_b64u\": $(printf '%s' "${CHAL}" | jq '.nonce_b64u'),
      \"hmac_tag_b64u\": $(printf '%s' "${CHAL}" | jq '.hmac_tag_b64u')
    }
  }" | jq -r '.attestation_token')"

# Passo 3: Autenticar e gravar cookie Phantom sovereign_iam_sid (~135 B)
curl -fsS -c /tmp/orders.jar -X POST "${SALUS_URL}/t/orders/authn/login" \
  -H "Content-Type: application/json" \
  -H "X-Bot-Attestation: ${ATTEST}" \
  -d '{
    "email": "dev@orders.example.internal",
    "password": "Correct-Horse-Battery-99!",
    "totp_code": null
  }' | jq .

# Inspecionar sessao atual e encerrar sessao (204 No Content)
curl -fsS -b /tmp/orders.jar "${SALUS_URL}/t/orders/authn/me" | jq .
curl -fsS -b /tmp/orders.jar -X POST "${SALUS_URL}/t/orders/authn/logout" -i
```

---

## 4. OAuth 2.1 Completo (`PAR`, `Authorize`, Todos os 4 `grant_type`s, `UserInfo`, `Introspect`, `Revoke`)

Os endpoints `/oauth2/par`, `/oauth2/token`, `/oauth2/introspect` e `/oauth2/revoke` aceitam tanto `application/x-www-form-urlencoded` quanto `application/json`, e autenticação via `Authorization: Basic` (`client_secret_basic`) ou campos no body (`client_secret_post`).

### 4.1. `POST /t/{slug}/oauth2/par` + `GET /t/{slug}/oauth2/authorize`

```bash
VERIFIER="$(openssl rand -base64 48 | tr '+/' '-_' | tr -d '=\n')"
CHALLENGE="$(printf '%s' "${VERIFIER}" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')"

PAR_URI="$(curl -fsS -u "${WEB_CLIENT_ID}:${WEB_CLIENT_SECRET}" \
  -X POST "${SALUS_URL}/t/orders/oauth2/par" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "redirect_uri=http://127.0.0.1:3000/auth/callback" \
  --data-urlencode "response_type=code" \
  --data-urlencode "scope=openid profile email orders:read" \
  --data-urlencode "state=st-001" \
  --data-urlencode "nonce=nn-001" \
  --data-urlencode "code_challenge=${CHALLENGE}" \
  --data-urlencode "code_challenge_method=S256" | jq -r '.request_uri')"

CODE="$(curl -fsS -b /tmp/orders.jar -D - -o /dev/null \
  "${SALUS_URL}/t/orders/oauth2/authorize?client_id=${WEB_CLIENT_ID}&request_uri=${PAR_URI}" \
  | awk -F'code=' '/^location:/I {split($2, a, "&"); gsub(/\r/, "", a[1]); print a[1]}')"
```

### 4.2. Grant 1 — `authorization_code` + `GET /t/{slug}/oauth2/userinfo`

```bash
TOKENS="$(curl -fsS -u "${WEB_CLIENT_ID}:${WEB_CLIENT_SECRET}" \
  -X POST "${SALUS_URL}/t/orders/oauth2/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=authorization_code" \
  --data-urlencode "redirect_uri=http://127.0.0.1:3000/auth/callback" \
  --data-urlencode "code=${CODE}" \
  --data-urlencode "code_verifier=${VERIFIER}")"

ACCESS_TOKEN="$(printf '%s' "${TOKENS}" | jq -r '.access_token')"
REFRESH_TOKEN="$(printf '%s' "${TOKENS}" | jq -r '.refresh_token')"

# OIDC Core §5.3 UserInfo (aceita Bearer ou DPoP)
curl -fsS "${SALUS_URL}/t/orders/oauth2/userinfo" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" | jq .
```

Resposta de `/oauth2/userinfo`:

```json
{
  "sub": "0193d021-3300-7000-8a00-5566778899aa",
  "email": "dev@orders.example.internal",
  "email_verified": true,
  "name": "Product Developer",
  "preferred_username": "dev@orders.example.internal",
  "roles": ["admin"],
  "groups": [],
  "amr": ["pwd"]
}
```

### 4.3. Grant 2 — `refresh_token` (Rotação Single-Use com Kill de Família em Reuso)

```bash
curl -fsS -u "${WEB_CLIENT_ID}:${WEB_CLIENT_SECRET}" \
  -X POST "${SALUS_URL}/t/orders/oauth2/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=refresh_token" \
  --data-urlencode "refresh_token=${REFRESH_TOKEN}" | jq .
```

### 4.4. Grant 3 — `client_credentials` (S2S Pós-Quântico `RFC 10073` ou `AKP`)

Use `requested_token_type` para selecionar o formato exato:
- `urn:ietf:params:oauth:token-type:pqc-composite-jws`: JWS de **3 partes** **RFC 10073** (`MLDSA65-Ed25519-SHA512`)
- `urn:ietf:params:oauth:token-type:mldsa65-jws`: JWS de **3 partes** **RFC 9964 `AKP`** (`ML-DSA-65`)
- `urn:ietf:params:oauth:token-type:access_token` (quando acompanhado de header `DPoP`): `at+jwt` compacto `EdDSA` (`~680 B`) carregando `cnf.jkt` pós-quântico (**Perfil 2 `< 8 KB`**)
- `urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt`: token híbrido legado de 4 partes (`Ed25519+ML-DSA-65`)

```bash
# Exemplo com cliente S2S sem require_dpop (ou adicione -H "DPoP: <proof>" se require_dpop=true)
curl -fsS -u "${S2S_CLIENT_ID}:${S2S_CLIENT_SECRET}" \
  -X POST "${SALUS_URL}/t/orders/oauth2/token" \
  -H "Content-Type: application/json" \
  -d '{
    "grant_type": "client_credentials",
    "audience": "orders-core-api",
    "scope": "orders:read orders:region:br-se1",
    "requested_token_type": "urn:ietf:params:oauth:token-type:pqc-composite-jws",
    "ttl_seconds": 300
  }' | jq .
```

### 4.5. Grant 4 — `urn:ietf:params:oauth:grant-type:token-exchange` (RFC 8693 Delegação Menor Privilégio)

Calcula `effective_scopes = subject_scopes ∩ client_allowed_scopes ∩ requested_scopes`:

```bash
curl -fsS -u "${WEB_CLIENT_ID}:${WEB_CLIENT_SECRET}" \
  -X POST "${SALUS_URL}/t/orders/oauth2/token" \
  -H "Content-Type: application/json" \
  -d "{
    \"grant_type\": \"urn:ietf:params:oauth:grant-type:token-exchange\",
    \"subject_token\": \"${ACCESS_TOKEN}\",
    \"subject_token_type\": \"urn:ietf:params:oauth:token-type:access_token\",
    \"requested_token_type\": \"urn:ietf:params:oauth:token-type:pqc-composite-jws\",
    \"audience\": \"orders-core-api\",
    \"scope\": \"orders:read\",
    \"ttl_seconds\": 300
  }" | jq .
```

### 4.6. `POST /t/{slug}/oauth2/introspect` e `POST /t/{slug}/oauth2/revoke`

```bash
# Introspect (autenticado com Basic do cliente confidencial ou Bearer iam:authz:check)
curl -fsS -u "${WEB_CLIENT_ID}:${WEB_CLIENT_SECRET}" \
  -X POST "${SALUS_URL}/t/orders/oauth2/introspect" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "token=${ACCESS_TOKEN}" | jq .

# Revoke (retorna {"revoked": true})
curl -fsS -u "${WEB_CLIENT_ID}:${WEB_CLIENT_SECRET}" \
  -X POST "${SALUS_URL}/t/orders/oauth2/revoke" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "token=${REFRESH_TOKEN}" | jq .
```

---

## 5. DPoP Pós-Quântico (`ML-DSA-65` `AKP`) e Regra de Orçamento `< 8 KB`

Proxies reversos padrão (NGINX `large_client_header_buffers`, Envoy, AWS ALB) impõem limite de **`8.192 Bytes`** por linha/bloco de cabeçalho HTTP. Empilhar um access token PQC (`~5,1 KB`) com uma prova `DPoP` `ML-DSA-65` (`~7,3 KB`, pois embute chave pública `1.952 B` + assinatura `3.309 B` em Base64URL) totaliza `> 12,4 KB` e dispara **`HTTP 431`** ou **`502`**.

Use sempre um dos dois perfis Auth 2027 homologados abaixo de `8.192 B`:

| Perfil Auth 2027 | `Authorization: DPoP <token>` | Header `DPoP: <proof>` | Total Combinado | Quando Escolher |
| :--- | :--- | :--- | :--- | :--- |
| **Perfil 1** | JWS 3 partes **RFC 10073** (`~4.980 B`) | `DPoP` `Ed25519` (`~680 B`) | **`~5.709 B`** (`< 8 KB`) | Emissor do token assina pós-quântico; cliente usa chave efêmera rápida `Ed25519`. |
| **Perfil 2** | `at+jwt` compacto `EdDSA` + `cnf.jkt` (`~680 B`) | `DPoP` **`ML-DSA-65` `AKP`** (`~7.265 B`) | **`~7.945 B`** (`< 8 KB`) | Agentes e daemons com identidade de hardware/host pós-quântica `ML-DSA-65` (ex.: `backup-agent` no Lastro). |

Teste ambos via `salus-cli`:

```bash
# 1. Obter token sender-constrained + validar orcamento < 8.192 B automaticamente
EXCHANGE="$(salus token exchange \
  --issuer "${SALUS_URL}/t/orders" \
  --client-id "${S2S_CLIENT_ID}" \
  --client-secret "${S2S_CLIENT_SECRET}" \
  --audience "orders-core-api" \
  --dpop \
  --seed-hex "${DPOP_SEED_HEX}")"

AT_JWT="$(printf '%s' "${EXCHANGE}" | jq -r '.token.access_token')"

# 2. Gerar prova DPoP single-use vinculada ao metodo, URL e hash SHA-256 (ath) do token
DPOP_PROOF="$(salus dpop proof \
  --htm GET \
  --htu "${SALUS_URL}/t/orders/oauth2/userinfo" \
  --access-token "${AT_JWT}" \
  --alg Ed25519 \
  --seed-hex "${DPOP_SEED_HEX}" | jq -r '.dpop_proof')"

curl -fsS "${SALUS_URL}/t/orders/oauth2/userinfo" \
  -H "Authorization: DPoP ${AT_JWT}" \
  -H "DPoP: ${DPOP_PROOF}" | jq .
```

---

## 6. Autorização Google Zanzibar (`schema`, `tuples:write`, `check`, `batch-check`, `list-objects`)

```bash
# 1. Publicar schema DSL aciclico (ciclo retorna 422 AUTHZ_SCHEMA_CYCLE)
curl -fsS -b /tmp/root.jar -X PUT "${SALUS_URL}/api/v1/tenants/${TENANT_ID}/authz/schema" \
  -H "Content-Type: application/json" \
  -d '{
    "schema_dsl": "definition user {}\ndefinition group {\n  relation member: user\n}\ndefinition order {\n  relation owner: user\n  relation auditor: group#member\n  permission view = owner + auditor\n  permission approve = owner\n}"
  }' | jq .

# 2. Gravar tuplas atomicamente e capturar o Zookie monotonico
ZOOKIE="$(curl -fsS -b /tmp/root.jar -X POST "${SALUS_URL}/api/v1/tenants/${TENANT_ID}/authz/tuples:write" \
  -H "Content-Type: application/json" \
  -d '{
    "writes": [
      {"object": "group:finance", "relation": "member", "subject": "user:alice"},
      {"object": "order:ord-9001", "relation": "auditor", "subject": "group:finance#member"}
    ],
    "deletes": []
  }' | jq -r '.zookie')"

# 3. Check unitario com consistencia causal at_least_as_fresh (p95 < 2 ms)
curl -fsS -b /tmp/root.jar -X POST "${SALUS_URL}/api/v1/tenants/${TENANT_ID}/authz/check" \
  -H "Content-Type: application/json" \
  -H "X-Authz-Zookie: ${ZOOKIE}" \
  -d "{
    \"subject\": \"user:alice\",
    \"relation\": \"view\",
    \"object\": \"order:ord-9001\",
    \"consistency\": {\"mode\": \"at_least_as_fresh\", \"zookie\": \"${ZOOKIE}\"}
  }" | jq .

# 4. Batch-Check (ate 64 verificacoes em uma unica chamada)
curl -fsS -b /tmp/root.jar -X POST "${SALUS_URL}/api/v1/tenants/${TENANT_ID}/authz/batch-check" \
  -H "Content-Type: application/json" \
  -d "{
    \"consistency\": {\"mode\": \"at_least_as_fresh\", \"zookie\": \"${ZOOKIE}\"},
    \"checks\": [
      {\"request_id\": \"c1\", \"subject\": \"user:alice\", \"relation\": \"view\", \"object\": \"order:ord-9001\"},
      {\"request_id\": \"c2\", \"subject\": \"user:alice\", \"relation\": \"approve\", \"object\": \"order:ord-9001\"}
    ]
  }" | jq .

# 5. List-Objects (quais pedidos user:alice pode visualizar)
curl -fsS -b /tmp/root.jar -X POST "${SALUS_URL}/api/v1/tenants/${TENANT_ID}/authz/list-objects" \
  -H "Content-Type: application/json" \
  -d "{
    \"subject\": \"user:alice\",
    \"relation\": \"view\",
    \"object_type\": \"order\",
    \"consistency\": {\"mode\": \"at_least_as_fresh\", \"zookie\": \"${ZOOKIE}\"}
  }" | jq .
```

---

## 7. Diretório Admin e Offboarding Atômico SCIM 2.0

```bash
# 1. Criar usuario no diretorio do tenant com papel e permissoes
curl -fsS -b /tmp/root.jar -X POST "${SALUS_URL}/api/v1/tenants/${TENANT_ID}/users" \
  -H "Content-Type: application/json" \
  -d '{
    "email": "bob@orders.example.internal",
    "display_name": "Bob Operator",
    "password": "Bob-Strong-Password-2027!",
    "role": "operator",
    "permissions": ["orders:read"]
  }' | jq .

# 2. Emitir token SCIM 2.0 e executar offboarding atomico (active=false revoga sessoes, refresh e JTIs)
SCIM_TOK="$(curl -fsS -b /tmp/root.jar -X POST "${SALUS_URL}/api/v1/tenants/${TENANT_ID}/scim/tokens" \
  -H "Content-Type: application/json" \
  -d '{"name": "hr-idp-scim", "scopes": ["scim:users:read", "scim:users:write", "scim:groups:write"]}' \
  | jq -r '.bearer_token_once')"

SCIM_USER="$(curl -fsS -X POST "${SALUS_URL}/t/orders/scim/v2/Users" \
  -H "Authorization: Bearer ${SCIM_TOK}" \
  -H "Content-Type: application/scim+json" \
  -d '{
    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
    "userName": "carol@orders.example.internal",
    "displayName": "Carol Finance",
    "externalId": "emp-7788",
    "active": true
  }')"
SCIM_UID="$(printf '%s' "${SCIM_USER}" | jq -r '.id')"

# Offboarding atomico: bloqueia o principal e invalida todas as sessoes e tokens ativos na mesma TX ACID
curl -fsS -X PATCH "${SALUS_URL}/t/orders/scim/v2/Users/${SCIM_UID}" \
  -H "Authorization: Bearer ${SCIM_TOK}" \
  -H "Content-Type: application/scim+json" \
  -d '{
    "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
    "Operations": [{"op": "replace", "path": "active", "value": false}]
  }' | jq '{id, userName, active}'
```

---

## 8. Probes, Postura PQC, CycloneDX 1.6 CBOM e Âncoras WORM `SLH-DSA`

```bash
curl -fsS "${SALUS_URL}/health" | jq .
curl -fsS "${SALUS_URL}/ready" | jq .
curl -fsS -b /tmp/root.jar "${SALUS_URL}/api/v1/pqc/posture" | jq .
curl -fsS -b /tmp/root.jar "${SALUS_URL}/api/v1/pqc/cbom" | jq '{bomFormat, specVersion, metadata}'
# Ancoras WORM exigem Bearer PQC (RFC 10073 / AKP / Hibrido) com escopo iam:admin ou iam:audit:read
curl -fsS -H "Authorization: Bearer ${PQC_ADMIN_TOKEN}" "${SALUS_URL}/api/v1/tenants/${TENANT_ID}/audit/anchors?page=1&limit=10" | jq .
```

---

## 9. Diagnóstico Rápido: Erro -> Causa Provável -> Como Resolver em 10 Segundos

| Erro / Status HTTP | Causa Provável | Como Resolver em 10 Segundos |
| :--- | :--- | :--- |
| **`400 VALIDATION_ERROR`** em `/oauth2/token` ou `/par` (`must not send client_secret in both...`) | O SDK enviou `Authorization: Basic` **e** também incluiu `client_secret` no body (proibido pela RFC 6749 §2.3). | Envie as credenciais do cliente **apenas** no header `Authorization: Basic` (`client_secret_basic`) e remova `client_secret` do body. |
| **`401 UNAUTHORIZED`** (`invalid_client` ou falha Basic Auth) | `client_secret` incorreto, `client_id` de outro tenant ou caracteres especiais não codificados com `urlencode` antes do Base64. | Confira `SALUS_OIDC_CLIENT_ID` / `SALUS_OIDC_CLIENT_SECRET` em `./out-creds/<slug>-oidc.env` e aplique `RFC 6749 §2.3.1` form-encoding antes do Base64. |
| **`401 UNAUTHORIZED`** ao chamar sua API ou `/oauth2/userinfo` com JWT recém-emitido | O cliente enviou o **`id_token`** (`token_use: "id"`, `aud: client_id`) como `Bearer` em vez do **`access_token`** (`typ: "at+jwt"`, `token_use: "access"`). | Use `tokens.access_token` nas chamadas HTTP de API; reserve `tokens.id_token` exclusivamente para ler a sessão local de login no RP. |
| **`401 UNAUTHORIZED`** com token `DPoP` (`sender-constrained token rejected over Bearer` ou `htm/htu/ath/jti`) | Token possui `cnf.jkt`, mas foi enviado como `Authorization: Bearer ...`, ou a prova `DPoP` reutilizou o mesmo `jti` / assinou `htu` com query string. | Troque para `Authorization: DPoP <access_token>` + `DPoP: <fresh_proof>`, gere um `jti` UUID novo a cada request e assine `htu` sem query/fragment (`scheme://host[:port]/path`). |
| **`403 BOT_ATTESTATION_REQUIRED`** em `POST /t/{slug}/authn/login` | Chamada JSON headless sem ticket single-use `X-Bot-Attestation`. | Para login web no navegador, redirecione para `/t/{slug}/oauth2/authorize` (Hosted Login UI). Para CLI/API headless, execute `/api/v1/defense/challenge` -> `/verify` antes do login. |
| **`403 FORBIDDEN`** em `/oauth2/token` (`no permitted scopes` / `scope intersection is empty`) | O escopo pedido não consta em `allowed_scopes` da aplicação cliente (ou, no RFC 8693, o usuário `subject_token` não possui aquela permissão). | Inclua o escopo (ou prefix-wildcard `dominio:recurso:*`) em `allowed_scopes` da app e nas `permissions` do principal. Escopos `iam:*` e `scim:*` exigem papel `admin`. |
| **`409 CONFLICT`** (`NONCE_REPLAY_DETECTED` ou refresh já consumido) | Reuso de `X-Bot-Attestation`, `authorization_code` ou `refresh_token` single-use (atenção: reuso de refresh revoga toda a `family_id` e a sessão!). | Serializar renovações concorrentes de `refresh_token` no BFF com um mutex por sessão; nunca reutilizar tickets BotDefense. |
| **`422 AUTHZ_SCHEMA_CYCLE`** ou **`422 AUTO_MERGE_FORBIDDEN`** | Grafo Zanzibar possui herança circular entre relações, ou cadastro de IdP enviou `"auto_merge_by_email": true`. | Remova o ciclo em `schema_dsl` antes do `PUT /authz/schema`; mantenha `"auto_merge_by_email": false` (`AD-07`). |
| **`HTTP 431`** ou **`502 Bad Gateway`** no NGINX / Envoy / ALB | Empilhou `access_token` PQC (`~5,1 KB`) + prova `DPoP` `ML-DSA-65` (`~7,3 KB`), ultrapassando `12,4 KB` em buffers de `8 KB`. | Adote o **Perfil 1** (`RFC 10073` `at+jwt` + `Ed25519` `DPoP` `~5,7 KB`) ou o **Perfil 2** (`EdDSA` `at+jwt` compacto `cnf.jkt` + `ML-DSA-65` `DPoP` `~7,9 KB`). |

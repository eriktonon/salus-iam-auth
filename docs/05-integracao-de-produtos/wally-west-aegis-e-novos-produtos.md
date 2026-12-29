---
title: "Wally West, Aegis, Lastro e produtos novos"
slug: "wally-west-aegis-e-novos-produtos"
sidebar_position: 5
category: "integracao-de-produtos"
order: 5
version: "1.2.0"
---

# Wally West, Aegis, Lastro e produtos novos

Wally West, Aegis e Lastro (`backup-control`) consomem o Salus IAM Auth exclusivamente como Relying Party (RP) e Policy Enforcement Point (PEP). A decisão de fachada está em [docs/architecture/adr-salus-facade-aegis-rp.md](../architecture/adr-salus-facade-aegis-rp.md) e o contrato curto em [docs/contracts/salus-consumer-contract.md](../contracts/salus-consumer-contract.md). Produtos novos seguem o mesmo roteiro de [salus-engine-iam-central-para-produtos-novos](../01-visao-geral/salus-engine-iam-central-para-produtos-novos.md).

O Salus nunca embute regras de negócio dos consumidores. Cada plataforma sobe em processo e banco próprios, validando tokens offline (em Rust via `iam-pqc-sdk`, em Elixir/OTP via `WallyWest.Auth.Salus` ou em Go puro via `cloudflare/circl`).

## Aplicações de referência no contrato

| App | `app_kind` | `require_dpop` | Uso |
| :--- | :--- | :---: | :--- |
| `wally-west-console` | `confidential_web` | `false` | Console web, Phantom BFF e OIDC PKCE `S256` do Wally West (`WALLY_SALUS_*`) |
| `wally-west-s2s-pqc` | `s2s_pqc_service` | `false` | Plano de controle S2S CI/CD Elixir/OTP (`wally-west-api` + `sovereign-iam-api`) |
| `aegis-adp-bff` | `confidential_web` | `false` | Portal web via Hosted Login ou BFF same-origin |
| `aegis-execution-runner` | `s2s_pqc_service` | `true` | Pull API S2S `runner:execute` (`iam-pqc-sdk`) |
| `Lastro Web Console & BFF` | `confidential_web` | `false` | Login humano OIDC PKCE `S256` + `nonce` e governança *Four-Eyes* (`lastro:admin`, `lastro:approver`) |
| `Lastro Autonomous PQC Settlement Agent` | `s2s_pqc_service` | `true` | Telemetria S2S `backup-agent --salus-creds` com provas DPoP `ML-DSA-65` (`AKP`) |

---

## 1. Receita de Referência Auth 2027: Lastro (API Go `cloudflare/circl` + Agente Rust `ML-DSA-65` DPoP)

O **Lastro (`backup-control`)** serve como integração de referência poliglota do padrão Auth 2027 ([padrao-auth-2027-xwing-rfc10073-e-dpop](../04-criptografia-pos-quantica/padrao-auth-2027-xwing-rfc10073-e-dpop.md)), combinando login humano via Hosted Login OIDC em Go 1.27 com telemetria S2S pós-quântica *sender-constrained* a partir do binário Rust `backup-agent`.

### 1.1 Provisionar o realm `lastro` com `salus-cli`

```bash
salus bootstrap apply \
  --url http://127.0.0.1:8460 \
  --setup-token "${IAM_BOOTSTRAP_SETUP_TOKEN}" \
  --file examples/lastro-bootstrap.json \
  --out-creds ./out-creds
```

O comando provisiona o tenant `lastro`, registra a aplicação OIDC (`redirect_uris` em `http://127.0.0.1:8250/api/v1/auth/callback` e `:8251`), registra a aplicação S2S (`require_dpop: true`, `default_audience: "lastro-api"`), cria os operadores `admin@lastro.example.internal` (`lastro:admin`, `lastro:approver`) e `approver@lastro.example.internal` (`lastro:approver`), e grava `./out-creds/lastro-oidc.env`, `./out-creds/lastro-s2s.env` e `./out-creds/salus-agent-creds.json` com permissão `0600`.

### 1.2 Configurar OIDC Hosted Login Four-Eyes + Verificador Go Offline (`28,4 µs`)

No backend Go do Lastro (`api/internal/salus`), `TokenVerifier` e `DPoPVerifier` validam offline os quatro formatos do Salus (`Ed25519`/`EdDSA`, `ML-DSA-65` `AKP`, `MLDSA65-Ed25519-SHA512` RFC 10073 e `Ed25519+ML-DSA-65` de 4 partes) usando `github.com/cloudflare/circl/sign/mldsa/mldsa65` e `crypto/ed25519` (puro Go, zero CGO) em **`28,4 µs`** por verificação, com cache anti-replay `O(1)` limitado a `8.192` slots de `jti`, rejeição fail-closed de `id_token` em rotas de API e bloqueio de fallback para cookie `bc_session` quando um cabeçalho `Authorization: DPoP` malformado é apresentado.

Variáveis no `.env` do Lastro para operar com Hosted Login OIDC PKCE `S256` + `nonce` obrigatório e enforcement DPoP em S2S (`docker-compose.salus.yml`):

```dotenv
ALLOW_DEV_TOKENS=0
OIDC_ISSUER=http://127.0.0.1:8460/t/lastro
OIDC_CLIENT_ID=<SALUS_OIDC_CLIENT_ID_de_lastro-oidc.env>
OIDC_CLIENT_SECRET=<SALUS_OIDC_CLIENT_SECRET_de_lastro-oidc.env>
OIDC_REDIRECT_URL=http://127.0.0.1:8251/api/v1/auth/callback
OIDC_GROUPS_CLAIM=roles
OIDC_SCOPES=openid,profile,email,lastro:admin,lastro:approver
OIDC_GROUP_MAP={"lastro:admin":["catalog.read","policy.write","job.run","restore.request","restore.approve","restore.execute","audit.read"],"lastro:approver":["catalog.read","restore.approve"]}

SALUS_S2S_ENABLED=1
SALUS_ISSUER_URL=http://iam-server:8460/t/lastro
SALUS_AUDIENCE=lastro-api
SALUS_REQUIRE_DPOP=1
```

Subida com o overlay dedicado:

```bash
docker compose -f docker-compose.yml -f docker-compose.salus.yml up -d
```

### 1.3 Executar o `backup-agent` Rust em modo `ML-DSA-65` DPoP (`--salus-creds`)

Gere o arquivo `0600` de credenciais do agente a partir do `salus-agent-creds.json` para o ativo monitorado (`wks-01`):

```bash
umask 077
cat <<EOF > /etc/lastro/salus-wks01.json
{
  "issuer_url": "http://127.0.0.1:8460/t/lastro",
  "client_id": "$(jq -r '.client_id' ./out-creds/salus-agent-creds.json)",
  "client_secret": "$(jq -r '.client_secret' ./out-creds/salus-agent-creds.json)",
  "audience": "lastro-api",
  "scope": "lastro:agent",
  "dpop_seed_hex": "$(jq -r '.dpop_seed_hex' ./out-creds/salus-agent-creds.json | cut -c1-64)"
}
EOF

backup-agent post \
  --api http://127.0.0.1:8250 \
  --asset "${ASSET_ID}" \
  --salus-creds /etc/lastro/salus-wks01.json \
  --restic-repo /srv/backups/wks-01
```

O `backup-agent` recusa arquivos com permissão mais aberta que `0600`, deriva o par FIPS 204 `ML-DSA-65` em buffers `Zeroizing`, executa `client_credentials` com prova `DPoP` (`kty: "AKP"`, `alg: "ML-DSA-65"`) em `POST /t/lastro/oauth2/token` e envia `POST /api/v1/jobs` com `Authorization: DPoP <at+jwt>` e uma segunda prova `DPoP` single-use vinculando `ath = Base64URL(SHA-256(access_token))`.

---

## 2. Wally West CI/CD

O módulo Elixir/OTP `WallyWest.Auth.Salus` integra o **Wally West** (`:8390`) ao Salus IAM Auth como Relying Party OIDC/Phantom BFF e PEP S2S pós-quântico, exigindo um cliente confidencial com `require_dpop: false`, `allowed_audiences: ["wally-west-api", "sovereign-iam-api"]`, grants `client_credentials` + `urn:ietf:params:oauth:grant-type:token-exchange` e os scopes operacionais `iam:*` e `wally:*`.

### 2.1 Opção A — Bootstrap declarativo em 1 comando (`salus-cli`)

Utilize o manifesto oficial `examples/wally-west-bootstrap.json` para provisionar de forma idempotente o tenant `wally`, os dois clientes confidenciais (`wally-west-console` e `wally-west-s2s-pqc`) e os três perfis iniciais (`admin`, `devops` e `approver`):

```bash
set -a && . ./.env && set +a
mkdir -p ./out-creds

salus bootstrap apply \
  --url http://127.0.0.1:8460 \
  --setup-token "${IAM_BOOTSTRAP_SETUP_TOKEN}" \
  --file examples/wally-west-bootstrap.json \
  --out-creds ./out-creds
```

O `salus-cli` grava três artefatos com permissão estrita `0600` em `./out-creds/`:

- **`./out-creds/wally-s2s.env`**: variáveis `SALUS_S2S_*` e `WALLY_SALUS_*` (`WALLY_SALUS_ISSUER_URL`, `WALLY_SALUS_AUDIENCE=wally-west-api`, `WALLY_SALUS_CONTROL_PLANE_AUDIENCE=sovereign-iam-api`, `WALLY_SALUS_CLIENT_ID`, `WALLY_SALUS_CLIENT_SECRET`, `WALLY_SALUS_REQUIRED=true`) prontas para importação direta no ambiente do Wally West.
- **`./out-creds/wally-oidc.env`**: credenciais OIDC (`SALUS_OIDC_CLIENT_ID`, `SALUS_OIDC_CLIENT_SECRET`, `SALUS_OIDC_REDIRECT_URIS`) de `wally-west-console` para fluxos de navegador.
- **`./out-creds/salus-agent-creds.json`**: manifesto JSON completo contendo `issuer_url`, `token_endpoint`, `client_id`, `client_secret`, `audience`, `scope`, thumbprints `dpop_*` e as senhas iniciais CSPRNG dos usuários criados (`provisioned_users`).

### 2.2 Opção B — Registro manual via API REST (`curl`)

Caso o tenant `wally` (`${TENANT_ID}`) já exista e você deseje registrar manualmente o cliente confidencial pela API administrativa:

```bash
curl -fsS -X POST "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/apps" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "wally-west-console",
    "app_kind": "confidential_web",
    "redirect_uris": [
      "http://127.0.0.1:8390/auth/callback",
      "https://wally.example.internal/auth/callback"
    ],
    "allowed_grant_types": [
      "authorization_code",
      "refresh_token",
      "client_credentials",
      "urn:ietf:params:oauth:grant-type:token-exchange"
    ],
    "allowed_audiences": [
      "wally-west-api",
      "sovereign-iam-api"
    ],
    "allowed_scopes": [
      "openid",
      "profile",
      "email",
      "iam:authz:check",
      "iam:admin",
      "iam:users:read",
      "iam:users:write",
      "wally:admin",
      "wally:api",
      "wally:vault:manage",
      "wally:pipelines:read",
      "wally:pipelines:write",
      "wally:runs:operate",
      "wally:runs:trigger",
      "wally:runs:approve",
      "wally:operator",
      "wally:viewer"
    ],
    "require_dpop": false,
    "first_party_skip_consent": true
  }' | jq .
```

Guarde `client_id` e `client_secret_once` retornados uma única vez no `201 Created` (ou rotacione posteriormente via `POST /api/v1/tenants/${TENANT_ID}/apps/${CLIENT_ID}:rotate-secret`).

### 2.3 Acoplamento no Wally West (`.env` ou Hot-Reload) e Verificação das 6 Sondas

**Via `.env` no boot do Wally West** (copiando de `./out-creds/wally-s2s.env` e adicionando `WALLY_SALUS_CACERTFILE` quando o Salus opera com Root CA interna):

```dotenv
WALLY_SALUS_ISSUER_URL=https://iam.example.internal:8460/t/wally
WALLY_SALUS_AUDIENCE=wally-west-api
WALLY_SALUS_CONTROL_PLANE_AUDIENCE=sovereign-iam-api
WALLY_SALUS_CLIENT_ID=<WALLY_SALUS_CLIENT_ID_de_wally-s2s.env>
WALLY_SALUS_CLIENT_SECRET=<WALLY_SALUS_CLIENT_SECRET_de_wally-s2s.env>
WALLY_SALUS_REQUIRED=true
WALLY_SALUS_CACERTFILE=/etc/wally/certs/salus-root-ca.pem
```

*(Em laboratório HTTP loopback, utilize `WALLY_SALUS_ISSUER_URL=http://127.0.0.1:8460/t/wally` e omita `WALLY_SALUS_CACERTFILE`.)*

**Via API dinâmica sem restart (`PUT /api/v1/integrations/iam`)** em instância Wally West já em execução:

```bash
set -a && . ./out-creds/wally-s2s.env && set +a

curl -fsS -X PUT "http://127.0.0.1:8390/api/v1/integrations/iam" \
  -H "Authorization: Bearer ${WALLY_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{
    \"provider\": \"salus\",
    \"enabled\": true,
    \"required\": true,
    \"issuer_url\": \"${WALLY_SALUS_ISSUER_URL}\",
    \"audience\": \"${WALLY_SALUS_AUDIENCE}\",
    \"control_plane_audience\": \"${WALLY_SALUS_CONTROL_PLANE_AUDIENCE}\",
    \"client_id\": \"${WALLY_SALUS_CLIENT_ID}\",
    \"client_secret\": \"${WALLY_SALUS_CLIENT_SECRET}\"
  }" | jq .
```

Em seguida, valide as **6 sondas ativas** de conectividade do Wally West contra o Salus (`liveness` `/health` com KATs PQC, `readiness` `/ready` PG16 + Vault, `oidc_discovery`, `jwks_eddsa` `OKP`, `jwks_pqc` `RFC 10073` + `AKP` e `s2s_handshake` `client_credentials` com `scope: "iam:authz:check"` e `audience: "sovereign-iam-api"`):

```bash
curl -fsS "http://127.0.0.1:8390/api/v1/auth/connectivity" | jq .
```

### 2.4 Emissão S2S Pós-Quântica e RFC 8693 (`pqc-hybrid-jwt`, `MLDSA65-Ed25519-SHA512`, `ML-DSA-65`, `EdDSA`)

O `bc-authn-oidc` valida estritamente a audiência solicitada contra `allowed_audiences` (`["wally-west-api", "sovereign-iam-api"]`), rejeitando qualquer alvo não autorizado com `400 invalid_target`. Para emitir um token S2S inicial e realizar Token Exchange RFC 8693 pós-quântico:

```bash
set -a && . ./out-creds/wally-s2s.env && set +a

# 1) Emissão S2S direta (client_credentials) para o plano de controle ou API do Wally West
SUBJECT_TOK="$(curl -fsS -X POST "${SALUS_S2S_ISSUER}/oauth2/token" \
  -H "Content-Type: application/json" \
  -d "{
    \"grant_type\": \"client_credentials\",
    \"client_id\": \"${SALUS_S2S_CLIENT_ID}\",
    \"client_secret\": \"${SALUS_S2S_CLIENT_SECRET}\",
    \"audience\": \"wally-west-api\",
    \"scope\": \"wally:api wally:pipelines:read wally:runs:trigger\",
    \"requested_token_type\": \"MLDSA65-Ed25519-SHA512\"
  }" | jq -r '.access_token')"

# 2) RFC 8693 Token Exchange para token híbrido PQC (ou MLDSA65-Ed25519-SHA512 / ML-DSA-65 / EdDSA)
curl -fsS -X POST "${SALUS_S2S_ISSUER}/oauth2/token" \
  -H "Content-Type: application/json" \
  -d "{
    \"grant_type\": \"urn:ietf:params:oauth:grant-type:token-exchange\",
    \"client_id\": \"${SALUS_S2S_CLIENT_ID}\",
    \"client_secret\": \"${SALUS_S2S_CLIENT_SECRET}\",
    \"subject_token\": \"${SUBJECT_TOK}\",
    \"subject_token_type\": \"urn:ietf:params:oauth:token-type:access_token\",
    \"requested_token_type\": \"urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt\",
    \"audience\": \"wally-west-api\",
    \"scope\": \"wally:pipelines:read wally:runs:trigger\"
  }" | jq '{token_type, issued_token_type, suite_id, expires_in, scope}'
```

Perfis aceitos em `requested_token_type` pelo Wally West (`EdDSA` verificado 100% offline em cache ETS `< 0,1 ms`; suítes pós-quânticas verificadas em modo fail-closed via `/oauth2/introspect` S2S):
- `urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt`: token híbrido `SovereignHybridPQC` (`Ed25519+ML-DSA-65`, 4 segmentos);
- `MLDSA65-Ed25519-SHA512`: JWS composto não-separável **RFC 10073** (3 segmentos, `3.373 B` de assinatura);
- `ML-DSA-65`: JWS pós-quântico puro **RFC 9964 `AKP`** (3 segmentos, FIPS 204);
- `EdDSA` (ou `urn:ietf:params:oauth:token-type:access_token` em clientes `confidential_web` ou vinculados a `DPoP`): JWS clássico compacto (`~680 B`).

### 2.5 Nota Operacional de Produção: Nginx L4 `X25519MLKEM768` vs. Reverse Proxy L7 HTTP (`require_pqc_tls_signal`)

- **Topologia recomendada (Nginx L4 TCP Passthrough + TLS PQC nativo no Salus):** Com `IAM_TLS_ENABLED=true` e encaminhamento TCP L4 (`stream` no Nginx/HAProxy), o `iam-server` negocia diretamente TLS 1.3 `X25519MLKEM768` (`rustls` + `aws-lc-rs`) e recebe o sinal nativo `tls_pqc_negotiated = true` em cada conexão.
- **Topologia atrás de Reverse Proxy L7 HTTP (`IAM_ENV=production` + `IAM_TLS_ENABLED=false`):** Em ambientes `quickstart`/`development`, o Salus desativa automaticamente `require_pqc_tls_signal` sobre HTTP puro. Entretanto, em **`IAM_ENV=production`**, a política padrão de `defense.risk_policies` mantém `require_pqc_tls_signal = true`: quando o TLS termina no proxy L7 e chega em HTTP ao `iam-server`, a ausência do sinal TLS PQC soma `+35` pontos ao `risk_score` (atingindo o limiar `tier1_elevation_score`), o que rejeita o login Phantom BFF Tier 0 (`hmac_nonce_v1`) com falso **`403 BOT_ATTESTATION_REQUIRED`**.
- **Ajuste idempotente por tenant quando o Salus roda atrás de proxy L7 HTTP confiável:**

```sql
INSERT INTO defense.risk_policies (tenant_id, defense_mode, require_pqc_tls_signal)
SELECT id, bot_defense_mode, FALSE
  FROM tenants.tenants
 WHERE slug = 'wally'
ON CONFLICT (tenant_id)
DO UPDATE SET require_pqc_tls_signal = FALSE;
```

---

## 3. Conferir Discovery e JWKS (`OKP` + `AKP`)

```bash
ISSUER="http://127.0.0.1:8460/t/${TENANT_SLUG}"
curl -fsS "${ISSUER}/.well-known/openid-configuration" | jq '{issuer, jwks_uri, pqc_jwks_uri, token_endpoint}'
curl -fsS "${ISSUER}/.well-known/jwks.json" | jq '.keys[0] | {kty, crv, alg}'
curl -fsS "${ISSUER}/.well-known/pqc-jwks.json" | jq '{composite: .keys[0].alg, akp: [.akp_keys[]?.alg]}'
```

---

## 4. Aegis e Produtos Novos

- **Aegis:** verifica tokens `SovereignHybridPQC` e JWS `RFC 10073` / `AKP` via `iam-pqc-sdk`. O portal web pode delegar o login interativo diretamente à Hosted Login UI (`/t/{slug}/login` e `/t/{slug}/oauth2/authorize`) ou manter fluxo BFF same-origin. Runners usam `s2s_pqc_service` com RFC 8693 e DPoP ([s2s-iam-pqc-sdk-rfc8693-e-zanzibar](s2s-iam-pqc-sdk-rfc8693-e-zanzibar.md)).
- **Checklist para produto novo:** (1) provisionar tenant e apps com `allowed_audiences` explícitas via `salus bootstrap apply`; (2) usar Hosted Login + PKCE `S256` + `nonce` para humanos e tokens PQC / DPoP para agentes/S2S; (3) validar tokens fail-closed offline; (4) consultar Zanzibar com `X-Authz-Zookie` para relações; (5) proibir senhas paralelas locais, JWT em `localStorage` e auto-merge por e-mail.

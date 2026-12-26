---
title: "Wally West, Aegis, Lastro e produtos novos"
slug: "wally-west-aegis-e-novos-produtos"
sidebar_position: 5
category: "integracao-de-produtos"
order: 5
version: "1.1.0"
---

# Wally West, Aegis, Lastro e produtos novos

Wally West, Aegis e Lastro (`backup-control`) consomem o Salus IAM Auth exclusivamente como Relying Party (RP) e Policy Enforcement Point (PEP). A decisão de fachada está em [docs/architecture/adr-salus-facade-aegis-rp.md](../architecture/adr-salus-facade-aegis-rp.md) e o contrato curto em [docs/contracts/salus-consumer-contract.md](../contracts/salus-consumer-contract.md). Produtos novos seguem o mesmo roteiro de [salus-engine-iam-central-para-produtos-novos](../01-visao-geral/salus-engine-iam-central-para-produtos-novos.md).

O Salus nunca embute regras de negócio dos consumidores. Cada plataforma sobe em processo e banco próprios, validando tokens offline (em Rust via `iam-pqc-sdk` ou em Go puro via `cloudflare/circl`).

## Aplicações de referência no contrato

| App | `app_kind` | `require_dpop` | Uso |
| :--- | :--- | :---: | :--- |
| `wally-west-ci` | `confidential_web` | `false` | Plano de controle CI/CD Elixir/OTP (`WALLY_SALUS_*`) |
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

O comando provisiona o tenant `lastro`, registra a aplicação OIDC (`redirect_uris` em `http://127.0.0.1:8250/api/v1/auth/callback` e `:8251`), registra a aplicação S2S (`require_dpop: true`, `default_audience: "lastro-api"`), cria os operadores `admin@lastro.example.internal` (`lastro:admin`, `lastro:approver`) e `approver@lastro.example.internal` (`lastro:approver`), e grava `./out-creds/lastro-oidc.env` + `./out-creds/salus-agent-creds.json` com permissão `0600`.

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

Registre a app confidencial do Wally West (ou utilize `salus bootstrap apply` com manifesto próprio):

```bash
curl -fsS -X POST "http://127.0.0.1:8460/api/v1/tenants/${TENANT_ID}/apps" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "wally-west-ci",
    "app_kind": "confidential_web",
    "redirect_uris": ["https://wally.example.internal/auth/callback"],
    "allowed_grant_types": [
      "authorization_code",
      "refresh_token",
      "urn:ietf:params:oauth:grant-type:token-exchange"
    ],
    "allowed_scopes": ["openid", "profile", "email", "wally:pipelines:read"],
    "require_dpop": false,
    "first_party_skip_consent": true
  }' | jq .
```

Variáveis do Wally West:

```dotenv
WALLY_SALUS_ISSUER_URL=https://iam.example.internal:8460/t/<tenant>
WALLY_SALUS_AUDIENCE=wally-west-api
WALLY_SALUS_CONTROL_PLANE_AUDIENCE=sovereign-iam-api
WALLY_SALUS_CLIENT_ID=<client_id_from_salus>
WALLY_SALUS_CLIENT_SECRET=<client_secret_once_from_salus>
WALLY_SALUS_REQUIRED=true
```

No template HTTP local, use `http://127.0.0.1:8460/t/<slug>` apenas em laboratório. Em produção, cookies `Secure` e Relying Parties de browser exigem HTTPS.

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

- **Aegis:** verifica tokens `SovereignHybridPQC` e JWS `RFC 10073` / `AKP` via `iam-pqc-sdk`. Na `v1.1.0`, o portal web pode delegar o login interativo diretamente à Hosted Login UI (`/t/{slug}/login` e `/t/{slug}/oauth2/authorize`) ou manter fluxo BFF same-origin. Runners usam `s2s_pqc_service` com RFC 8693 e DPoP ([s2s-iam-pqc-sdk-rfc8693-e-zanzibar](s2s-iam-pqc-sdk-rfc8693-e-zanzibar.md)).
- **Checklist para produto novo:** (1) provisionar tenant e apps via `salus bootstrap apply`; (2) usar Hosted Login + PKCE `S256` + `nonce` para humanos e DPoP PQC para agentes/S2S; (3) validar tokens fail-closed offline; (4) consultar Zanzibar com `X-Authz-Zookie` para relações; (5) proibir senhas paralelas locais, JWT em `localStorage` e auto-merge por e-mail.

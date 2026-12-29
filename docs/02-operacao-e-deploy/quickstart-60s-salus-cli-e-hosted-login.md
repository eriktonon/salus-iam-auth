---
title: "Quickstart em 60s com salus-cli, Local Sealed Vault e Hosted Login"
slug: "quickstart-60s-salus-cli-e-hosted-login"
sidebar_position: 8
category: "operacao-e-deploy"
order: 8
version: "1.1.0"
---

# Quickstart em 60s com salus-cli, Local Sealed Vault e Hosted Login

Na `v1.1.0`, o Salus IAM Auth sobe localmente em menos de 60 segundos sem exigir um cluster externo HashiCorp Vault ou OpenBao no Dia Zero. O arquivo `docker-compose.quickstart.yml` ativa `IAM_VAULT_MODE=local_sealed_file` (`LocalSealedVaultAdapter`, diretório `0700` e envelopes `0600` cifrados sob `ENVELOPE_VERSION_V2` `MAL-BIND`), enquanto o binário `salus` (`bins/salus-cli`, também embarcado em `/usr/local/bin/salus` dentro da imagem `iam-server`) automatiza a geração CSPRNG do `.env`, o bootstrap declarativo de tenants/apps/usuários, a emissão de provas DPoP pós-quânticas e os benchmarks de KATs.

Para implantações corporativas de alta disponibilidade com cofre HTTP KV v2 dedicado (`IAM_VAULT_MODE=http_kv_v2`) e TLS 1.3 `X25519MLKEM768`, consulte [instalacao-docker-compose-e-variaveis](instalacao-docker-compose-e-variaveis.md).

---

## 1. Gerar `.env` (`0600`) e subir a stack autossuficiente

Se você já possui o binário `salus` no `PATH` local, execute `salus quickstart init`. Caso esteja usando apenas Docker sem toolchain Rust instalada no host, o comando `salus` também pode ser invocado via container após o build.

```bash
git clone https://github.com/eriktonon/salus-iam-auth.git
cd salus-iam-auth

# Gera .env com permissão 0600, segredos CSPRNG (zero CHANGE_ME_*) e IAM_VAULT_MODE=local_sealed_file
salus quickstart init

# Sobe PostgreSQL 16 (:8469, V1..V9, 7 schemas), iam-server (:8460/:8461/:8462) e iam-worker
docker compose -f docker-compose.quickstart.yml up -d --build
```

Verifique as sondas de integridade (autotestes determinísticos FIPS 203/204/205, X-Wing e RFC 10073):

```bash
curl -fsS http://127.0.0.1:8460/health | jq '{status, pqc_kat_verified, active_suites}'
curl -fsS http://127.0.0.1:8460/ready  | jq .
```

> **Sem `salus` instalado no host:** substitua qualquer chamada `salus <subcomando>` abaixo por `docker exec -i salus_quickstart_server salus <subcomando>`.

---

## 2. Aplicar manifesto declarativo (`salus bootstrap apply`)

O subcomando `salus bootstrap apply` aguarda `/ready`, executa idempotentemente o bootstrap da organização raiz, autentica via `BotDefensePort` Tier 0 (`hmac_nonce_v1`), provisiona o realm alvo, registra os clientes `confidential_web` (OIDC) e `s2s_pqc_service` (`require_dpop: true`), cria os usuários iniciais e grava os artefatos de credenciais com permissão estrita `0600`.

### Opção A — Realm de demonstração comunitária (`acme`)

```bash
set -a && . ./.env && set +a
mkdir -p ./out-creds

salus bootstrap apply \
  --url http://127.0.0.1:8460 \
  --setup-token "${IAM_BOOTSTRAP_SETUP_TOKEN}" \
  --file examples/community-demo-bootstrap.json \
  --out-creds ./out-creds
```

### Opção B — Realm de governança Four-Eyes do Lastro (`lastro`)

```bash
salus bootstrap apply \
  --url http://127.0.0.1:8460 \
  --setup-token "${IAM_BOOTSTRAP_SETUP_TOKEN}" \
  --file examples/lastro-bootstrap.json \
  --out-creds ./out-creds
```

Arquivos `0600` gerados em `./out-creds/`:
- `acme-oidc.env` ou `lastro-oidc.env`: variáveis prontas de Relying Party OIDC (`SALUS_OIDC_ISSUER`, `SALUS_OIDC_CLIENT_ID`, `SALUS_OIDC_CLIENT_SECRET`, `SALUS_OIDC_JWKS_URL`, `SALUS_PQC_JWKS_URL`).
- `salus-agent-creds.json`: credenciais do agente autônomo S2S PQC contendo `client_id`, `client_secret`, `dpop_seed_hex`, `dpop_jkt_ed25519`, `dpop_jkt_mldsa65_ed25519_sha512` e senhas iniciais geradas via CSPRNG para os usuários provisionados.

---

## 3. Hosted Login, Passkeys e Consentimento OIDC no Navegador

A Hosted Login & Consent UI (`AD-14`) é renderizada server-side pelo `iam-server` sem chamadas a CDNs externos, fontes remotas ou trackers (`Content-Security-Policy: default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'`), cumprindo **WCAG 2.1 AA** e **WCAG 2.2 SC 3.3.8**.

1. **Login direto e registro de Passkey WebAuthn:**
   Abra `http://127.0.0.1:8460/t/acme/login` (ou `/t/lastro/login`) no navegador, autentique-se com o e-mail e `initial_password` gravados em `./out-creds/salus-agent-creds.json` para receber o cookie Phantom `sovereign_iam_sid` (`~135 B`) e registrar ou utilizar Passkeys FIDO2 (incluindo suporte COSE `-8` `Ed25519` e prontidão COSE `-49` `ML-DSA-65`) ou step-up TOTP (`totp_last_used_step` anti-replay).
2. **Fluxo Authorization Code + PKCE `S256` e Consentimento (`/t/{slug}/oauth2/authorize`):**
   Quando uma Relying Party redireciona o navegador para `GET /t/{slug}/oauth2/authorize?client_id=...&request_uri=...` (ou parâmetros PKCE `S256` + `nonce`):
   - Sem sessão ativa, o usuário é conduzido a `/t/{slug}/login` preservando o contexto OAuth 2.1.
   - Aplicações confiáveis de primeira parte (`first_party_skip_consent: true` em `tenants.client_apps`) avançam direto para o redirect `302` com `code` single-use.
   - Aplicações de terceiros (`first_party_skip_consent: false`) exibem a tela acessível de aprovação de escopos e gravam a decisão em `authn.oidc_consents` (`Migration V9`).

---

## 4. Token Exchange DPoP, Verificação Offline e Benchmark de KATs

Extraia as credenciais S2S geradas no passo 2 e salve os documentos JWKS públicos do tenant:

```bash
CLIENT_ID="$(jq -r '.client_id' ./out-creds/salus-agent-creds.json)"
CLIENT_SECRET="$(jq -r '.client_secret' ./out-creds/salus-agent-creds.json)"
DPOP_SEED="$(jq -r '.dpop_seed_hex' ./out-creds/salus-agent-creds.json)"
ISSUER="$(jq -r '.issuer' ./out-creds/salus-agent-creds.json)"
AUDIENCE="$(jq -r '.audience' ./out-creds/salus-agent-creds.json)"

curl -fsS "${ISSUER}/.well-known/pqc-jwks.json" > ./out-creds/pqc-jwks.json
```

### 4.1 Emitir token pós-quântico sender-constrained (`salus token exchange --dpop`)

O comando assina uma prova RFC 9449 DPoP, negocia `POST {issuer}/oauth2/token` (com retry transparente de `DPoP-Nonce` quando exigido) e valida que a soma `Authorization: DPoP <token>` + `DPoP: <proof>` permanece estritamente abaixo do orçamento de **`8.192` bytes** (`AD-11`):

```bash
EXCHANGE_OUT="$(salus token exchange \
  --issuer "${ISSUER}" \
  --client-id "${CLIENT_ID}" \
  --client-secret "${CLIENT_SECRET}" \
  --audience "${AUDIENCE}" \
  --dpop \
  --dpop-alg Ed25519 \
  --seed-hex "${DPOP_SEED}")"

printf '%s\n' "${EXCHANGE_OUT}" | jq '{token_type: .token.token_type, suite_id: .token.suite_id, dpop_jkt, combined_header_budget_bytes}'
```

### 4.2 Gerar prova DPoP pura `ML-DSA-65` ou composta `RFC 10073` e verificar offline

```bash
ACCESS_TOKEN="$(printf '%s' "${EXCHANGE_OUT}" | jq -r '.token.access_token')"

# 1. Verificar o token composto PQC offline (Zero-DB via iam-pqc-sdk)
salus verify token \
  --token "${ACCESS_TOKEN}" \
  --jwks-file ./out-creds/pqc-jwks.json \
  --issuer "${ISSUER}" \
  --audience "${AUDIENCE}" | jq .

# 2. Emitir e verificar offline uma prova DPoP pós-quântica RFC 9964 AKP (ML-DSA-65)
PROOF_JSON="$(salus dpop proof \
  --method POST \
  --url "http://127.0.0.1:8250/api/v1/jobs" \
  --alg ML-DSA-65 \
  --access-token "${ACCESS_TOKEN}" \
  --seed-hex "${DPOP_SEED}")"

salus verify dpop \
  --proof "$(printf '%s' "${PROOF_JSON}" | jq -r '.dpop')" \
  --method POST \
  --url "http://127.0.0.1:8250/api/v1/jobs" \
  --access-token "${ACCESS_TOKEN}" \
  --jkt "$(printf '%s' "${PROOF_JSON}" | jq -r '.jkt')" | jq .
```

### 4.3 Executar KATs determinísticos e benchmark PQC (`salus kat-bench`)

```bash
salus kat-bench --iterations 200 | jq .
```

O relatório JSON confirma `kat_verified: true` e exibe `p50_us` / `p95_us` para `xwing_encapsulate`, `xwing_decapsulate`, `ml_dsa_65_sign`, `ml_dsa_65_verify`, `rfc10073_mldsa65_ed25519_sha512_sign` e `rfc10073_mldsa65_ed25519_sha512_verify`.

---

## 5. Backup e Restore Verificado (`db-backup.sh` + `db-restore.sh`)

```bash
DATABASE_URL="postgresql://sovereign_iam:${POSTGRES_PASSWORD}@127.0.0.1:8469/sovereign_iam?sslmode=disable" \
  ./scripts/db-backup.sh --tag quickstart-v110

# Valida manifestos SHA-256 e TOC do pg_restore fail-closed sem tocar no banco
./scripts/db-restore.sh --verify-only --backup-dir ./backups
```

Para detalhes completos da operação de restore transacional (`--confirm-destructive-restore`, reaplicação das roles V8 e checagem dos 7 schemas + 4 triggers WORM), consulte [backup-restore-upgrade-e-rotacao](backup-restore-upgrade-e-rotacao.md) e o inventário do [roadmap](roadmap-limites-e-features.md).

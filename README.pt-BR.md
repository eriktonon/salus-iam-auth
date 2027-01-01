**Idioma:** Português (Brasil) | [English](README.md)

# Salus IAM Auth: Servidor IAM Pós-Quântico OAuth 2.1 / OIDC e Motor Zanzibar em Rust (`v1.3.0`)

[![CI](https://github.com/eriktonon/salus-iam-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/eriktonon/salus-iam-auth/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/eriktonon/salus-iam-auth)](https://github.com/eriktonon/salus-iam-auth/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Distroless Runtime](https://img.shields.io/badge/runtime-56_MiB_Zero--OpenSSL_Distroless-005D5D)](Dockerfile)

O Salus IAM Auth é um provedor self-hosted multi-tenant de identidade OAuth 2.1 / OpenID Connect (OIDC), Passkeys FIDO2, SCIM 2.0 e motor de autorização Google Zanzibar (ReBAC/RBAC/ABAC) escrito em Rust 2024 com PostgreSQL 16 (Apache-2.0). Ele viabiliza criptografia pós-quântica padronizada pelo NIST (`ML-KEM-768` / `X-Wing` / `ML-DSA-65` / `SLH-DSA-SHAKE-128f`) sem estourar o limite de `4 KB` de cookies dos navegadores nem o teto de `8 KB` de cabeçalhos HTTP de proxies reversos.

As crates internas preservam os nomes de runtime `sovereign-iam` (`iam-server` nas portas `:8460`/`:8461`/`:8462` em imagem Distroless Zero-OpenSSL de `56 MiB`, junto do `iam-worker` e da CLI `salus`). Aplicações consumidoras como o [Wally West CI/CD](https://github.com/eriktonon/wally-west) acoplam-se como Relying Parties OIDC padrão ou validam tokens pós-quânticos offline via `iam-pqc-sdk`.

| Stack de Identidade / AuthZ | Runtime e Imagem Base | Zanzibar ReBAC Embutido | PQC NIST FIPS 203/204/205 | Quando Outra Solução Atende Melhor |
| :--- | :--- | :--- | :--- | :--- |
| **Salus IAM Auth (`v1.3.0`)** | Rust 2024 (`56 MiB` Distroless Zero-OpenSSL) | Nativo (`:8461` gRPC + REST + Zookie) | Nativo (`X-Wing`, `ML-DSA-65`, `RFC 10073`, WORM `SLH-DSA`, TLS `X25519MLKEM768`) | Federação SAML 2.0 XML legada ou bind LDAP direto (não suportados) |
| **Keycloak** | Java / Quarkus (`512 MiB+` heap JVM) | Não (RBAC / políticas UMA) | Clássica RSA / ECDSA / Ed25519 | SAML 2.0 legado, sincronização Kerberos/LDAP e SPIs Java |
| **Ory Hydra + Keto** | Go (daemons separados para OAuth2 e Zanzibar) | Deploy separado do Keto | JOSE / JWK clássica | Times que já operam a malha separada Hydra + Kratos + Keto |

| Propriedade | Detalhes |
|---|---|
| Versão / Licença | `1.3.0` / [Apache-2.0](LICENSE) |
| Workspace Rust | Rust `1.88+` (`edition = "2024"`), 16 crates/binários, `#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]` |
| Banco de Dados | PostgreSQL `16` (`:8469`, 7 schemas isolados, 29 tabelas em `migrations/V1..V11`, compatível com PgBouncer transacional, zero FKs entre schemas) |
| Criptografia Pós-Quântica | FIPS 203 `ML-KEM-768/1024` + CFRG `X-Wing` (envelope `MAL-BIND` v2), FIPS 204 `ML-DSA-65` (`fips204 0.5.2`) + RFC 10073 (`MLDSA65-Ed25519-SHA512`) + RFC 9964 `AKP`, FIPS 205 `SLH-DSA-SHAKE-128f`, TLS 1.3 `X25519MLKEM768` (`rustls` + `aws-lc-rs`, zero OpenSSL) |
| Clássica e AuthN | `ed25519-dalek 3.0` (RFC 9864 `Ed25519`), `x25519-dalek 3.0`, RFC 9449 DPoP (teto `< 8.192 B`), Passkeys WebAuthn (`COSE -8` e `COSE -49`), `Argon2id` (`64 MiB` / semáforo de 8 slots) |

## Início Rápido (Menos de 60 Segundos, Sem Vault Externo)

O arquivo `docker-compose.quickstart.yml` usa o `LocalSealedVaultAdapter` (arquivos locais cifrados em `0700`/`0600`) para subir o ambiente completo sem precisar instalar HashiCorp Vault ou OpenBao antes. Roteiro detalhado: [Quickstart em 60 Segundos](docs/02-operacao-e-deploy/quickstart-60s-salus-cli-e-hosted-login.md).

```bash
git clone https://github.com/eriktonon/salus-iam-auth.git
cd salus-iam-auth

# Gera um .env 0600 e sobe PostgreSQL 16 + imagens multi-arch do GHCR (use --build para compilar localmente)
salus quickstart init
docker compose -f docker-compose.quickstart.yml up -d

curl -fsS http://127.0.0.1:8460/health | jq '{status, version, pqc_kat_verified}'
```

*(Caso ainda não tenha o binário `salus` no host, suba o Compose com `--env-file .env.example` ou chame `docker exec -i salus_quickstart_server salus ...`.)*

Provisione um realm pronto (`examples/community-demo-bootstrap.json` para `acme`, `examples/wally-west-bootstrap.json` para o Wally West CI/CD ou `examples/lastro-bootstrap.json` para o Lastro):

```bash
set -a && . ./.env && set +a
mkdir -p ./out-creds

salus bootstrap apply \
  --url http://127.0.0.1:8460 \
  --setup-token "${IAM_BOOTSTRAP_SETUP_TOKEN}" \
  --file examples/community-demo-bootstrap.json \
  --out-creds ./out-creds
```

Com o bootstrap aplicado, abra `http://127.0.0.1:8460/t/acme/login` no navegador usando as credenciais gravadas em `./out-creds/salus-agent-creds.json`, ou consulte o portal interativo da API em `http://127.0.0.1:8460/docs` (`?lang=pt` ou `?lang=en`) e `http://127.0.0.1:8460/openapi.yaml`. Para emitir um token pós-quântico com DPoP e validá-lo offline:

```bash
CLIENT_ID="$(jq -r '.client_id' ./out-creds/salus-agent-creds.json)"
CLIENT_SECRET="$(jq -r '.client_secret' ./out-creds/salus-agent-creds.json)"
DPOP_SEED="$(jq -r '.dpop_seed_hex' ./out-creds/salus-agent-creds.json)"
ISSUER="$(jq -r '.issuer' ./out-creds/salus-agent-creds.json)"
AUD="$(jq -r '.audience' ./out-creds/salus-agent-creds.json)"

curl -fsS "${ISSUER}/.well-known/pqc-jwks.json" > ./out-creds/pqc-jwks.json

EXCHANGE="$(salus token exchange \
  --issuer "${ISSUER}" \
  --client-id "${CLIENT_ID}" \
  --client-secret "${CLIENT_SECRET}" \
  --audience "${AUD}" \
  --dpop \
  --seed-hex "${DPOP_SEED}")"

TOKEN="$(printf '%s' "${EXCHANGE}" | jq -r '.token.access_token')"
salus verify token --token "${TOKEN}" --jwks-file ./out-creds/pqc-jwks.json --issuer "${ISSUER}" --audience "${AUD}" | jq .
salus kat-bench --iterations 200 | jq .
```

## Por Que Existem Quatro Formatos de Credencial

Uma assinatura `ML-DSA-65` tem `3.309 B` brutos (`4.412` caracteres Base64URL), e uma assinatura composta RFC 10073 (`MLDSA65-Ed25519-SHA512`) tem `3.373 B` (`4.498` caracteres Base64URL). Gravar assinaturas pós-quânticas em cookies rompe o limite de `4.096 B` dos navegadores (RFC 6265bis). Somar um JWT PQC (`~5,1 KB`) com um cabeçalho DPoP `ML-DSA-65` (`~8 KB`) também passa de `13 KB` por requisição, causando erro `HTTP 431` ou `502` em proxies reversos como NGINX ou Envoy.

Por isso o formato varia conforme o canal físico:

| Canal | Formato em Trânsito | Tamanho Médio | Verificação |
|---|---|---|---|
| **Sessões no navegador** | Cookie opaco Phantom de 256 bits (`sovereign_iam_sid`, `HttpOnly; SameSite=Lax`) | `~135 B` | Busca `SHA-256` em `authn.sessions` (`< 0,1 ms`) |
| **RPs OIDC padrão** (GitLab / Grafana / K8s) | JWT de 3 partes `Ed25519` (RFC 9864) ou `EdDSA` | `~650 B` | `GET /t/{slug}/.well-known/jwks.json` |
| **Microsserviços S2S e runners CI** | JWS de 3 partes RFC 10073 `MLDSA65-Ed25519-SHA512` ou RFC 9964 `ML-DSA-65` `AKP` (mantendo o híbrido legado de 4 partes) | `~5,0 KB` | Offline `< 0,25 ms` (`iam-pqc-sdk` ou Go puro `circl`) via `/.well-known/pqc-jwks.json` |
| **S2S com DPoP** (`require_dpop = true`) | JWT RFC 10073 + DPoP `Ed25519`, ou JWT compacto `~680 B` (`cnf.jkt`) + DPoP `ML-DSA-65` | `5,6-7,3 KB` (`< 8.192 B`) | `iam_pqc_sdk::verify_dpop_proof` (`jkt == cnf.jkt` + `ath` + `jti` único) |

### Escopo atual e limites abertos

Antes de abrir portas TCP, `iam-server` e `iam-worker` executam autotestes determinísticos (`verify_nist_kats()`) contra digests `SHA3-256` fixos e abortam o boot em qualquer divergência. Client apps validam `allowed_audiences` em `client_credentials` e RFC 8693 `token-exchange` (`400 invalid_target`), com suporte a rotação imediata de segredo (`:rotate-secret`) e revogação lógica (`DELETE /apps/{client_id}`).

Na federação com IdPs externos (OIDC/LDAPS), a garantia criptográfica do login inicial permanece limitada às chaves clássicas (`RS256`/`ES256`) do provedor upstream. Alta disponibilidade multi-réplica em Kubernetes (`k8s/`, `PodSecurity: restricted`, PgBouncer transacional e rate-limit distribuído em PostgreSQL), replicação automática WORM S3 Object Lock `SLH-DSA-SHAKE-128f` + Syslog RFC 5424 sobre TLS 1.3 e rotação online sem downtime da Master Seed raiz (`salus keys rewrap-master`) estão entregues na `v1.3.0` ([Guia HA, PgBouncer e WORM S3](docs/ha-pgbouncer-worm-s3-guide.md)). Redirect federado no browser (`idp_hint`), SPA administrativa, HTTP/3 e adaptador PKCS#11 HSM seguem no roadmap; veja [Roadmap e Limites](docs/02-operacao-e-deploy/roadmap-limites-e-features.md).

## Arquitetura e Crates do Workspace

```mermaid
flowchart TB
    WEB["Browser Hosted Login UI (Phantom Cookie 135B + Passkeys)"] --> SRV
    RP["RPs OIDC e Servicos S2S (Ed25519 / RFC 10073 / AKP + DPoP)"] --> SRV
    CLI["salus-cli (Quickstart / Bootstrap / Verify Offline / KAT Bench)"] --> SRV

    subgraph Runtime["Binarios (:8460 REST/OIDC · :8461 gRPC AuthZ · 127.0.0.1:8462 Metricas)"]
        SRV["iam-server"]
        WRK["iam-worker (Outbox SKIP LOCKED + Ancoras WORM SLH-DSA)"]
    end

    subgraph BoundedContexts["Bounded Contexts (crates/bc-* · Zero Import Cruzado)"]
        BC["bc-tenants · bc-bot-defense · bc-authn-oidc · bc-federation-scim · bc-authz-zanzibar · bc-audit-worm"]
    end

    subgraph Kernel["Shared Kernel e SDK Consumidor"]
        KRN["kernel-types · kernel-pqc · kernel-http-guard · kernel-vault · kernel-outbox · kernel-observability · iam-pqc-sdk"]
    end

    SRV --> BoundedContexts
    WRK --> BoundedContexts
    BoundedContexts --> Kernel
    BoundedContexts --> PG["PostgreSQL 16 (:8469 · 7 Schemas Isolados / 29 Tabelas / V1..V11)"]
    Kernel --> VLT["LocalSealedVault (0600) ou Vault / OpenBao HTTP KV v2"]
```

| Crate / Binário | Responsabilidade |
|---|---|
| `kernel-pqc` / `iam-pqc-sdk` | FIPS 203/204/205, X-Wing, envelopes `MAL-BIND` v2, RFC 10073/9964/9864, KATs cravados, CBOM CycloneDX 1.6 e verificador offline sem banco. |
| `kernel-vault` / `kernel-http-guard` | `HttpKvVaultAdapter` + `LocalSealedVaultAdapter`, cliente WAN anti-SSRF com DNS pinning e cliente LAN restrito por CIDR. |
| `kernel-outbox` / `kernel-observability` / `kernel-types` | Fila `FOR UPDATE SKIP LOCKED` CloudEvents, tracing JSON, métricas Prometheus, probes `/health` e `/ready` e IDs tipados (`Zookie`, `TenantId`). |
| `bc-tenants` / `bc-bot-defense` | Bootstrap raiz, ciclo de vida de tenants/apps (`allowed_audiences`), rotação de chaves e proteção anti-bot em 3 níveis antes do banco (zero CAPTCHA visual). |
| `bc-authn-oidc` / `bc-federation-scim` | Semáforo Argon2id, Hosted Login & Consent UI, Passkeys, TOTP atômico, OAuth 2.1 PAR/PKCE/DPoP, RFC 8693, vínculo IdP sem auto-merge e offboarding atômico SCIM 2.0. |
| `bc-authz-zanzibar` / `bc-audit-worm` | Compilador DAG + avaliação ReBAC/RBAC/ABAC `Bounded-BFS` em `< 2 ms` com `Zookie`, mais trilha `SHA3-256` ancorada em `SLH-DSA-SHAKE-128f`. |
| `iam-server` / `iam-worker` / `salus-cli` | Servidor HTTP/gRPC, worker assíncrono de outbox/WORM e CLI operacional `salus`. |

## Acoplando Consumidores (Wally West e Serviços Poliglotas)

Para o **Wally West CI/CD**, rode `salus bootstrap apply --file examples/wally-west-bootstrap.json --out-creds ./out-creds`. O comando cria o realm `wally` (`wally-west-console` + `wally-west-s2s-pqc` com `allowed_audiences: ["wally-west-api", "sovereign-iam-api"]`) e grava `./out-creds/wally-s2s.env` (`0600`) pronto para `WALLY_SALUS_*`; receita completa em [Wally West / Aegis / Lastro](docs/05-integracao-de-produtos/wally-west-aegis-e-novos-produtos.md). Exemplos para Node.js / Python / Go / Rust estão em [Plugar o Salus em 5 Minutos](docs/05-integracao-de-produtos/plugar-salus-em-5-minutos-nodejs-python-go-rust.md).

Serviços em Rust validam JWS pós-quânticos e provas RFC 9449 DPoP offline com `iam-pqc-sdk`:

```rust
use chrono::Utc;
use iam_pqc_sdk::{
    SdkVerifyError, TokenVerificationOptions, verify_dpop_proof, verify_pqc_access_token,
};
use kernel_pqc::{JwtClaims, PqcJwksDocument};

pub fn verify_pqc_call(
    access_token: &str,
    dpop_proof: &str,
    http_method: &str,
    http_url: &str,
    cached_pqc_jwks: &PqcJwksDocument,
) -> Result<JwtClaims, SdkVerifyError> {
    let now = Utc::now();
    let opts = TokenVerificationOptions::new(
        "https://iam.example.internal:8460/t/acme-prod",
        "orders-core-api",
        now,
    );
    let claims = verify_pqc_access_token(access_token, cached_pqc_jwks, &opts)?;
    let expected_jkt = claims.cnf.as_ref().map(|c| c.jkt.as_str());
    verify_dpop_proof(dpop_proof, http_method, http_url, Some(access_token), expected_jkt, now, 60)?;
    Ok(claims)
}
```

## Deploy em Produção e Variáveis Essenciais

Ambientes produtivos usam `docker-compose.yml` (`IAM_VAULT_MODE=http_kv_v2` conectado ao Vault/OpenBao, checagem fail-closed `${VAR:?}` e `deploy/preflight-check.sh`). Template completo: [`.env.example`](.env.example).

```bash
cp .env.example .env
# Preencha segredos de 256 / 512 bits em .env (chmod 0600), valide e suba:
./deploy/preflight-check.sh
docker compose config -q
docker compose up -d

# Backup PostgreSQL 16 assinado por SHA-256 e conferência não destrutiva de restore:
DATABASE_URL="postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@127.0.0.1:8469/${POSTGRES_DB}?sslmode=prefer" \
  ./scripts/db-backup.sh --tag prod-snapshot
./scripts/db-restore.sh --verify-only --backup-dir ./backups
```

| Variável | Obrigatória | Padrão | Finalidade |
|---|---|---|---|
| `POSTGRES_PASSWORD` | Sim | Nenhum | Senha `scram-sha-256` do PostgreSQL 16. |
| `IAM_PQC_MASTER_SEED_HEX` | Sim | Nenhum | Seed mestra (`>= 128` chars hex / `64 B`) para derivar KEK raiz e chaves WORM. |
| `IAM_BOOTSTRAP_SETUP_TOKEN` | Sim | Nenhum | Token validado em tempo constante em `POST /api/v1/bootstrap` (`X-Bootstrap-Token`). |
| `IAM_BOT_DEFENSE_HMAC_SECRET` | Sim | Nenhum | Chave (`>= 32 B`) que assina desafios stateless anti-bot de Tier 0. |
| `IAM_VAULT_MODE` | Não | `http_kv_v2` | `http_kv_v2` (Vault / OpenBao via `IAM_VAULT_URL` + `IAM_VAULT_TOKEN`) ou `local_sealed_file`. |
| `IAM_ISSUER_BASE_URL` | Não | `https://localhost:8460` | URL base externa emitida no claim `iss` e no OIDC Discovery. |
| `IAM_TLS_ENABLED` | Não | `false` | Ativa TLS 1.3 `X25519MLKEM768` nativo em `:8460` e `:8461` com certificados montados. |

## Documentação (`32` Guias Bilíngues) e Validação Local

Os guias em português ficam em `docs/` ([docs/manifest.json](docs/manifest.json)) e os guias em inglês em `docs/en/` ([docs/en/manifest.json](docs/en/manifest.json)):

| Trilha | Guias (`docs/`) |
| :--- | :--- |
| **1. Arquitetura** | [Introdução e Arquitetura](docs/01-visao-geral/introducao-e-arquitetura.md) · [Contrato como Engine IAM Central](docs/01-visao-geral/salus-engine-iam-central-para-produtos-novos.md) · [ARCHITECTURE-SPINE.md](ARCHITECTURE-SPINE.md) |
| **2. Operação** | [Quickstart em 60s](docs/02-operacao-e-deploy/quickstart-60s-salus-cli-e-hosted-login.md) · [Docker Compose e Variáveis](docs/02-operacao-e-deploy/instalacao-docker-compose-e-variaveis.md) · [TLS PQC e Probes](docs/02-operacao-e-deploy/tls-pqc-preflight-e-probes.md) · [Backup e Upgrade](docs/02-operacao-e-deploy/backup-restore-upgrade-e-rotacao.md) · [Hardening de Container](docs/02-operacao-e-deploy/hardening-container-preflight-e-dockerfile.md) · [PostgreSQL 7 Schemas](docs/02-operacao-e-deploy/modelo-postgresql-7-schemas.md) · [Roadmap e Limites](docs/02-operacao-e-deploy/roadmap-limites-e-features.md) |
| **3. OAuth 2.1 e Diretório** | [OAuth 2.1 PAR/PKCE](docs/03-autenticacao-oauth-e-diretorio/oauth21-par-pkce-refresh-e-introspect.md) · [Passkeys](docs/03-autenticacao-oauth-e-diretorio/passkeys-webauthn-fido2.md) · [Sessões Phantom](docs/03-autenticacao-oauth-e-diretorio/login-phantom-argon2-e-sessoes.md) · [Diretório Admin](docs/03-autenticacao-oauth-e-diretorio/diretorio-usuarios-admin.md) · [Offboarding SCIM 2.0](docs/03-autenticacao-oauth-e-diretorio/scim-provisioning-e-offboarding.md) · [Federação IdP](docs/03-autenticacao-oauth-e-diretorio/federacao-idps-e-anti-auto-merge.md) |
| **4. Criptografia Pós-Quântica** | [X-Wing / RFC 10073 / DPoP](docs/04-criptografia-pos-quantica/padrao-auth-2027-xwing-rfc10073-e-dpop.md) · [KATs e CBOM](docs/04-criptografia-pos-quantica/kats-cbom-suites-e-health.md) · [Split-Token](docs/04-criptografia-pos-quantica/split-token-phantom-eddsa-hibrido.md) · [Envelope Vault](docs/04-criptografia-pos-quantica/envelope-vault-master-seed-e-rotacao-de-chaves.md) · [Ledger WORM SLH-DSA](docs/04-criptografia-pos-quantica/worm-hash-chain-e-slh-dsa.md) |
| **5. Integração de Produtos** | [Cookbook Poliglota em 5 Minutos](docs/05-integracao-de-produtos/plugar-salus-em-5-minutos-nodejs-python-go-rust.md) · [RPs OIDC (GitLab / Grafana / K8s)](docs/05-integracao-de-produtos/oidc-relying-parties-gitlab-grafana-k8s.md) · [S2S e `iam-pqc-sdk`](docs/05-integracao-de-produtos/s2s-iam-pqc-sdk-rfc8693-e-zanzibar.md) · [Zanzibar e Zookie](docs/05-integracao-de-produtos/zanzibar-schema-tuples-check-e-zookie.md) · [Wally West / Aegis / Lastro](docs/05-integracao-de-produtos/wally-west-aegis-e-novos-produtos.md) |
| **6. API e Segurança** | [Payloads Práticos e Erros](docs/06-referencia-api-e-seguranca/referencia-pratica-api-payloads-e-erros.md) · [HTTP / gRPC / Métricas](docs/06-referencia-api-e-seguranca/contrato-http-grpc-probes-e-metricas.md) · [Tiers BotDefense](docs/06-referencia-api-e-seguranca/botdefense-tiers-e-attestacao.md) · [openapi-v1.yaml](docs/contracts/openapi-v1.yaml) · [CHANGELOG.md](CHANGELOG.md) |

Checagem local do workspace:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

## Contribuição e Licença

Leia [CONTRIBUTING.md](CONTRIBUTING.md) antes de abrir um Pull Request e siga o fluxo privado em [SECURITY.md](SECURITY.md) para reportar vulnerabilidades. Licenciado sob [Apache-2.0](LICENSE).

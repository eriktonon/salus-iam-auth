**Idioma:** Português (Brasil) | [English](README.md)

# Salus IAM Auth (`v1.2.1` — Referência Pós-Quântica Auth 2027)

**Salus IAM Auth** é um plano de controle Pós-Quântico Multi-Tenant de Identity & Access Management (IAM), Primary Identity Provider (IdP) OAuth 2.1 / OIDC / FIDO2 Passkeys com Hosted Login & Consent UI Zero-CDN WCAG 2.1 AA, Federation Broker SCIM 2.0 e Motor Híbrido de Autorização Google Zanzibar (`RBAC O(1) + ReBAC Bounded-BFS + ABAC Caveats + Zookie`), construído em **Rust 2024** e **PostgreSQL 16** sob licença **Apache-2.0**.

A superfície pública de produto e API utiliza o nome **Salus IAM Auth**, enquanto as crates internas do workspace (`sovereign-iam`, `iam-server`, `iam-worker`, `iam-pqc-sdk`), o CLI operacional (`salus` em `bins/salus-cli`), a faixa dedicada de portas (`:8460..8469`) e o cookie de sessão web (`sovereign_iam_sid`) preservam identificadores estáveis de runtime para os sistemas consumidores.

O Salus IAM Auth atua como autoridade central de identidade (IdP) e Policy Decision Point (PDP). Aplicações consumidoras integram-se como Relying Party (RP) e Policy Enforcement Point (PEP): validam tokens offline, aplicam invariantes locais de domínio e delegam hashing de senha, emissão de sessão, rotação de chaves e avaliação Zanzibar ao Salus. Consulte [docs/contracts/salus-consumer-contract.md](docs/contracts/salus-consumer-contract.md) e [docs/04-criptografia-pos-quantica/padrao-auth-2027-xwing-rfc10073-e-dpop.md](docs/04-criptografia-pos-quantica/padrao-auth-2027-xwing-rfc10073-e-dpop.md).

| Atributo | Valor |
|---|---|
| Versão | `1.2.1` (Referência Pós-Quântica Auth 2027) |
| Licença | [Apache-2.0](LICENSE) |
| Toolchain | Rust `1.88+` (`edition = "2024"`), workspace de 16 membros, `#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]` |
| Banco de Dados | PostgreSQL `16` (`:8469`, 7 schemas isolados, 27 tabelas, `V1..V10` + rollbacks, zero FKs ou `JOIN`s cross-schema) |
| Criptografia Pós-Quântica | NIST FIPS 203 (`ML-KEM-768/1024`) + **CFRG X-Wing** + **NIST SP 800-227 `MAL-BIND` v2**, FIPS 204 (`ML-DSA-65`, `fips204 0.5.2`) + **RFC 10073** (`id-MLDSA65-Ed25519-SHA512`) + **RFC 9964 `AKP`**, FIPS 205 (`SLH-DSA-SHAKE-128f`), TLS 1.3 `X25519MLKEM768` (`rustls` + `aws-lc-rs`) |
| Clássica & Sender-Constrained | `ed25519-dalek 3.0.0` (**RFC 9864 `Ed25519`**), `x25519-dalek 3.0.0`, **RFC 9449 DPoP** (orçamento HTTP `< 8.192 B`), Passkeys COSE `-49`, `AES-256-GCM`, `Argon2id` (`64 MiB`, `t=3`, `p=1`), `Zeroizing<T>` |
| Topologia de Runtime | Monólito modular (`:8460` HTTPS REST/OIDC/SCIM + Hosted Login UI + Portal Interativo `/docs`, `:8461` HTTP/2 gRPC AuthZ, `127.0.0.1:8462` `/metrics`) + `salus-cli` |

### Estado da Implementação

| Capacidade | Estado | Referência |
|---|---|---|
| ✅ Bootstrap Declarativo 1-Comando para Wally West CI/CD (`examples/wally-west-bootstrap.json`, `<slug>-s2s.env` `0600`), Fix de Índice B-Tree PQC no PG16 (`V10` + `initdb` ordenado `01_V1..10_V10`) e Esteira GHCR de Release | Implementado (`v1.2.1`) | [examples/wally-west-bootstrap.json](examples/wally-west-bootstrap.json) |
| ✅ Ciclo de Vida de Client Apps (`PATCH`/`DELETE /apps/{client_id}`, `:rotate-secret`) e Enforcement `allowed_audiences` em S2S/Token-Exchange (`400 invalid_target`) | Implementado (`v1.2.0`) | [docs/contracts/openapi-v1.yaml](docs/contracts/openapi-v1.yaml) |
| ✅ Portal Interativo Zero-CDN da API (`GET /docs`), OpenAPI 3.1 Live (`GET /openapi.yaml`, `50` rotas), Protobuf gRPC AuthZ v1 e Spine (`AD-01..AD-14`) | Implementado (`v1.1.1`) | [docs/contracts/openapi-v1.yaml](docs/contracts/openapi-v1.yaml) |
| ✅ Núcleo PQC Auth 2027: CFRG X-Wing, NIST SP 800-227 `MAL-BIND` v2, RFC 10073, RFC 9964 `AKP`, RFC 9864 `Ed25519`, KATs `SHA3-256` determinísticos | Implementado (`v1.1.0`) | [docs/04-criptografia-pos-quantica/padrao-auth-2027-xwing-rfc10073-e-dpop.md](docs/04-criptografia-pos-quantica/padrao-auth-2027-xwing-rfc10073-e-dpop.md) |
| ✅ OAuth 2.1 Pós-Quântico Sender-Constrained: RFC 9449 DPoP (`PAR -> Code -> Refresh -> cnf.jkt`) e Orçamento HTTP `< 8.192 B` | Implementado (`v1.1.0`) | [crates/iam-pqc-sdk/src/application/dpop_verifier.rs](crates/iam-pqc-sdk/src/application/dpop_verifier.rs) |
| ✅ Hosted Login & OIDC Consent UI Zero-CDN WCAG 2.1 AA (`/t/{slug}/login`, `/t/{slug}/oauth2/authorize`, `authn.oidc_consents`, Passkeys COSE `-49`, TOTP atômico) | Implementado (`v1.1.0`) | [docs/02-operacao-e-deploy/quickstart-60s-salus-cli-e-hosted-login.md](docs/02-operacao-e-deploy/quickstart-60s-salus-cli-e-hosted-login.md) |
| ✅ Quickstart `< 60 s` sem Vault externo (`LocalSealedVaultAdapter`, `docker-compose.quickstart.yml`, `bins/salus-cli`) e Restore Fail-Closed (`scripts/db-restore.sh`) | Implementado (`v1.1.0`) | [docker-compose.quickstart.yml](docker-compose.quickstart.yml) |
| ✅ Consumidores Poliglotas de Referência: Lastro (Go `cloudflare/circl` `28,4 µs` + Agente Rust `ML-DSA-65` DPoP) e Wally West CI/CD | Implementado (`v1.1.0`) | [docs/05-integracao-de-produtos/wally-west-aegis-e-novos-produtos.md](docs/05-integracao-de-produtos/wally-west-aegis-e-novos-produtos.md) |
| 🚧 Login Federado Upstream por Redirect (`idp_hint`), Console Web Admin SPA, Exportador S3 WORM, HTTP/3 e Adaptador PKCS#11 HSM | Planejado (Roadmap) | [docs/02-operacao-e-deploy/roadmap-limites-e-features.md](docs/02-operacao-e-deploy/roadmap-limites-e-features.md) |

---

## Por Que o Salus IAM Auth

### 1. Barreira de `4.096 B` em Cookies e Orçamento `< 8.192 B` em Cabeçalhos DPoP (`AD-04`, `AD-11`, `AD-12`)

Uma assinatura NIST FIPS 204 `ML-DSA-65` mede `3.309 B` (`4.412` caracteres Base64URL), e uma assinatura composta não-separável **RFC 10073** (`id-MLDSA65-Ed25519-SHA512`, OID `1.3.6.1.5.5.7.6.48`) mede `3.373 B` (`4.498` caracteres Base64URL). Gravar assinaturas pós-quânticas em cookies estoura o teto de `4.096 B` dos navegadores (`draft-ietf-httpbis-rfc6265bis-22`). Por outro lado, empilhar um access token PQC (`~5,1 KB`) com uma prova **RFC 9449 DPoP** `ML-DSA-65` (`~7,3..8,2 KB`) ultrapassa `13 KB` de cabeçalhos HTTP, gerando falhas `HTTP 431 Request Header Fields Too Large` ou `502 Bad Gateway` em proxies NGINX, Envoy e AWS ALB.

O Salus coordena quatro modalidades de credenciais calibradas para os limites físicos de cada canal:

| Modalidade de Credencial | Consumidor Alvo | Formato e Tamanho em Trânsito | Verificação |
|---|---|---|---|
| **1. Phantom Session Cookie** | Hosted Login UI, Web SPAs e Mobile BFFs | Token opaco CSPRNG de 256 bits (`43` chars Base64URL, `~135 B` em `Set-Cookie: sovereign_iam_sid`, `HttpOnly; [Secure;] SameSite=Lax`) | Busca `SHA-256` em `authn.sessions` (`Index Only Scan`, `< 0,1 ms`) |
| **2. Classical / Compact `at+jwt`** | RPs OIDC padrão (GitLab, Grafana, K8s, Lastro Web) e portadores DPoP PQC | JWS de 3 partes (`alg: "Ed25519"` RFC 9864 ou `"EdDSA"`, `~620..680 B`, podendo carregar `cnf.jkt` pós-quântico) | `GET /t/{slug}/.well-known/jwks.json` (`OKP` `Ed25519`) |
| **3. JWS PQC Auth 2027 (3 partes)** | Microsserviços S2S, runners CI e agentes IA (RFC 9068 `at+jwt`) | JWS de 3 partes **RFC 10073** `MLDSA65-Ed25519-SHA512` (`3.373 B` sig sobre `M'` `SHA-512` com subchave `Ed25519` isolada) ou **RFC 9964 `AKP`** `ML-DSA-65` (`~4,9..5,1 KB`, TTL `60..900 s`) | Offline Zero-DB (`< 0,25 ms` Rust `iam-pqc-sdk` / `28,4 µs` Go puro `circl`) via `/.well-known/pqc-jwks.json` (`akp_keys`) |
| **4. Sender-Constrained DPoP** | S2S Zero-Trust e agentes autônomos (`require_dpop = true`) | `at+jwt` RFC 10073 + `DPoP` `Ed25519` (`~5,6 KB` `< 8.192 B`), ou `at+jwt` compacto `~680 B` (`cnf.jkt`) + `DPoP` `ML-DSA-65` `AKP` (`~7.265 B` material criptográfico 1x) | `iam_pqc_sdk::verify_dpop_proof` / Go `salus.DPoPVerifier` (`jkt == cnf.jkt`, `ath`, `jti` single-use) |

*(Tokens híbridos legados de 4 partes `SovereignHybridPQC` da `v1.0.0` permanecem suportados na emissão e verificação.)*

### 2. CFRG X-Wing, NIST SP 800-227 `MAL-BIND` v2 e KATs Determinísticos (`AD-02`, `AD-13`)

O acordo híbrido efêmero implementa **CFRG X-Wing** (`draft-connolly-cfrg-xwing-kem-11`: `ML-KEM-768 + X25519`, chave pública de `1.216 B`, ciphertext de `1.120 B`, combinador `SHA3-256(ss_M || ss_X || ct_X || pk_X || 0x5c2e2f2f5e5c)`). Para o armazenamento multi-tenant de longo prazo em `kernel-vault` (`HttpKvVaultAdapter` para HashiCorp Vault / OpenBao KV v2, ou `LocalSealedVaultAdapter` standalone `0700`/`0600`), o `ENVELOPE_VERSION_V2` cumpre **NIST SP 800-227 `MAL-BIND-K-CT` e `MAL-BIND-K-PK`** vinculando `SHA3-256(ek_mlkem) || SHA3-256(ct_mlkem)` ao `HKDF-SHA3-256` e autenticando o AAD canônico do tenant no `AES-256-GCM`.

No boot antes de abrir portas TCP, `iam-server` e `iam-worker` executam `kernel_pqc::verify_nist_kats()` com **zero chamadas ao CSPRNG do SO**, comparando `ML-KEM-768` (incluindo rejeição implícita `FO`), `ML-KEM-1024`, `ML-DSA-65` (`fips204 0.5.2`), `SLH-DSA-SHAKE-128f`, `X-Wing` e `RFC 10073` contra digests `SHA3-256` determinísticos em `< 150 ms`.

### 3. Hosted Login Zero-CDN WCAG 2.1 AA, Passkeys COSE `-49` e BotDefense 3-Tiers (`AD-05`, `AD-14`)

O `iam-server` renderiza server-side o fluxo de Login, Passkeys WebAuthn (`alg: -8` `Ed25519` e `alg: -49` `ML-DSA-65` `AKP`), TOTP atômico (`totp_last_used_step` anti-replay RFC 6238 §5.2) e Consentimento OIDC (`authn.oidc_consents`, `first_party_skip_consent`) em `/t/{slug}/login` e `/t/{slug}/oauth2/authorize`, com CSP restrito a `'self'` e zero CDNs externos.

As rotas públicas são filtradas antes do pool PostgreSQL pelo `bc-bot-defense` (**WCAG 2.2 SC 3.3.8 AA**, zero CAPTCHA visual, zero PoW brute-force): Tier 0 (`< 0,1 ms`) aplica rate-limit sliding-window e nonces `HMAC-SHA-256` vinculados ao tier; Tier 1 (`< 0,25 ms`, seguro sem WAN) verifica atestações de dispositivo `Ed25519 + ML-DSA-65`, Passkeys ou tokens **RFC 9578 Privacy Pass**; Tier 2 (`<= 1.500 ms`) isola adaptadores externos sob cliente HTTP anti-SSRF e circuit breaker.

### 4. Sete Schemas Isolados no PostgreSQL 16, Zanzibar `< 2 ms` e WORM `SLH-DSA` (`AD-03`, `AD-08`, `AD-10`)

A persistência divide o PostgreSQL 16 em **7 schemas isolados** (`kernel`, `tenants`, `defense`, `authn`, `federation`, `authz`, `audit`) somando **27 tabelas** (`migrations/V1..V10`, incluindo o fix `V10` de overflow B-Tree `INCLUDE` para chaves de dispositivo `ML-DSA-65` de `1.952 B`), com tetos rígidos de conexões (`iam-server <= 20`, `iam-worker <= 8`), semáforo Argon2id de `512 MiB`, avaliação de grafos Zanzibar `Bounded-BFS` em `p95 < 2 ms` com consistência causal `Zookie (u64)` e cadeia de auditoria `SHA3-256` ancorada assincronamente pelo `iam-worker` com **NIST FIPS 205 `SLH-DSA-SHAKE-128f`** (`17.088 B`).

---

## Arquitetura do Sistema

```mermaid
flowchart TB
    subgraph Consumers["Clientes, Relying Parties, Operadores e IdPs Upstream"]
        WEB["Browser Hosted Login UI WCAG 2.1 AA (Phantom Cookie 135B + Passkeys COSE -8/-49)"]
        OIDCRP["RPs OIDC: Lastro Web, GitLab, Grafana, K8s (JWT Ed25519 / EdDSA 3 partes)"]
        S2S["Microsservicos S2S e Agentes: Lastro Agent, Wally West (RFC 10073 / AKP + DPoP < 8KB)"]
        CLI["Operadores e Quickstart (salus-cli + db-backup.sh / db-restore.sh)"]
        IDPS["Upstream IdPs: Entra ID, AD LDAPS :636, GitHub, Google"]
    end

    subgraph Runtime["Composition Roots (:8460..8462 + CLI)"]
        SRV["iam-server (:8460 HTTPS REST/OIDC/SCIM/Hosted UI + :8461 gRPC AuthZ + :8462 /metrics)"]
        WRK["iam-worker (Daemon Background: Outbox SKIP LOCKED + SLH-DSA WORM)"]
        SCLI["salus-cli (Quickstart Init, Bootstrap Declarativo, DPoP, Verify Offline e KAT Bench)"]
    end

    subgraph Contexts["Bounded Contexts (crates/bc-* | Zero Cross-Import)"]
        BCT["bc-tenants (schema: tenants)"]
        BCD["bc-bot-defense (schema: defense)"]
        BCA["bc-authn-oidc (schema: authn | DPoP, Consent UI, TOTP Step)"]
        BCF["bc-federation-scim (schema: federation)"]
        BCZ["bc-authz-zanzibar (schema: authz)"]
        BCW["bc-audit-worm (schema: audit)"]
    end

    subgraph SharedKernel["Shared Kernel e SDK Offline (crates/kernel-* + iam-pqc-sdk)"]
        KP["kernel-pqc (FIPS 203/204/205 + X-Wing + RFC 10073/9964/9864 + KATs Cravados)"]
        KHG["kernel-http-guard (PublicWanClient Anti-SSRF + SovereignLanClient)"]
        KV["kernel-vault (Envelope MAL-BIND v2 + HttpKvVaultAdapter + LocalSealedVaultAdapter)"]
        KO["kernel-outbox (schema: kernel | CloudEvents v1.0 + DLQ)"]
        KOB["kernel-observability + kernel-types"]
        SDK["iam-pqc-sdk (Verificador Offline Zero-DB JWS, Hibrido e DPoP < 0.25 ms)"]
    end

    subgraph Backing["Persistencia e Cofres de Segredos"]
        PG["PostgreSQL 16 (:8469 | 7 Schemas Isolados / 27 Tabelas / V1..V10)"]
        VAULT["LocalSealedVault (0600 Standalone) OU HTTP KV v2 (Vault / OpenBao)"]
    end

    WEB --> SRV
    OIDCRP --> SRV
    S2S --> SRV
    S2S -.-> SDK
    CLI --> SCLI
    SCLI --> SRV
    SCLI --> SDK
    SDK --> KP

    SRV --> BCD
    SRV --> BCT
    SRV --> BCA
    SRV --> BCF
    SRV --> BCZ
    SRV --> BCW

    WRK --> KO
    WRK --> BCW
    WRK --> BCF
    WRK --> BCT
    WRK --> BCD

    Contexts --> SharedKernel
    BCF --> IDPS
    Contexts --> PG
    KO --> PG
    KV --> VAULT
```

---

## Quickstart Comunitário em `< 60 Segundos` (`salus-cli` + `LocalSealedVaultAdapter`)

Suba e valide o Salus IAM Auth localmente sem instalar HashiCorp Vault ou OpenBao externo. Guia completo: [docs/02-operacao-e-deploy/quickstart-60s-salus-cli-e-hosted-login.md](docs/02-operacao-e-deploy/quickstart-60s-salus-cli-e-hosted-login.md).

### 1. Gerar `.env` CSPRNG (`0600`) e Subir a Stack Standalone

```bash
git clone https://github.com/eriktonon/salus-iam-auth.git
cd salus-iam-auth

# Gera .env 0600 com IAM_VAULT_MODE=local_sealed_file e segredos CSPRNG
salus quickstart init

# Sobe PostgreSQL 16 (:8469), iam-server (:8460/:8461/:8462) e iam-worker
docker compose -f docker-compose.quickstart.yml up -d --build

curl -fsS http://127.0.0.1:8460/health | jq '{status, pqc_kat_verified, active_suites}'
```

*(Caso não tenha o binário `salus` no host, execute `docker exec -i salus_quickstart_server salus ...` após subir o Compose.)*

### 2. Aplicar Manifesto Declarativo (`community-demo` ou `lastro`)

```bash
set -a && . ./.env && set +a
mkdir -p ./out-creds

# Realm de demonstração ('acme') — ou use examples/lastro-bootstrap.json / examples/wally-west-bootstrap.json
salus bootstrap apply \
  --url http://127.0.0.1:8460 \
  --setup-token "${IAM_BOOTSTRAP_SETUP_TOKEN}" \
  --file examples/community-demo-bootstrap.json \
  --out-creds ./out-creds
```

### 3. Autenticar via Hosted Login, Passkeys e Consentimento OIDC

Abra `http://127.0.0.1:8460/t/acme/login` no navegador (ou aponte um cliente OAuth 2.1 PKCE `S256` para `http://127.0.0.1:8460/t/acme/oauth2/authorize`) usando as credenciais iniciais gravadas em `./out-creds/salus-agent-creds.json`.

### 4. Emitir Token PQC com DPoP, Verificar Offline e Medir KATs

```bash
CLIENT_ID="$(jq -r '.client_id' ./out-creds/salus-agent-creds.json)"
CLIENT_SECRET="$(jq -r '.client_secret' ./out-creds/salus-agent-creds.json)"
DPOP_SEED="$(jq -r '.dpop_seed_hex' ./out-creds/salus-agent-creds.json)"
ISSUER="$(jq -r '.issuer' ./out-creds/salus-agent-creds.json)"
AUD="$(jq -r '.audience' ./out-creds/salus-agent-creds.json)"

curl -fsS "${ISSUER}/.well-known/pqc-jwks.json" > ./out-creds/pqc-jwks.json

# Troca token PQC sender-constrained validando orçamento HTTP < 8.192 B
EXCHANGE="$(salus token exchange \
  --issuer "${ISSUER}" \
  --client-id "${CLIENT_ID}" \
  --client-secret "${CLIENT_SECRET}" \
  --audience "${AUD}" \
  --dpop \
  --seed-hex "${DPOP_SEED}")"

TOKEN="$(printf '%s' "${EXCHANGE}" | jq -r '.token.access_token')"
salus verify token --token "${TOKEN}" --jwks-file ./out-creds/pqc-jwks.json --issuer "${ISSUER}" --audience "${AUD}" | jq .

# Executa KATs determinísticos e benchmark em microssegundos para X-Wing, ML-DSA-65 e RFC 10073
salus kat-bench --iterations 200 | jq .
```

---

## Plugue no Seu Produto em 5 Minutos e Portal Interativo da API (`http://127.0.0.1:8460/docs`)

Com o `iam-server` em execução, navegue por todos os endpoints, headers de autenticação e exemplos `curl` direto no navegador — sem dependências de CDN externo:

| Recurso | URL / Guia | O Que Entrega |
|---|---|---|
| **Portal Interativo da API (HTML5 Zero-CDN)** | `http://127.0.0.1:8460/docs` (`?lang=pt` / `?lang=en`) | Explorador WCAG 2.1 AA embarcado no servidor com busca, snippets poliglotas e gerador de `curl` (`CSP: default-src 'none'` + nonce 128-bit por request). |
| **Especificação OpenAPI 3.1 ao Vivo** | `http://127.0.0.1:8460/openapi.yaml` (alias `/api/v1/openapi.yaml`) | Contrato OpenAPI 3.1 YAML (`48` rotas, `66` schemas) pronto para importar no Bruno, Insomnia, Postman ou geradores de SDK. |
| **Cookbook Plug-and-Play em 5 Minutos** | **[Plugar o Salus em 5 Minutos (Node.js, Python, Go, Rust)](docs/05-integracao-de-produtos/plugar-salus-em-5-minutos-nodejs-python-go-rust.md)** | `salus bootstrap apply` em 1 comando + receitas prontas para **Node.js/Next.js (`jose`)**, **Python/FastAPI (`authlib` + `PyJWT`)**, **Go (`go-oidc` + `cloudflare/circl` `28,4 µs` `ML-DSA-65` `DPoP`)** e **Rust/Axum (`iam-pqc-sdk`)**. |
| **Referência Prática da API e Diagnóstico de Erros** | **[Payloads Práticos e Resolução em 10 Segundos](docs/06-referencia-api-e-seguranca/referencia-pratica-api-payloads-e-erros.md)** | Cola de headers Auth, Request/Response JSON para os 4 grants OAuth 2.1, perfis `< 8 KB` DPoP, Zanzibar, SCIM 2.0 e *"Erro -> Causa -> Como Resolver em 10s"*. |

---

## Implantação de Produção (`HttpKvVaultAdapter` + TLS 1.3 `X25519MLKEM768` + DR Verificado)

Para operação corporativa com `docker-compose.yml` (`IAM_VAULT_MODE=http_kv_v2` conectado a HashiCorp Vault / OpenBao KV v2, `deploy/preflight-check.sh` e TLS 1.3 `X25519MLKEM768`):

```bash
cp .env.example .env
# Preencha segredos CSPRNG em .env (chmod 0600), monte certificados X.509 se IAM_TLS_ENABLED=true e execute:
./deploy/preflight-check.sh
docker compose config -q
docker compose up -d --build

# Gere backup custom verificado por SHA-256 e valide o arquivo sem conexão destrutiva:
DATABASE_URL="postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@127.0.0.1:8469/${POSTGRES_DB}?sslmode=prefer" \
  ./scripts/db-backup.sh --tag prod-snapshot
./scripts/db-restore.sh --verify-only --backup-dir ./backups
```

---

## Integração de Consumidores: Lastro, Microsserviços Rust e Wally West

Receitas completas em [docs/05-integracao-de-produtos/wally-west-aegis-e-novos-produtos.md](docs/05-integracao-de-produtos/wally-west-aegis-e-novos-produtos.md) e [docs/sdk-integration-guide.md](docs/sdk-integration-guide.md).

### 1. Lastro (`backup-control`) — Go Puro `cloudflare/circl` (`28,4 µs`) + Agente Rust `ML-DSA-65` DPoP

Provisione o realm `lastro` (`salus bootstrap apply --file examples/lastro-bootstrap.json --out-creds ./out-creds`), suba o Lastro com `docker compose -f docker-compose.yml -f docker-compose.salus.yml up -d` mapeando `lastro:admin` e `lastro:approver` para login humano Four-Eyes OIDC PKCE `S256` + `nonce`, e envie relatórios via `backup-agent post --salus-creds /etc/lastro/salus-wks01.json` com provas DPoP `ML-DSA-65` (`AKP`) verificadas offline em Go em `28,4 µs`.

### 2. Microsserviços Rust e Agentes IA (`iam-pqc-sdk` + gRPC `:8461`)

Serviços Rust validam tokens JWS de 3 partes RFC 10073 / RFC 9964 `AKP`, tokens de 4 partes `SovereignHybridPQC` e provas RFC 9449 DPoP offline em `< 0,25 ms` sem dependências de banco:

```rust
use chrono::Utc;
use iam_pqc_sdk::{
    SdkVerifyError, TokenVerificationOptions, verify_dpop_proof, verify_pqc_access_token,
};
use kernel_pqc::{JwtClaims, PqcJwksDocument};

pub fn verify_sender_constrained_pqc_call(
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
    verify_dpop_proof(
        dpop_proof,
        http_method,
        http_url,
        Some(access_token),
        expected_jkt,
        now,
        60,
    )?;
    Ok(claims)
}
```

### 3. Wally West CI/CD

Provisione o realm `wally` em 1 comando (`salus bootstrap apply --file examples/wally-west-bootstrap.json --out-creds ./out-creds`), gerando `./out-creds/wally-s2s.env` (`0600`) com `WALLY_SALUS_ISSUER_URL=https://<salus-host>:8460/t/wally`, `WALLY_SALUS_AUDIENCE=wally-west-api`, `WALLY_SALUS_CONTROL_PLANE_AUDIENCE=sovereign-iam-api`, `WALLY_SALUS_CLIENT_ID`, `WALLY_SALUS_CLIENT_SECRET` e `WALLY_SALUS_REQUIRED=true` (`allowed_audiences: ["wally-west-api", "sovereign-iam-api"]`).

---

## Estrutura do Workspace e as 16 Crates / Binários

```text
salus-iam-auth/
├── ARCHITECTURE-SPINE.md                 # Invariantes arquiteturais congeladas (AD-01..AD-14) e fronteiras
├── SPEC.md                               # Capacidades funcionais (CAP-01..CAP-12) e sinais de aceite
├── Cargo.toml                            # Workspace Rust 2024 de 16 membros (dalek 3.0, fips203, fips204 0.5.2, slh-dsa)
├── Dockerfile                            # Build multi-stage rootless endurecido (iam-server, iam-worker, salus-cli)
├── docker-compose.yml                    # Stack Compose corporativa (:8460..8469, HttpKvVaultAdapter, env fail-closed)
├── docker-compose.quickstart.yml         # Stack standalone < 60s (LocalSealedVaultAdapter, zero Vault externo)
├── examples/                             # Manifestos declarativos de bootstrap (community-demo, lastro e wally-west)
├── bins/                                 # Composition roots executáveis (iam-server, iam-worker, salus-cli)
├── crates/                               # 6 crates kernel-*, iam-pqc-sdk e 6 Bounded Contexts bc-*
├── migrations/                           # Migrations PostgreSQL 16 V1..V10 + migrations/rollback/V1..V10
├── deploy/                               # preflight-check.sh e prometheus-alerts.yml (11 regras SLO/segurança)
├── scripts/                              # db-backup.sh e db-restore.sh fail-closed (7 schemas + 4 triggers WORM)
├── CHANGELOG.md                          # Histórico Keep a Changelog (v1.0.0 .. v1.2.1)
└── docs/                                 # Contratos OpenAPI 3.1 / Protobuf + 32 guias em docs/ (PT) e docs/en/ (EN)
```

| Crate / Binário | Camada | Schema PostgreSQL | Responsabilidade Única |
|---|---|---|---|
| `kernel-types` | Shared Kernel | Nenhum | IDs fortemente tipados (`TenantId`, `PrincipalId`, `SessionId`, `Zookie`, `VaultRef`), paginação e `KernelError` |
| `kernel-pqc` | Shared Kernel | Nenhum | FIPS 203/204/205, CFRG X-Wing, NIST SP 800-227 `MAL-BIND` v2, RFC 10073/9964/9864, `dalek 3.0.0`, TLS `X25519MLKEM768`, KATs cravados, CycloneDX 1.6 CBOM |
| `kernel-http-guard` | Shared Kernel | Nenhum | `PublicWanClient` (anti-SSRF com DNS pinning) e `SovereignLanClient` (allowlist CIDR + Root CA interna) |
| `kernel-vault` | Shared Kernel | Nenhum | `SecretStorePort`, `PqcEnvelopeVault` (`ENVELOPE_VERSION_V2`), `HttpKvVaultAdapter` e `LocalSealedVaultAdapter` (`0600`) |
| `kernel-outbox` | Shared Kernel | `kernel` | Transactional Outbox (`CloudEvents v1.0`), fila `FOR UPDATE SKIP LOCKED`, DLQ e `InboxDeduplicator` |
| `kernel-observability` | Shared Kernel | Nenhum | Tracing JSON estruturado, W3C `traceparent` / `X-Correlation-Id`, headers OWASP, métricas Prometheus, `/health` e `/ready` |
| `iam-pqc-sdk` | SDK Consumidor | Nenhum | Verificador offline Zero-DB para `Ed25519`/`EdDSA`, JWS RFC 10073 e RFC 9964 `AKP`, tokens híbridos 4 partes, RFC 9449 DPoP e provas WORM `SLH-DSA` |
| `bc-tenants` | Bounded Context | `tenants` | Bootstrap raiz, ciclo de vida multi-tenant, apps OAuth 2.1 / S2S (`require_dpop`, `first_party_skip_consent`) e rotação de chaves |
| `bc-bot-defense` | Bounded Context | `defense` | `BotDefensePort` 3-Tiers (rate-limit sliding-window, nonces HMAC vinculados ao tier, atestações offline PQC/Passkey/Privacy Pass e circuit breaker Tier 2) |
| `bc-authn-oidc` | Bounded Context | `authn` | Semáforo Argon2id, Passkeys (COSE `-8`/`-49`), TOTP atômico (`totp_last_used_step`), Hosted Login & Consent UI (`oidc_consents`), OAuth 2.1 + DPoP, RFC 8693 |
| `bc-federation-scim` | Bounded Context | `federation` | Conectores IdP upstream (anti-auto-merge obrigatório) e provisionamento/offboarding atômico SCIM 2.0 |
| `bc-authz-zanzibar` | Bounded Context | `authz` | Compilador estático DAG, fast-path RBAC `O(1)`, ReBAC `Bounded-BFS` memoizado (`max_depth = 10`), caveats ABAC e `Zookie` monotônico |
| `bc-audit-worm` | Bounded Context | `audit` | Ledger append-only encadeado em `SHA3-256`, construtor Merkle e âncoras WORM `SLH-DSA-SHAKE-128f` |
| `iam-server` | Composition Root | *(via `bc-*`)* | Binário servindo `:8460` HTTPS REST/OIDC/SCIM/Hosted UI/`/docs`, `:8461` gRPC `AuthzService` e `127.0.0.1:8462` `/metrics` |
| `iam-worker` | Composition Root | *(via `kernel`/`bc-*`)* | Daemon background drenando `kernel.outbox_events` e selando lotes WORM `SLH-DSA` |
| `salus-cli` (`salus`) | CLI Operacional | *(HTTP / SDK)* | `< 60 s` `quickstart init`, `bootstrap apply` declarativo, `dpop proof`, `token exchange --dpop`, `verify` e `kat-bench` |

---

## Referência de Configuração

Consulte [.env.example](.env.example) para o template completo.

| Variável | Obrigatória no Compose | Padrão | Descrição |
|---|---|---|---|
| `POSTGRES_PASSWORD` | Sim (`${:?}` fail-closed) | *(nenhum)* | Senha `scram-sha-256` de 256 bits para o PostgreSQL 16 |
| `IAM_PQC_MASTER_SEED_HEX` | Sim (`${:?}` fail-closed) | *(nenhum)* | Master seed hexadecimal (`>= 64 B` / `128` chars hex) para derivação determinística da KEK e chaves WORM |
| `IAM_BOOTSTRAP_SETUP_TOKEN` | Sim (`${:?}` fail-closed) | *(nenhum)* | Token verificado em tempo constante que autoriza `POST /api/v1/bootstrap` (`X-Bootstrap-Token`) |
| `IAM_BOT_DEFENSE_HMAC_SECRET` | Sim (`${:?}` fail-closed) | *(nenhum)* | Chave secreta (`>= 32 B`) que assina desafios Tier 0 vinculados ao tier no `BotDefensePort` |
| `IAM_VAULT_MODE` / `IAM_LOCAL_VAULT_DIR` | Não | `http_kv_v2` / `/tmp/salus-sealed-vault` | `http_kv_v2` (HashiCorp Vault / OpenBao) ou `local_sealed_file` (cofre local `0700`/`0600` sob `ENVELOPE_VERSION_V2`) |
| `IAM_VAULT_URL` / `IAM_VAULT_TOKEN` | Condicional | `https://10.20.30.10:8200` / *(obrig. em `http_kv_v2`)* | Endpoint e token do cofre HTTP KV v2 (vazios quando `IAM_VAULT_MODE=local_sealed_file`) |
| `IAM_ISSUER_BASE_URL` | Não | `https://localhost:8460` | URL base emitida no claim `iss` e nos documentos OIDC Discovery |
| `IAM_HTTPS_PORT` / `IAM_GRPC_PORT` | Não | `8460` / `8461` | Portas do host mapeadas para REST/OIDC/SCIM/Hosted UI e gRPC HTTP/2 AuthZ |
| `IAM_METRICS_PORT` / `IAM_DB_HOST_PORT` | Não | `8462` / `8469` | Portas restritas a `127.0.0.1` para Prometheus `/metrics` e PostgreSQL 16 |
| `IAM_TLS_ENABLED` | Não | `false` | Habilita TLS 1.3 `X25519MLKEM768` nativo em `:8460` e `:8461` com certificados montados |
| `IAM_TRUST_PROXY_HEADERS` / `IAM_TRUSTED_PROXIES` | Não | `false` / `127.0.0.1/32,::1/128` | Interpreta `X-Forwarded-For` / `X-Real-Ip` somente quando `true` e o peer pertence a `IAM_TRUSTED_PROXIES` |

---

## Documentação (`32` Guias Operacionais e Científicos Bilíngues)

Os guias em português vivem em `docs/` ([docs/manifest.json](docs/manifest.json)) e os guias em inglês em `docs/en/` ([docs/en/manifest.json](docs/en/manifest.json)) com slugs 1:1 idênticos (`version: "1.2.1"`). Limites abertos e itens de roadmap estão consolidados exclusivamente em [docs/02-operacao-e-deploy/roadmap-limites-e-features.md](docs/02-operacao-e-deploy/roadmap-limites-e-features.md).

| Trilha | Guias em `docs/` |
| :--- | :--- |
| **1. Visão Geral e Arquitetura** | [Introdução e Arquitetura](docs/01-visao-geral/introducao-e-arquitetura.md) · [Salus como engine IAM central](docs/01-visao-geral/salus-engine-iam-central-para-produtos-novos.md) |
| **2. Operação e Deploy** | **[Quickstart em 60s (`salus-cli` e Hosted Login)](docs/02-operacao-e-deploy/quickstart-60s-salus-cli-e-hosted-login.md)** · [Docker Compose e Variáveis](docs/02-operacao-e-deploy/instalacao-docker-compose-e-variaveis.md) · [TLS PQC, preflight e probes](docs/02-operacao-e-deploy/tls-pqc-preflight-e-probes.md) · [Backup, restore, upgrade e rotação](docs/02-operacao-e-deploy/backup-restore-upgrade-e-rotacao.md) · [Hardening, preflight e Dockerfile](docs/02-operacao-e-deploy/hardening-container-preflight-e-dockerfile.md) · [Alertas Prometheus e playbooks](docs/02-operacao-e-deploy/alertas-prometheus-e-playbooks.md) · [PostgreSQL 7 schemas (27 tabelas)](docs/02-operacao-e-deploy/modelo-postgresql-7-schemas.md) · [Roadmap, limites e features](docs/02-operacao-e-deploy/roadmap-limites-e-features.md) |
| **3. Autenticação, OAuth e Diretório** | [OAuth 2.1 PAR/PKCE](docs/03-autenticacao-oauth-e-diretorio/oauth21-par-pkce-refresh-e-introspect.md) · [Passkeys](docs/03-autenticacao-oauth-e-diretorio/passkeys-webauthn-fido2.md) · [Login Phantom e Argon2id](docs/03-autenticacao-oauth-e-diretorio/login-phantom-argon2-e-sessoes.md) · [Diretório admin](docs/03-autenticacao-oauth-e-diretorio/diretorio-usuarios-admin.md) · [SCIM e offboarding](docs/03-autenticacao-oauth-e-diretorio/scim-provisioning-e-offboarding.md) · [Federação e anti-auto-merge](docs/03-autenticacao-oauth-e-diretorio/federacao-idps-e-anti-auto-merge.md) |
| **4. Criptografia Pós-Quântica** | **[Padrão Auth 2027: X-Wing, RFC 10073, RFC 9964 e DPoP](docs/04-criptografia-pos-quantica/padrao-auth-2027-xwing-rfc10073-e-dpop.md)** · [KATs, CBOM, suítes e health](docs/04-criptografia-pos-quantica/kats-cbom-suites-e-health.md) · [Split-Token](docs/04-criptografia-pos-quantica/split-token-phantom-eddsa-hibrido.md) · [Envelope Vault e rotação de chaves](docs/04-criptografia-pos-quantica/envelope-vault-master-seed-e-rotacao-de-chaves.md) · [WORM e SLH-DSA](docs/04-criptografia-pos-quantica/worm-hash-chain-e-slh-dsa.md) · [Verificação forense WORM](docs/04-criptografia-pos-quantica/verificacao-forense-ancoras-worm.md) |
| **5. Integração de Produtos** | **[Plugar o Salus em 5 Minutos (Node.js, Python, Go, Rust)](docs/05-integracao-de-produtos/plugar-salus-em-5-minutos-nodejs-python-go-rust.md)** · [Contrato RP e PEP](docs/05-integracao-de-produtos/contrato-consumidor-rp-e-pep.md) · [RPs OIDC (GitLab, Grafana, K8s)](docs/05-integracao-de-produtos/oidc-relying-parties-gitlab-grafana-k8s.md) · [S2S, DPoP e iam-pqc-sdk](docs/05-integracao-de-produtos/s2s-iam-pqc-sdk-rfc8693-e-zanzibar.md) · [Zanzibar e Zookie](docs/05-integracao-de-produtos/zanzibar-schema-tuples-check-e-zookie.md) · **[Wally West, Aegis, Lastro e produtos novos](docs/05-integracao-de-produtos/wally-west-aegis-e-novos-produtos.md)** · [Receitas SDK](docs/05-integracao-de-produtos/receitas-sdk-bff-oidc-s2s-botdefense.md) |
| **6. Referência de API e Segurança** | **[Payloads Práticos da API e Diagnóstico de Erros](docs/06-referencia-api-e-seguranca/referencia-pratica-api-payloads-e-erros.md)** · [HTTP, gRPC, probes e métricas](docs/06-referencia-api-e-seguranca/contrato-http-grpc-probes-e-metricas.md) · [BotDefense](docs/06-referencia-api-e-seguranca/botdefense-tiers-e-attestacao.md) |

### Especificações e Contratos Canônicos

- [ARCHITECTURE-SPINE.md](ARCHITECTURE-SPINE.md) · [SPEC.md](SPEC.md) · [CHANGELOG.md](CHANGELOG.md)
- [docs/contracts/openapi-v1.yaml](docs/contracts/openapi-v1.yaml) · [docs/contracts/authz-v1.proto](docs/contracts/authz-v1.proto)
- [docs/contracts/salus-consumer-contract.md](docs/contracts/salus-consumer-contract.md) · [EN](docs/en/contracts/salus-consumer-contract.md)
- [docs/contracts/sovereign-iam-api-contract.md](docs/contracts/sovereign-iam-api-contract.md) · [EN](docs/en/contracts/sovereign-iam-api-contract.md)
- [docs/database-model.md](docs/database-model.md) · [docs/sdk-integration-guide.md](docs/sdk-integration-guide.md) · [docs/runbook-sre.md](docs/runbook-sre.md) · [docs/security-audit-report.md](docs/security-audit-report.md)

---

## Contribuição, Segurança e Licença

Leia [CONTRIBUTING.md](CONTRIBUTING.md) antes de abrir um Pull Request e siga o fluxo privado de reporte de vulnerabilidades em [SECURITY.md](SECURITY.md). Distribuído sob a licença **Apache License, Version 2.0** ([LICENSE](LICENSE)).

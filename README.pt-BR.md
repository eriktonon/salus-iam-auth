**Idioma:** Português (Brasil) | [English](README.md)

# Salus IAM Auth (`v1.0.0`)

**Salus IAM Auth** é um plano de controle Pós-Quântico Multi-Tenant de Identity & Access Management (IAM), Primary Identity Provider (IdP) OAuth 2.1 / OIDC / FIDO2 Passkeys, Federation Broker SCIM 2.0 e Motor Híbrido de Autorização Google Zanzibar (`RBAC O(1) + ReBAC Bounded-BFS + ABAC Caveats + Zookie`), construído em **Rust 2024** e **PostgreSQL 16** sob licença **Apache-2.0**.

A superfície pública de produto e API utiliza o nome **Salus IAM Auth**, enquanto as crates internas do workspace (`sovereign-iam`, `iam-server`, `iam-worker`, `iam-pqc-sdk`), a faixa dedicada de portas (`:8460..8469`) e o cookie de sessão web (`sovereign_iam_sid`) preservam identificadores estáveis de runtime para sistemas consumidores.

O Salus IAM Auth é a engine IAM central para produtos novos: Identity Provider (IdP) e Policy Decision Point (PDP). Aplicações consumidoras entram como Relying Party (RP) e Policy Enforcement Point (PEP). Elas verificam tokens, aplicam invariantes locais de recurso e deixam hashing de senha, emissão de sessão e decisão Zanzibar no Salus. O contrato curto do consumidor está em [docs/contracts/salus-consumer-contract.md](docs/contracts/salus-consumer-contract.md). O caminho mínimo de onboarding está em [docs/01-visao-geral/salus-engine-iam-central-para-produtos-novos.md](docs/01-visao-geral/salus-engine-iam-central-para-produtos-novos.md).

| Atributo | Valor |
|---|---|
| Versão | `1.0.0` |
| Licença | [Apache-2.0](LICENSE) |
| Toolchain | Rust `1.88+` (`edition = "2024"`), `#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]` |
| Banco de Dados | PostgreSQL `16` (`:8469`, 7 schemas isolados, 26 tabelas, zero chaves estrangeiras ou `JOIN`s cross-schema) |
| Criptografia Pós-Quântica | NIST FIPS 203 (`ML-KEM-768/1024`), FIPS 204 (`ML-DSA-65`), FIPS 205 (`SLH-DSA-SHAKE-128f`), TLS 1.3 `X25519MLKEM768` (`rustls` + `aws-lc-rs`) |
| Criptografia Clássica | `ed25519-dalek 3.0.0`, `x25519-dalek 3.0.0`, `AES-256-GCM`, `Argon2id` (`64 MiB`, `t=3`, `p=1`), `Zeroizing<T>` |
| Topologia de Runtime | Monólito modular headless API-first (`:8460` HTTPS REST/OIDC/SCIM, `:8461` HTTP/2 gRPC AuthZ, `127.0.0.1:8462` Prometheus `/metrics`) |

### Estado da Implementação

| Capacidade | Estado | Referência |
|---|---|---|
| Contrato OpenAPI 3.1, Protobuf gRPC AuthZ v1 e Architecture Spine (`AD-01..AD-10`) | Implementado (`v1.0.0`) | [docs/contracts/sovereign-iam-api-contract.md](docs/contracts/sovereign-iam-api-contract.md) |
| Modelo PostgreSQL 16 Multi-Schema (`26` tabelas, `V1..V8` + rollbacks + triggers WORM) | Implementado (`v1.0.0`) | [docs/database-model.md](docs/database-model.md) |
| Núcleo Pós-Quântico (`kernel-pqc`: FIPS 203/204/205, KATs fail-closed, CycloneDX 1.6 CBOM) | Implementado (`v1.0.0`) | [crates/kernel-pqc/src/lib.rs](crates/kernel-pqc/src/lib.rs) |
| Guarda HTTP Anti-SSRF (`kernel-http-guard`) e Adaptador Envelope Vault KV v2 (`kernel-vault`) | Implementado (`v1.0.0`) | [crates/kernel-vault/src/lib.rs](crates/kernel-vault/src/lib.rs) |
| Bounded Contexts (`bc-*`), `iam-server`, `iam-worker` e SDK Zero-DB `iam-pqc-sdk` | Implementado (`v1.0.0`) | [SPEC.md](SPEC.md) |
| Stack de Containers Endurecida (UID `10001` rootless, rootfs read-only, preflight, alertas Prometheus) | Implementado (`v1.0.0`) | [docker-compose.yml](docker-compose.yml) |
| Adaptadores de Login Federado OIDC/OAuth por Redirecionamento (`idp_hint`, callbacks GitHub/Google/Keycloak) | Planejado (Fase 2) | [docs/plans/2026-12-20-federated-login-oidc-and-http3.md](docs/plans/2026-12-20-federated-login-oidc-and-http3.md) |
| Hosted Login UI, Console Web Multi-Tenant e Adaptador PKCS#11 HSM | Planejado (Roadmap) | [ARCHITECTURE-SPINE.md](ARCHITECTURE-SPINE.md) |

---

## Por Que o Salus IAM Auth

### 1. Assinatura `ML-DSA-65` de 3.309 Bytes vs. Teto de 4.096 Bytes em Cookies (`AD-04`)

Uma assinatura bruta NIST FIPS 204 `ML-DSA-65` ocupa `3.309 B` (`~4.412` caracteres em Base64URL). Gravar uma assinatura pós-quântica diretamente dentro de um cookie HTTP estoura o limite RFC 6265 de `4.096 B` dos navegadores, fazendo com que o browser descarte o cabeçalho `Set-Cookie` sem erro visível. Enviar tokens híbridos de 4 partes diretamente para Relying Parties OIDC tradicionais também quebra parsers JWT RFC 7519 que exigem um JWS de 3 partes.

A arquitetura **Tri-Modal Split-Token (`AD-04`)** adapta o formato da credencial às restrições físicas de cada canal:

| Modalidade de Credencial | Consumidor Alvo | Formato e Tamanho em Trânsito | Verificação |
|---|---|---|---|
| **1. Phantom Session Cookie** | Web SPAs e Mobile BFFs | Token opaco CSPRNG de 256 bits (`43` chars Base64URL, `~135 B` totais em `Set-Cookie: sovereign_iam_sid`, `HttpOnly; Secure; SameSite=Strict`) | Busca por hash `SHA-256` em `authn.sessions` (`Index Only Scan`, `< 0,1 ms`) |
| **2. Classical OIDC JWT** | Relying Parties RFC 7519 padrão (GitLab, Grafana, Kubernetes, ArgoCD) | JWS de 3 partes `b64u(hdr).b64u(claims).b64u(ed25519)` (`alg: "EdDSA"`, `~620 B`) | `GET /t/{tenant_slug}/.well-known/jwks.json` (`OKP` `Ed25519`) |
| **3. Hybrid PQC Token** | Chamadas Service-to-Service (S2S), runners CI e agentes de IA (via RFC 8693 Token Exchange) | Token de 4 partes `b64u(hdr).b64u(claims).b64u(ed25519).b64u(mldsa65)` (`alg: "Ed25519+ML-DSA-65"`, `typ: "SovereignHybridPQC"`, `~5,2 KB`, TTL `60..900 s`) | Verificação offline Zero-DB (`< 0,25 ms`) via `iam-pqc-sdk` + `/t/{tenant_slug}/.well-known/pqc-jwks.json` |

### 2. Defesa Anti-Bot Server-Side em 3 Tiers Acessível WCAG 2.1 AA (`AD-05`)

CAPTCHAs visuais violam critérios de acessibilidade WCAG 2.1 AA, são resolvidos por modelos multimodais de visão e criam um Single Point of Failure (SPOF) de internet quando redes privadas perdem conectividade externa. Loops de Proof-of-Work brute-force no navegador drenam bateria em celulares e penalizam tecnologias assistivas.

`bc-bot-defense` avalia cada requisição na borda HTTP **antes** de emprestar conexão do PostgreSQL ou ocupar slot do Argon2id. No Tier 0 (`< 0,1 ms`, transparente), um rate-limiter sliding-window em memória (por IPv4 `/32`, IPv6 `/64`, `sha256(identifier)` e `tenant_id`) combina o sinal de postura TLS 1.3 `X25519MLKEM768` com um desafio stateless `HMAC-SHA-256` protegido contra replay single-use em `O(1)`.

Sob risco elevado (`30 <= risk_score < 75`) ou política offline de rede local, o Tier 1 (`< 0,25 ms`, WCAG 2.1 AA) valida em `O(1)` uma atestação criptográfica composta `Ed25519 + ML-DSA-65` de dispositivo, uma asserção WebAuthn Passkey ou um token RFC 9578 Privacy Pass sem imagens e sem PoW. Em fluxos públicos expostos na internet (`risk_score >= 75`), o Tier 2 (`<= 1.500 ms`) aciona opcionalmente um verificador externo isolado atrás de cliente HTTP anti-SSRF com DNS pinning e circuit breaker de 3 falhas, sem reter conexões de banco durante I/O de rede.

### 3. Sete Schemas Isolados no PostgreSQL 16 e Bulkheads de Recursos (`AD-03`)

A camada de persistência divide o PostgreSQL 16 em **7 schemas isolados** (`kernel`, `tenants`, `defense`, `authn`, `federation`, `authz`, `audit`) somando **26 tabelas** (`migrations/V1..V8`, todas acompanhadas de script determinístico em `migrations/rollback/`). Referências entre Bounded Contexts utilizam valores UUID v7 validados na aplicação, sem chaves estrangeiras ou `JOIN`s cross-schema, eliminando contenção de locks entre domínios enquanto tabelas filhas intra-schema exigem FKs compostas `(tenant_id, parent_id)` contra associação cruzada entre tenants.

Instâncias PostgreSQL operam com `max_connections = 60` (`iam-server <= 20`, `iam-worker <= 8` e reserva administrativa), sob proibição estrita de manter transação SQL aberta durante chamadas externas ao Vault, OIDC, LDAPS ou webhooks. O cálculo concorrente de hashes Argon2id fica confinado em um `tokio::sync::Semaphore` de 8 slots (`8 * 64 MiB = 512 MiB` de teto de RAM); esperas na fila acima de `250 ms` retornam imediatamente `429 RATE_LIMITED` (`Retry-After: 2`).

### 4. KATs NIST Fail-Closed, CycloneDX 1.6 CBOM e Auditoria WORM `SLH-DSA` (`AD-02`, `AD-10`)

Tanto `iam-server` quanto `iam-worker` executam `kernel_pqc::verify_nist_kats()` na inicialização antes de abrir sockets TCP. Qualquer divergência nos Known Answer Tests oficiais NIST FIPS 203 (`ML-KEM-768/1024`), FIPS 204 (`ML-DSA-65`) ou FIPS 205 (`SLH-DSA-SHAKE-128f`) interrompe o processo em `< 150 ms`. Chaves privadas e master seeds vivem em buffers `Zeroizing<T>` e são cifradas por Hybrid Envelope Encryption (`X25519 + ML-KEM-768/1024 -> HKDF-SHA3-256 -> AES-256-GCM`) vinculada ao AAD canônico do tenant (`tenant_id || purpose || record_id`) e ancorada em cofre compatível com HTTP KV v2 (HashiCorp Vault ou OpenBao).

Suítes ativas, prazos de validade de chaves e estado dos KATs são exportados em tempo real como **CycloneDX 1.6 Cryptographic Bill of Materials (CBOM)** em `GET /api/v1/pqc/cbom`. Eventos de segurança entram em cadeia `SHA3-256` append-only (`audit.events`, blindada por triggers PostgreSQL contra `UPDATE`, `DELETE` e `TRUNCATE`) e recebem ancoragem assíncrona em lote pelo `iam-worker` com `Ed25519 + ML-DSA-65` e assinaturas stateless baseadas em hash **NIST FIPS 205 `SLH-DSA-SHAKE-128f`** (`17.088 B`).

### 5. Verificação Offline Zero-DB (`iam-pqc-sdk`) e Zanzibar AuthZ `< 2 ms` (`AD-08`)

Microsserviços consumidores em Rust validam tokens localmente em `< 0,25 ms` com a crate `iam-pqc-sdk`, sem linkar `sqlx` e sem consultar o servidor IAM a cada requisição. A verificação híbrida de 4 partes checa simultaneamente `Ed25519::verify_strict` e `ML-DSA-65`, falhando fechado se qualquer uma das assinaturas for inválida.

Nas decisões de permissão fina, `bc-authz-zanzibar` compila schemas por tenant via ordenação topológica estática em DAG (rejeitando ciclos com `422 AUTHZ_SCHEMA_CYCLE`), resolve papéis RBAC diretos em `O(1)` (`< 0,25 ms`), percorre grafos hierárquicos ReBAC por `Bounded-BFS` memoizado (`max_depth = 10`, `max_fanout_visited = 2.048`, `p95 < 2,0 ms`), avalia predicados ABAC tipados (`ip_cidr`, `time_window`, `amr_level`) e impõe consistência causal via token monotônico `Zookie (u64)` contra leituras obsoletas (*New Enemy Problem*).

---

## Arquitetura do Sistema

O plano de controle é organizado como um monólito modular Clean / Hexagonal em um Cargo workspace de 15 membros. O pipeline de CI aplica três regras de fronteira em tempo de compilação: zero importação `bc-X -> bc-Y`, zero acoplamento `kernel-* -> bc-*` e zero dependência de `sqlx` ou `bc-*` dentro do `iam-pqc-sdk`.

```mermaid
flowchart TB
    subgraph Consumers["Clientes, Relying Parties e Provedores Upstream"]
        WEB["Web SPA / Mobile BFF (Phantom Cookie 135B + Passkeys)"]
        OIDCRP["Relying Parties OIDC: GitLab, Grafana, K8s (JWT EdDSA 3 partes)"]
        S2S["Microsservicos S2S, CI/CD e Agentes IA (4 partes Ed25519 + ML-DSA-65)"]
        IDPS["Upstream IdPs: Entra ID, AD LDAPS :636, GitHub, Google, Generic OIDC"]
    end

    subgraph Runtime["Composition Roots (:8460..8462)"]
        SRV["iam-server (:8460 HTTPS REST/OIDC/SCIM + :8461 gRPC AuthZ + :8462 /metrics)"]
        WRK["iam-worker (Daemon Background: Outbox SKIP LOCKED + SLH-DSA WORM)"]
    end

    subgraph Contexts["Bounded Contexts (crates/bc-* | Zero Cross-Import)"]
        BCT["bc-tenants (schema: tenants)"]
        BCD["bc-bot-defense (schema: defense)"]
        BCA["bc-authn-oidc (schema: authn)"]
        BCF["bc-federation-scim (schema: federation)"]
        BCZ["bc-authz-zanzibar (schema: authz)"]
        BCW["bc-audit-worm (schema: audit)"]
    end

    subgraph SharedKernel["Shared Kernel e SDK Offline (crates/kernel-* + iam-pqc-sdk)"]
        KP["kernel-pqc (FIPS 203/204/205 + dalek 3.0.0 + KATs + CBOM 1.6)"]
        KHG["kernel-http-guard (PublicWanClient Anti-SSRF + SovereignLanClient)"]
        KV["kernel-vault (Envelope AAD + HttpKvVaultAdapter Vault/OpenBao KV v2)"]
        KO["kernel-outbox (schema: kernel | CloudEvents v1.0 + DLQ)"]
        KOB["kernel-observability + kernel-types"]
        SDK["iam-pqc-sdk (Verificador Offline Zero-DB < 0.25 ms)"]
    end

    subgraph Backing["Persistencia, Cofre de Segredos e Auditoria"]
        PG["PostgreSQL 16 (:8469 | 7 Schemas Isolados / 26 Tabelas)"]
        VAULT["HTTP KV v2 Vault (HashiCorp Vault / OpenBao)"]
        WORM["Object Storage S3 WORM + SIEM Syslog"]
    end

    WEB --> SRV
    OIDCRP --> SRV
    S2S --> SRV
    S2S -.-> SDK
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

    BCT --> SharedKernel
    BCD --> SharedKernel
    BCA --> SharedKernel
    BCF --> SharedKernel
    BCZ --> SharedKernel
    BCW --> SharedKernel

    BCF --> IDPS
    Contexts --> PG
    KO --> PG
    KV --> VAULT
    WRK --> WORM
```

### Mapa de Portas Dedicadas (`:8460..8469`) e Limites de Recursos

| Bind / Porta | Container / Binário | Protocolo e Transporte | Pool PG16 / Teto RAM | Função Operacional |
|---|---|---|---|---|
| `0.0.0.0:8460` | `iam-server` (`sovereign_iam_server`) | HTTPS sobre TLS 1.3 `X25519MLKEM768` (ou HTTP local quando `IAM_TLS_ENABLED=false`) | `max = 20` / `768 MiB` | API REST Admin, Discovery OIDC, OAuth 2.1 (`PAR` / `PKCE S256` / RFC 8693), WebAuthn Passkeys, `BotDefensePort`, SCIM 2.0 e AuthZ REST |
| `0.0.0.0:8461` | `iam-server` (`sovereign_iam_server`) | HTTP/2 gRPC sobre TLS 1.3 `X25519MLKEM768` | *(compartilhado c/ `:8460`)* | `sovereign.iam.authz.v1.AuthzService` (`Check`, `BatchCheck`, `Expand`, `ListObjects`, `LookupSubjects`, `WriteTuples`, `IntrospectToken`) |
| `127.0.0.1:8462` | `iam-server` / probe interno `iam-worker` | HTTP Loopback | N/A | Scrape Prometheus `/metrics`, `/health` e `/ready` restrito ao host |
| *(zero portas host)* | `iam-worker` (`sovereign_iam_worker`) | Daemon background na rede bridge interna | `max = 8` / `256 MiB` | Despacho `kernel.outbox_events` (`FOR UPDATE SKIP LOCKED`), ancoragem em lote `SLH-DSA` WORM, retries SCIM e limpeza de nonces/JTIs expirados |
| `127.0.0.1:8469` | `sovereign-iam-db` (`sovereign_iam_db`) | PostgreSQL 16 (`scram-sha-256`) | `max = 60` / `1024 MiB` | Instância PostgreSQL 16 dedicada hospedando os 7 schemas isolados |

---

## Quickstart (Docker Compose)

### Pré-requisitos

- Host Linux com ao menos `2.560 MiB` de RAM livre (`1024 MiB` PostgreSQL 16 + `768 MiB` `iam-server` + `256 MiB` `iam-worker` + reserva do sistema operacional). Em hosts sem swap ativo, `deploy/preflight-check.sh` exige `>= 16.000 MiB` de RAM total por padrão (ajustável via `MIN_ZEROSWAP_TOTAL_RAM_MIB`).
- Docker Engine `27+` e Docker Compose v2.
- `openssl`, `curl` e `jq` (`postgresql-client-16` com `pg_dump` e `pg_restore` é necessário no host para executar `./scripts/db-backup.sh`).
- Portas `:8460..8469` livres no host.

### 1. Clonar o Repositório

```bash
git clone https://github.com/eriktonon/salus-iam-auth.git
cd salus-iam-auth
```

### 2. Configurar `.env` e Certificados TLS Locais Opcionais

`docker-compose.yml` aplica interpolação fail-closed `${VAR:?}` nos segredos obrigatórios, enquanto `deploy/preflight-check.sh` bloqueia a subida se restar qualquer marcador `CHANGE_ME_*` em `.env`.

```bash
cp .env.example .env

# Gerar segredos CSPRNG de alta entropia e substituir todos os marcadores CHANGE_ME_*
PG_PASS="$(openssl rand -hex 32)"
VAULT_TOK="$(openssl rand -hex 32)"
PQC_SEED="$(openssl rand -hex 64)"
BOOT_TOK="$(openssl rand -hex 32)"
BOT_HMAC="$(openssl rand -hex 32)"

sed -i \
  -e "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=${PG_PASS}|" \
  -e "s|^IAM_VAULT_ROLE_ID=.*|IAM_VAULT_ROLE_ID=local-dev-approle|" \
  -e "s|^IAM_VAULT_TOKEN=.*|IAM_VAULT_TOKEN=${VAULT_TOK}|" \
  -e "s|^IAM_PQC_MASTER_SEED_HEX=.*|IAM_PQC_MASTER_SEED_HEX=${PQC_SEED}|" \
  -e "s|^IAM_BOOTSTRAP_SETUP_TOKEN=.*|IAM_BOOTSTRAP_SETUP_TOKEN=${BOOT_TOK}|" \
  -e "s|^IAM_BOT_DEFENSE_HMAC_SECRET=.*|IAM_BOT_DEFENSE_HMAC_SECRET=${BOT_HMAC}|" \
  .env

chmod 0600 .env
```

Testes locais rápidos sem servidor Vault externo iniciam com `IAM_TLS_ENABLED=false` no `.env.example` e derivam material determinístico de envelope a partir de `IAM_PQC_MASTER_SEED_HEX`. Para habilitar TLS 1.3 `X25519MLKEM768` nativo em `:8460` e `:8461` em produção, gere ou monte certificados X.509 com validade mínima de 7 dias, mapeie o volume no container e defina `IAM_TLS_ENABLED=true`:

```bash
mkdir -p ./certs
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -days 365 -nodes \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -keyout ./certs/iam-server.key \
  -out ./certs/iam-server.crt
chmod 0400 ./certs/iam-server.key
```

### 3. Executar Preflight e Subir os Serviços

```bash
./deploy/preflight-check.sh
docker compose config -q
docker compose up -d --build
```

### 4. Verificar Saúde, Bootstrap do Tenant Raiz, Discovery e CycloneDX 1.6 CBOM

```bash
# Carregar token de bootstrap gerado no .env
set -a && . ./.env && set +a

# 1. Confirmar autoteste fail-closed NIST FIPS 203/204/205 (pqc_kat_verified: true)
curl -fsS http://127.0.0.1:8460/health | jq .

# 2. Confirmar conectividade do PostgreSQL 16, cofre de segredos e fila Outbox
curl -fsS http://127.0.0.1:8460/ready | jq .

# 3. Executar bootstrap do tenant raiz e par inicial de chaves Ed25519 + ML-DSA-65
ADMIN_PASS="$(openssl rand -base64 24)"
curl -fsS -X POST http://127.0.0.1:8460/api/v1/bootstrap \
  -H "Content-Type: application/json" \
  -H "X-Bootstrap-Token: ${IAM_BOOTSTRAP_SETUP_TOKEN}" \
  -d "{
    \"org_name\": \"Acme Security\",
    \"tenant_slug\": \"acme-root\",
    \"admin_email\": \"admin@example.internal\",
    \"admin_password\": \"${ADMIN_PASS}\",
    \"admin_display_name\": \"Platform Administrator\"
  }" | jq .

# 4. Consultar metadados OIDC Discovery do tenant
curl -fsS http://127.0.0.1:8460/t/acme-root/.well-known/openid-configuration | jq .

# 5. Cumprir atestação BotDefense Tier 0, autenticar sessão e exportar o CycloneDX 1.6 CBOM
CHALLENGE="$(curl -fsS -X POST http://127.0.0.1:8460/api/v1/defense/challenge \
  -H "Content-Type: application/json" \
  -d '{"tenant_slug":"acme-root","action":"authn_login","client_capabilities":["hmac_nonce_v1"]}')"

ATTEST="$(curl -fsS -X POST http://127.0.0.1:8460/api/v1/defense/verify \
  -H "Content-Type: application/json" \
  -d "{
    \"challenge_id\": $(printf '%s' "$CHALLENGE" | jq '.challenge_id'),
    \"tenant_slug\": \"acme-root\",
    \"action\": \"authn_login\",
    \"proof\": {
      \"kind\": \"hmac_nonce_v1\",
      \"nonce_b64u\": $(printf '%s' "$CHALLENGE" | jq '.nonce_b64u'),
      \"hmac_tag_b64u\": $(printf '%s' "$CHALLENGE" | jq '.hmac_tag_b64u')
    }
  }" | jq -r '.attestation_token')"

curl -fsS -c /tmp/salus-cookie.jar -X POST http://127.0.0.1:8460/t/acme-root/authn/login \
  -H "Content-Type: application/json" \
  -H "X-Bot-Attestation: ${ATTEST}" \
  -d "{\"email\":\"admin@example.internal\",\"password\":\"${ADMIN_PASS}\"}" | jq .

curl -fsS -b /tmp/salus-cookie.jar http://127.0.0.1:8460/api/v1/pqc/cbom | jq .
rm -f /tmp/salus-cookie.jar
```

### 5. Gerar Snapshot Verificado do PostgreSQL 16

```bash
DATABASE_URL="postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@127.0.0.1:8469/${POSTGRES_DB}?sslmode=prefer" \
  ./scripts/db-backup.sh --tag initial-bootstrap
```

---

## Integração de Consumidores e Wally West CI/CD

Receitas completas com exemplos `curl` e configurações de clientes estão documentadas em [docs/sdk-integration-guide.md](docs/sdk-integration-guide.md) e [docs/contracts/salus-consumer-contract.md](docs/contracts/salus-consumer-contract.md).

### 1. Relying Parties OIDC Padrão (GitLab, Grafana, Kubernetes, Web BFFs)

Relying Parties compatíveis com OAuth 2.1 / OIDC apontam diretamente para o issuer do tenant `https://<salus-host>:8460/t/<tenant>`, descobrindo metadados em `GET /t/<tenant>/.well-known/openid-configuration` e chaves públicas clássicas `EdDSA` de 3 partes em `GET /t/<tenant>/.well-known/jwks.json`.

Clientes registram os parâmetros de autorização em `POST /t/<tenant>/oauth2/par` com `code_challenge_method = "S256"` (obrigatório para clientes públicos e confidenciais), redirecionam para `GET /t/<tenant>/oauth2/authorize` e trocam o código de uso único em `POST /t/<tenant>/oauth2/token`. Frontends web nunca gravam JWTs em `localStorage`; utilizam sessão BFF same-origin apoiada pelo cookie Phantom `sovereign_iam_sid` de `~135 B`.

### 2. Microsserviços Rust e Agentes de IA (`iam-pqc-sdk` + gRPC `:8461`)

Chamadores service-to-service trocam um token de borda ou credenciais de cliente em `POST /t/<tenant>/oauth2/token` com `grant_type = "urn:ietf:params:oauth:grant-type:token-exchange"` (`requested_token_type = "urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt"`) para obter um token composto de 4 partes `Ed25519 + ML-DSA-65` de curta duração (`60..900 s`). Serviços Rust downstream validam o token offline em `< 0,25 ms` sem dependências de banco:

```rust
use chrono::Utc;
use iam_pqc_sdk::{
    AUTHZ_ZOOKIE_HEADER, SdkVerifyError, TokenVerificationOptions, ZookieConsistencyHelper,
    verify_hybrid_pqc_token,
};
use kernel_pqc::{JwtClaims, PqcJwksDocument};
use kernel_types::Zookie;

pub fn verify_s2s_request(
    bearer_token: &str,
    cached_pqc_jwks: &PqcJwksDocument,
    raw_zookie_header: Option<&str>,
) -> Result<(JwtClaims, Option<Zookie>), SdkVerifyError> {
    let opts = TokenVerificationOptions::new(
        "https://iam.example.internal:8460/t/acme-prod",
        "orders-core-api",
        Utc::now(),
    );

    // Falha fechado se Ed25519 (strict) ou ML-DSA-65 (FIPS 204) falhar na verificacao
    let claims = verify_hybrid_pqc_token(bearer_token, cached_pqc_jwks, &opts)?;
    let zookie = ZookieConsistencyHelper::parse_header_value(raw_zookie_header)
        .map_err(|e| SdkVerifyError::MalformedToken(format!("{AUTHZ_ZOOKIE_HEADER}: {e}")))?;

    Ok((claims, zookie))
}
```

Consultas de autorização relacional encaminham o `zookie` para `POST /api/v1/tenants/{tenant_id}/authz/check` ou para o serviço binário HTTP/2 gRPC `sovereign.iam.authz.v1.AuthzService/Check` na porta `:8461` ([docs/contracts/authz-v1.proto](docs/contracts/authz-v1.proto)).

### 3. Conectando o Motor CI/CD Wally West

Cadastre uma aplicação confidencial (`app_kind: "confidential_web"` ou `"s2s_pqc_service"`) no tenant desejado via `POST /api/v1/tenants/{tenant_id}/apps` e defina as variáveis de ambiente do plano de controle CI/CD **Wally West**:

```dotenv
WALLY_SALUS_ISSUER_URL=https://<salus-host>:8460/t/<tenant>
WALLY_SALUS_AUDIENCE=wally-west-api
WALLY_SALUS_CONTROL_PLANE_AUDIENCE=sovereign-iam-api
WALLY_SALUS_CLIENT_ID=<client_id_gerado_no_salus>
WALLY_SALUS_CLIENT_SECRET=<client_secret_once_gerado_no_salus>
WALLY_SALUS_REQUIRED=true
```

O Wally West descobre automaticamente os endpoints OIDC e PQC a partir do issuer do tenant, protege logins de operadores via `BotDefensePort` e sessões Phantom/BFF, e valida tokens S2S de runners e introspecções contra `WALLY_SALUS_AUDIENCE`.

---

## Estrutura do Workspace e Bounded Contexts

```text
salus-iam-auth/
├── ARCHITECTURE-SPINE.md                 # Decisões arquiteturais congeladas (AD-01..AD-10) e fronteiras de crates
├── SPEC.md                               # Capacidades funcionais (CAP-01..CAP-08) e critérios de aceite
├── Cargo.toml                            # Workspace Rust 2024 de 15 membros (dalek 3.0, fips203/204, slh-dsa, rustls)
├── Dockerfile                            # Build multi-stage rootless (UID 10001, Full RELRO, BIND_NOW, zero OpenSSL)
├── docker-compose.yml                    # Stack Compose de produção (:8460..8469, rootfs read-only, env fail-closed)
├── .env.example                          # Template endurecido de variáveis de ambiente
├── bins/                                 # Composition roots executáveis (iam-server, iam-worker)
├── crates/                               # 6 crates kernel-*, iam-pqc-sdk e 6 Bounded Contexts bc-*
├── migrations/                           # Migrations PostgreSQL 16 V1..V8 + migrations/rollback/V1..V8
├── deploy/                               # preflight-check.sh e prometheus-alerts.yml (11 regras de alerta SLO/segurança)
├── scripts/                              # db-backup.sh (umask 077 dump custom + DDL puro + manifesto SHA-256)
├── CHANGELOG.md                          # Histórico Keep a Changelog (v1.0.0 inclui a árvore documental bilíngue)
└── docs/                                 # Contratos longos e 28 guias operacionais em docs/ (PT) e docs/en/ (EN)
```

### Todas as 15 Crates e Binários do Cargo Workspace

| Crate / Binário | Camada | Schema PostgreSQL | Responsabilidade Única |
|---|---|---|---|
| `kernel-types` | Shared Kernel | Nenhum | IDs fortemente tipados (`TenantId`, `PrincipalId`, `SessionId`, `Zookie`, `VaultRef`), paginação e `KernelError` |
| `kernel-pqc` | Shared Kernel | Nenhum | NIST FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA-65`), FIPS 205 (`SLH-DSA`), `dalek 3.0.0`, TLS 1.3 `X25519MLKEM768`, KATs fail-closed e CycloneDX 1.6 CBOM |
| `kernel-http-guard` | Shared Kernel | Nenhum | `PublicWanClient` (anti-SSRF com DNS pinning bloqueando RFC1918/IMDS/NAT64, zero redirects) e `SovereignLanClient` (allowlist CIDR + Root CA interna) |
| `kernel-vault` | Shared Kernel | Nenhum | `SecretStorePort`, `PqcEnvelopeVault` (AAD por tenant) e `HttpKvVaultAdapter` (HashiCorp Vault / OpenBao KV v2) |
| `kernel-outbox` | Shared Kernel | `kernel` | Transactional Outbox (`CloudEvents v1.0`), fila `FOR UPDATE SKIP LOCKED`, Dead-Letter Queue (`dlq_events`) e `InboxDeduplicator` |
| `kernel-observability` | Shared Kernel | Nenhum | Tracing JSON estruturado, middleware W3C `traceparent` / `X-Correlation-Id`, headers HTTP OWASP, métricas Prometheus, `/health` e `/ready` |
| `iam-pqc-sdk` | SDK Consumidor | Nenhum | Verificador offline Zero-DB para JWTs `EdDSA` 3 partes, tokens híbridos `Ed25519 + ML-DSA-65` 4 partes, provas WORM `SLH-DSA` e `X-Authz-Zookie` |
| `bc-tenants` | Bounded Context | `tenants` | Bootstrap raiz, ciclo de vida multi-tenant, aplicações OAuth 2.1 / S2S e rotação zero-downtime de chaves (`active` / `next` / `retiring`) |
| `bc-bot-defense` | Bounded Context | `defense` | `BotDefensePort` server-side em 3 tiers (rate-limit sliding-window, nonces HMAC single-use, atestações offline PQC/Passkey/Privacy Pass e circuit breaker Tier 2) |
| `bc-authn-oidc` | Bounded Context | `authn` | Semáforo bulkhead Argon2id, Passkeys FIDO2/WebAuthn, OAuth 2.1 (`PAR`, `PKCE S256` obrigatório, revogação de família de refresh), Split-Token e RFC 8693 |
| `bc-federation-scim` | Bounded Context | `federation` | Conectores IdP upstream (Entra ID, AD LDAPS `:636`, GitHub, Google, Generic OIDC), invariante anti-auto-merge e provisionamento/offboarding atômico SCIM 2.0 |
| `bc-authz-zanzibar` | Bounded Context | `authz` | Compilador estático DAG de schema, fast-path RBAC `O(1)`, ReBAC `Bounded-BFS` memoizado (`max_depth = 10`), caveats ABAC tipados e `Zookie` monotônico |
| `bc-audit-worm` | Bounded Context | `audit` | Ledger de segurança append-only encadeado em `SHA3-256`, construtor de lotes Merkle e registros de âncora WORM `SLH-DSA-SHAKE-128f` |
| `iam-server` | Composition Root | *(via `bc-*`)* | Binário servindo `:8460` HTTPS REST/OIDC/SCIM, `:8461` HTTP/2 gRPC `AuthzService` e `127.0.0.1:8462` Prometheus `/metrics` |
| `iam-worker` | Composition Root | *(via `kernel`/`bc-*`)* | Daemon background (zero portas expostas no host) drenando `kernel.outbox_events` e selando lotes WORM `SLH-DSA` |

---

## Resumo da Superfície REST e gRPC

Os schemas completos de payload e códigos de erro constam em [docs/contracts/sovereign-iam-api-contract.md](docs/contracts/sovereign-iam-api-contract.md), [docs/contracts/openapi-v1.yaml](docs/contracts/openapi-v1.yaml) e [docs/contracts/authz-v1.proto](docs/contracts/authz-v1.proto).

| Domínio | Método e Path / Serviço | Autenticação | Finalidade |
|---|---|---|---|
| **Probes** | `GET /health` · `GET /ready` | Pública | Liveness (`pqc_kat_verified`), saúde do PostgreSQL 16, saúde do Vault KV v2 e lag do Outbox |
| **PQC e CBOM** | `GET /api/v1/pqc/posture` · `GET /api/v1/pqc/cbom` | Sessão / Bearer | Suítes NIST FIPS 203/204/205 ativas, metadados `dalek 3.0.0` e **CycloneDX 1.6 CBOM** (`iam:admin` / `iam:audit:read`) |
| **Tenants e Chaves** | `POST /api/v1/bootstrap` · `GET\|POST /api/v1/tenants` · `GET\|POST /api/v1/tenants/{id}/apps` · `POST /api/v1/tenants/{id}/keys:rotate` | Setup Token / Bearer | Bootstrap do tenant raiz, criação de tenants, registro de client apps e rotação zero-downtime de chaves |
| **Diretório Admin** | `GET\|POST /api/v1/tenants/{id}/users` · `PATCH\|DELETE /api/v1/tenants/{id}/users/{principal_id}` | Sessão / Bearer (`iam:admin`) | Administração de usuários do diretório do tenant e gestão de papéis |
| **Bot Defense** | `POST /api/v1/defense/challenge` · `POST /api/v1/defense/verify` | Pública | Desafio não-visual WCAG 2.1 AA e emissão single-use de `X-Bot-Attestation` |
| **Discovery** | `GET /t/{slug}/.well-known/{openid-configuration,jwks.json,pqc-jwks.json}` | Pública | Metadados OIDC Discovery por tenant, JWKS `OKP Ed25519` 3 partes e JWKS `PQC-COMPOSITE` 4 partes |
| **AuthN e Passkeys** | `POST /t/{slug}/authn/{register,login,logout}` · `GET /t/{slug}/authn/me` · `POST /t/{slug}/authn/passkeys/{register,authenticate}/{begin,finish}` | Pública + `BotDefensePort` / Sessão | Login Argon2id, cerimônias WebAuthn FIDO2 Passkey, perfil autenticado e emissão do cookie Phantom `135 B` |
| **OAuth 2.1 e PQC** | `POST /t/{slug}/oauth2/{par,token,introspect,revoke}` · `GET /t/{slug}/oauth2/authorize` | Client Auth / Sessão / S2S | RFC 9126 `PAR`, `PKCE S256` obrigatório, rotação de família de refresh, RFC 7662/7009 e **RFC 8693 Hybrid PQC Token Exchange** |
| **Federação e SCIM** | `GET\|POST /api/v1/tenants/{id}/idps` · `POST /api/v1/tenants/{id}/scim/tokens` · `POST /t/{slug}/federation/{idp_id}/exchange` · `/t/{slug}/scim/v2/{Users,Groups}` | Bearer / `BotDefensePort` / SCIM | Gestão de IdPs upstream (anti-auto-merge obrigatório), emissão de tokens SCIM e provisionamento/offboarding atômico SCIM 2.0 |
| **Zanzibar AuthZ** | `PUT /api/v1/tenants/{id}/authz/schema` · `POST /api/v1/tenants/{id}/authz/{tuples:write,check,batch-check,expand,list-objects}` | Bearer / S2S | Publicação de schema acíclico, mutação de tuplas com `Zookie` monotônico e avaliação híbrida em `< 2 ms` |
| **gRPC AuthZ** | `:8461` `sovereign.iam.authz.v1.AuthzService/{Check,BatchCheck,Expand,ListObjects,LookupSubjects,WriteTuples,IntrospectToken}` | Bearer (EdDSA / Hybrid PQC) | Canal binário HTTP/2 de baixa latência para autorização e introspecção de tokens |
| **WORM Audit** | `GET /api/v1/tenants/{id}/audit/anchors` | Bearer (`iam:audit:read`) | Recibos somente leitura de lotes Merkle assinados com `Ed25519 + ML-DSA-65` e `SLH-DSA-SHAKE-128f` |

---

## Referência de Configuração

Consulte [.env.example](.env.example) para o template completo.

| Variável | Obrigatória no Compose | Padrão | Descrição |
|---|---|---|---|
| `POSTGRES_PASSWORD` | Sim (`${:?}` fail-closed) | *(nenhum)* | Senha `scram-sha-256` de 256 bits para o PostgreSQL 16 |
| `IAM_VAULT_TOKEN` | Sim (`${:?}` fail-closed) | *(nenhum)* | Token de acesso ao mount HTTP KV v2 do Vault (`IAM_VAULT_KEK_MOUNT`) |
| `IAM_PQC_MASTER_SEED_HEX` | Sim (`${:?}` fail-closed) | *(nenhum)* | Master seed hexadecimal (`>= 64 B` / `128` chars hex) para derivação determinística da KEK e chaves WORM |
| `IAM_BOOTSTRAP_SETUP_TOKEN` | Sim (`${:?}` fail-closed) | *(nenhum)* | Token verificado em tempo constante que autoriza `POST /api/v1/bootstrap` (`X-Bootstrap-Token`) |
| `IAM_BOT_DEFENSE_HMAC_SECRET` | Sim (`${:?}` fail-closed) | *(nenhum)* | Chave secreta (`>= 32 B`) que assina desafios stateless Tier 0 do `BotDefensePort` |
| `IAM_ISSUER_BASE_URL` | Não | `https://localhost:8460` | URL base emitida no claim `iss` e nos documentos OIDC Discovery |
| `IAM_CONTROL_PLANE_AUDIENCE` | Não | `sovereign-iam-api` | Audiência canônica aceita nas rotas REST e gRPC do plano de controle |
| `IAM_HTTPS_PORT` / `IAM_GRPC_PORT` | Não | `8460` / `8461` | Portas do host mapeadas para REST/OIDC/SCIM e gRPC HTTP/2 AuthZ |
| `IAM_METRICS_PORT` / `IAM_DB_HOST_PORT` | Não | `8462` / `8469` | Portas vinculadas apenas a `127.0.0.1` para Prometheus `/metrics` e PostgreSQL 16 |
| `IAM_SERVER_DB_MAX_CONNS` / `IAM_WORKER_DB_MAX_CONNS` | Não | `20` / `8` | Tetos rígidos de pool `sqlx` (`IAM_PG_MAX_CONNECTIONS=60`) |
| `IAM_ARGON2_MAX_CONCURRENT` | Não | `8` | Slots concorrentes de Argon2id (`8 * 64 MiB = 512 MiB` teto de RAM; espera `> 250 ms` retorna `429`) |
| `IAM_VAULT_URL` / `IAM_VAULT_KEK_MOUNT` | Não | `https://10.20.30.10:8200` / `sovereign-iam/pqc-kek` | Endpoint do cofre HTTP KV v2 (HashiCorp Vault / OpenBao) e caminho do mount KEK |
| `IAM_PQC_STRICT_KAT` | Não | `true` | Presente no template. O runtime sempre executa `verify_nist_kats()` antes do bind. Nenhum `.rs` lê esta variável. |
| `IAM_TLS_ENABLED` / `IAM_TLS_HYBRID_GROUP` | Não | `false` / `X25519MLKEM768` | `IAM_TLS_ENABLED` e os caminhos de certificado ligam TLS 1.3. `IAM_TLS_HYBRID_GROUP` está listada e não é lida pelo Rust. |
| `IAM_TRUST_PROXY_HEADERS` / `IAM_TRUSTED_PROXIES` | Não | `false` / `127.0.0.1/32,::1/128` | Só interpreta `X-Forwarded-For` / `X-Real-Ip` quando `true` e o peer TCP pertence a `IAM_TRUSTED_PROXIES` |
| `IAM_LAN_ALLOWLIST_CIDR` | Não | `10.20.30.0/24` | Faixa CIDR interna permitida pelo `SovereignLanClient` |
| `IAM_OUTBOX_POLL_INTERVAL_MS` / `IAM_WORM_ANCHOR_INTERVAL_SECS` | Não | `500` / `60` | Intervalo de polling do `iam-worker` em `kernel.outbox_events` e cadência de âncoras WORM `SLH-DSA` |

---

## Documentação

O Salus IAM Auth é headless e API-first. Não há portal web `#/docs` nem Hosted Login UI na `v1.0.0`. Os guias em português ficam em `docs/` e [docs/manifest.json](docs/manifest.json). Os guias em inglês ficam em `docs/en/` e [docs/en/manifest.json](docs/en/manifest.json). Os slugs coincidem nas duas árvores. Cada guia traz frontmatter (`title`, `slug`, `category`, `order`, `version: "1.0.0"`).

Estes guias descrevem procedimentos que o código, os testes ou os scripts já executam. Limites e trabalho pendente estão só em [docs/02-operacao-e-deploy/roadmap-limites-e-features.md](docs/02-operacao-e-deploy/roadmap-limites-e-features.md). Contratos profundos permanecem nos arquivos longos abaixo. Os guias apontam para esses arquivos e não duplicam o OpenAPI.

O catálogo tem 28 guias, cada capacidade com página própria.

| Trilha | Guias em `docs/` |
| :--- | :--- |
| **1. Visão Geral e Arquitetura** | [Introdução e Arquitetura](docs/01-visao-geral/introducao-e-arquitetura.md) · [Salus como engine IAM central](docs/01-visao-geral/salus-engine-iam-central-para-produtos-novos.md) |
| **2. Operação e Deploy** | [Docker Compose e Variáveis](docs/02-operacao-e-deploy/instalacao-docker-compose-e-variaveis.md) · [TLS PQC, preflight e probes](docs/02-operacao-e-deploy/tls-pqc-preflight-e-probes.md) · [Backup, restore, upgrade e rotação](docs/02-operacao-e-deploy/backup-restore-upgrade-e-rotacao.md) · [Hardening, preflight e Dockerfile](docs/02-operacao-e-deploy/hardening-container-preflight-e-dockerfile.md) · [Alertas Prometheus e playbooks](docs/02-operacao-e-deploy/alertas-prometheus-e-playbooks.md) · [PostgreSQL 7 schemas](docs/02-operacao-e-deploy/modelo-postgresql-7-schemas.md) · [Roadmap, limites e features](docs/02-operacao-e-deploy/roadmap-limites-e-features.md) |
| **3. Autenticação, OAuth e Diretório** | [OAuth 2.1 PAR/PKCE](docs/03-autenticacao-oauth-e-diretorio/oauth21-par-pkce-refresh-e-introspect.md) · [Passkeys](docs/03-autenticacao-oauth-e-diretorio/passkeys-webauthn-fido2.md) · [Login Phantom e Argon2id](docs/03-autenticacao-oauth-e-diretorio/login-phantom-argon2-e-sessoes.md) · [Diretório admin](docs/03-autenticacao-oauth-e-diretorio/diretorio-usuarios-admin.md) · [SCIM e offboarding](docs/03-autenticacao-oauth-e-diretorio/scim-provisioning-e-offboarding.md) · [Federação e anti-auto-merge](docs/03-autenticacao-oauth-e-diretorio/federacao-idps-e-anti-auto-merge.md) |
| **4. Criptografia Pós-Quântica** | [KATs, CBOM, suítes e health](docs/04-criptografia-pos-quantica/kats-cbom-suites-e-health.md) · [Split-Token](docs/04-criptografia-pos-quantica/split-token-phantom-eddsa-hibrido.md) · [Envelope Vault e rotação de chaves](docs/04-criptografia-pos-quantica/envelope-vault-master-seed-e-rotacao-de-chaves.md) · [WORM e SLH-DSA](docs/04-criptografia-pos-quantica/worm-hash-chain-e-slh-dsa.md) · [Verificação forense WORM](docs/04-criptografia-pos-quantica/verificacao-forense-ancoras-worm.md) |
| **5. Integração de Produtos** | [Contrato RP e PEP](docs/05-integracao-de-produtos/contrato-consumidor-rp-e-pep.md) · [RPs OIDC](docs/05-integracao-de-produtos/oidc-relying-parties-gitlab-grafana-k8s.md) · [S2S e iam-pqc-sdk](docs/05-integracao-de-produtos/s2s-iam-pqc-sdk-rfc8693-e-zanzibar.md) · [Zanzibar e Zookie](docs/05-integracao-de-produtos/zanzibar-schema-tuples-check-e-zookie.md) · [Wally West, Aegis e produtos novos](docs/05-integracao-de-produtos/wally-west-aegis-e-novos-produtos.md) · [Receitas SDK](docs/05-integracao-de-produtos/receitas-sdk-bff-oidc-s2s-botdefense.md) |
| **6. Referência de API e Segurança** | [HTTP, gRPC, probes e métricas](docs/06-referencia-api-e-seguranca/contrato-http-grpc-probes-e-metricas.md) · [BotDefense](docs/06-referencia-api-e-seguranca/botdefense-tiers-e-attestacao.md) |

Índice em inglês: os mesmos slugs sob `docs/en/`.

### Referências longas (mantidas)

| Documento | Escopo |
|---|---|
| [ARCHITECTURE-SPINE.md](ARCHITECTURE-SPINE.md) | Invariantes arquiteturais (`AD-01..AD-10`), mapa de ownership de crates, decisões dialéticas e SLOs |
| [SPEC.md](SPEC.md) | Capacidades funcionais (`CAP-01..CAP-08`), restrições, não-objetivos e critérios mensuráveis de aceite |
| [docs/contracts/sovereign-iam-api-contract.md](docs/contracts/sovereign-iam-api-contract.md) · [EN](docs/en/contracts/sovereign-iam-api-contract.md) | Contrato de rotas REST e gRPC, envelopes JSON de erro, payloads críticos e traits Rust das portas hexagonais |
| [docs/contracts/salus-consumer-contract.md](docs/contracts/salus-consumer-contract.md) · [EN](docs/en/contracts/salus-consumer-contract.md) | Contrato resumido de integração para Relying Parties e Policy Enforcement Points (PEP) |
| [docs/contracts/openapi-v1.yaml](docs/contracts/openapi-v1.yaml) | Especificação completa OpenAPI 3.1 |
| [docs/contracts/authz-v1.proto](docs/contracts/authz-v1.proto) | Contrato Protobuf v3 do `:8461` `sovereign.iam.authz.v1.AuthzService` |
| [docs/database-model.md](docs/database-model.md) · [EN](docs/en/database-model.md) | Diagrama ER Mermaid (7 schemas / 26 tabelas), planos `EXPLAIN (ANALYZE, BUFFERS)` e tuning PostgreSQL 16 |
| [docs/sdk-integration-guide.md](docs/sdk-integration-guide.md) · [EN](docs/en/sdk-integration-guide.md) | Receitas passo a passo para Web BFFs, RPs OIDC (GitLab/Grafana/K8s), S2S `iam-pqc-sdk` e `BotDefensePort` |
| [docs/runbook-sre.md](docs/runbook-sre.md) · [EN](docs/en/runbook-sre.md) | Operação Day-2: preflight, rolling upgrades, snapshots `db-backup.sh`, rotação de chaves, offboarding SCIM e playbooks Prometheus |
| [docs/security-audit-report.md](docs/security-audit-report.md) · [EN](docs/en/security-audit-report.md) | Relatório de auditoria white-box cobrindo criptografia, SQL parametrizado, anti-SSRF, RBAC/ReBAC multi-tenant e triggers WORM |
| [docs/architecture/adr-salus-facade-aegis-rp.md](docs/architecture/adr-salus-facade-aegis-rp.md) · [EN](docs/en/architecture/adr-salus-facade-aegis-rp.md) | ADR sobre a fachada de produto Salus IAM Auth e separação Relying Party / PEP |
| [docs/plans/2026-12-20-federated-login-oidc-and-http3.md](docs/plans/2026-12-20-federated-login-oidc-and-http3.md) · [EN](docs/en/plans/2026-12-20-federated-login-oidc-and-http3.md) | Plano técnico de login federado OIDC/OAuth via redirecionamento (`idp_hint`) e avaliação de transporte HTTP/3 |
| [CHANGELOG.md](CHANGELOG.md) | Histórico Keep a Changelog da `v1.0.0` |

---

## Contribuição e Segurança

Leia [CONTRIBUTING.md](CONTRIBUTING.md) antes de abrir um Pull Request. Toda alteração deve aprovar `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` e a auditoria de fronteiras hexagonais entre crates.

Não reporte vulnerabilidades de segurança em issues públicas. Siga o fluxo de divulgação privada e consulte as invariantes criptográficas em [SECURITY.md](SECURITY.md).

---

## Licença

Distribuído sob a licença **Apache License, Version 2.0**. Consulte [LICENSE](LICENSE) para o texto integral.

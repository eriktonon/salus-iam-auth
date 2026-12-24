# Architecture Spine: Salus IAM Auth v1

## Frontmatter
- paradigm: Mixed (Hexagonal / Clean Architecture + Functional Cryptographic & Graph Core in Rust 2024)
- altitude: System
- binds: [SPEC.md](SPEC.md)
- status: stable (`v1.0.0`)
- license: [Apache-2.0](LICENSE)
- repository: `https://github.com/eriktonon/salus-iam-auth.git`

---

## Inherited Invariants
- **Rust 2024 Zero-GC Core:** Todo o plano de identidade, autoridade criptográfica PQC, motor de grafos Zanzibar, worker assíncrono e SDK de verificação é escrito em **Rust 2024** (`rust-version = "1.88"`), garantindo ausência de cópias residuais de chaves privadas em páginas de Garbage Collector.
- **Segurança OWASP Top 10 & Tipagem Forte:** Validação estrita por structs/`newtypes` fortemente tipados nas bordas HTTP/gRPC (`#[serde(deny_unknown_fields)]`); queries SQL 100% parametrizadas via `sqlx` (zero concatenação de strings); zero segredos ou tokens em texto claro em logs ou erros.
- **Proteção de Memória e Swap do Host:** Hosts com `SwapTotal = 0` exigem ao menos `16.000 MiB` de RAM física total (validado por `deploy/preflight-check.sh`, mínimo `2.560 MiB` de `MemAvailable` para `1024 MiB` PG16 + `768 MiB` `iam-server` + `256 MiB` `iam-worker` + reserva de SO) na faixa dedicada **`:8460..8469`**.
- **Mitigação Permanente de Advisories e Riscos Operacionais:**
  - **`RUSTSEC-2026-0620` (`dalek 3.0.0`):** Obrigatoriedade de `ed25519-dalek = "3.0"` e `x25519-dalek = "3.0"` (`curve25519-dalek 5.1.0`) com `zeroize` ativo desde a Fase 1.
  - **`RUSTSEC-2024-0370` & `CVE-2026-123610/123611`:** Obrigatoriedade de `rustls >= 0.23.46` com `aws-lc-rs` e grupo híbrido prioritário `X25519MLKEM768` (zero OpenSSL).
  - **Prevenção de Exaustão do Pool PostgreSQL 16:** Proibição absoluta de reter conexão ou transação PostgreSQL durante qualquer I/O externo (HTTP KV v2 Vault, OIDC upstream, LDAPS `:636`, verificador anti-bot Tier 2, webhooks outbound).
  - **Prevenção de Expiração TLS:** Uso obrigatório do `SovereignLanClient` validando a Root CA interna configurada (`/etc/sovereign-iam/certs/internal-root-ca.crt`), preflight bloqueando certificados com `< 7 dias` de validade e exposição contínua de validade criptográfica no **CycloneDX 1.6 CBOM**.

---

## Invariants & Rules (`AD-01` .. `AD-10`)

### AD-01: Clean-Room Standalone Modular Monolith + SDK Verificador Zero-DB
- **Binds:** Cargo Workspace Rust 2024 independente contendo **6 crates `crates/kernel-*`**, **1 crate biblioteca `crates/iam-pqc-sdk`**, **6 crates `crates/bc-*`** e **2 binários físicos `bins/*`** (`iam-server` e `iam-worker`).
- **Prevents:** Acoplamento com plataformas consumidoras (como `aegis-platform` em `:8380..8389`), fragmentação prematura em dezenas de microsserviços distribuídos e importação de `sqlx` ou infraestrutura pesada pelos serviços consumidores que apenas verificam tokens.
- **Rule:** Nenhum `Cargo.toml` de `crates/bc-X` pode depender de `crates/bc-Y`; `crates/kernel-*` e `crates/iam-pqc-sdk` nunca dependem de `crates/bc-*`; arquivos `.rs <= 299 LOC`; handlers HTTP/gRPC `<= 128 LOC`; `#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]` em todo o workspace.

### AD-02: Criptografia Pós-Quântica NIST Dia Zero & Higiene Clássica (`kernel-pqc`)
- **Binds:** Primitivas NIST Final reais (zero stubs / zero crypto-theater):
  - Transporte TLS 1.3 **`X25519MLKEM768`** (`rustls >= 0.23.46` + `aws-lc-rs`) em `:8460` (HTTPS), `:8461` (gRPC TLS) e `:8469` (PostgreSQL 16 TLS).
  - Envelope Encryption híbrido (**`X25519 (3.0.0) + ML-KEM-768/1024`** -> `HKDF-SHA3-256` -> **`AES-256-GCM`** com AAD canônico `tenant_id || purpose || record_id`) ancorado em **HTTP KV v2 Vault (HashiCorp Vault / OpenBao)** (`https://10.20.30.10:8200`).
  - Assinaturas compostas **`Ed25519 (3.0.0) + ML-DSA-65`** (FIPS 204) com separação explícita de domínio (`sovereign-iam-hybrid-jwt-v1`, `sovereign-iam-webhook-v1`, `sovereign-iam-bot-attest-v1`).
  - Âncora WORM de longo prazo **`SHA3-256` Merkle Root + `SLH-DSA-SHAKE-128f`** (FIPS 205) para lotes de auditoria imutável.
- **Prevents:** Resíduos de chaves secretas na RAM, downgrade silencioso para KEX clássico, uso de crates `dalek 2.x` vulneráveis (`RUSTSEC-2026-0620`) e falha silenciosa de entropia ou primitiva.
- **Rule:** Tanto `iam-server` quanto `iam-worker` executam `kernel_pqc::verify_nist_kats()` no boot em modo **fail-closed** (abort imediato antes do `bind` de socket se qualquer KAT FIPS 203/204/205 falhar); toda chave privada ou seed vive em `Zeroizing<T>`.

### AD-03: Isolamento Multi-Schema PostgreSQL 16, Pool Budget & Bulkhead Argon2id
- **Binds:** 7 schemas SQL estritamente isolados no PostgreSQL 16 (`tenants`, `defense`, `authn`, `federation`, `authz`, `audit`, `kernel`), orçamentos fixos de pool (`iam-server: max_connections = 20`, `iam-worker: max_connections = 8`) e **Semáforo Argon2id** (`max_concurrent_hashes = 8` via `tokio::sync::Semaphore` + `spawn_blocking`).
- **Prevents:** `JOIN` ou chaves estrangeiras cross-schema, esgotamento de conexões PG16 durante chamadas HTTP/LDAPS externas e amplificação de OOM/swap sob rajadas concorrentes de credential stuffing em Argon2id (`teto rígido <= 512 MiB` RAM).
- **Rule:** Nenhuma conexão `sqlx` pode permanecer emprestada através de um `.await` de rede externa; se a fila do semáforo Argon2id exceder `250 ms` de espera, o servidor rejeita imediatamente com `429 RATE_LIMITED` (`Retry-After: 2`).

### AD-04: Arquitetura Tri-Modal Split-Token & Compatibilidade Universal OIDC (`bc-authn-oidc`)
- **Binds:** Separação explícita de formato de credencial conforme a física do canal:
  1. **Borda Browser / Mobile Cookie (`Phantom Session`):** Token opaco CSPRNG de `256 bits` (`43 chars` Base64URL, cookie `sovereign_iam_sid` com `~135 B` totais, `HttpOnly; Secure; SameSite=Strict`), armazenado apenas como hash `SHA-256` em `authn.sessions`.
  2. **Relying Parties OIDC Padrão (`Classical OIDC Mode`):** JWT RFC 7519 estrito de **3 partes** assinado em **`EdDSA` (`Ed25519`)** (`~620 B`), verificável em `/t/{tenant}/.well-known/jwks.json`.
  3. **S2S Zero-Trust, Agentes & APIs PQC (`RFC 8693 Token Exchange`):** Token composto de **4 partes** `b64u(hdr).b64u(claims).b64u(ed25519).b64u(mldsa65)` (`alg: "Ed25519+ML-DSA-65"`, `typ: "SovereignHybridPQC"`, `~5,2 KB`, TTL `60..900 s`), verificável offline via `/t/{tenant}/.well-known/pqc-jwks.json` e `iam-pqc-sdk`.
- **Prevents:** Estouro do limite de `4.096 B` de cookies nos navegadores por assinaturas `ML-DSA-65` (`3.309 B`) e quebra de parsers OIDC RFC 7519 em sistemas existentes (GitLab, Grafana, Kubernetes, ArgoCD).
- **Rule:** É proibido gravar JWTs `ML-DSA-65` em cookies `Set-Cookie`; `verify_hybrid_pqc_token` no `iam-pqc-sdk` falha fechado se **qualquer** uma das duas assinaturas (`Ed25519` strict ou `ML-DSA-65`) for inválida.

### AD-05: `BotDefensePort` Hexagonal 3-Tiers Server-Side (Zero PoW, Zero Visual Puzzle, Zero WAN-SPOF)
- **Binds:** Pipeline defensivo server-side executado na borda HTTP antes de qualquer acesso ao banco ou Argon2id:
  - **Tier 0 (Transparente `< 0,1 ms`):** Token-bucket sliding-window em memória (por IP `/32`, sub-rede IPv6 `/64`, `sha256(identifier)` e `tenant_id`) + sinal de postura TLS PQC (`X25519MLKEM768` negociado) + Nonce `HMAC-SHA-256` stateless com registro atômico single-use `O(1)` contra replay.
  - **Tier 1 (Offline `< 0,25 ms`, WCAG 2.1 AA):** Exigido quando `30 <= risk_score < 75` ou quando a política do tenant opera em modo LAN offline: verifica em `O(1)` uma **Atestação Criptográfica de Cliente** (`Ed25519 + ML-DSA-65` / Device Key), **Asserção WebAuthn Passkey** ou **Token RFC 9578 Privacy Pass** pré-emitido, sem imagem, sem desafio cognitivo visual e sem mineração PoW brute-force.
  - **Tier 2 (Adaptador Externo Opcional `ExternalChallengeVerifierPort`):** Acionado apenas para fluxos WAN públicos (`risk_score >= 75`) configurados pelo tenant, consumindo verificadores externos exclusivamente via `PublicWanClient` (`timeout <= 1.500 ms`, Circuit Breaker aberto após 3 falhas consecutivas com fallback configurável `FallbackToTier1` na LAN ou `FailClosed` em signup WAN público).
- **Prevents:** Indisponibilidade de autenticação local durante queda de internet (WAN-SPOF), exclusão de usuários com deficiência visual/cognitiva (violação WCAG 2.1 AA) e drenagem de CPU/bateria por loops PoW.
- **Rule:** Nenhum adaptador do `bc-bot-defense` recebe referência a `PgPool` durante chamadas HTTP Tier 2; todo ticket de atestação verificada possui `jti` single-use com TTL `<= 120 s`.

### AD-06: OAuth 2.1 Estrito, PAR, PKCE `S256` Obrigatório & WebAuthn Passkeys (`bc-authn-oidc`)
- **Binds:** Conformidade OAuth 2.1: `POST /t/{tenant}/oauth2/par` (RFC 9126), `code_challenge_method = S256` obrigatório em **todos** os fluxos Authorization Code (clientes públicos e confidenciais), Refresh Token Rotation single-use com rastreamento de `family_id` e autenticação primária/step-up por **FIDO2 / WebAuthn Passkeys** com verificação estrita de `rp_id`, `origin`, `user_verified` e contador de clonagem (`sign_count`).
- **Prevents:** Implicit flow (`response_type=token`), Resource Owner Password Credentials (`grant_type=password` legado OAuth2), interceptação de authorization code, downgrade `PKCE plain` e reutilização furtiva de Refresh Token roubado.
- **Rule:** Qualquer apresentação de um Refresh Token já rotacionado (`consumed_at IS NOT NULL`) revoga **imediatamente toda a `family_id`** e a sessão Phantom associada, emitindo alerta de auditoria `REFRESH_TOKEN_REUSE_DETECTED`.

### AD-07: Federação Anti-Auto-Merge & Revogação Atômica SCIM 2.0 (`bc-federation-scim`)
- **Binds:** Identidades federadas vinculadas exclusivamente pela tupla canônica imutável `(tenant_id, idp_id, issuer, immutable_sub)` (`oid` no Entra ID, `objectGUID` binário/UUID no AD LDAPS `:636`, `id` numérico no GitHub, `sub` + claim `hd` validado + `email_verified = true` no Google Workspace) e endpoint **SCIM 2.0** (`/t/{tenant}/scim/v2/Users`, `/Groups`) autenticado por token de provisionamento dedicado selado no Vault KV v2.
- **Prevents:** *Account Takeover* (ATO) por colisão/auto-merge de endereço de e-mail mutável entre provedores distintos, LDAP Injection (via escape estrito RFC 4514 DN + RFC 4515 Filter) e persistência de acesso após desligamento corporativo.
- **Rule:** `auto_merge_by_email` é proibido por invariante de domínio (`422 AUTO_MERGE_FORBIDDEN`); um `PATCH active=false` ou `DELETE` via SCIM 2.0 revoga na mesma transação ACID todas as `authn.sessions`, `authn.refresh_tokens`, `authn.revoked_hybrid_jtis` e tuplas de sessão do principal, gravando `iam.principal.offboarded.v1` no `kernel.outbox_events`.

### AD-08: Motor Híbrido `RBAC O(1) + ReBAC Zanzibar + ABAC Caveats` com `Zookie` (`bc-authz-zanzibar`)
- **Binds:** Modelo unificado de autorização por tenant:
  - **Schema DSL Declarativo:** Define tipos (`tenant`, `group`, `folder`, `project`, `resource`, `agent`), relações diretas, *computed usersets* (`union`, `intersection`, `exclusion`, `tuple_to_userset` `parent->viewer`) e **ABAC Caveats** fortemente tipados (`ip_in_cidr`, `current_time_between`, `req_amr_includes`, `max_numeric_limit`).
  - **Fast-Path Híbrido:** Papéis diretos (`tenant:<id>#role_<name>@user:<uid>`) resolvem em `O(1)` (`< 0,25 ms`); grafos hierárquicos executam Bounded-BFS memoizado com limite rígido `max_depth = 10` e `max_fanout_visited = 2_048`.
  - **Consistência Causal (`Zookie`):** Cada escrita/remoção de tupla incrementa um `zookie: u64` monotônico (`authz.tuple_changelog`). Chamadas `Check` aceitam `at_least_as_fresh_zookie`: se o cache LRU local da réplica estiver atrás do `zookie` exigido, faz bypass automático para leitura primária no PostgreSQL 16.
- **Prevents:** *New Enemy Problem* do Google Zanzibar, ciclos infinitos de avaliação de grafo e explosão de latência `p99` em árvores profundas.
- **Rule:** `PUT /api/v1/tenants/{id}/authz/schema` executa ordenação topológica e detecção de ciclo em memória, rejeitando schemas cíclicos com `422 AUTHZ_SCHEMA_CYCLE`; qualquer avaliação que atinja `max_depth > 10` falha fechado (`allowed: false`, `reason: "MAX_GRAPH_DEPTH_EXCEEDED"`).

### AD-09: Mensageria Dual (Filas `SKIP LOCKED` vs. Outbox `CloudEvents`) & Dual HTTP Guard
- **Binds:**
  - **Filas Point-to-Point (`1` consumidor):** Processadas pelo `iam-worker` via `SELECT ... FOR UPDATE SKIP LOCKED` para ancoragem em lote `SLH-DSA`, sincronização outbound SCIM/webhooks (com backoff exponencial e `kernel.dlq_events`) e expurgo de nonces/JTIs expirados.
  - **Tópicos PubSub (`1 -> N` assinantes):** **Transactional Outbox (`CloudEvents v1.0`)** gravado na mesma TX ACID da mutação de domínio (`iam.principal.*`, `iam.session.revoked.v1`, `iam.authz.tuples_mutated.v1` com `zookie`, `iam.keys.rotated.v1`) + `InboxDeduplicator` idempotente nos consumidores.
  - **Dual Outbound HTTP Guard (`kernel-http-guard`):** `PublicWanClient` (DNS pinning `hickory-resolver`, bloqueio RFC1918/CGNAT/loopback/link-local/NAT64/IMDS `169.254.169.254`, `redirect(Policy::none())`, TLS PQC) vs. `SovereignLanClient` (allowlist explícita `10.20.30.0/24` com Root CA interna).
- **Prevents:** *Dual-Write Problem*, SSRF, DNS Rebinding e dependência prematura de brokers externos pesados (Kafka/RabbitMQ) abaixo de `5.000 eventos/s`.
- **Rule:** É proibido instanciar `reqwest::Client::new()` diretamente fora de `kernel-http-guard`; toda entrega outbound assina o payload com `HMAC-SHA-512` + `X-Sovereign-PQC-Sig` opcional em `ML-DSA-65`.

### AD-10: Ledger de Auditoria Encadeado & Âncora WORM `SLH-DSA` Assíncrona (`bc-audit-worm`)
- **Binds:** Todo evento sensível de autenticação, mutação de IdP, troca de token RFC 8693, rotação de chaves e escrita de tupla AuthZ grava um registro append-only em `audit.events` encadeado por `prev_event_hash -> event_sha3_256` por tenant. O `iam-worker` agrupa periodicamente (a cada `60 s` ou `1.000` eventos) uma **Merkle Root `SHA3-256`**, assina-a com **`Ed25519 + ML-DSA-65`** e ancora-a com **NIST FIPS 205 `SLH-DSA-SHAKE-128f`**, persistindo o recibo em `audit.worm_anchors` (com exportação opcional para S3 Object Lock WORM e SIEM Syslog).
- **Prevents:** Adulteração retroativa de logs por administrador comprometido e bloqueio de threads de login pelo custo de CPU (~`20 a 40 ms`) de assinaturas stateless hash-based `SLH-DSA`.
- **Rule:** Assinaturas `SLH-DSA` nunca executam no caminho síncrono de `iam-server`; triggers SQL no schema `audit` bloqueiam `UPDATE`, `DELETE` e `TRUNCATE` em `audit.events` e `audit.worm_anchors`.

---

## Consistency Conventions

| Convenção | Aplicação Estrita em Todo o Sistema |
|---|---|
| **Serialização JSON** | `snake_case` estrito em todos os DTOs REST, eventos CloudEvents e claims customizados (exceção única: parâmetros normativos RFC 6749/OIDC/SCIM 2.0 que exigem `camelCase` na RFC 7643 SCIM como `userName`, `externalId`, `displayName`). |
| **Identificadores** | UUID v7 ordenável temporalmente (`string`, `format: uuid`) para todas as entidades internas; proibido expor `BIGSERIAL` sequencial na API. |
| **Timestamps** | ISO 8601 / RFC 3339 UTC (`2026-12-16T10:35:00Z`) nas APIs; `TIMESTAMPTZ` no PostgreSQL 16. |
| **Envelope Padronizado de Erro** | `{ "error": "SCREAMING_SNAKE_CASE", "message": "...", "correlation_id": "uuid", "fields": { ... } }` em todas as respostas `4xx`/`5xx` (com mapeamento RFC 6749 `error` / `error_description` apenas em `/oauth2/token` acompanhado de `correlation_id`). |
| **Paginação** | `{ "data": [...], "total": 0, "page": 1, "limit": 20 }` (`limit` entre `1` e `100`). |
| **Consistência Zanzibar** | Header `X-Authz-Zookie` / campo `zookie` (`string` decimal representando `u64` para evitar perda de precisão IEEE-754 `> 2^53` em clientes JavaScript/TypeScript). |
| **Rastreabilidade & Correlação** | Propagação fim a fim de W3C `traceparent` + `X-Correlation-Id` entre HTTP `:8460`, gRPC `:8461`, `kernel.outbox_events` e `iam-worker`. |
| **Probes Build-to-Manage** | `GET /health` (liveness + `pqc_kat_verified` + suítes ativas) e `GET /ready` (checagem real de PG16, HTTP KV v2 Vault e lag de Outbox; retorna `503` se degradado). |

---

## Stack Validada

- **Linguagem & Runtime (Zero-GC Security Gateway):** Rust 2024 (`1.88+`, `3.2 MB` base RAM, `1.5 ms` cold boot, eliminando cópias residuais de chaves PQC em heaps gerenciados por GC).
- **HTTP / gRPC / TLS PQC:** `axum 0.8.9`, `tonic 0.13` / `prost 0.13` (gRPC HTTP/2 em `:8461`), `tokio 1.45`, `tower 0.5`, `rustls >= 0.23.46` (`aws-lc-rs`, `prefer-post-quantum`, `X25519MLKEM768`), `reqwest 0.12.28` (`rustls`-only) + `hickory-resolver 0.26.4`.
- **Criptografia Pós-Quântica & Clássica (`RUSTSEC-2026-0620` Compliant):** `fips203 0.5.0` (`ML-KEM-768/1024`), `fips204 0.5.0` (`ML-DSA-65`), `slh-dsa 0.2.0` (`SLH-DSA` + `zeroize`), **`ed25519-dalek 3.0.0`** (`zeroize`), **`x25519-dalek 3.0.0`** (`static_secrets`, `zeroize`), `aes-gcm 0.10.3` (`zeroize`), `argon2 0.5.3` (`zeroize`), verificador FIDO2 COSE/CBOR determinístico, `hkdf 0.12.4`, `hmac 0.12.1`, `sha2 0.10.9`, `sha3 0.10.9`, `blake3 1.8.9`, `subtle 2.6.1`, `zeroize 1.8.2`.
- **Persistência & Segredos:** PostgreSQL 16 (`sqlx 0.8.6` com `tls-rustls-aws-lc-rs`) + HTTP KV v2 Vault (HashiCorp Vault / OpenBao em `https://10.20.30.10:8200`) + S3 WORM / SIEM Syslog (`s3-worm.salus.internal:9000` / `siem.salus.internal:1514`).
- **SCM & CI/CD:** GitHub Actions (`.github/workflows/ci.yml`) e GitLab CI (`.gitlab-ci.yml`) em `https://github.com/eriktonon/salus-iam-auth.git`.

---

## Decisões Dialéticas Congeladas (`Caminho A` Aprovado)

| Dilema Estrutural | Caminho A (Congelado) | Caminho B (Descartado) | Métrica / Razão Decisiva |
|---|---|---|---|
| **1. Fronteira de Código & Reuso** | Workspace Clean-Room standalone (`:8460..8469`) + crate `iam-pqc-sdk` (`dalek 3.0.0`), zero impacto em aplicações consumidoras. | Acoplar multi-tenancy dentro de um backend consumidor (`:8380`) ou reescrever `kernel-pqc` em cada serviço. | Isola ~`4.400 LOC` criptográficas com `0%` de risco de regressão em consumidores e build incremental `< 4 s`. |
| **2. Topologia de Tokens PQC** | **Tri-Modal Split-Token:** Phantom `256-bit` (`135 B`) em cookies + OIDC `EdDSA` 3-partes (`~620 B`) + RFC 8693 Composto `Ed25519+ML-DSA-65` 4-partes (`~5,2 KB`). | Token único `ML-DSA-65` em cookies e em todos os clientes OIDC. | Respeita o limite RFC 6265 de `4.096 B` de cookies nos browsers e mantém `100%` de compatibilidade com clientes OIDC RFC 7519. |
| **3. Anti-Bot & Autorização** | `BotDefensePort` 3-Tiers (Offline LAN-safe, zero PoW, zero puzzle visual, WCAG 2.1 AA) + Motor Híbrido `RBAC O(1) + Zanzibar ReBAC + ABAC + Zookie`. | CAPTCHA visual/SaaS único na nuvem + RBAC estático por tabela. | `100%` de disponibilidade local sem WAN, `0` retenção de conexão PG16 em I/O externo e `Check` hierárquico em `p95 < 2 ms` imune ao *New Enemy Problem*. |

---

## Mapa de Ownership das Crates & Schemas PostgreSQL 16

### 1. Shared Kernel & SDK (`crates/kernel-*` e `crates/iam-pqc-sdk`)

| Crate | Responsabilidade Única | Schema SQL | Dependências Internas Permitidas |
|---|---|---|---|
| `kernel-types` | Newtypes (`TenantId`, `AppId`, `PrincipalId`, `SessionId`, `Zookie`, `CorrelationId`, `VaultRef`), paginação e `KernelError` | Nenhum | Nenhuma (`std` + `uuid`, `chrono`, `serde`, `thiserror`) |
| `kernel-pqc` | `CryptoSuiteRegistry`, `HybridKem` (FIPS 203), `HybridSigner` (FIPS 204 + `dalek 3.0.0`), `WormAnchorSigner` (FIPS 205), TLS `X25519MLKEM768`, `verify_nist_kats()`, `DALEK_VERSION`, CBOM CycloneDX 1.6 | Nenhum | `kernel-types` |
| `kernel-http-guard` | `PublicWanClient` (DNS pinning `hickory-resolver`, Anti-SSRF IPv4/IPv6/NAT64/IMDS, zero redirect) e `SovereignLanClient` (`10.20.30.0/24` + Root CA) | Nenhum | `kernel-types`, `kernel-pqc` |
| `kernel-vault` | `SecretStorePort`, `HttpKvVaultAdapter` / `HttpKvVaultConfig` (HashiCorp Vault / OpenBao KV v2) e Envelope Encryption `ML-KEM-768 + AES-256-GCM` com AAD | Nenhum | `kernel-types`, `kernel-pqc`, `kernel-http-guard` |
| `kernel-outbox` | `CloudEventV1`, escrita transacional `kernel.outbox_events`, fila `FOR UPDATE SKIP LOCKED`, `kernel.dlq_events` e `InboxDeduplicator` | `kernel` | `kernel-types` |
| `kernel-observability` | Tracing JSON estruturado, propagação W3C `traceparent`, métricas Prometheus e verificadores `/health` e `/ready` | Nenhum | `kernel-types`, `kernel-pqc` |
| `iam-pqc-sdk` | Verificação offline zero-DB de JWTs 3-partes `EdDSA`, tokens compostos 4-partes `Ed25519+ML-DSA-65`, recibos `SLH-DSA` e helper AuthZ `Zookie` | Nenhum | `kernel-types`, `kernel-pqc` |

### 2. Bounded Contexts (`crates/bc-*` — Clean/Hexagonal interno: `domain/`, `application/`, `adapters/`)

| Crate | Responsabilidade de Domínio | Schema SQL Dono | Binários que Linkam |
|---|---|---|---|
| `bc-tenants` | Organizações, Tenants, Aplicações OIDC/S2S, políticas de senha/sessão/anti-bot e rotação de chaves de assinatura por tenant | `tenants` | `iam-server`, `iam-worker` |
| `bc-bot-defense` | `BotDefensePort` 3-Tiers: rate-limit/velocity em memória, nonces HMAC single-use `O(1)`, atestação offline `Ed25519+ML-DSA-65` / Passkey / Privacy Pass e adaptador Tier 2 `ExternalChallengeVerifierPort` | `defense` | `iam-server`, `iam-worker` |
| `bc-authn-oidc` | Login Argon2id (semáforo bulkhead), WebAuthn Passkeys, TOTP, OAuth 2.1 (`PAR`, `PKCE S256`, Refresh Rotation), sessões Phantom `256-bit`, JWT `EdDSA` e RFC 8693 `Ed25519+ML-DSA-65` | `authn` | `iam-server`, `iam-worker` |
| `bc-federation-scim` | Conectores OIDC/LDAPS upstream (Entra, AD `:636`, GitHub, Google, Generic OIDC), regra anti-auto-merge e servidor/cliente SCIM 2.0 com offboarding atômico | `federation` | `iam-server`, `iam-worker` |
| `bc-authz-zanzibar` | Compilador/validador DAG de Schema AuthZ, escrita de tuplas com `Zookie (u64)`, cache LRU causal e avaliação híbrida `RBAC O(1) + ReBAC Bounded-BFS + ABAC Caveats` (REST + gRPC) | `authz` | `iam-server`, `iam-worker` |
| `bc-audit-worm` | Ledger de auditoria `SHA3-256` hash-chained append-only, agregador Merkle em lote e ancoragem assíncrona `SLH-DSA` (FIPS 205) | `audit` | `iam-server`, `iam-worker` |

### 3. Binários Executáveis (`bins/*` — Composition Roots) & Mapa de Portas (`:8460..8469`)

| Porta / Binário | Componente | Pool PG16 Máx. | Protocolo & Exposição |
|---|---|---|---|
| **`:8460`** (`iam-server`) | API HTTP/REST, OIDC Provider, OAuth 2.1, SCIM 2.0 & Admin | `20` (compartilhado c/ `:8461`) | HTTPS TLS 1.3 `X25519MLKEM768` (`10.20.30.0/24` / Proxy Borda) |
| **`:8461`** (`iam-server`) | `AuthzService` & `IntrospectionService` Low-Latency | *(mesmo processo)* | gRPC HTTP/2 sobre TLS 1.3 `X25519MLKEM768` (S2S interno `< 2 ms`) |
| **`:8462`** (`iam-server` / `iam-worker`) | Endpoint interno de observabilidade e worker assíncrono | `8` (`iam-worker`) | HTTP Loopback `127.0.0.1` (`/health`, `/ready`, `/metrics` Prometheus) |
| **`:8463..8468`** | Reservadas para expansão futura (Roadmap: Hosted UI / OTLP) | N/A | Inativas na Fase 1 |
| **`:8469`** (`sovereign-iam-db`) | PostgreSQL 16 Dedicado (7 schemas isolados) | `max_connections = 60` | PostgreSQL TLS 1.3 PQC (`scram-sha-256`, `127.0.0.1` / rede interna) |

---

## Structural Seed

```mermaid
flowchart TB
    subgraph Consumers["Clientes, Relying Parties e IdPs Corporativos"]
        WEB["Browsers / Mobile BFF (Phantom Cookie 135B + WebAuthn Passkeys)"]
        OIDCRP["OIDC RPs Padrao: GitLab, Grafana, K8s (3-part EdDSA JWT)"]
        S2S["Microsservicos PQC & Agentes (4-part Ed25519 + ML-DSA-65 + iam-pqc-sdk)"]
        UPSTREAM["Upstream IdPs: Entra ID, AD LDAPS :636, GitHub, Google"]
    end

    subgraph Bins["Composition Roots (:8460..8462)"]
        SRV["iam-server (:8460 HTTPS REST/OIDC/SCIM + :8461 gRPC AuthZ)"]
        WRK["iam-worker (:8462 Loopback Health + Outbox + SLH-DSA Anchor)"]
    end

    subgraph BCs["Bounded Contexts (crates/bc-* - Zero Cross-Import)"]
        BCT["bc-tenants (schema: tenants)"]
        BCD["bc-bot-defense (schema: defense)"]
        BCA["bc-authn-oidc (schema: authn)"]
        BCF["bc-federation-scim (schema: federation)"]
        BCZ["bc-authz-zanzibar (schema: authz)"]
        BCW["bc-audit-worm (schema: audit)"]
    end

    subgraph Kernel["Shared Kernel & Verifier SDK (crates/kernel-* + iam-pqc-sdk)"]
        KP["kernel-pqc (FIPS 203/204/205 + dalek 3.0.0)"]
        KHG["kernel-http-guard (PublicWanClient + SovereignLanClient)"]
        KV["kernel-vault (HttpKvVaultAdapter KV v2 + Envelope AAD)"]
        KO["kernel-outbox (schema: kernel - CloudEvents + SKIP LOCKED)"]
        KOB["kernel-observability + kernel-types"]
        SDK["iam-pqc-sdk (Zero-DB Offline Hybrid Verifier)"]
    end

    subgraph Infra["Persistencia & Cofre KV v2"]
        PG["PostgreSQL 16 (:8469 TLS PQC - 7 Schemas)"]
        VAULT["HTTP KV v2 Vault (HashiCorp Vault / OpenBao)"]
        WORM["S3 WORM Object Storage / SIEM Syslog"]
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

    BCT --> Kernel
    BCD --> Kernel
    BCA --> Kernel
    BCF --> Kernel
    BCZ --> Kernel
    BCW --> Kernel

    BCF --> UPSTREAM
    Kernel --> PG
    BCs --> PG
    KV --> VAULT
    WRK --> WORM
```

---

## Capability -> Architecture Map

| Capability ([SPEC.md](SPEC.md)) | Crates / Binários | Pattern Arquitetural Principal |
|---|---|---|
| **CAP-01** (PQC Dia Zero, CBOM & SDK) | `kernel-pqc`, `kernel-vault`, `iam-pqc-sdk` | Fail-Closed NIST KATs + Hybrid KEM/Sig (`dalek 3.0.0`) + CycloneDX 1.6 + Offline Verifier SDK |
| **CAP-02** (Multi-Tenancy & Key Rotation) | `bc-tenants`, `kernel-vault`, `iam-server` | Envelope Encryption c/ Tenant AAD + Multi-Key Grace Window (`active`/`next`/`retiring`) |
| **CAP-03** (`BotDefensePort` 3-Tiers) | `bc-bot-defense`, `kernel-http-guard`, `iam-server` | Hexagonal Pre-DB Filter + Sliding-Window + Single-Use `O(1)` HMAC/Crypto Attestation + Circuit Breaker |
| **CAP-04** (Primary IdP OAuth 2.1 & Passkeys) | `bc-authn-oidc`, `iam-server` | PAR + Mandatory PKCE `S256` + Refresh Family Reuse Detection + Argon2id Semaphore Bulkhead |
| **CAP-05** (Tri-Modal Split-Token & RFC 8693) | `bc-authn-oidc`, `iam-pqc-sdk`, `iam-server` | Phantom Reference Cookie (`135 B`) + Standard `EdDSA` JWS + RFC 8693 Composite `Ed25519+ML-DSA-65` |
| **CAP-06** (Federation Broker & SCIM 2.0) | `bc-federation-scim`, `kernel-outbox`, `iam-server` | Immutable Subject Key (Zero Auto-Merge) + Atomic Multi-Table Offboarding TX + Outbox Event |
| **CAP-07** (Zanzibar ReBAC + RBAC + ABAC) | `bc-authz-zanzibar`, `iam-server` (`:8460`/`:8461`) | Static DAG Schema Validator + `O(1)` RBAC Fast-Path + Bounded-BFS (`<=10`) + Monotonic `Zookie` |
| **CAP-08** (Audit Hash-Chain & `SLH-DSA` WORM) | `bc-audit-worm`, `kernel-outbox`, `iam-worker` | Append-Only `SHA3-256` Chain + Async Merkle Batching + FIPS 205 `SLH-DSA` WORM Anchor |

---

## Build to Manage & SLOs Operacionais

- **SLOs de Produção:** Disponibilidade `>= 99.95%`; `AuthzService/Check` `p95 < 0,5 ms` (cached Zookie) e `p95 < 2,0 ms` (cold 4-hop PG16); `BotDefensePort` Tier 0/1 `< 0,3 ms`; emissão RFC 8693 `Ed25519 + ML-DSA-65` `p95 < 5 ms`; offboarding atômico SCIM 2.0 `p95 < 15 ms`.
- **Métricas Prometheus Obrigatórias (`:8462/metrics`):** `iam_pqc_kat_verified` (gauge), `iam_db_pool_connections_{active,idle,wait_ms}`, `iam_argon2_semaphore_{available,rejected_total}`, `iam_bot_defense_decisions_total{tier,verdict}`, `iam_authz_check_duration_seconds{path="rbac"|"rebac_cache"|"rebac_pg"}`, `iam_authz_zookie_lag`, `iam_outbox_pending_events`, `iam_worm_anchors_sealed_total`.

---

## Roadmap (Adiado Conscientemente)

- **Hosted Login UI & Console Web Multi-Tenant:** Planejado para o Roadmap (Fase 3), consumindo exclusivamente o contrato [docs/contracts/openapi-v1.yaml](docs/contracts/openapi-v1.yaml).
- **Cluster Distribuído de Cache Externo / Streaming (Dragonfly / NATS JetStream):** Adiado até que o volume ultrapasse `5.000 writes/s` de tuplas ou `> 4` réplicas horizontais de `iam-server` precisem de invalidação sub-milissegundo além de `LISTEN/NOTIFY` + polling `Zookie`.
- **HSM Físico PKCS#11 / KMIP:** Adiado; `SecretStorePort` e `CryptoSuiteRegistry` já isolam as chaves privadas para plugar HSM sem alterar `bc-*`.

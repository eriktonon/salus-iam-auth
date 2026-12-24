# SPEC: Salus IAM Auth (Multi-Tenant PQC Identity, IdP Federation & Zanzibar AuthZ Engine)

> **Status:** `v1.0.0` (Fase 1 Concluída)  
> **Versão do SPEC:** `1.0.0`  
> **Licença:** [Apache-2.0](LICENSE)  
> **Escopo:** Clean-Room Standalone Modular Monolith (Cargo Workspace Rust 2024 + PostgreSQL 16 + SDK Verificador PQC)  
> **Repositório Canônico:** `https://github.com/eriktonon/salus-iam-auth.git`  
> **Portas Dedicadas:** `:8460` (HTTPS REST/OIDC/SCIM TLS 1.3 `X25519MLKEM768`), `:8461` (HTTP/2 gRPC AuthZ Fast-Path), `127.0.0.1:8462` (Loopback Metrics), `127.0.0.1:8469` (PostgreSQL 16 TLS PQC)  
> **Interface Fase 1:** 100% Headless API-First (Primary IdP + Federation Broker + Zanzibar Permissions Engine)

---

## Why

Plataformas distribuídas e produtos SaaS multi-tenant B2B precisam de uma autoridade única, reutilizável e isolada de **Identity & Access Management (IAM)**, **IdP Provider / Federation Broker** e **Motor de Autorização Fina**, sem duplicar lógica de autenticação, rotação de chaves ou tabelas RBAC rígidas dentro de cada aplicação consumidora.

Soluções de IAM tradicionais (Keycloak, Auth0, Ory, ou módulos locais de identidade embutidos em backends de aplicação) deixam três lacunas estruturais neste cenário:
1. **Exposição Pós-Quântica (*Harvest Now, Decrypt Later* & Falsificação Assimétrica Futura):** IdPs tradicionais operam exclusivamente sobre RSA/ECDSA/Ed25519 e TLS clássico, enquanto tentativas diretas de colocar assinaturas NIST FIPS 204 `ML-DSA-65` (`3.309 B`) dentro de cookies HTTP estouram o teto de `4.096 B` (RFC 6265) dos navegadores e quebram Relying Parties OIDC padrão que exigem JWTs RFC 7519 de 3 partes.
2. **Acoplamento de Domínio e Rigidez de Permissões:** Módulos RBAC locais acoplados a uma única aplicação contêm papéis estáticos, impedindo multi-tenancy dinâmico, hierarquias de recursos (*organização -> grupo -> pasta -> recurso*) e delegação interseccional humano-agente com consistência causal (*New Enemy Problem*).
3. **Fragilidade na Borda Anti-Bot e Dependência de WAN:** CAPTCHAs visuais falham em acessibilidade **WCAG 2.1 AA**, são resolvidos por modelos multimodais de visão e, quando acoplados a APIs SaaS na nuvem sem porta local, criam um **Single Point of Failure (SPOF) de WAN** em redes privadas (`10.20.30.0/24`), além de risco de exaustão do pool PostgreSQL durante chamadas HTTP externas.

O **Salus IAM Auth** resolve esses problemas como um serviço Clean-Room standalone em **Rust 2024** (gateway criptográfico Zero-GC sob licença `Apache-2.0`), combinando criptografia Pós-Quântica **NIST FIPS 203/204/205** e `dalek 3.0.0` (`RUSTSEC-2026-0620`), arquitetura **Tri-Modal Split-Token**, defesa server-side **Hexagonal `BotDefensePort` em 3 Tiers** sem puzzle visual nem PoW brute-force, federação corporativa OIDC/LDAPS/SCIM 2.0 sem auto-merge e motor híbrido **RBAC `O(1)` + ReBAC Zanzibar (`< 2 ms`) + ABAC Caveats** com `Zookie`.

---

## Capabilities

- **CAP-01 — Fundação Criptográfica Pós-Quântica Dia Zero, Crypto-Agility & SDK Offline (`kernel-pqc`, `kernel-vault`, `iam-pqc-sdk`):** Operar transporte TLS 1.3 `X25519MLKEM768` (`rustls >= 0.23.46` + `aws-lc-rs`), Envelope Encryption híbrido (`X25519 + ML-KEM-768/1024` -> `HKDF-SHA3-256` -> `AES-256-GCM` com AAD por `tenant_id` integrado a HTTP KV v2 Vault / HashiCorp Vault / OpenBao via `HttpKvVaultAdapter`), assinaturas compostas `Ed25519 + ML-DSA-65` (`ed25519-dalek 3.0.0` / `x25519-dalek 3.0.0`), ancoragem WORM `SLH-DSA` (FIPS 205), autoteste obrigatório **NIST KATs fail-closed** no boot, emissão de **CycloneDX 1.6 CBOM** e fornecimento da crate leve `iam-pqc-sdk` (zero DB) para verificação offline de tokens clássicos e compostos por serviços consumidores.
- **CAP-02 — Onboarding Multi-Tenant, Aplicações Clientes e Rotação de Chaves (`bc-tenants`):** Provisionar organizações, tenants isolados, aplicações OIDC/OAuth 2.1/S2S, políticas de sessão/MFA/lockout e ciclo de vida completo de chaves criptográficas por tenant (`active`, `next`, `retiring`, `revoked`) sem downtime de verificação nos endpoints `jwks.json` e `pqc-jwks.json`.
- **CAP-03 — Gate Defensivo Server-Side Anti-Bot em 3 Tiers sem WAN-SPOF (`bc-bot-defense`):** Proteger endpoints públicos de autenticação, registro e recuperação via `BotDefensePort` executada **antes** de adquirir conexão PostgreSQL: **Tier 0** (rate-limit sliding-window por IP/prefixo/identificador + postura TLS PQC + nonce HMAC single-use `O(1)`), **Tier 1 Offline** (verificação `O(1)` de atestação criptográfica `Ed25519 + ML-DSA-65`, asserção WebAuthn Passkey ou token RFC 9578 Privacy Pass, 100% acessível WCAG 2.1 AA, zero puzzle visual e zero PoW brute-force) e **Tier 2 Opcional** (`ExternalChallengeVerifierPort` sob `PublicWanClient` com timeout `<= 1,5 s` e Circuit Breaker).
- **CAP-04 — Primary IdP Headless: AuthN Local, WebAuthn Passkeys, OAuth 2.1 & PAR (`bc-authn-oidc`):** Autenticar usuários e máquinas via Argon2id (isolado em bulkhead semafórico de memória), **FIDO2 / WebAuthn Passkeys** (`discoverable credentials`), TOTP/códigos de recuperação e fluxos completos OAuth 2.1 / OIDC Core (`PAR` RFC 9126, Authorization Code com **PKCE `S256` obrigatório**, Client Credentials, Refresh Token Rotation com detecção de reuso e revogação instantânea de família, Introspection RFC 7662 e Revocation RFC 7009).
- **CAP-05 — Emissão Tri-Modal Split-Token & RFC 8693 Token Exchange PQC (`bc-authn-oidc`):** Emitir simultaneamente: (1) **Phantom Session Token opaco de 256 bits** (`~135 B` em cookie `HttpOnly; Secure; SameSite=Strict` ou header BFF, respeitando o teto de `4 KB` dos browsers); (2) **JWT OIDC padrão de 3 partes `EdDSA`** (`/.well-known/jwks.json`) compatível com Relying Parties RFC 7519; e (3) **Token Composto Pós-Quântico de 4 partes `Ed25519 + ML-DSA-65`** via **RFC 8693 Token Exchange** (`/.well-known/pqc-jwks.json`, TTL `60..900 s`, interseção estrita de escopos e vínculo opcional `delegation_id` / `artifact_sha256`) para chamadas S2S e agentes.
- **CAP-06 — Federation Broker Multi-Provedor Anti-Auto-Merge & SCIM 2.0 (`bc-federation-scim`):** Federar identidades externas com **Microsoft Entra ID** (OIDC PKCE `S256` por `oid`), **Active Directory On-Premises** (LDAPS `:636` TLS PQC por `objectGUID` com escape RFC 4514/4515), **GitHub Enterprise/Cloud** (por `id` numérico imutável), **Google Workspace** (`sub` + `hd` obrigatório + `email_verified=true`) e OIDC Corporativo Genérico, proibindo auto-merge por e-mail; expor e processar **SCIM 2.0 (`/scim/v2/Users`, `/scim/v2/Groups`)** com revogação atômica imediata de sessões Phantom, Refresh Tokens, JTIs híbridos e tuplas efêmeras no offboarding.
- **CAP-07 — Motor Híbrido de Permissões RBAC + ReBAC Zanzibar + ABAC Caveats (`bc-authz-zanzibar`):** Compilar e validar schemas de autorização por tenant (rejeitando ciclos estaticamente), persistir tuplas relacionais `(object#relation@subject[caveat])` retornando token de consistência monotônico **`Zookie (u64)`**, e responder consultas `Check`, `BatchCheck`, `Expand`, `ListObjects` e `LookupSubjects` via REST (`:8460`) e gRPC HTTP/2 (`:8461`) em `p95 < 2 ms` combinando fast-path RBAC `O(1)`, travessia Bounded-BFS (`max_depth <= 10`) e predicados ABAC tipados (`ip_cidr`, `time_window`, `amr_level`, `delegation_active`).
- **CAP-08 — Trilha de Auditoria Hash-Chained, Outbox CloudEvents & Âncora WORM `SLH-DSA` (`bc-audit-worm`, `kernel-outbox`, `iam-worker`):** Registrar eventos críticos de segurança em cadeia `SHA3-256` por tenant na mesma transação ACID da mutação + `kernel.outbox_events` (`CloudEvents v1.0`), despachar invalidações de cache/webhooks assíncronos sob Dual HTTP Guard (`PublicWanClient` / `SovereignLanClient`) e selar lotes Merkle periodicamente com assinatura **NIST FIPS 205 `SLH-DSA`** para retenção WORM em S3 Object Storage e SIEM Syslog.

---

## Constraints

### Arquitetura, Linguagem e Rigor Estático
- **Stack Mandatória:** **Rust 2024 (`1.88+`)** em Cargo Workspace modular composto por **6 crates `kernel-*`**, **1 crate SDK `iam-pqc-sdk`**, **6 crates Bounded Context `bc-*`** e **2 binários executáveis** (`iam-server` e `iam-worker`).
- **Isolamento Compilado:** Zero importação cruzada `bc-X -> bc-Y` (validado automaticamente em CI via `cargo metadata --no-deps`); colaboração ocorre apenas via traits (`Ports`) injetadas no `iam-server`/`iam-worker` ou eventos `CloudEvents v1.0`.
- **Qualidade e Limites de Código:** `#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]` em todo o workspace; **arquivos `.rs` <= 299 LOC**; **handlers HTTP/gRPC <= 128 LOC**; `cargo fmt --check` e `cargo clippy --workspace --all-targets -- -D warnings` bloqueantes.

### Criptografia, Advisories e Isolamento de Recursos
- **Mitigação `RUSTSEC-2026-0620` (`dalek 3.0.0`):** Uso obrigatório de **`ed25519-dalek = "3.0"`** e **`x25519-dalek = "3.0"`** (`curve25519-dalek 5.1.0`) com `zeroize`; proibido herdar versões `2.x` de crates legadas.
- **Transporte e Primitivas PQC:** `rustls >= 0.23.46` com provider `aws-lc-rs` e grupo híbrido prioritário `X25519MLKEM768` (mitigando `RUSTSEC-2024-0370` e `CVE-2026-123610/123611`); `fips203` (`ML-KEM-768/1024`), `fips204` (`ML-DSA-65`), `slh-dsa` (`SLH-DSA-SHAKE-128f`); todo material secreto encapsulado em `Zeroizing<T>`.
- **Isolamento PostgreSQL 16 & Proteção de Pool:** 7 schemas isolados (`tenants`, `defense`, `authn`, `federation`, `authz`, `audit`, `kernel`), zero `JOIN` ou FK cross-schema, queries 100% parametrizadas (`sqlx`), orçamento rígido de conexões (`iam-server <= 20`, `iam-worker <= 8`) e **proibição absoluta de manter transação/conexão aberta durante I/O externo** (OIDC upstream, LDAPS, HTTP KV v2 Vault, verificadores anti-bot externos, webhooks).
- **Bulkhead de Memória Argon2id:** Concorrência Argon2id limitada por `tokio::sync::Semaphore` dedicado (`<= 8` slots simultâneos em `spawn_blocking`, teto determinístico `<= 512 MiB` RAM), posicionado estritamente após o `BotDefensePort`.

### Requisitos de Host, Acessibilidade e Governança SCM
- **Alocação de Recursos e Portas:** Deploy em hosts Linux com `>= 2.560 MiB` de RAM disponível (ou `>= 16.000 MiB` de RAM total em hosts sem swap, validado por `deploy/preflight-check.sh`) na faixa dedicada **`8460..8469`**.
- **Acessibilidade & Operação Local no Anti-Bot:** Conformidade **WCAG 2.1 AA** / **WCAG 2.2 `3.3.8`**; proibido puzzle visual, proibido loop de PoW brute-force e proibido SPOF de internet em redes locais (`10.20.30.0/24`).
- **Repositório & CI:** Publicado sob licença **Apache-2.0** em `https://github.com/eriktonon/salus-iam-auth.git` com pipelines automatizados em `.github/workflows/ci.yml` e `.gitlab-ci.yml`.

---

## Non-goals

- **Não construir Frontend Web (Hosted Login UI ou Admin Portal) na Fase 1:** A entrega `v1.0.0` é 100% **Headless API-First**; interfaces web consumirão os contratos OpenAPI congelados no Roadmap (Fase 3).
- **Preservar identificadores estáveis de runtime:** **Salus IAM Auth** é o nome de produto/API deste IdP, enquanto as crates internas, portas `:8460..8469` e cookie `sovereign_iam_sid` mantêm os nomes `sovereign-iam` / `iam-pqc-sdk`. Sistemas consumidores (como Aegis e Wally West) operam como Relying Party + PEP fail-closed da API Salus IAM Auth, sem acoplamento reverso no código do IAM.
- **Não serializar assinaturas `ML-DSA-65` (`3.309 B`) dentro de cookies HTTP:** Cookies de borda transportam apenas o token opaco Phantom de 256 bits (`~135 B`).
- **Não implementar PoW brute-force intensivo em CPU/bateria nem CAPTCHAs visuais baseados em imagem:** O `BotDefensePort` utiliza exclusivamente rate-limiting determinístico, nonces HMAC single-use e atestação criptográfica `O(1)` (Passkeys / `Ed25519+ML-DSA-65` / Privacy Pass).
- **Não introduzir Kafka, RabbitMQ ou Redis externos na Fase 1:** Filas point-to-point e Outbox operam sobre PostgreSQL 16 (`FOR UPDATE SKIP LOCKED`) e o cache Zanzibar/Rate-Limit opera in-memory com invalidação causal via `Zookie` + Outbox.

---

## Success signal

| Dimensão | Sinal Mensurável de Sucesso (Critério de Aceite Fase 1) |
|---|---|
| **Criptografia PQC & `dalek 3.0.0`** | (1) `100%` dos NIST KATs (`ML-KEM-768/1024`, `ML-DSA-65`, `SLH-DSA`) aprovados em `< 150 ms` no boot e abort fail-closed comprovado sob corrupção de vetor; (2) TLS 1.3 negociando `X25519MLKEM768` em `:8460` e `:8461`; (3) `Cargo.lock` contendo exclusivamente `ed25519-dalek 3.0.0` e `x25519-dalek 3.0.0`; (4) CBOM **CycloneDX 1.6** válido emitido em `GET /api/v1/pqc/cbom`. |
| **Split-Token & Interoperabilidade OIDC** | (1) Cookie Phantom emitido em `Set-Cookie` mede `<= 180 Bytes` (`< 4.5%` do teto de `4 KB`); (2) `id_token` / `access_token` OIDC `EdDSA` de 3 partes valida sem patches em clientes RFC 7519 padrão via `/.well-known/jwks.json`; (3) RFC 8693 Token Exchange emite token composto 4-partes `Ed25519 + ML-DSA-65` verificado offline pelo `iam-pqc-sdk` em `< 0,25 ms` (falhando fechado se qualquer uma das duas assinaturas for adulterada). |
| **Defesa Anti-Bot (`BotDefensePort`)** | (1) Em simulação de queda total de WAN (`PublicWanClient` offline), `100%` dos logins legítimos na LAN autenticam via Tier 0 / Tier 1 (`< 0,3 ms` de overhead, `0` conexões PG16 retidas); (2) Ataque de replay de nonce ou rajada acima do budget recebe `429` / `403 BOT_ATTESTATION_REQUIRED` antes de tocar no semáforo Argon2id. |
| **Federação Anti-Auto-Merge & SCIM 2.0** | (1) Tentativa de login federado com mesmo e-mail de conta local/outro IdP sem vínculo prévio é bloqueada (`0` Account Takeover por auto-merge); (2) `PATCH /t/{tenant}/scim/v2/Users/{id}` (`active=false`) revoga em `< 5 ms` todas as sessões Phantom, Refresh Tokens, JTIs híbridos e emite evento Outbox `iam.principal.offboarded.v1`. |
| **Permissões Zanzibar + RBAC (`< 2 ms`)** | (1) Validador de schema rejeita `100%` das definições com ciclo relacional (`422 AUTHZ_SCHEMA_CYCLE`); (2) `Check` RBAC / cache Zookie responde em `p95 < 0,5 ms` e `Check` ReBAC de 4 saltos a frio no PG16 responde em `p95 < 2,0 ms`; (3) Teste de *New Enemy Problem* com `consistency_zookie` recém-gravado impede `100%` de leituras autorizadas obsoletas após remoção de membro de grupo. |
| **Qualidade & CI** | `0` usos de `unsafe`, `unwrap`, `expect` ou `panic!` em produção; `100%` dos arquivos `.rs <= 299 LOC` e handlers `<= 128 LOC`; `cargo test --workspace`, `.github/workflows/ci.yml` e `.gitlab-ci.yml` 100% verdes. |

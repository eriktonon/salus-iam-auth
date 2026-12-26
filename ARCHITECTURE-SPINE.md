# Architecture Spine: Salus IAM Auth v1.1 (Auth 2027 Post-Quantum Reference)

## Frontmatter
- paradigm: Mixed (Hexagonal / Clean Architecture + Functional Cryptographic & Graph Core in Rust 2024)
- altitude: System
- binds: [SPEC.md](SPEC.md)
- status: stable (`v1.1.0` — Auth 2027 Post-Quantum Reference)
- license: [Apache-2.0](LICENSE)
- repository: `https://github.com/eriktonon/salus-iam-auth.git`

---

## Inherited Invariants
- **Rust 2024 Zero-GC Core:** Todo o plano de identidade, autoridade criptográfica PQC, motor de grafos Zanzibar, worker assíncrono, CLI operacional e SDK de verificação é escrito em **Rust 2024** (`rust-version = "1.88"`), garantindo ausência de cópias residuais de chaves privadas em páginas de Garbage Collector.
- **Segurança OWASP Top 10 & Tipagem Forte:** Validação estrita por structs/`newtypes` fortemente tipados nas bordas HTTP/gRPC (`#[serde(deny_unknown_fields)]`); queries SQL 100% parametrizadas via `sqlx` (zero concatenação de strings); zero segredos ou tokens em texto claro em logs ou erros.
- **Proteção de Memória e Swap do Host:** Hosts com `SwapTotal = 0` exigem ao menos `16.000 MiB` de RAM física total (validado por `deploy/preflight-check.sh`, mínimo `2.560 MiB` de `MemAvailable` para `1024 MiB` PG16 + `768 MiB` `iam-server` + `256 MiB` `iam-worker` + reserva de SO) na faixa dedicada **`:8460..8469`**.
- **Mitigação Permanente de Advisories e Riscos Operacionais:**
  - **`RUSTSEC-2026-0620` (`dalek 3.0.0`):** Obrigatoriedade de `ed25519-dalek = "3.0"` e `x25519-dalek = "3.0"` (`curve25519-dalek 5.1.0`) com `zeroize` ativo desde a Fase 1.
  - **`RUSTSEC-2024-0370` & `CVE-2026-123610/123611`:** Obrigatoriedade de `rustls >= 0.23.46` com `aws-lc-rs` e grupo híbrido prioritário `X25519MLKEM768` (zero OpenSSL).
  - **Prevenção de Exaustão do Pool PostgreSQL 16:** Proibição absoluta de reter conexão ou transação PostgreSQL durante qualquer I/O externo (HTTP KV v2 Vault, OIDC upstream, LDAPS `:636`, verificador anti-bot Tier 2, webhooks outbound).
  - **Prevenção de Expiração TLS:** Uso obrigatório do `SovereignLanClient` validando a Root CA interna configurada (`/etc/sovereign-iam/certs/internal-root-ca.crt`), preflight bloqueando certificados com `< 7 dias` de validade e exposição contínua de validade criptográfica no **CycloneDX 1.6 CBOM**.

---

## Invariants & Rules (`AD-01` .. `AD-14`)

### AD-01: Clean-Room Standalone Modular Monolith + SDK Verificador Zero-DB
- **Binds:** Cargo Workspace Rust 2024 independente contendo **6 crates `crates/kernel-*`**, **1 crate biblioteca `crates/iam-pqc-sdk`**, **6 crates `crates/bc-*`** e **3 binários físicos `bins/*`** (`iam-server`, `iam-worker` e `salus-cli`).
- **Prevents:** Acoplamento com plataformas consumidoras (como `aegis-platform` em `:8380..8389`), fragmentação prematura em dezenas de microsserviços distribuídos e importação de `sqlx` ou infraestrutura pesada pelos serviços consumidores que apenas verificam tokens.
- **Rule:** Nenhum `Cargo.toml` de `crates/bc-X` pode depender de `crates/bc-Y`; `crates/kernel-*` e `crates/iam-pqc-sdk` nunca dependem de `crates/bc-*`; arquivos `.rs <= 299 LOC`; handlers HTTP/gRPC `<= 128 LOC`; `#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]` em todo o workspace.

### AD-02: Criptografia Pós-Quântica NIST Dia Zero & Higiene Clássica (`kernel-pqc`)
- **Binds:** Primitivas NIST Final reais (zero stubs / zero crypto-theater):
  - Transporte TLS 1.3 **`X25519MLKEM768`** (`rustls >= 0.23.46` + `aws-lc-rs`) em `:8460` (HTTPS), `:8461` (gRPC TLS) e `:8469` (PostgreSQL 16 TLS).
  - Envelope Encryption híbrido (**`X25519 (3.0.0) + ML-KEM-768/1024`** e **`X-Wing`** -> `HKDF-SHA3-256` -> **`AES-256-GCM`** com AAD canônico `tenant_id || purpose || record_id`) ancorado em **HTTP KV v2 Vault (HashiCorp Vault / OpenBao)** (`https://10.20.30.10:8200`) ou **`LocalSealedVaultAdapter`** (`AD-14`).
  - Assinaturas compostas **`Ed25519 (3.0.0) + ML-DSA-65`** (FIPS 204) e **RFC 10073 `id-MLDSA65-Ed25519-SHA512`** (`AD-12`) com separação explícita de domínio (`sovereign-iam-hybrid-jwt-v1`, `sovereign-iam-webhook-v1`, `sovereign-iam-bot-attest-v1`).
  - Âncora WORM de longo prazo **`SHA3-256` Merkle Root + `SLH-DSA-SHAKE-128f`** (FIPS 205) para lotes de auditoria imutável.
- **Prevents:** Resíduos de chaves secretas na RAM, downgrade silencioso para KEX clássico, uso de crates `dalek 2.x` vulneráveis (`RUSTSEC-2026-0620`) e falha silenciosa de entropia ou primitiva.
- **Rule:** Tanto `iam-server` quanto `iam-worker` executam `kernel_pqc::verify_nist_kats()` no boot em modo **fail-closed** (abort imediato antes do `bind` de socket se qualquer KAT FIPS 203/204/205, X-Wing ou RFC 10073 falhar); toda chave privada ou seed vive em `Zeroizing<T>`.

### AD-03: Isolamento Multi-Schema PostgreSQL 16, Pool Budget & Bulkhead Argon2id
- **Binds:** 7 schemas SQL estritamente isolados no PostgreSQL 16 (`tenants`, `defense`, `authn`, `federation`, `authz`, `audit`, `kernel`), orçamentos fixos de pool (`iam-server: max_connections = 20`, `iam-worker: max_connections = 8`) e **Semáforo Argon2id** (`max_concurrent_hashes = 8` via `tokio::sync::Semaphore` + `spawn_blocking`).
- **Prevents:** `JOIN` ou chaves estrangeiras cross-schema, esgotamento de conexões PG16 durante chamadas HTTP/LDAPS externas e amplificação de OOM/swap sob rajadas concorrentes de credential stuffing em Argon2id (`teto rígido <= 512 MiB` RAM).
- **Rule:** Nenhuma conexão `sqlx` pode permanecer emprestada através de um `.await` de rede externa; se a fila do semáforo Argon2id exceder `250 ms` de espera, o servidor rejeita imediatamente com `429 RATE_LIMITED` (`Retry-After: 2`).

### AD-04: Arquitetura Tri-Modal Split-Token & Compatibilidade Universal OIDC (`bc-authn-oidc`)
- **Binds:** Separação explícita de formato de credencial conforme a física do canal:
  1. **Borda Browser / Mobile Cookie (`Phantom Session`):** Token opaco CSPRNG de `256 bits` (`43 chars` Base64URL, cookie `sovereign_iam_sid` com `~135 B` totais, `HttpOnly; Secure; SameSite=Strict`), armazenado apenas como hash `SHA-256` em `authn.sessions`.
  2. **Relying Parties OIDC Padrão (`Classical OIDC Mode`):** JWT RFC 7519 estrito de **3 partes** assinado em **`Ed25519` (RFC 9864)** / **`EdDSA`** (`~620 B`), verificável em `/t/{tenant}/.well-known/jwks.json`.
  3. **S2S Zero-Trust, Agentes & APIs PQC (`RFC 8693 Token Exchange`):** Token composto não-separável de **3 partes RFC 10073** (`alg: "MLDSA65-Ed25519-SHA512"`, `~4,9 KB`) e token composto de **4 partes** `b64u(hdr).b64u(claims).b64u(ed25519).b64u(mldsa65)` (`alg: "Ed25519+ML-DSA-65"`, `typ: "SovereignHybridPQC"`, `~5,2 KB`, TTL `60..900 s`), verificáveis offline via `/t/{tenant}/.well-known/pqc-jwks.json` e `iam-pqc-sdk`.
- **Prevents:** Estouro do limite de `4.096 B` de cookies nos navegadores por assinaturas `ML-DSA-65` (`3.309 B`) e quebra de parsers OIDC RFC 7519 em sistemas existentes (GitLab, Grafana, Kubernetes, ArgoCD).
- **Rule:** É proibido gravar JWTs `ML-DSA-65` em cookies `Set-Cookie`; `verify_hybrid_pqc_token` e o verificador RFC 10073 no `iam-pqc-sdk` falham fechado se **qualquer** uma das duas assinaturas (`Ed25519` strict ou `ML-DSA-65`) for inválida.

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
- **Binds:** Identidades federadas vinculadas exclusivamente pela tupla canônica imutável `(tenant_id, idp_id, issuer, immutable_sub)` (`oid` no Entra ID, `objectGUID` binário/UUID no AD LDAPS `:636`, `id` numérico no GitHub, `sub` + claim `hd` validado + `email_verified = true` no Google Workspace) e endpoint **SCIM 2.0** (`/t/{tenant}/scim/v2/Users`, `/Groups`) autenticado por token de provisionamento dedicado selado no Vault.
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

### AD-11: Post-Quantum DPoP (RFC 9449) & Orçamento RFC 9700 `< 8 KB` de Cabeçalhos HTTP (`bc-authn-oidc`, `iam-pqc-sdk`)
- **Binds:** Tokens OAuth 2.1 sender-constrained conforme **RFC 9449 (DPoP)** e **RFC 9700 (OAuth 2.0 Security BCP)**:
  - Coluna `dpop_jkt VARCHAR(128)` (thumbprint RFC 7638 `SHA-256` Base64URL da chave pública DPoP) persistida com índice parcial (`WHERE dpop_jkt IS NOT NULL`) em `authn.par_requests`, `authn.authorization_codes` e `authn.refresh_tokens`, política `require_dpop BOOLEAN NOT NULL DEFAULT FALSE` em `tenants.client_apps` e claim `cnf: { "jkt": "<thumbprint>" }` nos access tokens emitidos.
  - Verificador DPoP estrito validando header `typ: "dpop+jwt"`, JWK público embutido sem material privado (`OKP`/`Ed25519` RFC 9864 ou `AKP` RFC 9964 `ML-DSA-65` / `MLDSA65-Ed25519-SHA512`), método HTTP `htm`, URI canônica `htu` sem query/fragment, janela temporal `iat`, `jti` single-use anti-replay e hash `ath = b64u(sha256(access_token))` nos Resource Servers.
  - Analisador determinístico de orçamento HTTP impondo `len("Authorization: DPoP " + token) + len("DPoP: " + proof) < 8.192 Bytes` (`8 KB`): tokens compostos PQC (`~4,9–5,2 KB`) emparelham com provas DPoP `Ed25519` (`~420 B`, total `~5,6 KB`), enquanto provas DPoP pós-quânticas `ML-DSA-65` / RFC 10073 (`~6,1–6,3 KB`, contendo `pub` `1.952–1.984 B` + `sig` `3.309–3.373 B` em Base64URL) emparelham com access tokens compactos `Ed25519` (`~620 B`) ou tokens de referência (`total ~6,8 KB`).
- **Prevents:** Reuso de Bearer tokens exfiltrados (XSS, vazamento em logs de proxy, dump de memória), ataques de injeção de authorization code entre chaves DPoP distintas (`PAR -> Code -> Refresh`) e falhas `431 Request Header Fields Too Large` / `502 Bad Gateway` em proxies Nginx/Envoy/Cloudflare causadas por empilhar ingenuamente duas chaves/assinaturas `ML-DSA-65` (`> 11,5 KB`) na mesma requisição HTTP.
- **Rule:** Quando `tenants.client_apps.require_dpop = TRUE` ou quando `dpop_jkt` foi vinculado no PAR/authorize, `POST /t/{tenant}/oauth2/token` rejeita ausência ou divergência de `dpop_jkt` com `400 invalid_dpop_proof`; qualquer par `(Authorization, DPoP)` cujo tamanho combinado em bytes exceda `8.192 B` falha fechado (`DPOP_HEADER_BUDGET_EXCEEDED`).

### AD-12: RFC 10073 Non-Separable `id-MLDSA65-Ed25519-SHA512`, RFC 9964 `AKP` JWK, RFC 9864 `Ed25519`, COSE `-49` Passkey Readiness & Atomic TOTP Anti-Replay (`kernel-pqc`, `bc-tenants`, `bc-authn-oidc`, `iam-pqc-sdk`)
- **Binds:** Convergência normativa com os RFCs JOSE/COSE/LAMPS 2026–2027:
  - **RFC 10073 Non-Separable Composite Signatures (`id-MLDSA65-Ed25519-SHA512` / JOSE `MLDSA65-Ed25519-SHA512` / `IdMldsa65Ed25519-SHA512`):** Assinatura única concatenada `sig_MLDSA65 (3.309 B) || sig_Ed25519 (64 B)` (`3.373 B`) calculada sobre o representante pré-hasheado com separação de domínio `Prefix || Label || len(ctx) || ctx || SHA-512(M)`, emitida como JWS RFC 7515 padrão de **3 partes** (mantendo verificação retrocompatível para tokens 4-partes `v1.0.0` `Ed25519+ML-DSA-65`).
  - **RFC 9964 Algorithm Key Pair (`kty: "AKP"`):** Publicação de chaves públicas lattice/compostas em `/.well-known/pqc-jwks.json` usando `kty: "AKP"`, `alg: "ML-DSA-65"` ou `"MLDSA65-Ed25519-SHA512"` e campo `pub` Base64URL (jamais exportando `priv`).
  - **RFC 9864 Fully-Specified `alg: "Ed25519"`:** Uso explícito de `alg: "Ed25519"` nos cabeçalhos JOSE/JWKS clássicos para eliminar a ambiguidade polimórfica de `EdDSA`, preservando aceitação de `EdDSA` na leitura durante janela de transição.
  - **COSE Algorithm `-49` (`ML-DSA-65`) Passkey Readiness & TOTP RFC 6238 §5.2 Anti-Replay:** Parser/verificador COSE WebAuthn preparado para autenticadores FIDO2 pós-quânticos `alg: -49` (`ML-DSA-65`) ao lado de `-8` (`Ed25519`) e `-7` (`ES256`), combinado à coluna `authn.principals.totp_last_used_step BIGINT` (`V9`) que garante avanço monotônico atômico por linha no PostgreSQL 16.
- **Prevents:** Ataques de *signature stripping* ou downgrade de componente contra assinaturas duplas separáveis, confusão de curva em parsers `EdDSA` polimórficos e replay do mesmo código TOTP de 6 dígitos dentro da janela de 30s contra réplicas horizontais stateless de `iam-server`.
- **Rule:** A verificação RFC 10073 exige validade simultânea de `ML-DSA-65` e `Ed25519` (`verify_strict`) sobre a mesma mensagem representativa `SHA-512` com `Label` canônico; toda validação TOTP deve executar `UPDATE authn.principals SET totp_last_used_step = $step WHERE tenant_id = $tid AND id = $pid AND (totp_last_used_step IS NULL OR totp_last_used_step < $step)` falhando fechado (`0 rows`) em replay.

### AD-13: CFRG X-Wing Hybrid KEM (`draft-connolly-cfrg-xwing-kem-11`), NIST SP 800-227 `MAL-BIND` Envelope v2 & Deterministic ACVP KATs (`kernel-pqc`, `kernel-vault`)
- **Binds:**
  - **CFRG X-Wing (`draft-connolly-cfrg-xwing-kem-11`):** KEM híbrido concreto combinando `ML-KEM-768` (`pk: 1.184 B`, `ct: 1.088 B`) e `X25519` (`pk: 32 B`, `ct: 32 B`) em chave pública de `1.216 B` e ciphertext de `1.120 B`, derivando o segredo compartilhado de `32 B` via `SHA3-256(XWingLabel || ss_MLKEM || ss_X25519 || ct_X25519 || pk_X25519)`.
  - **NIST SP 800-227 `MAL-BIND` Envelope Encryption v2 (`ENVELOPE_VERSION_V2`, suítes `X-Wing-Draft06+AES-256-GCM` / `X-Wing-Draft11+AES-256-GCM` / `X-Wing+AES-256-GCM`):** Vincula `envelope_version || suite_id || sha3_256(pk_recipient) || sha3_256(ct_kem) || canonical_tenant_aad` tanto no contexto `info` do `HKDF-SHA3-256` quanto no AAD autenticado do `AES-256-GCM`, garantindo propriedades `MAL-BIND-K-CT` e `MAL-BIND-K-PK` contra chaves ou ciphertexts maliciosamente substituídos (mantendo decriptação transparente de envelopes `v1` durante rotação).
  - **Deterministic ACVP Known-Answer Tests:** Vetores determinísticos fixados por seed no boot (`verify_nist_kats()`) cobrindo `ML-KEM-768/1024`, `ML-DSA-65`, `SLH-DSA-SHAKE-128f`, `X-Wing` (vetores CFRG) e `RFC 10073`, comparando `pk`, `ct`, `ss` e `sig` byte-a-byte contra digests esperados em `< 150 ms`.
- **Prevents:** Ataques de re-encapsulamento / substituição de chave pública documentados no NIST SP 800-227 em combinadores KEM híbridos que omitem transcrição completa, bem como desvios sutis de serialização/endianness invisíveis a meros testes de round-trip.
- **Rule:** Qualquer divergência de 1 bit na verificação de AAD, ciphertext digest ou public-key digest no `ENVELOPE_VERSION_V2` retorna `PqcError::DecryptionFailed` em tempo constante; falha em qualquer vetor ACVP determinístico aborta o processo antes da abertura de portas TCP.

### AD-14: Zero-CDN WCAG 2.1 AA Hosted Login/Consent UI, `LocalSealedVaultAdapter`, `bins/salus-cli` & `< 60s` Community Quickstart (`bc-authn-oidc`, `kernel-vault`, `bins/salus-cli`, `scripts/db-restore.sh`)
- **Binds:**
  - **Hosted Login & OIDC Consent UI Server-Rendered:** Fluxo HTML5/CSS embarcado em `iam-server` (`/t/{tenant}/ui/login`, `/t/{tenant}/ui/mfa`, `/t/{tenant}/ui/consent`) com **zero dependências de CDN, zero fontes remotas e zero trackers**, CSP rigoroso (`default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'`), proteção CSRF, suporte progressivo a WebAuthn Passkeys e conformidade **WCAG 2.1 AA** (contraste `>= 4.5:1`, navegação total por teclado `:focus-visible`, landmarks ARIA e sumários de erro acessíveis). Persiste aprovações de escopo em `authn.oidc_consents` (`V9`, zero cross-schema FK) e pula tela repetitiva para apps confiáveis com `tenants.client_apps.first_party_skip_consent = TRUE`.
  - **`LocalSealedVaultAdapter` (`SecretStorePort`):** Adaptador local selado em disco (`0600` / `umask 077`, cifrado com `AES-256-GCM` sob chave derivada via `HKDF-SHA3-256` a partir de `SALUS_MASTER_KEY_FILE` / segredo de bootstrap), permitindo operação standalone soberana sem exigir cluster externo HashiCorp Vault / OpenBao no Dia Zero (enquanto clusters corporativos HA continuam usando `HttpKvVaultAdapter`).
  - **`bins/salus-cli` & Ferramental DR Verificado (`scripts/db-backup.sh` + `scripts/db-restore.sh`):** CLI nativa Rust (`salus-cli`) para bootstrap Dia Zero, rotação de chaves PQC, inspeção CycloneDX 1.6 CBOM, health-check e auditoria offline da cadeia WORM `SHA3-256 + SLH-DSA`, acompanhada de script POSIX/Bash `scripts/db-restore.sh` que valida manifestos SHA-256 fail-closed antes do `pg_restore --single-transaction` e confirma os 7 schemas + 4 triggers WORM ativos pós-restore.
- **Prevents:** Barreira operacional de `> 30 min` para desenvolvedores open-source subirem o Salus IAM Auth localmente, vazamento de IP/metadados de login para CDNs terceiros, ataques de CSRF/Clickjacking na tela de consentimento e backups PostgreSQL não testados cuja restauração deixaria `audit.*` sem proteção WORM.
- **Rule:** Respostas da Hosted UI nunca referenciam origens HTTP(S) externas; `LocalSealedVaultAdapter` falha fechado se permissões de arquivo violarem isolamento em modo estrito; toda execução de DDL/rollback em produção exige snapshot prévio `db-backup.sh` e par validado por `db-restore.sh --verify-only`.

---

## Consistency Conventions

| Convenção | Aplicação Estrita em Todo o Sistema |
|---|---|
| **Serialização JSON** | `snake_case` estrito em todos os DTOs REST, eventos CloudEvents e claims customizados (exceção única: parâmetros normativos RFC 6749/OIDC/JWK/SCIM 2.0 que exigem nomes específicos das RFCs como `userName`, `externalId`, `displayName`). |
| **Identificadores** | UUID v7 ordenável temporalmente (`string`, `format: uuid`) para todas as entidades internas; proibido expor `BIGSERIAL` sequencial na API. |
| **Timestamps** | ISO 8601 / RFC 3339 UTC (`2026-12-26T04:00:00Z`) nas APIs; `TIMESTAMPTZ` no PostgreSQL 16. |
| **Envelope Padronizado de Erro** | `{ "error": "SCREAMING_SNAKE_CASE", "message": "...", "correlation_id": "uuid", "fields": { ... } }` em todas as respostas `4xx`/`5xx` (com mapeamento RFC 6749/9449 `error` / `error_description` em `/oauth2/token` acompanhado de `correlation_id`). |
| **Paginação** | `{ "data": [...], "total": 0, "page": 1, "limit": 20 }` (`limit` entre `1` e `100`). |
| **Consistência Zanzibar** | Header `X-Authz-Zookie` / campo `zookie` (`string` decimal representando `u64` para evitar perda de precisão IEEE-754 `> 2^53` em clientes JavaScript/TypeScript). |
| **Orçamento HTTP DPoP & Cookies** | Cookie `sovereign_iam_sid <= 180 B` (`< 4 KB` RFC 6265); `len(Authorization) + len(DPoP) < 8.192 B` (`< 8 KB` `AD-11`). |
| **Rastreabilidade & Correlação** | Propagação fim a fim de W3C `traceparent` + `X-Correlation-Id` entre HTTP `:8460`, gRPC `:8461`, `kernel.outbox_events` e `iam-worker`. |
| **Probes Build-to-Manage** | `GET /health` (liveness + `pqc_kat_verified` + suítes ativas) e `GET /ready` (checagem real de PG16, `SecretStorePort` HTTP Vault / Local Sealed Vault e lag de Outbox; retorna `503` se degradado). |

---

## Stack Validada

- **Linguagem & Runtime (Zero-GC Security Gateway):** Rust 2024 (`1.88+`, `3.2 MB` base RAM, `1.5 ms` cold boot, eliminando cópias residuais de chaves PQC em heaps gerenciados por GC).
- **HTTP / gRPC / TLS PQC:** `axum 0.8.9`, `tonic 0.13` / `prost 0.13` (gRPC HTTP/2 em `:8461`), `tokio 1.45`, `tower 0.5`, `rustls >= 0.23.46` (`aws-lc-rs`, `prefer-post-quantum`, `X25519MLKEM768`), `reqwest 0.12.28` (`rustls`-only) + `hickory-resolver 0.26.4`.
- **Criptografia Pós-Quântica & Clássica (`RUSTSEC-2026-0620` & Auth 2027 Compliant):** `fips203 0.5.0` (`ML-KEM-768/1024` + CFRG `X-Wing`), `fips204 0.5.0` (`ML-DSA-65` + RFC 10073 `id-MLDSA65-Ed25519-SHA512`), `slh-dsa 0.2.0` (`SLH-DSA` + `zeroize`), **`ed25519-dalek 3.0.0`** (`zeroize`, RFC 9864 `Ed25519`), **`x25519-dalek 3.0.0`** (`static_secrets`, `zeroize`), `aes-gcm 0.10.3` (`zeroize`, NIST SP 800-227 `MAL-BIND` Envelope v2), `argon2 0.5.3` (`zeroize`), verificador FIDO2 COSE/CBOR determinístico (`-7`, `-8`, prontidão `-49`), `hkdf 0.12.4`, `hmac 0.12.1`, `sha2 0.10.9` (`SHA-256`/`SHA-512`), `sha3 0.10.9`, `blake3 1.8.9`, `subtle 2.6.1`, `zeroize 1.8.2`.
- **Persistência, Segredos & DR:** PostgreSQL 16 (`sqlx 0.8.6` com `tls-rustls-aws-lc-rs`, migrations `V1..V9` + rollbacks + `scripts/db-backup.sh` / `scripts/db-restore.sh`) + `HttpKvVaultAdapter` (HashiCorp Vault / OpenBao em `https://10.20.30.10:8200`) ou `LocalSealedVaultAdapter` (standalone `0600`) + S3 WORM / SIEM Syslog (`s3-worm.salus.internal:9000` / `siem.salus.internal:1514`).
- **SCM & CI/CD:** GitHub Actions (`.github/workflows/ci.yml`) e GitLab CI (`.gitlab-ci.yml`) em `https://github.com/eriktonon/salus-iam-auth.git`.

---

## Decisões Dialéticas Congeladas (`Caminho A` Aprovado)

| Dilema Estrutural | Caminho A (Congelado) | Caminho B (Descartado) | Métrica / Razão Decisiva |
|---|---|---|---|
| **1. Fronteira de Código & Reuso** | Workspace Clean-Room standalone (`:8460..8469`) + crate `iam-pqc-sdk` (`dalek 3.0.0`), zero impacto em aplicações consumidoras. | Acoplar multi-tenancy dentro de um backend consumidor (`:8380`) ou reescrever `kernel-pqc` em cada serviço. | Isola ~`4.400+ LOC` criptográficas com `0%` de risco de regressão em consumidores e build incremental `< 4 s`. |
| **2. Topologia de Tokens PQC & DPoP** | **Tri-Modal Split-Token + Budgeted DPoP (`AD-04`, `AD-11`):** Phantom `256-bit` (`135 B`) em cookies + OIDC `Ed25519` 3-partes (`~620 B`) + RFC 10073 Composto 3-partes (`~4,9 KB`) + DPoP com budget `< 8.192 B`. | Token `ML-DSA-65` em cookies e prova DPoP `ML-DSA-65` empilhada sobre Bearer `ML-DSA-65` (`> 11,5 KB` de headers). | Respeita simultaneamente o teto RFC 6265 de `4.096 B` de cookies e o buffer default de `8.192 B` de cabeçalhos HTTP em Nginx/Envoy/Cloudflare (`0` erros `431`/`502`). |
| **3. Anti-Bot & Autorização** | `BotDefensePort` 3-Tiers (Offline LAN-safe, zero PoW, zero puzzle visual, WCAG 2.1 AA) + Motor Híbrido `RBAC O(1) + Zanzibar ReBAC + ABAC + Zookie`. | CAPTCHA visual/SaaS único na nuvem + RBAC estático por tabela. | `100%` de disponibilidade local sem WAN, `0` retenção de conexão PG16 em I/O externo e `Check` hierárquico em `p95 < 2 ms` imune ao *New Enemy Problem*. |
| **4. Primitivas Híbridas Auth 2027** | **RFC 10073 Non-Separable (`id-MLDSA65-Ed25519-SHA512`) + RFC 9964 `AKP` + CFRG `X-Wing` + NIST SP 800-227 `MAL-BIND` Envelope v2** (mantendo leitura `v1.0.0`). | Assinaturas duplas ad-hoc separáveis sem pré-hash vinculado e combinador KEM sem hash de `pk`/`ct` no KDF. | Elimina ataques de *component stripping* e substituição de ciphertext/chave pública (`MAL-BIND-K-CT`/`K-PK`) com `100%` de interoperabilidade IETF JOSE/LAMPS 2027. |
| **5. UX de Login & Adoção Self-Hosted** | Hosted Login/Consent UI SSR Zero-CDN WCAG 2.1 AA no `iam-server` + `LocalSealedVaultAdapter` + `salus-cli` (`< 60 s` quickstart). | SPA React/Node separada carregando assets de CDN + exigência obrigatória de cluster externo HashiCorp Vault para subir em dev/edge. | Reduz footprint extra em `~180 MiB` RAM, elimina `100%` de chamadas a CDNs terceiros no login e reduz onboarding comunitário de `> 30 min` para `< 60 s`. |

---

## Mapa de Ownership das Crates & Schemas PostgreSQL 16

### 1. Shared Kernel & SDK (`crates/kernel-*` e `crates/iam-pqc-sdk`)

| Crate | Responsabilidade Única | Schema SQL | Dependências Internas Permitidas |
|---|---|---|---|
| `kernel-types` | Newtypes (`TenantId`, `AppId`, `PrincipalId`, `SessionId`, `Zookie`, `CorrelationId`, `VaultRef`), paginação e `KernelError` | Nenhum | Nenhuma (`std` + `uuid`, `chrono`, `serde`, `thiserror`) |
| `kernel-pqc` | `CryptoSuiteRegistry`, `HybridKem` + `XWingKem` (`AD-13`), `HybridSigner` + RFC 10073 Composite + RFC 9964 `AKP` + RFC 9864 `Ed25519` (`AD-12`), `WormAnchorSigner` (FIPS 205), Envelope v1/v2 `MAL-BIND`, TLS `X25519MLKEM768`, ACVP `verify_nist_kats()`, CBOM CycloneDX 1.6 | Nenhum | `kernel-types` |
| `kernel-http-guard` | `PublicWanClient` (DNS pinning `hickory-resolver`, Anti-SSRF IPv4/IPv6/NAT64/IMDS, zero redirect) e `SovereignLanClient` (`10.20.30.0/24` + Root CA) | Nenhum | `kernel-types`, `kernel-pqc` |
| `kernel-vault` | `SecretStorePort`, `HttpKvVaultAdapter` (HashiCorp Vault / OpenBao KV v2), `LocalSealedVaultAdapter` (`0600` standalone `AD-14`) e Envelope Encryption v1/v2 (`X-Wing` / `ML-KEM-768` + `AES-256-GCM` `MAL-BIND`) | Nenhum | `kernel-types`, `kernel-pqc`, `kernel-http-guard` |
| `kernel-outbox` | `CloudEventV1`, escrita transacional `kernel.outbox_events`, fila `FOR UPDATE SKIP LOCKED`, `kernel.dlq_events` e `InboxDeduplicator` | `kernel` | `kernel-types` |
| `kernel-observability` | Tracing JSON estruturado, propagação W3C `traceparent`, métricas Prometheus e verificadores `/health` e `/ready` | Nenhum | `kernel-types`, `kernel-pqc` |
| `iam-pqc-sdk` | Verificação offline zero-DB de JWTs 3-partes `Ed25519`/`EdDSA`, compostos RFC 10073 3-partes e `v1.0.0` 4-partes, provas DPoP RFC 9449 (`< 8 KB` budget), recibos `SLH-DSA` e helper AuthZ `Zookie` | Nenhum | `kernel-types`, `kernel-pqc` |

### 2. Bounded Contexts (`crates/bc-*` — Clean/Hexagonal interno: `domain/`, `application/`, `adapters/`)

| Crate | Responsabilidade de Domínio | Schema SQL Dono | Binários que Linkam |
|---|---|---|---|
| `bc-tenants` | Organizações, Tenants, Aplicações OIDC/S2S (`require_dpop`, `first_party_skip_consent`), políticas de senha/sessão/anti-bot e rotação de chaves (`v1.0.0` + Auth 2027 suites) | `tenants` | `iam-server`, `iam-worker`, `salus-cli` |
| `bc-bot-defense` | `BotDefensePort` 3-Tiers: rate-limit/velocity em memória, nonces HMAC single-use `O(1)`, atestação offline `Ed25519+ML-DSA-65` / Passkey / Privacy Pass e adaptador Tier 2 `ExternalChallengeVerifierPort` | `defense` | `iam-server`, `iam-worker` |
| `bc-authn-oidc` | Login Argon2id (semáforo bulkhead), WebAuthn Passkeys (`-7`/`-8`/prontidão `-49`), TOTP anti-replay atômico (`totp_last_used_step`), OAuth 2.1 (`PAR`, `PKCE S256`, Refresh Rotation, **DPoP RFC 9449 `dpop_jkt`**), **Hosted Login & OIDC Consent UI (`authn.oidc_consents`)**, sessões Phantom, JWT `Ed25519` e RFC 8693 PQC | `authn` | `iam-server`, `iam-worker` |
| `bc-federation-scim` | Conectores OIDC/LDAPS upstream (Entra, AD `:636`, GitHub, Google, Generic OIDC), regra anti-auto-merge e servidor/cliente SCIM 2.0 com offboarding atômico | `federation` | `iam-server`, `iam-worker` |
| `bc-authz-zanzibar` | Compilador/validador DAG de Schema AuthZ, escrita de tuplas com `Zookie (u64)`, cache LRU causal e avaliação híbrida `RBAC O(1) + ReBAC Bounded-BFS + ABAC Caveats` (REST + gRPC) | `authz` | `iam-server`, `iam-worker` |
| `bc-audit-worm` | Ledger de auditoria `SHA3-256` hash-chained append-only, agregador Merkle em lote e ancoragem assíncrona `SLH-DSA` (FIPS 205) | `audit` | `iam-server`, `iam-worker`, `salus-cli` |

### 3. Binários Executáveis (`bins/*` — Composition Roots) & Mapa de Portas (`:8460..8469`)

| Porta / Binário | Componente | Pool PG16 Máx. | Protocolo & Exposição |
|---|---|---|---|
| **`:8460`** (`iam-server`) | API HTTP/REST, OIDC Provider, OAuth 2.1 + DPoP, SCIM 2.0, Admin & Hosted Login/Consent UI | `20` (compartilhado c/ `:8461`) | HTTPS TLS 1.3 `X25519MLKEM768` (`10.20.30.0/24` / Proxy Borda) |
| **`:8461`** (`iam-server`) | `AuthzService` & `IntrospectionService` Low-Latency | *(mesmo processo)* | gRPC HTTP/2 sobre TLS 1.3 `X25519MLKEM768` (S2S interno `< 2 ms`) |
| **`:8462`** (`iam-server` / `iam-worker`) | Endpoint interno de observabilidade e worker assíncrono | `8` (`iam-worker`) | HTTP Loopback `127.0.0.1` (`/health`, `/ready`, `/metrics` Prometheus) |
| **CLI** (`salus-cli`) | Utilitário operacional Day-0 (`init`, `bootstrap`, `rotate-keys`, `cbom`, `verify-audit`, `health`) | Efêmero / HTTP API | Execução CLI local on-demand (`< 60 s` quickstart) |
| **`:8463..8468`** | Reservadas para expansão futura (OTLP / Admin Console externo) | N/A | Inativas em `v1.1.0` |
| **`:8469`** (`sovereign-iam-db`) | PostgreSQL 16 Dedicado (7 schemas isolados, `V1..V9`) | `max_connections = 60` | PostgreSQL TLS 1.3 PQC (`scram-sha-256`, `127.0.0.1` / rede interna) |

---

## Structural Seed

```mermaid
flowchart TB
    subgraph Consumers["Clientes, Relying Parties, Operadores e IdPs Corporativos"]
        WEB["Browsers / Hosted UI WCAG 2.1 AA (Phantom Cookie 135B + Passkeys)"]
        OIDCRP["OIDC RPs Padrao: GitLab, Grafana, K8s (3-part Ed25519 JWT + DPoP)"]
        S2S["Microsservicos PQC & Agentes (RFC 10073 / Hybrid PQC + DPoP < 8KB + iam-pqc-sdk)"]
        OPS["Operadores & Dev Quickstart (salus-cli + db-backup.sh / db-restore.sh)"]
        UPSTREAM["Upstream IdPs: Entra ID, AD LDAPS :636, GitHub, Google"]
    end

    subgraph Bins["Composition Roots (:8460..8462 + CLI)"]
        SRV["iam-server (:8460 HTTPS REST/OIDC/SCIM/Hosted UI + :8461 gRPC AuthZ)"]
        WRK["iam-worker (:8462 Loopback Health + Outbox + SLH-DSA Anchor)"]
        CLI["salus-cli (Bootstrap, Key Rotation, CBOM & Offline WORM Verifier)"]
    end

    subgraph BCs["Bounded Contexts (crates/bc-* - Zero Cross-Import)"]
        BCT["bc-tenants (schema: tenants)"]
        BCD["bc-bot-defense (schema: defense)"]
        BCA["bc-authn-oidc (schema: authn - DPoP, TOTP Step & Consent UI)"]
        BCF["bc-federation-scim (schema: federation)"]
        BCZ["bc-authz-zanzibar (schema: authz)"]
        BCW["bc-audit-worm (schema: audit)"]
    end

    subgraph Kernel["Shared Kernel & Verifier SDK (crates/kernel-* + iam-pqc-sdk)"]
        KP["kernel-pqc (FIPS 203/204/205 + X-Wing + RFC 10073/9964/9864 + dalek 3.0.0)"]
        KHG["kernel-http-guard (PublicWanClient + SovereignLanClient)"]
        KV["kernel-vault (HttpKvVaultAdapter + LocalSealedVaultAdapter + MAL-BIND v2)"]
        KO["kernel-outbox (schema: kernel - CloudEvents + SKIP LOCKED)"]
        KOB["kernel-observability + kernel-types"]
        SDK["iam-pqc-sdk (Zero-DB Offline Hybrid, RFC 10073 & DPoP Verifier)"]
    end

    subgraph Infra["Persistencia & Cofres de Segredos"]
        PG["PostgreSQL 16 (:8469 TLS PQC - 7 Schemas, V1..V9)"]
        VAULT["HttpKvVault (OpenBao/Vault) OR LocalSealedVault (0600 Standalone)"]
        WORM["S3 WORM Object Storage / SIEM Syslog"]
    end

    WEB --> SRV
    OIDCRP --> SRV
    S2S --> SRV
    S2S -.-> SDK
    OPS --> CLI
    CLI --> SRV
    CLI --> KP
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

## Modelo Entidade-Relacionamento — Evolução Auth 2027 (`Migration V9`)

> **Invariante `AD-03` preservada:** Zero chaves estrangeiras cross-schema entre `tenants.*` e `authn.*`. Os vínculos `tenant_id` e `client_id` em `authn.*` são validados na camada de aplicação via `Ports`, mantendo `ON DELETE CASCADE` estritamente intra-schema (`authn.principals -> authn.oidc_consents`, `authn.authorization_codes`, `authn.refresh_tokens`).

```mermaid
erDiagram
    tenants_tenants ||--o{ tenants_client_apps : "owns (intra-schema FK)"
    tenants_tenants ||--o{ tenants_signing_keys : "seals (intra-schema FK)"
    authn_principals ||--o{ authn_oidc_consents : "grants (intra-schema FK)"
    authn_principals ||--o{ authn_authorization_codes : "authorizes (intra-schema FK)"
    authn_principals ||--o{ authn_refresh_tokens : "rotates (intra-schema FK)"

    tenants_tenants {
        uuid id PK
        text slug UK
        text status
        text mfa_policy
        timestamptz updated_at
    }

    tenants_client_apps {
        uuid id PK
        uuid tenant_id FK
        text client_id
        text app_kind
        boolean pkce_required
        boolean require_dpop "V9 AD-11 DEFAULT FALSE"
        boolean first_party_skip_consent "V9 AD-14 DEFAULT TRUE"
        timestamptz updated_at
    }

    tenants_signing_keys {
        uuid id PK
        uuid tenant_id FK
        text kid
        text suite_id "V9 AD-12 RFC 10073 + AKP + Ed25519"
        text kem_envelope_suite "V9 AD-13 X-Wing MAL-BIND"
        jsonb public_jwk_pqc
        bytea encrypted_private_material
        text status
    }

    authn_principals {
        uuid id PK
        uuid tenant_id
        text email_normalized
        boolean mfa_totp_enabled
        bigint totp_last_used_step "V9 AD-12 RFC 6238 anti-replay"
        text status
        timestamptz updated_at
    }

    authn_oidc_consents {
        uuid id PK
        uuid tenant_id "Logical isolation (zero cross-schema FK)"
        uuid principal_id FK
        varchar_128 client_id "UQ(tenant_id, principal_id, client_id)"
        text granted_scopes
        timestamptz created_at
        timestamptz updated_at
    }

    authn_par_requests {
        uuid id PK
        uuid tenant_id
        text client_id
        text request_uri
        varchar_128 dpop_jkt "V9 AD-11 partial index"
        timestamptz expires_at
    }

    authn_authorization_codes {
        uuid id PK
        uuid tenant_id
        uuid principal_id FK
        text code_sha256 UK
        varchar_128 dpop_jkt "V9 AD-11 partial index"
        timestamptz expires_at
    }

    authn_refresh_tokens {
        uuid id PK
        uuid tenant_id
        uuid principal_id FK
        uuid family_id
        text token_sha256 UK
        varchar_128 dpop_jkt "V9 AD-11 partial index"
        timestamptz expires_at
    }
```

---

## Capability -> Architecture Map

| Capability ([SPEC.md](SPEC.md)) | Crates / Binários | Pattern Arquitetural Principal |
|---|---|---|
| **CAP-01** (PQC Dia Zero, CBOM & SDK) | `kernel-pqc`, `kernel-vault`, `iam-pqc-sdk` | Fail-Closed ACVP KATs + Hybrid KEM/Sig (`dalek 3.0.0`) + CycloneDX 1.6 + Offline Verifier SDK |
| **CAP-02** (Multi-Tenancy & Key Rotation) | `bc-tenants`, `kernel-vault`, `iam-server` | Envelope Encryption c/ Tenant AAD + Multi-Key Grace Window (`active`/`next`/`retiring`) |
| **CAP-03** (`BotDefensePort` 3-Tiers) | `bc-bot-defense`, `kernel-http-guard`, `iam-server` | Hexagonal Pre-DB Filter + Sliding-Window + Single-Use `O(1)` HMAC/Crypto Attestation + Circuit Breaker |
| **CAP-04** (Primary IdP OAuth 2.1 & Passkeys) | `bc-authn-oidc`, `iam-server` | PAR + Mandatory PKCE `S256` + Refresh Family Reuse Detection + Argon2id Semaphore Bulkhead |
| **CAP-05** (Tri-Modal Split-Token & RFC 8693) | `bc-authn-oidc`, `iam-pqc-sdk`, `iam-server` | Phantom Reference Cookie (`135 B`) + Standard `Ed25519` JWS + RFC 10073 / Hybrid PQC Composite |
| **CAP-06** (Federation Broker & SCIM 2.0) | `bc-federation-scim`, `kernel-outbox`, `iam-server` | Immutable Subject Key (Zero Auto-Merge) + Atomic Multi-Table Offboarding TX + Outbox Event |
| **CAP-07** (Zanzibar ReBAC + RBAC + ABAC) | `bc-authz-zanzibar`, `iam-server` (`:8460`/`:8461`) | Static DAG Schema Validator + `O(1)` RBAC Fast-Path + Bounded-BFS (`<=10`) + Monotonic `Zookie` |
| **CAP-08** (Audit Hash-Chain & `SLH-DSA` WORM) | `bc-audit-worm`, `kernel-outbox`, `iam-worker` | Append-Only `SHA3-256` Chain + Async Merkle Batching + FIPS 205 `SLH-DSA` WORM Anchor |
| **CAP-09** (Post-Quantum DPoP & `< 8 KB` Budget) | `bc-authn-oidc`, `iam-pqc-sdk`, `iam-server` | `AD-11`: RFC 9449 `dpop_jkt` Chain (`PAR -> Code -> Refresh -> cnf.jkt`) + RFC 9700 `< 8.192 B` Guard |
| **CAP-10** (RFC 10073 / 9964 / 9864 & COSE `-49`) | `kernel-pqc`, `bc-tenants`, `bc-authn-oidc`, `iam-pqc-sdk` | `AD-12`: Non-Separable `SHA-512` Composite JWS + `kty: "AKP"` + `Ed25519` + Atomic TOTP Step |
| **CAP-11** (X-Wing KEM & `MAL-BIND` Envelope v2) | `kernel-pqc`, `kernel-vault` | `AD-13`: CFRG `X-Wing` (`ML-KEM-768 + X25519`) + NIST SP 800-227 Transcript-Bound KDF/AEAD + ACVP KATs |
| **CAP-12** (Hosted UI WCAG 2.1 AA, Local Vault & CLI) | `bc-authn-oidc`, `kernel-vault`, `salus-cli`, `scripts/` | `AD-14`: Zero-CDN SSR Login/Consent (`authn.oidc_consents`) + `LocalSealedVaultAdapter` + Verified `db-restore.sh` |

---

## Build to Manage & SLOs Operacionais

- **SLOs de Produção:** Disponibilidade `>= 99.95%`; `AuthzService/Check` `p95 < 0,5 ms` (cached Zookie) e `p95 < 2,0 ms` (cold 4-hop PG16); `BotDefensePort` Tier 0/1 `< 0,3 ms`; verificação DPoP + emissão RFC 10073 / RFC 8693 `p95 < 5 ms`; renderização SSR da Hosted Login/Consent UI `p95 < 3 ms`; offboarding atômico SCIM 2.0 `p95 < 15 ms`.
- **Métricas Prometheus Obrigatórias (`:8462/metrics`):** `iam_pqc_kat_verified` (gauge), `iam_db_pool_connections_{active,idle,wait_ms}`, `iam_argon2_semaphore_{available,rejected_total}`, `iam_bot_defense_decisions_total{tier,verdict}`, `iam_dpop_verifications_total{alg,outcome}`, `iam_authz_check_duration_seconds{path="rbac"|"rebac_cache"|"rebac_pg"}`, `iam_authz_zookie_lag`, `iam_outbox_pending_events`, `iam_worm_anchors_sealed_total`.

---

## Roadmap (Status & Próximas Ondas)

- ✅ **Entregue em `v1.1.0` (`AD-11..AD-14`):** Post-Quantum DPoP RFC 9449 (`< 8 KB` budget), RFC 10073 Composite + RFC 9964 `AKP` + RFC 9864 `Ed25519` + TOTP Atomic Anti-Replay, CFRG `X-Wing` + NIST SP 800-227 `MAL-BIND` Envelope v2 + ACVP KATs, Hosted Login & OIDC Consent UI Zero-CDN WCAG 2.1 AA, `LocalSealedVaultAdapter`, `bins/salus-cli` e Disaster Recovery verificado (`scripts/db-restore.sh`).
- 🚧 **Console Web Administrativo Multi-Tenant (Tenant Ops Portal):** Interface administrativa rica separada do fluxo crítico de login, consumindo exclusivamente o contrato [docs/contracts/openapi-v1.yaml](docs/contracts/openapi-v1.yaml).
- 🚧 **Cluster Distribuído de Cache Externo / Streaming (Dragonfly / NATS JetStream):** Adiado até que o volume ultrapasse `5.000 writes/s` de tuplas ou `> 4` réplicas horizontais de `iam-server` precisem de invalidação sub-milissegundo além de `LISTEN/NOTIFY` + polling `Zookie`.
- 🚧 **HSM Físico PKCS#11 / KMIP:** Adiado; `SecretStorePort` e `CryptoSuiteRegistry` já isolam as chaves privadas para plugar HSM sem alterar `bc-*`.

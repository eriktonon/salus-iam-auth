# Relatório de Auditoria de Segurança (`FULL_AUDIT` Security Gate v2.2.0): Salus IAM Auth v1

- **Projeto:** Salus IAM Auth (`https://github.com/eriktonon/salus-iam-auth.git`, licença [Apache-2.0](../LICENSE))
- **Escopo da Auditoria:** `FULL_AUDIT` (`APP` + `INFRA` + `DATABASE` + `DEPENDENCY_REVIEW`)
- **Data da Auditoria & Re-Auditoria:** `2026-12-16` (Rodada 1: Triagem Red Team -> Rodada 2: Re-Auditoria Determinística Pós-Remediação)
- **Artefatos Auditados:** 16 membros do Cargo Workspace (6 `kernel-*`, `iam-pqc-sdk`, 6 `bc-*`, 3 `bins/*`), [Cargo.lock](../Cargo.lock), [Dockerfile](../Dockerfile), [.dockerignore](../.dockerignore), [docker-compose.yml](../docker-compose.yml), [.env.example](../.env.example), [.gitignore](../.gitignore), [.github/workflows/ci.yml](../.github/workflows/ci.yml), [.gitlab-ci.yml](../.gitlab-ci.yml), [deploy/preflight-check.sh](../deploy/preflight-check.sh), [scripts/db-backup.sh](../scripts/db-backup.sh), [scripts/db-restore.sh](../scripts/db-restore.sh) e `migrations/V1..V9` (+ `migrations/rollback/V1..V9`).
- **Veredito Final do Gate de Segurança (Rodada 2):** **`APROVADO`** (`6/6` achados `F-01..F-06` 100% remediados e cobertos por suítes E2E dedicadas; `0` vulnerabilidades abertas).

---

## 1. Sumário Executivo & Matriz Consolidada do Checklist Obrigatório

Na **Rodada 1**, a auditoria *White-Box Red Team* homologou os núcleos criptográficos PQC (`kernel-pqc`, `iam-pqc-sdk`), o guardião anti-SSRF (`kernel-http-guard`), a parametrização 100% estática em `sqlx`, o motor de grafos Zanzibar (`bc-authz-zanzibar`), a política anti-auto-merge/LDAP escape (`bc-federation-scim`) e os triggers WORM do PostgreSQL 16, mas bloqueou a entrega devido a 6 achados de composição e hardening (`F-01` a `F-06`).

Na **Rodada 2 (Re-Auditoria Determinística Read-Only)**, todos os arquivos remediados, migrations (`V8`) e suítes de regressão de segurança ([e2e_security_audit_remediations.rs](../bins/iam-server/tests/e2e_security_audit_remediations.rs), [e2e_security_idor_and_grpc.rs](../bins/iam-server/tests/e2e_security_idor_and_grpc.rs), [e2e_security_kek_proxy_headers.rs](../bins/iam-server/tests/e2e_security_kek_proxy_headers.rs)) foram inspecionados linha a linha, confirmando o fechamento integral de `F-01`..`F-06` sem regressões (`0` arquivos `> 299 LOC`, `0` queries dinâmicas, `0` `dalek 2.x`/`openssl`, `docker compose config -q` aprovado):

| # | Domínio do Checklist | Veredito Final | Evidência Determinística Verificada |
|---|---|---|---|
| **1.1** | `RUSTSEC-2026-0620` (`dalek 3.0.0`, `DALEK_VERSION`) | **APROVADO** | `Cargo.lock` contém **exclusivamente** `ed25519-dalek 3.0.0`, `x25519-dalek 3.0.0` e `curve25519-dalek 5.1.0` (`0` ocorrências de `2.x`/`4.x`); pipelines CI inspecionam `Cargo.lock` diretamente. |
| **1.2** | TLS 1.3 PQC (`rustls >= 0.23.46` + `aws-lc-rs`, zero OpenSSL) | **APROVADO** | `Cargo.lock` resolve `rustls 0.23.49`, `tokio-rustls 0.26.6`, `aws-lc-rs 1.20.0` e `0` ocorrências de `openssl*`; [tls.rs](../crates/kernel-pqc/src/adapters/tls.rs) força `version::TLS13` + `kx_group::X25519MLKEM768` primário. |
| **1.3** | Primitivas NIST Reais + `Zeroizing<T>` + `verify_nist_kats()` | **APROVADO** | `fips203 0.5.0` (`ML-KEM-768/1024`), `fips204 0.5.1` (`ML-DSA-65`), `slh-dsa 0.2.0` (`SLH-DSA-SHAKE-128f`), `zeroize 1.9.2`; `verify_nist_kats()` executa *fail-closed* antes do `TcpListener::bind` em `iam-server` e `iam-worker`. |
| **2.1** | SQL Injection (`sqlx` parametrizado em `pg_*.rs`) | **APROVADO** | Varredura estática automatizada nos **18 arquivos `pg_*.rs`** confirmou `100%` de literais SQL estáticos com bind `$1..$N` (`0` concatenações dinâmicas de input). |
| **2.2** | Anti-SSRF & DNS Pinning (`AD-09` / `kernel-http-guard`) | **APROVADO** | `reqwest 0.12.28` existe **exclusivamente** em `crates/kernel-http-guard`; `PublicWanClient` bloqueia RFC1918, loopback, CGNAT, IMDS (`169.254.0.0/16`), IPv4-mapped IPv6, NAT64 (`64:ff9b::/96`), Teredo, 6to4, `.internal`/`.local`, redirects (`Policy::none()`) e faz DNS pinning via `hickory-resolver 0.26.4`. |
| **2.3** | Phantom Cookie, PKCE `S256`, `redirect_uri`, `aud`, Refresh Family Kill, Argon2id & Bilateral PQC | **APROVADO** | Cookie `sovereign_iam_sid` (`<= 180 B`, `HttpOnly; [Secure;] SameSite=Lax`), `PKCE S256` (`ConstantTimeEq`), validação exata de `redirect_uri` com e sem PAR + `https://`/loopback obrigatório (`[F-02]`), `aud` canônico validado em [auth_bearer.rs](../bins/iam-server/src/auth_bearer.rs) (`[F-02]`), bloqueio de escopos `iam:*`/`scim:*` para não-admins em `/oauth2/authorize`, `family_id` kill (`FOR UPDATE`), semáforo Argon2id (`8` slots, `250 ms` -> `429`) e verificação bilateral `Ed25519::verify_strict + ML-DSA-65` no `iam-pqc-sdk`. |
| **2.4** | Controle de Acesso Multi-Tenant REST & gRPC (`OWASP A01`) | **APROVADO** | [auth_rbac.rs](../bins/iam-server/src/auth_rbac.rs) aplica `authorize_tenant_scope` e `authorize_root_tenant_admin` em todas as rotas administrativas e CBOM (`[F-01]`); [grpc/auth.rs](../bins/iam-server/src/grpc/auth.rs) autentica `authorization: Bearer` + isolamento de tenant + escopos `SCOPES_WRITE`/`SCOPES_CHECK` nas 7 RPCs `:8461`; `POST /api/v1/bootstrap` valida `X-Bootstrap-Token` via `ConstantTimeEq` e bloqueia múltiplos `is_root_tenant` com `409`. |
| **2.5** | Federação Anti-Auto-Merge, Escape LDAP & `BotDefensePort` (`AD-05`, `AD-07`) | **APROVADO** | `auto_merge_by_email` proibido em Rust (`422 AUTO_MERGE_FORBIDDEN`), provisionamento (`409`) e SQL (`CHECK (auto_merge_by_email = FALSE)`); escape RFC 4514/4515 em [ldap_escape.rs](../crates/bc-federation-scim/src/domain/ldap_escape.rs); `HttpExternalChallengeVerifier` possui `0` referências a `PgPool` (zero retenção de conexão de banco durante I/O externo); extração de IP ancorada em `PeerClientIp` + `trusted_proxy_cidrs` (`[F-05]`); zero PoW ou bypass. |
| **2.6** | Zanzibar AuthZ DAG, Bounded-BFS `<= 10` & `Zookie` (`AD-08`) | **APROVADO** | `compile_schema_dsl` rejeita ciclos com `422 AUTHZ_SCHEMA_CYCLE`; `GraphWalkSession` aplica `MAX_BFS_DEPTH = 10` e `MAX_FANOUT_VISITED = 2_048` *fail-closed* (`allowed: false`); `Zookie` monotônico elimina o *New Enemy Problem*. |
| **3.1** | Hardening de `Dockerfile`, `docker-compose.yml`, KEK Determinística & Headers HTTP | **APROVADO** | [Dockerfile](../Dockerfile) rootless (`10001:10001`, binário único por stage `[F-06]`), `RELRO + BIND_NOW + noexecstack`; Compose `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `${VAR:?}` *fail-closed*; KEK PQC (`IAM_PQC_MASTER_SEED_HEX` / `HttpKvVaultAdapter`) e HMAC (`IAM_BOT_DEFENSE_HMAC_SECRET`) determinísticos e *fail-closed* em produção + suporte a `IAM_TLS_ENABLED=false` e aliases `IAM_*_BIND_ADDR` (`[F-03]`); headers OWASP (`nosniff`, `DENY`, `CSP`, `HSTS`, `no-referrer`, `Cache-Control: no-store`) ativos (`[F-05]`). |
| **3.2** | Isolamento 7 Schemas PG16, Roles de Menor Privilégio & Triggers WORM (`migrations/V1..V9`) | **APROVADO** | `0` FKs cross-schema; `audit.prevent_worm_mutation()` bloqueia `UPDATE`/`DELETE`/`TRUNCATE` em `audit.*`; `GET /audit/anchors` 100% read-only sem `SLH-DSA` síncrono no `iam-server` (`[F-04]`); [V8__least_privilege_db_roles.sql](../migrations/V8__least_privilege_db_roles.sql) provisiona roles `NOLOGIN NOSUPERUSER` append-only para `audit.*` (`[F-06]`). |

---

## 2. Registro de Remediação e Re-Auditoria (`F-01` .. `F-06`)

### `[F-01]` — `CRITICA` -> **REMEDIADO & VERIFICADO** (Isolamento Multi-Tenant, RBAC/ReBAC Admin, Auth gRPC `:8461` & Setup Token de Bootstrap)

- **Evidência de Correção:**
  - [auth_rbac.rs](../bins/iam-server/src/auth_rbac.rs): `authorize_tenant_scope` autentica com `Some(target_tenant_id)` (bloqueando IDOR cross-tenant com `403`) e exige escopo explícito (`iam:admin`, `iam:tenants:write`, `iam:authz:write`, `iam:authz:check`, `iam:audit:read`) ou relação Zanzibar `tenant:{slug}#admin` (`FullyConsistent`, restrita exclusivamente a sessões interativas `phantom_opaque` para impedir escalação de tokens OAuth delegados sem escopo assinado). `authorize_root_tenant_admin` restringe `GET/POST /api/v1/tenants` a administradores do `is_root_tenant`.
  - Aplicado em [client_apps.rs](../bins/iam-server/src/handlers/client_apps.rs), [federation_scim.rs](../bins/iam-server/src/handlers/federation_scim.rs), [scim.rs](../bins/iam-server/src/handlers/scim.rs), [authz_audit.rs](../bins/iam-server/src/handlers/authz_audit.rs), [audit.rs](../bins/iam-server/src/handlers/audit.rs), [probes_pqc.rs](../bins/iam-server/src/handlers/probes_pqc.rs) e [oauth21.rs](../bins/iam-server/src/handlers/oauth21.rs) (incluindo bloqueio de autorização de escopos `iam:*`/`scim:*` por usuários não-admin tanto via query quanto via PAR).
  - [grpc/auth.rs](../bins/iam-server/src/grpc/auth.rs) + [grpc/service.rs](../bins/iam-server/src/grpc/service.rs): Todas as 7 RPCs em `:8461` exigem metadado `authorization: Bearer <token>` validado para `Some(tid)` + `SCOPES_WRITE` (`WriteTuples`) ou `SCOPES_CHECK`.
  - [tenants.rs](../bins/iam-server/src/handlers/tenants.rs) + [memory_repo.rs](../crates/bc-tenants/src/adapters/memory_repo.rs): `verify_bootstrap_token` valida `X-Bootstrap-Token` em tempo constante (`subtle::ConstantTimeEq`, *fail-closed* em produção) e bloqueia segundo `is_root_tenant` com `409 Conflict`.
  - Validado por [e2e_security_audit_remediations.rs](../bins/iam-server/tests/e2e_security_audit_remediations.rs) e [e2e_security_idor_and_grpc.rs](../bins/iam-server/tests/e2e_security_idor_and_grpc.rs).

### `[F-02]` — `ALTA` -> **REMEDIADO & VERIFICADO** (Validação Estrita de `redirect_uri` sem PAR & Audiência Canônica do Control Plane)

- **Evidência de Correção:**
  - [oauth21_service.rs](../crates/bc-authn-oidc/src/application/oauth21_service.rs): Ambos os fluxos (`create_par` e `authorize_code` direto sem PAR) rejeitam `client.redirect_uris.is_empty()` e exigem match exato em `client.redirect_uris`.
  - [models.rs](../crates/bc-tenants/src/domain/models.rs): `validate_new_client_app` exige ao menos um `redirect_uri` para `authorization_code` e aceita exclusivamente `https://` ou loopback RFC 8252 (`http://127.0.0.1`, `http://localhost`, `http://[::1]`) sem fragmentos `#`.
  - [auth_bearer.rs](../bins/iam-server/src/auth_bearer.rs): Removida a extração auto-referencial de `aud`; o token só é aceito se `aud` corresponder a `trusted_audiences` (`control_plane_audience` / `sovereign-iam-api` / `urn:sovereign:iam:api` / `issuer`) ou a um `client_id` `siam_*` ativo registrado naquele tenant.

### `[F-03]` — `ALTA` -> **REMEDIADO & VERIFICADO** (KEK PQC e HMAC Determinísticos Fail-Closed, `IAM_TLS_ENABLED=false` & Aliases de Bind)

- **Evidência de Correção:**
  - [bins/iam-server/src/config.rs](../bins/iam-server/src/config.rs), [bins/iam-server/src/state.rs](../bins/iam-server/src/state.rs) e [bins/iam-worker/src/config.rs](../bins/iam-worker/src/config.rs): Fora de `IAM_ENV=test`, ambos os binários exigem *fail-closed* `IAM_PQC_MASTER_SEED_HEX` (`>= 32 B` expandido via `HKDF-SHA3-256` em `Zeroizing`), `IAM_PQC_MASTER_SEED_FILE` ou `HttpKvVaultAdapter` (`HttpKvVaultConfig`: `IAM_VAULT_URL` + `IAM_VAULT_TOKEN` para HTTP KV v2 Vault / HashiCorp Vault / OpenBao), além de `IAM_BOT_DEFENSE_HMAC_SECRET` (`>= 32 B`) e `IAM_BOOTSTRAP_SETUP_TOKEN`, garantindo persistência determinística da KEK `X25519 + ML-KEM-768` e dos signatários WORM através de restarts de container.
  - `IamServerConfig` respeita `IAM_TLS_ENABLED=false` (ignorando `IAM_TLS_CERT_PATH`/`IAM_TLS_KEY_PATH` default) e lê `IAM_HTTPS_BIND_ADDR`, `IAM_GRPC_BIND_ADDR`, `IAM_METRICS_BIND_ADDR` e `IAM_WORKER_HEALTH_PORT`. Validado por `docker compose --env-file .env.example config -q` e [e2e_security_kek_proxy_headers.rs](../bins/iam-server/tests/e2e_security_kek_proxy_headers.rs).

### `[F-04]` — `MEDIA` -> **REMEDIADO & VERIFICADO** (`GET /audit/anchors` Estritamente Read-Only, Zero `SLH-DSA` Síncrono no `iam-server`)

- **Evidência de Correção:**
  - [audit.rs](../bins/iam-server/src/handlers/audit.rs) e [state.rs](../bins/iam-server/src/state.rs): Removido `worm_service` do `IamAppState` e removida a chamada síncrona `anchor_pending_batches` do handler `GET`, preservando `100%` da ancoragem `SLH-DSA-SHAKE-128f` no daemon assíncrono `iam-worker` conforme `AD-10`.

### `[F-05]` — `MEDIA` -> **REMEDIADO & VERIFICADO** (`PeerClientIp` Anti-Spoofing de `X-Forwarded-For` & Headers HTTP de Segurança OWASP)

- **Evidência de Correção:**
  - [server_runtime.rs](../bins/iam-server/src/server_runtime.rs) + [auth_extract.rs](../bins/iam-server/src/auth_extract.rs): O IP real do socket TCP (`PeerClientIp`) é injetado em cada request; `X-Real-Ip` e `X-Forwarded-For` (avaliado da direita para a esquerda até o primeiro hop não confiável) são ignorados a menos que `IAM_TRUST_PROXY_HEADERS=true` **e** o peer TCP pertença a `trusted_proxy_cidrs`.
  - [correlation.rs](../crates/kernel-observability/src/adapters/correlation.rs) + [oauth21.rs](../bins/iam-server/src/handlers/oauth21.rs): Todas as respostas HTTP recebem `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `Strict-Transport-Security: max-age=63072000; includeSubDomains`, além de `Cache-Control: no-store` e `Pragma: no-cache` nas rotas sensíveis.

### `[F-06]` — `BAIXA` -> **REMEDIADO & VERIFICADO** (Migration `V8` de Roles Least-Privilege, `Dockerfile` Limpo & Gate `Cargo.lock` no CI)

- **Evidência de Correção:**
  - [V8__least_privilege_db_roles.sql](../migrations/V8__least_privilege_db_roles.sql) + [V8__rollback.sql](../migrations/rollback/V8__rollback.sql): Provisiona roles `NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT` (`sovereign_iam_server_role`, `sovereign_iam_worker_role`, `sovereign_iam_auditor_ro_role`) com timeouts determinísticos de sessão/transação e permissões WORM append-only em `audit.*` (`0` senhas hardcoded). *(Nota informativa de dependências: `rsa 0.9.10` permanece inerte no `Cargo.lock` apenas como metadado opcional não compilado de `sqlx-mysql@0.8.6`, nunca linkado nos binários PostgreSQL/rustls).*
  - [Dockerfile](../Dockerfile): Stage `iam-server` contém exclusivamente `/usr/local/bin/iam-server`.
  - [.github/workflows/ci.yml](../.github/workflows/ci.yml) e [.gitlab-ci.yml](../.gitlab-ci.yml): Validam `ed25519-dalek 3.x`, `x25519-dalek 3.x` e ausência de `2.x` diretamente no `Cargo.lock`.

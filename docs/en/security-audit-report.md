# Security Audit Report (`FULL_AUDIT` Security Gate v2.2.0): Salus IAM Auth v1

- **Project:** Salus IAM Auth (`https://github.com/eriktonon/salus-iam-auth.git`, license [Apache-2.0](../../LICENSE))
- **Audit Scope:** `FULL_AUDIT` (`APP` + `INFRA` + `DATABASE` + `DEPENDENCY_REVIEW`)
- **Audit & Re-Audit Date:** `2026-12-16` (Round 1: Red Team Triage -> Round 2: Deterministic Post-Remediation Re-Audit)
- **Audited Artifacts:** 16 Cargo Workspace members (6 `kernel-*`, `iam-pqc-sdk`, 6 `bc-*`, 3 `bins/*`), [Cargo.lock](../../Cargo.lock), [Dockerfile](../../Dockerfile), [.dockerignore](../../.dockerignore), [docker-compose.yml](../../docker-compose.yml), [.env.example](../../.env.example), [.gitignore](../../.gitignore), [.github/workflows/ci.yml](../../.github/workflows/ci.yml), [.gitlab-ci.yml](../../.gitlab-ci.yml), [deploy/preflight-check.sh](../../deploy/preflight-check.sh), [scripts/db-backup.sh](../../scripts/db-backup.sh), [scripts/db-restore.sh](../../scripts/db-restore.sh) and `migrations/V1..V9` (+ `migrations/rollback/V1..V9`).
- **Final Security Gate Verdict (Round 2):** **`APPROVED`** (`6/6` findings `F-01..F-06` 100% remediated and covered by dedicated E2E suites; `0` open vulnerabilities).

---

## 1. Executive Summary & Consolidated Matrix of the Mandatory Checklist

In **Round 1**, the *White-Box Red Team* audit homologated the PQC cryptographic cores (`kernel-pqc`, `iam-pqc-sdk`), the anti-SSRF guardian (`kernel-http-guard`), 100% static parameterization in `sqlx`, the Zanzibar graph engine (`bc-authz-zanzibar`), the anti-auto-merge/LDAP escape policy (`bc-federation-scim`) and the PostgreSQL 16 WORM triggers, but blocked delivery due to 6 composition and hardening findings (`F-01` to `F-06`).

In **Round 2 (Deterministic Read-Only Re-Audit)**, all remediated files, migrations (`V8`) and security regression suites ([e2e_security_audit_remediations.rs](../../bins/iam-server/tests/e2e_security_audit_remediations.rs), [e2e_security_idor_and_grpc.rs](../../bins/iam-server/tests/e2e_security_idor_and_grpc.rs), [e2e_security_kek_proxy_headers.rs](../../bins/iam-server/tests/e2e_security_kek_proxy_headers.rs)) were inspected line by line, confirming full closure of `F-01`..`F-06` with no regressions (`0` files `> 299 LOC`, `0` dynamic queries, `0` `dalek 2.x`/`openssl`, `docker compose config -q` approved):

| # | Checklist Domain | Final Verdict | Verified Deterministic Evidence |
|---|---|---|---|
| **1.1** | `RUSTSEC-2026-0620` (`dalek 3.0.0`, `DALEK_VERSION`) | **APPROVED** | `Cargo.lock` contains **exclusively** `ed25519-dalek 3.0.0`, `x25519-dalek 3.0.0` and `curve25519-dalek 5.1.0` (`0` occurrences of `2.x`/`4.x`); CI pipelines inspect `Cargo.lock` directly. |
| **1.2** | TLS 1.3 PQC (`rustls >= 0.23.46` + `aws-lc-rs`, zero OpenSSL) | **APPROVED** | `Cargo.lock` resolves `rustls 0.23.49`, `tokio-rustls 0.26.6`, `aws-lc-rs 1.20.0` and `0` occurrences of `openssl*`; [tls.rs](../../crates/kernel-pqc/src/adapters/tls.rs) forces `version::TLS13` + primary `kx_group::X25519MLKEM768`. |
| **1.3** | Real NIST Primitives + `Zeroizing<T>` + `verify_nist_kats()` | **APPROVED** | `fips203 0.5.0` (`ML-KEM-768/1024`), `fips204 0.5.1` (`ML-DSA-65`), `slh-dsa 0.2.0` (`SLH-DSA-SHAKE-128f`), `zeroize 1.9.2`; `verify_nist_kats()` runs *fail-closed* before `TcpListener::bind` in `iam-server` and `iam-worker`. |
| **2.1** | SQL Injection (`sqlx` parameterized in `pg_*.rs`) | **APPROVED** | Automated static scan of the **18 `pg_*.rs` files** confirmed `100%` static SQL literals with bind `$1..$N` (`0` dynamic concatenations of input). |
| **2.2** | Anti-SSRF & DNS Pinning (`AD-09` / `kernel-http-guard`) | **APPROVED** | `reqwest 0.12.28` exists **exclusively** in `crates/kernel-http-guard`; `PublicWanClient` blocks RFC1918, loopback, CGNAT, IMDS (`169.254.0.0/16`), IPv4-mapped IPv6, NAT64 (`64:ff9b::/96`), Teredo, 6to4, `.internal`/`.local`, redirects (`Policy::none()`) and performs DNS pinning via `hickory-resolver 0.26.4`. |
| **2.3** | Phantom Cookie, PKCE `S256`, `redirect_uri`, `aud`, Refresh Family Kill, Argon2id & Bilateral PQC | **APPROVED** | Cookie `sovereign_iam_sid` (`<= 180 B`, `HttpOnly; [Secure;] SameSite=Lax`), `PKCE S256` (`ConstantTimeEq`), exact `redirect_uri` validation with and without PAR + mandatory `https://`/loopback (`[F-02]`), canonical `aud` validated in [auth_bearer.rs](../../bins/iam-server/src/auth_bearer.rs) (`[F-02]`), blocking of `iam:*`/`scim:*` scopes for non-admins on `/oauth2/authorize`, `family_id` kill (`FOR UPDATE`), Argon2id semaphore (`8` slots, `250 ms` -> `429`) and bilateral verification `Ed25519::verify_strict + ML-DSA-65` in `iam-pqc-sdk`. |
| **2.4** | Multi-Tenant REST & gRPC Access Control (`OWASP A01`) | **APPROVED** | [auth_rbac.rs](../../bins/iam-server/src/auth_rbac.rs) applies `authorize_tenant_scope` and `authorize_root_tenant_admin` on all administrative and CBOM routes (`[F-01]`); [grpc/auth.rs](../../bins/iam-server/src/grpc/auth.rs) authenticates `authorization: Bearer` + tenant isolation + scopes `SCOPES_WRITE`/`SCOPES_CHECK` on the 7 RPCs `:8461`; `POST /api/v1/bootstrap` validates `X-Bootstrap-Token` via `ConstantTimeEq` and blocks multiple `is_root_tenant` with `409`. |
| **2.5** | Anti-Auto-Merge Federation, LDAP Escape & `BotDefensePort` (`AD-05`, `AD-07`) | **APPROVED** | `auto_merge_by_email` forbidden in Rust (`422 AUTO_MERGE_FORBIDDEN`), provisioning (`409`) and SQL (`CHECK (auto_merge_by_email = FALSE)`); RFC 4514/4515 escape in [ldap_escape.rs](../../crates/bc-federation-scim/src/domain/ldap_escape.rs); `HttpExternalChallengeVerifier` has `0` references to `PgPool` (zero database connection retention during external I/O); IP extraction anchored on `PeerClientIp` + `trusted_proxy_cidrs` (`[F-05]`); zero PoW or bypass. |
| **2.6** | Zanzibar AuthZ DAG, Bounded-BFS `<= 10` & `Zookie` (`AD-08`) | **APPROVED** | `compile_schema_dsl` rejects cycles with `422 AUTHZ_SCHEMA_CYCLE`; `GraphWalkSession` applies `MAX_BFS_DEPTH = 10` and `MAX_FANOUT_VISITED = 2_048` *fail-closed* (`allowed: false`); monotonic `Zookie` eliminates the *New Enemy Problem*. |
| **3.1** | Hardening of `Dockerfile`, `docker-compose.yml`, Deterministic KEK & HTTP Headers | **APPROVED** | [Dockerfile](../../Dockerfile) rootless (`10001:10001`, single binary per stage `[F-06]`), `RELRO + BIND_NOW + noexecstack`; Compose `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `${VAR:?}` *fail-closed*; PQC KEK (`IAM_PQC_MASTER_SEED_HEX` / `HttpKvVaultAdapter`) and HMAC (`IAM_BOT_DEFENSE_HMAC_SECRET`) deterministic and *fail-closed* in production + support for `IAM_TLS_ENABLED=false` and aliases `IAM_*_BIND_ADDR` (`[F-03]`); OWASP headers (`nosniff`, `DENY`, `CSP`, `HSTS`, `no-referrer`, `Cache-Control: no-store`) active (`[F-05]`). |
| **3.2** | 7 PG16 Schema Isolation, Least-Privilege Roles & WORM Triggers (`migrations/V1..V9`) | **APPROVED** | `0` cross-schema FKs; `audit.prevent_worm_mutation()` blocks `UPDATE`/`DELETE`/`TRUNCATE` on `audit.*`; `GET /audit/anchors` 100% read-only with no synchronous `SLH-DSA` on `iam-server` (`[F-04]`); [V8__least_privilege_db_roles.sql](../../migrations/V8__least_privilege_db_roles.sql) provisions `NOLOGIN NOSUPERUSER` append-only roles for `audit.*` (`[F-06]`). |

---

## 2. Remediation and Re-Audit Record (`F-01` .. `F-06`)

### `[F-01]` — `CRITICAL` -> **REMEDIATED & VERIFIED** (Multi-Tenant Isolation, Admin RBAC/ReBAC, gRPC Auth `:8461` & Bootstrap Setup Token)

- **Correction Evidence:**
  - [auth_rbac.rs](../../bins/iam-server/src/auth_rbac.rs): `authorize_tenant_scope` authenticates with `Some(target_tenant_id)` (blocking cross-tenant IDOR with `403`) and requires an explicit scope (`iam:admin`, `iam:tenants:write`, `iam:authz:write`, `iam:authz:check`, `iam:audit:read`) or Zanzibar relation `tenant:{slug}#admin` (`FullyConsistent`, restricted exclusively to interactive `phantom_opaque` sessions to prevent escalation of delegated OAuth tokens without a signed scope). `authorize_root_tenant_admin` restricts `GET/POST /api/v1/tenants` to administrators of `is_root_tenant`.
  - Applied in [client_apps.rs](../../bins/iam-server/src/handlers/client_apps.rs), [federation_scim.rs](../../bins/iam-server/src/handlers/federation_scim.rs), [scim.rs](../../bins/iam-server/src/handlers/scim.rs), [authz_audit.rs](../../bins/iam-server/src/handlers/authz_audit.rs), [audit.rs](../../bins/iam-server/src/handlers/audit.rs), [probes_pqc.rs](../../bins/iam-server/src/handlers/probes_pqc.rs) and [oauth21.rs](../../bins/iam-server/src/handlers/oauth21.rs) (including blocking authorization of `iam:*`/`scim:*` scopes by non-admin users both via query and via PAR).
  - [grpc/auth.rs](../../bins/iam-server/src/grpc/auth.rs) + [grpc/service.rs](../../bins/iam-server/src/grpc/service.rs): All 7 RPCs on `:8461` require metadata `authorization: Bearer <token>` validated for `Some(tid)` + `SCOPES_WRITE` (`WriteTuples`) or `SCOPES_CHECK`.
  - [tenants.rs](../../bins/iam-server/src/handlers/tenants.rs) + [memory_repo.rs](../../crates/bc-tenants/src/adapters/memory_repo.rs): `verify_bootstrap_token` validates `X-Bootstrap-Token` in constant time (`subtle::ConstantTimeEq`, *fail-closed* in production) and blocks a second `is_root_tenant` with `409 Conflict`.
  - Validated by [e2e_security_audit_remediations.rs](../../bins/iam-server/tests/e2e_security_audit_remediations.rs) and [e2e_security_idor_and_grpc.rs](../../bins/iam-server/tests/e2e_security_idor_and_grpc.rs).

### `[F-02]` — `HIGH` -> **REMEDIATED & VERIFIED** (Strict `redirect_uri` Validation without PAR & Canonical Control Plane Audience)

- **Correction Evidence:**
  - [oauth21_service.rs](../../crates/bc-authn-oidc/src/application/oauth21_service.rs): Both flows (`create_par` and direct `authorize_code` without PAR) reject `client.redirect_uris.is_empty()` and require an exact match in `client.redirect_uris`.
  - [models.rs](../../crates/bc-tenants/src/domain/models.rs): `validate_new_client_app` requires at least one `redirect_uri` for `authorization_code` and accepts exclusively `https://` or RFC 8252 loopback (`http://127.0.0.1`, `http://localhost`, `http://[::1]`) without `#` fragments.
  - [auth_bearer.rs](../../bins/iam-server/src/auth_bearer.rs): Self-referential extraction of `aud` was removed; the token is accepted only if `aud` matches `trusted_audiences` (`control_plane_audience` / `sovereign-iam-api` / `urn:sovereign:iam:api` / `issuer`) or an active `siam_*` `client_id` registered on that tenant.

### `[F-03]` — `HIGH` -> **REMEDIATED & VERIFIED** (Deterministic Fail-Closed PQC KEK and HMAC, `IAM_TLS_ENABLED=false` & Bind Aliases)

- **Correction Evidence:**
  - [bins/iam-server/src/config.rs](../../bins/iam-server/src/config.rs), [bins/iam-server/src/state.rs](../../bins/iam-server/src/state.rs) and [bins/iam-worker/src/config.rs](../../bins/iam-worker/src/config.rs): Outside `IAM_ENV=test`, both binaries require *fail-closed* `IAM_PQC_MASTER_SEED_HEX` (`>= 32 B` expanded via `HKDF-SHA3-256` in `Zeroizing`), `IAM_PQC_MASTER_SEED_FILE` or `HttpKvVaultAdapter` (`HttpKvVaultConfig`: `IAM_VAULT_URL` + `IAM_VAULT_TOKEN` for HTTP KV v2 Vault / HashiCorp Vault / OpenBao), plus `IAM_BOT_DEFENSE_HMAC_SECRET` (`>= 32 B`) and `IAM_BOOTSTRAP_SETUP_TOKEN`, guaranteeing deterministic persistence of the `X25519 + ML-KEM-768` KEK and WORM signers across container restarts.
  - `IamServerConfig` honors `IAM_TLS_ENABLED=false` (ignoring default `IAM_TLS_CERT_PATH`/`IAM_TLS_KEY_PATH`) and reads `IAM_HTTPS_BIND_ADDR`, `IAM_GRPC_BIND_ADDR`, `IAM_METRICS_BIND_ADDR` and `IAM_WORKER_HEALTH_PORT`. Validated by `docker compose --env-file .env.example config -q` and [e2e_security_kek_proxy_headers.rs](../../bins/iam-server/tests/e2e_security_kek_proxy_headers.rs).

### `[F-04]` — `MEDIUM` -> **REMEDIATED & VERIFIED** (`GET /audit/anchors` Strictly Read-Only, Zero Synchronous `SLH-DSA` on `iam-server`)

- **Correction Evidence:**
  - [audit.rs](../../bins/iam-server/src/handlers/audit.rs) and [state.rs](../../bins/iam-server/src/state.rs): Removed `worm_service` from `IamAppState` and removed the synchronous `anchor_pending_batches` call from the `GET` handler, preserving `100%` of `SLH-DSA-SHAKE-128f` anchoring on the asynchronous `iam-worker` daemon per `AD-10`.

### `[F-05]` — `MEDIUM` -> **REMEDIATED & VERIFIED** (`PeerClientIp` Anti-Spoofing of `X-Forwarded-For` & OWASP HTTP Security Headers)

- **Correction Evidence:**
  - [server_runtime.rs](../../bins/iam-server/src/server_runtime.rs) + [auth_extract.rs](../../bins/iam-server/src/auth_extract.rs): The real TCP socket IP (`PeerClientIp`) is injected into each request; `X-Real-Ip` and `X-Forwarded-For` (evaluated right-to-left until the first untrusted hop) are ignored unless `IAM_TRUST_PROXY_HEADERS=true` **and** the TCP peer belongs to `trusted_proxy_cidrs`.
  - [correlation.rs](../../crates/kernel-observability/src/adapters/correlation.rs) + [oauth21.rs](../../bins/iam-server/src/handlers/oauth21.rs): All HTTP responses receive `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `Strict-Transport-Security: max-age=63072000; includeSubDomains`, plus `Cache-Control: no-store` and `Pragma: no-cache` on sensitive routes.

### `[F-06]` — `LOW` -> **REMEDIATED & VERIFIED** (Least-Privilege Roles Migration `V8`, Clean `Dockerfile` & `Cargo.lock` Gate in CI)

- **Correction Evidence:**
  - [V8__least_privilege_db_roles.sql](../../migrations/V8__least_privilege_db_roles.sql) + [V8__rollback.sql](../../migrations/rollback/V8__rollback.sql): Provisions `NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT` roles (`sovereign_iam_server_role`, `sovereign_iam_worker_role`, `sovereign_iam_auditor_ro_role`) with deterministic session/transaction timeouts and append-only WORM permissions on `audit.*` (`0` hardcoded passwords). *(Informative dependency note: `rsa 0.9.10` remains inert in `Cargo.lock` only as optional uncompiled metadata of `sqlx-mysql@0.8.6`, never linked into the PostgreSQL/rustls binaries).*
  - [Dockerfile](../../Dockerfile): The `iam-server` stage contains exclusively `/usr/local/bin/iam-server`.
  - [.github/workflows/ci.yml](../../.github/workflows/ci.yml) and [.gitlab-ci.yml](../../.gitlab-ci.yml): Validate `ed25519-dalek 3.x`, `x25519-dalek 3.x` and absence of `2.x` directly in `Cargo.lock`.

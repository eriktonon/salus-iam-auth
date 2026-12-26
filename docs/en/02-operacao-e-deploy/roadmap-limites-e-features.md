---
title: "Roadmap, limits and unsupported features"
slug: "roadmap-limites-e-features"
sidebar_position: 7
category: "operacao-e-deploy"
order: 7
version: "1.1.0"
---

# Roadmap, limits and unsupported features

`v1.1.0` delivers the **Auth 2027** post-quantum reference profile on top of the `v1.0.0` control plane: X-Wing + `MAL-BIND` Envelope v2, RFC 10073 non-separable composite signatures (`MLDSA65-Ed25519-SHA512`), RFC 9964 `AKP` and RFC 9864 `Ed25519` keys, RFC 9449 DPoP sender-constrained OAuth 2.1 (`< 8,192 B`), Zero-CDN WCAG 2.1 AA Hosted Login and Consent UI, Built-in Zero-CDN Interactive API Portal (`GET /docs` and `GET /openapi.yaml`), `LocalSealedVaultAdapter`, the `salus` CLI (`< 60 s`), verified disaster recovery (`scripts/db-restore.sh`), pinned `SHA3-256` deterministic KATs, `fips204 0.5.2` (`RUSTSEC-2026-0707`), `required_tier` binding in BotDefense, and complete Prometheus alert series on `:8462/metrics`.

This page remains the single inventory of unsupported items, defaults left off in local templates, and open roadmap work. Do not treat an entry in the limits table below as a production-ready procedure.

## Open limits and roadmap in `v1.1.0`

| Item | State | Reason |
| :--- | :--- | :--- |
| TLS enabled by default in local templates | Limit | `.env.example` and `docker-compose.quickstart.yml` ship with `IAM_TLS_ENABLED=false` for immediate local evaluation. Native TLS 1.3 `X25519MLKEM768` activates when `IAM_TLS_ENABLED=true` and valid certificates are mounted. |
| Default certificate volume in `docker-compose.yml` | Gap | `docker-compose.yml` does not bind-mount `./certs` into `/etc/sovereign-iam/certs` by default. Container TLS requires an explicit volume mount. |
| Online rotation and re-encryption of `IAM_PQC_MASTER_SEED_HEX` | Roadmap | Per-tenant signing keys rotate with zero downtime via `POST /api/v1/tenants/{id}/keys:rotate`. Online master-seed rotation and KEK re-wrapping have no API or CLI command yet. |
| External S3 Object Lock and Syslog export (`IAM_WORM_S3_ENDPOINT`, `IAM_WORM_BUCKET`, `IAM_WAZUH_SYSLOG_ENDPOINT`) | Roadmap | Variables appear in `.env.example`. `SLH-DSA-SHAKE-128f` batch anchors are sealed and persisted in PostgreSQL `audit.worm_anchors` (guarded by 4 WORM triggers), without a live S3/Syslog exporter in `iam-worker`. |
| Browser-redirect upstream federated login (`idp_hint` + OAuth callback) | Roadmap | Plan in [docs/plans/2026-12-20-federated-login-oidc-and-http3.md](../../plans/2026-12-20-federated-login-oidc-and-http3.md). Hosted Login UI covers local Argon2id, FIDO2 Passkeys, TOTP, and OIDC consent; upstream federation runs via `POST /t/{slug}/federation/{idp_id}/exchange`. |
| Live network HTTP/LDAPS upstream verifier in default composition root | Gap | `iam-server` wires `DeterministicUpstreamVerifier` by default; live outbound Entra ID / AD LDAPS `:636` network adapters are not enabled in the default binary without custom wiring. |
| Multi-Tenant Admin Web Console (SPA) | Roadmap | `v1.1.0` ships server-rendered Hosted Login & Consent UI (`/t/{slug}/login` and `/t/{slug}/consent`) plus the Interactive API Portal (`GET /docs` and `GET /openapi.yaml`), while tenant, app, user, SCIM, and Zanzibar schema administration stays via REST/gRPC and `salus-cli`. |
| External NIST ACVP JSON vector file ingestion | Limit | `verify_nist_kats()` asserts pinned deterministic `SHA3-256` Known-Answer Digests (`kat_vectors.rs`, zero `OsRng` calls) at startup, rather than parsing external NIST ACVP JSON files. |
| Declarative `.env.example` variables not read directly in `.rs` | Gap | `IAM_PQC_STRICT_KAT` (KATs always execute fail-closed), `IAM_TLS_HYBRID_GROUP` (`X25519MLKEM768` is hardcoded primary in the `rustls` provider), and `IAM_TLS_MIN_VERSION` (TLS 1.3 enforced) remain declarative documentation variables. |
| HTTP/3 (QUIC) and PKCS#11 HSM adapter | Roadmap | Transport runs HTTP/1.1 and HTTP/2 gRPC over TLS 1.3 `X25519MLKEM768`; `SecretStorePort` provides `HttpKvVaultAdapter` and `LocalSealedVaultAdapter`, without a PKCS#11 driver. |
| Kubernetes manifests, `systemd` units, multi-replica HA recipe, and CI `cargo audit` | Gap | Repository deployment artifacts target Docker Compose (`docker-compose.yml` and `docker-compose.quickstart.yml`). CI enforces crate boundaries, `dalek 3.x`, and `DOCS_INTEGRITY_OK`, without a `cargo audit` job. |

## `v1.0.0` gaps closed in `v1.1.0`

- ✅ **Zero-CDN Interactive API Portal (`GET /docs` & `GET /openapi.yaml`):** Self-contained WCAG 2.1 AA HTML5 API explorer embedded in `iam-server` (strict `'self'` CSP, zero external CDNs) serving the live OpenAPI 3.1 contract at `/openapi.yaml` and `/api/v1/openapi.yaml`, paired with `32` bilingual guides (`docs/` and `docs/en/`).
- ✅ **Zero-CDN WCAG 2.1 AA Hosted Login & OIDC Consent UI:** Server-rendered flows at `/t/{slug}/login`, `/t/{slug}/consent`, and `/t/{slug}/oauth2/authorize` with Passkeys, atomic TOTP anti-replay (`totp_last_used_step`), `authn.oidc_consents`, and `first_party_skip_consent` (`Migration V9`, `27` tables).
- ✅ **`< 60 s` Quickstart without external Vault:** `LocalSealedVaultAdapter` (`IAM_VAULT_MODE=local_sealed_file`), `docker-compose.quickstart.yml`, and `bins/salus-cli` (`salus quickstart init`, `bootstrap apply`, `token exchange --dpop`, `dpop proof`, `verify`, `kat-bench`).
- ✅ **Fail-closed restore verifier (`scripts/db-restore.sh`):** Pre-restore `SHA-256` manifest and TOC verification, automatic pre-restore safety snapshot, `pg_restore --single-transaction`, V8 least-privilege role re-application, and post-restore assertion of all `7` schemas and `4` active WORM triggers.
- ✅ **Auth 2027 PQC Suites & `< 8 KB` DPoP:** CFRG X-Wing + NIST SP 800-227 `MAL-BIND` (`ENVELOPE_VERSION_V2`), RFC 10073 `id-MLDSA65-Ed25519-SHA512` (with isolated `Ed25519` subkey), RFC 9964 `AKP` (`akp_keys`), RFC 9864 `Ed25519`, COSE `-49` Passkeys, `/oauth2/userinfo`, and RFC 9449 DPoP.
- ✅ **Deterministic KATs, `fips204 0.5.2`, BotDefense `required_tier`, and Prometheus metrics:** Pinned `SHA3-256` digests in `kat_vectors.rs`, `fips204 = 0.5.2` (`RUSTSEC-2026-0707`), cryptographic tier binding in `bc-bot-defense`, and Prometheus export of refresh reuse, TLS `not_after`, pool wait, and `iam_authz_check_duration_seconds` histograms on `:8462/metrics`.

## How to read the rest of the documentation

The `32` guides in this tree document procedures backed by `v1.1.0` code and scripts. Whenever an external note suggests automated S3 WORM replication, browser-redirect upstream federation, an admin SPA console, or online master-seed rotation as already implemented, this page takes precedence.

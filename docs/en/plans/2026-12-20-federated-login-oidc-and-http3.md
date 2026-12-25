<!--
Status: PLANNED (Phase 2) - awaiting definitions in section 7 before P0 execution.
Design date: 2026-12-20.
License: Apache-2.0
-->

# Salus IAM Auth: Priority-Ordered Federated Login (GitHub -> Google -> Keycloak/AD Backlog) + HTTP/3 Decision

> [!IMPORTANT]
> **Summary:** the federation data model is already ready (`V5`), but the interactive OAuth/OIDC redirect flow in the browser is part of **Phase 2**: in `v1.0.0`, the composition root injects a deterministic verifier by default and `:8460` starts with `IAM_TLS_ENABLED=false` in local development. **Native HTTP/3: do not adopt now.** The post-quantum security gain comes from TLS 1.3 with `X25519MLKEM768`; enabling TLS 1.3 with a valid certificate on `:8460` is a prerequisite both for PQC in transit and for HTTPS callbacks required by Google and Entra ID.

## 0. Priorities (GitHub -> Google -> Keycloak / AD Backlog)

| Priority | Scope | Why in this order | External dependency | Estimate |
|---|---|---|---|---|
| **P0 — Foundation** (blocks everything) | TLS 1.3 `X25519MLKEM768` + domain on `:8460`; migration `V9`; `login_transactions`; real HTTP verifier with fail-closed boot; `idp_hint` + callback; `GET /federation/providers`; Wally West BFF as OIDC RP; mock IdP (`wiremock`) in tests | Without HTTPS no external provider works in the browser. The Salus session cookie is issued with `Secure` ([authn.rs](../../../bins/iam-server/src/handlers/authn.rs#L230)), and browsers discard it on `http://` | Domain + TLS certificate | ~1.2k Rust LOC + ~300 Elixir + ~200 SPA |
| **P1 — GitHub** | Adapter `github_oauth` (OAuth App, `https://` callback), numeric `id`, verified email, fence by org and/or user allowlist, teams -> roles, explicit linking, **Identity Providers** and **Linked accounts** tabs on the consumer | Direct flow for engineering teams with existing GitHub organizations | Create an OAuth App on GitHub | ~400 LOC |
| **P2 — Google** | Generic `oidc_upstream` adapter (reused in P3), OAuth client in Google Cloud, **`hd` (Workspace)** mode or **email allowlist** | Standard OIDC: the generic adapter later serves Keycloak/Entra/ADFS with minimal additional code | Google Cloud project + consent screen + domain with public TLD | ~350 LOC |
| **P3 — On-demand backlog** | Keycloak (`keycloak_oidc`), Entra ID, on-prem AD/Samba AD, OIDC Back-Channel Logout, Google groups (Admin SDK) | Avoids unnecessary operational cost (JVM of ~1 GB or dedicated Domain Controller) in environments that do not yet have those directories active | Depends on the environment | ~200 to 400 LOC each |

> [!NOTE]
> P3 remains **designed but not implemented** in the initial Phase 2 delivery. The enum, the `V9` CHECKs and the verifier router are already born prepared (`keycloak_oidc`, `entra_oidc_scim`, `ad_ldaps`), allowing any later connector to be added only as a new adapter, without a new migration or contract break.

---

## 1. Diagnosis of current state (findings in repository `v1.0.0`)

| # | Finding | Evidence | Impact |
|---|---|---|---|
| D1 | Federation schema ready: 5 provider types, immutable subject and `auto_merge_by_email` forbidden by `CHECK` | [V5__federation_idps_and_scim.sql](../../../migrations/V5__federation_idps_and_scim.sql) | Reuse and extend in `V9` |
| D2 | Port `UpstreamIdpVerifierPort` exists, but the default composition root injects `DeterministicUpstreamVerifier` (pre-registered assertions in memory) | [state.rs](../../../bins/iam-server/src/state.rs), [deterministic_verifier.rs](../../../crates/bc-federation-scim/src/adapters/deterministic_verifier.rs) | Requires a real HTTP/LDAPS adapter to connect external IdPs in production |
| D3 | `POST /t/{t}/federation/{idp}/exchange` operates via JSON expecting the BFF to already hold `code` + `code_verifier`, without managing `state`, `nonce` or HTTP redirect | [federation_scim.rs](../../../bins/iam-server/src/handlers/federation_scim.rs) | Unsuitable for a direct browser flow without a server-side `state` transaction |
| D4 | The PQC TLS acceptor exists (`load_optional_pqc_tls_acceptor`), but `IAM_TLS_ENABLED` starts as `false` in the local template | [main.rs](../../../bins/iam-server/src/main.rs) | In production it is mandatory to enable `IAM_TLS_ENABLED=true` (or TLS 1.3 termination), because Google and Entra refuse a redirect URI without HTTPS or with a raw IP |
| D5 | Headless consumers authenticate via JSON proxy (`POST /api/v1/auth/login`) | [salus-consumer-contract.md](../contracts/salus-consumer-contract.md) | Federated login requires a browser redirect, therefore the consumer BFF acts as an OIDC RP (Auth Code + PKCE `S256`) |

---

## 2. Blind spots and security boundaries

1. **"AD" is ambiguous and changes the protocol:**
   - **Microsoft Entra ID (cloud):** Standard OIDC, full federation with SSO and MFA managed by the upstream provider.
   - **On-prem AD via LDAPS `:636`:** *this is not web SSO*. The credential passes through Salus for bind on the Domain Controller, requiring `BotDefensePort` Tier 1 and a strict lockout policy.
   - **On-prem AD with ADFS:** OIDC via `generic_oidc`.
2. **GitHub uses OAuth2 + REST for user login, not OIDC Discovery.** The dedicated adapter (`github_oauth`) queries `/user`, `/user/emails` and `/user/orgs`.
3. **Classical cryptographic boundary on the upstream hop.** Assertions issued by Google, Microsoft or GitHub are signed with classical keys (`RS256` or `ES256`). Salus reissues hybrid `Ed25519 + ML-DSA-65` tokens for the internal mesh, but the federated authentication guarantee remains limited to the cryptographic strength of the upstream provider. Mitigations: discard upstream tokens immediately after extracting the verified claims and record the negotiated TLS group (`iam_upstream_tls_kx_group`).
4. **Anti-auto-merge vs. user experience:** if `admin@example.internal` tries to sign in via Google with the same email without a prior binding, login is intentionally blocked (`409 AUTO_MERGE_FORBIDDEN`). The explicit authenticated linking flow ("Link Account") is mandatory.
5. **JIT without a fence exposes the tenant.** Google without `hd` or an allowlist would accept any public account; GitHub with JIT requires a non-empty `allowed_github_orgs` or an explicit allowlist of numeric IDs.
6. **Keycloak as an upstream provider, not as a replacement.** [SPEC.md](../../../SPEC.md) details Salus-exclusive capabilities (native PQC, Zanzibar with `Zookie`, `BotDefensePort`). When a partner organization already operates a Keycloak realm, it enters as one more upstream `provider_kind` (`keycloak_oidc`), keeping Salus as the issuer of hybrid tokens and the policy engine.

---

## 3. Target architecture: `idp_hint` over Salus OAuth 2.1

The Relying Party (Wally West or any other consumer) never talks directly to Google, GitHub or Microsoft. It talks exclusively to Salus. The "Sign in with Google" button fires a `PAR` containing `idp_hint=<idp_id>`, preserving IAM decoupling.

```mermaid
sequenceDiagram
    participant B as Browser
    participant RP as Consumer BFF
    participant S as Salus IAM :8460
    participant U as Upstream (Google/GitHub/Entra)
    B->>RP: GET /api/v1/auth/oidc/start?idp=google
    RP->>S: POST /oauth2/par (client auth, PKCE, idp_hint)
    S-->>RP: request_uri
    RP-->>B: 302 /oauth2/authorize?request_uri=...
    B->>S: GET /oauth2/authorize
    S->>S: creates login_transaction (state, nonce, sealed PKCE, binding cookie)
    S-->>B: 302 upstream authorize (state, nonce, code_challenge S256)
    B->>U: login + consent (upstream MFA)
    U-->>B: 302 /t/{tenant}/federation/{idp}/callback?code&state&iss
    B->>S: GET callback
    S->>S: consumes state (1x), validates binding cookie
    S->>U: POST token endpoint (outside SQL TX so as not to retain the PG16 pool)
    S->>S: validates id_token (iss, aud, nonce, exp, alg allowlist, hd/tid/org)
    S->>S: resolves linked_identity by immutable subject, JIT or 409
    S-->>B: 302 RP callback?code=salus_code&iss=salus
    B->>RP: GET /api/v1/auth/oidc/callback
    RP->>S: POST /oauth2/token (code + verifier)
    S-->>RP: access/id token EdDSA or hybrid Ed25519+ML-DSA-65
    RP-->>B: Set-Cookie BFF session (HttpOnly, Secure, SameSite)
```

### 3.1 Per-provider matrix

| Provider | Protocol | Immutable subject | Mandatory validations | Groups -> Zanzibar roles | Priority |
|---|---|---|---|---|---|
| **GitHub** | OAuth2 + PKCE + REST | numeric `id` | verified primary email (`/user/emails`), member of `allowed_github_orgs` **or** `id` on the user allowlist | Teams (`read:org`) -> role | **P1** |
| **Google** (Workspace or Gmail) | OIDC + PKCE S256 | `sub` | `iss=https://accounts.google.com`, `aud`, `nonce`, `email_verified=true`, and **`hd == configured` or email on the allowlist** | Default role + manual binding | **P2** |
| **Keycloak** (self-hosted realm) | OIDC + PKCE S256 (+ optional PAR) | `sub` (UUID in the realm) | exact `iss == https://<host>/realms/<realm>`, `aud`/`azp == client_id`, `nonce`, `email_verified` | `realm_access.roles` / `resource_access.<client>.roles` -> role | P3 |
| **Microsoft Entra ID** | OIDC v2 + PKCE | `oid` + `tid` | `iss` with fixed `tid` (**forbidden** `/common` without `tid` pinning), `aud`, `nonce` | App Roles or `groups` (handling overage `> 200`) | P3 |
| **On-prem AD** | LDAPS `:636` (service bind -> search -> user bind) | `objectGUID` | RFC 4514/4515 escape ([ldap_escape.rs](../../../crates/bc-federation-scim/src/domain/ldap_escape.rs)), pinned CA, BotDefense Tier 1 + lockout | `memberOf` with `LDAP_MATCHING_RULE_IN_CHAIN` | P3 |
| ADFS / generic OIDC | OIDC + PKCE | `sub` | issuer on the allowlist + anti-SSRF guard of `kernel-http-guard` | configurable claims | Included after P2 (`generic_oidc`) |

### 3.2 Keycloak: Path A vs. Path B (P3)

| Criterion | **A — Keycloak as upstream provider** (alongside Google/GitHub/Entra) | **B — Keycloak as the single intermediate broker** |
|---|---|---|
| Login hops | 1 (Salus -> upstream) | 2 (Salus -> Keycloak -> upstream) |
| Immutable subject on Salus | The native identifier of the original provider (`oid`, `id`, `sub`) | Only the internal Keycloak `sub`, losing direct traceability |
| Operational surface | Only the `keycloak_oidc` adapter in Rust | +1 Java service (JVM ~512 MB to 1 GB RAM and dedicated database) on the critical path of every login |
| Anti-auto-merge policy and fences (`hd`, org, `tid`) | Applied uniformly on Salus | Duplicated or delegated outside Salus |
| Logout | Direct Back-Channel Logout per provider | 2-level chained logout |

> [!TIP]
> **Verdict: Path A on demand (P3).** When there is a partner Keycloak realm to federate, it enters as `provider_kind = keycloak_oidc` and Salus remains the single policy point. In automated tests from P0 to P2, a simulated OIDC server (`wiremock`) validates discovery, JWKS and key rotation without requiring a JVM in CI.

Specific rules of the `keycloak_oidc` adapter:
- **Fixed issuer** `https://<host>/realms/<realm>` validated by SQL `CHECK`, preventing acceptance of tokens from another realm on the same host.
- **Strict `aud` validation on the `id_token`:** because the default Keycloak `access_token` carries `aud=account`, Salus validates exclusively the `id_token` (`aud`/`azp == client_id`) and never accepts an upstream `access_token` as proof of identity.
- **OIDC Back-Channel Logout:** endpoint `POST /t/{t}/federation/{idp}/backchannel-logout` validating `logout_token` (`iss`, `aud`, `events`, `sid`/`sub`, single-use `jti`) and revoking bound Phantom sessions.

---

## 4. Planned changes by layer

### 4.1 Database: `V9__federation_login_flow.sql` (+ rollback and prior backup with `./scripts/db-backup.sh`)

- **New table `federation.login_transactions`:** `state_sha256` (`UNIQUE`), `nonce_sha256`, `pkce_verifier_sealed` (AES-256-GCM via `kernel-vault`), `browser_binding_sha256`, `salus_authz_request_ref`, `link_principal_id` (explicit linking flow), `expires_at` (`<= 10 min`), `consumed_at` (single-use). Asynchronous purge by `iam-worker`.
- **Extension of `federation.identity_providers`:** `jit_mode` (`disabled` | `allowlist` | `domain`), `default_role`, `group_role_mappings JSONB`, `display_label`, `button_order`, `entra_tenant_id`, `allowed_emails TEXT[]`, `allowed_github_user_ids BIGINT[]`.
- **New `CHECK`s:** GitHub with JIT requires a non-empty `allowed_github_orgs` or `allowed_github_user_ids`; Entra requires `entra_tenant_id`; Google requires `hd` filled or a non-empty `allowed_emails` with mandatory `email_verified = TRUE`; Keycloak requires `issuer_or_ldaps_url` in the `/realms/<realm>` format.
- **Table `federation.backchannel_logout_jtis`:** replay prevention of `logout_token` by `jti` + `expires_at`.

### 4.2 Rust: `bc-federation-scim` + `iam-server` (`<= 299` LOC per `.rs` file limit kept)

| Planned file | Responsibility |
|---|---|
| `domain/login_transaction.rs` | TTL, single-use and browser binding invariants |
| `domain/ports.rs` (extension) | `UpstreamAuthorizationPort` (`build_authorize_url`, `exchange_code`) and `UpstreamMetadataCache` |
| `adapters/oidc_upstream.rs` | Discovery + JWKS with cache and rotation by `kid`, `id_token` validation (allowlist `RS256`/`ES256`, rejects `none`/`HS*`) over `kernel-http-guard` |
| `adapters/keycloak_oidc.rs` | Fixed issuer per realm, exclusive `id_token` validation and role mapping |
| `handlers/federation_backchannel.rs` | OIDC Back-Channel Logout |
| `adapters/entra_oidc.rs` | `tid` pinning, App Roles and group overage handling |
| `adapters/github_oauth.rs` | OAuth2 code exchange, `/user`, `/user/emails`, orgs and teams |
| `adapters/ldaps_bind.rs` | LDAPS `:636` bind with `rustls`, search and `objectGUID` -> UUID conversion |
| `adapters/verifier_router.rs` | Dispatch by `ProviderKind`; **fail-closed boot** if the simulated verifier is active in production mode (`IAM_ENV=production`) |
| `handlers/federation_login.rs` | `GET /t/{t}/federation/{idp}/callback` + `idp_hint` support on `/oauth2/authorize` and `iss` parameter (RFC 9207) |
| `handlers/federation_public.rs` | `GET /t/{t}/federation/providers` (public metadata of button label and order) |
| `handlers/federation_links.rs` | `GET/POST/DELETE /t/{t}/authn/me/links` (explicit authenticated linking) |

### 4.3 Network and Egress

- The `iam-server` container needs HTTPS egress (`:443`) via `PublicWanClient` to the endpoints of enabled providers (`accounts.google.com`, `oauth2.googleapis.com`, `www.googleapis.com`, `login.microsoftonline.com`, `github.com`, `api.github.com`) or controlled egress via `SovereignLanClient` (`10.20.30.0/24`) for internal Keycloak / LDAPS `:636`.

---

## 5. HTTP/3: Path A vs. B vs. C

| Criterion | **A — Native HTTP/3 on `iam-server`** (`quinn` + `h3`) | **B — HTTP/1.1+2 at origin; HTTP/3 on the edge reverse proxy** | **C — HTTP/1.1+2 with native PQC TLS 1.3 on `:8460`** |
|---|---|---|---|
| PQC cryptographic gain | Zero additional over TLS 1.3 `X25519MLKEM768` | Zero additional | Full: enables end-to-end `X25519MLKEM768` at origin |
| Rust ecosystem maturity | `h3` crates still pre-`1.0` with API churn | Mature reverse proxies (Caddy, Envoy, NGINX) | `rustls >= 0.23.46` + `aws-lc-rs` stable and already integrated |
| S2S client compatibility | Few S2S clients negotiate HTTP/3 by default | Transparent | Native in all HTTP/1.1 SDKs and gRPC HTTP/2 |
| QUIC 0-RTT | Must remain **disabled** on `/token`, `/login` and `/callback` against replay | Disabled on mutable routes | N/A |
| Operational and maintenance cost | +600 to 900 LOC, UDP/443 firewall and QUIC observability | Optional edge configuration | Minimal (X.509 certificate + `IAM_TLS_ENABLED=true`) |

> [!TIP]
> **Recommended Verdict: Path C at origin (and optional Path B at the WAN edge).** Enabling TLS 1.3 `X25519MLKEM768` on `:8460` delivers real post-quantum protection in transit without introducing pre-`1.0` QUIC dependencies into the critical authentication binary.

---

## 6. Planned Execution Phases (Phase 2)

| Priority / Phase | Technical Scope | Verifiable Delivery |
|---|---|---|
| **P0 · Phase 2.0 (Serial)** | GitHub PKCE spike + Google OAuth limits, updated OpenAPI contract, migration `V9` + `V9__rollback.sql` | Contract and DDL frozen |
| **P0 · Phase 2.1** | Valid X.509 certificate, `IAM_TLS_ENABLED=true` on `:8460`, `WALLY_SALUS_ISSUER_URL` on `https://` | `/api/v1/pqc/posture` reporting TLS 1.3 `X25519MLKEM768` active |
| **P0 · Phase 2.2 (Parallel)** | `login_transactions` + `verifier_router` + `idp_hint`/callback in Rust + Auth Code/PKCE flow on the consumer BFF | End-to-end federated flow against a simulated OIDC IdP (`wiremock`) |
| **P1 · Phase 2.3 (GitHub)** | Adapter `github_oauth`, org/user fences, explicit linking, security tests (CSRF/mix-up/ATO) | GitHub federated login homologated |
| **P2 · Phase 2.4 (Google)** | Adapter `oidc_upstream`, `hd` / allowlist validation, E2E regression suite | Google federated login homologated |
| **P3 · On Demand** | Adapters `keycloak_oidc`, `entra_oidc`, `ldaps_bind` and Back-Channel Logout according to operational need | Additional corporate connectors |

### 6.1 Acceptance criteria (sample)

- **Given** a Google IdP with `hd=empresa.example`, **when** a `@gmail.com` user completes login on Google, **then** Salus responds `403 HD_MISMATCH` and no principal is created.
- **Given** a `state` that has already been consumed, **when** the callback is repeated, **then** `400 STATE_REPLAYED` and an event recorded in WORM audit.
- **Given** a local principal `x@empresa.example` without a binding, **when** federated login returns the same email, **then** `409 AUTO_MERGE_FORBIDDEN`, and after explicit linking in the authenticated session the subsequent login works.
- **Given** a GitHub user outside `allowed_github_orgs`, **then** `403 ORG_NOT_ALLOWED`.
- **Given** `IAM_ENV=production` with a simulated verifier, **then** `iam-server` aborts on startup (fail-closed).
- **Given** Salus served without TLS (`IAM_TLS_ENABLED=false` without a trusted HTTPS proxy) with a federated IdP active in production, **then** boot fails with `FEDERATION_REQUIRES_TLS`.

---

## 7. Pre-Deploy Configuration Checklist (Phase 2)

1. **HTTPS Domain and Certificate:** define an FQDN with a valid TLD (required by Google OAuth, which refuses raw IPs) and an X.509 issuance strategy (Let's Encrypt DNS-01 or internal corporate CA).
2. **GitHub fence:** define whether authorization will use organization (`allowed_github_orgs`, e.g. `<sua-org-github>`), user ID allowlist (`allowed_github_user_ids`, e.g. `<seu-usuario-github>`) or both.
3. **Google fence:** define use of Google Workspace (`hd`) or an explicit allowlist of verified emails (`allowed_emails`).
4. **JIT policy:** define automatic provisioning on first federated login (with a restricted initial role) vs. access exclusive to previously provisioned/linked accounts.

# Canonical API & Ports Contract: Salus IAM Auth v1 (`v1.0.0`)

> **Binds:** [SPEC.md](../../../SPEC.md) · [ARCHITECTURE-SPINE.md](../../../ARCHITECTURE-SPINE.md) · [openapi-v1.yaml](../../contracts/openapi-v1.yaml) · [authz-v1.proto](../../contracts/authz-v1.proto)  
> **License:** [Apache-2.0](../../../LICENSE)  
> **Mandatory Transport in Production:** HTTPS / HTTP2 gRPC over **TLS 1.3 `X25519MLKEM768`** (`rustls >= 0.23.46` + `aws-lc-rs`)  
> **Ports:** `:8460` (REST / OIDC / OAuth 2.1 / SCIM 2.0) · `:8461` (gRPC HTTP/2 Low-Latency AuthZ & Introspection) · `127.0.0.1:8462` (Loopback Metrics) · `127.0.0.1:8469` (PostgreSQL 16 TLS PQC)

---

## 1. Global Conventions, Headers and Error Envelope

### 1.1. Cross-Cutting Headers
| Header | Direction | Required | Semantics |
|---|---|---|---|
| `X-Correlation-Id` | Req / Resp | Generated if absent | UUID v7/v4 propagated in logs, Outbox and error responses. |
| `traceparent` | Req / Resp | Optional | W3C Trace Context distributed context (`00-<trace_id>-<span_id>-01`). |
| `Idempotency-Key` | Req | On critical mutations | UUID guaranteeing idempotency on tenant/app creation and key rotation. |
| `X-Bootstrap-Token` | Req | `POST /api/v1/bootstrap` | Unique token verified in constant time (`IAM_BOOTSTRAP_SETUP_TOKEN`). |
| `X-Bot-Attestation` | Req | Protected public routes | `O(1)` ticket issued by `/api/v1/defense/verify` or Tier 0 HMAC nonce. |
| `X-Authz-Zookie` | Req / Resp | On AuthZ write/read | Monotonic `u64` token serialized as a decimal string (`"1048576"`). |
| `Cookie: sovereign_iam_sid=...` | Req / Resp | Browser/BFF sessions | Opaque Phantom `256-bit` token (`43` Base64URL chars, `~135 B` total in `Set-Cookie`, `HttpOnly; Secure; SameSite=Strict`). |

### 1.2. Standardized Error Envelope (`4xx` / `5xx`)
All REST routes (except the RFC 6749 endpoint `/t/{tenant}/oauth2/token`, which returns `{ "error", "error_description", "correlation_id" }` for OAuth 2.1 compliance) use strictly this `snake_case` JSON envelope:

```json
{
  "error": "VALIDATION_ERROR",
  "message": "Invalid input payload",
  "correlation_id": "0193cf90-7c10-7000-8a11-445566778899",
  "fields": {
    "pkce_code_challenge_method": "must be S256"
  }
}
```

| HTTP | Standard `error` Code | When to Use |
|---|---|---|
| `400` | `VALIDATION_ERROR` | Malformed payload, missing required field or invalid format. |
| `401` | `UNAUTHORIZED` | Credential missing, expired, invalid PQC/EdDSA signature or revoked session. |
| `403` | `FORBIDDEN` \| `BOT_ATTESTATION_REQUIRED` | No Zanzibar/RBAC permission, or `BotDefensePort` required Tier 1/Tier 2 elevation. |
| `404` | `NOT_FOUND` | Tenant, application, IdP provider or principal does not exist. |
| `409` | `CONFLICT` \| `NONCE_REPLAY_DETECTED` | Slug/identity already registered or replay attempt of a single-use nonce/ticket. |
| `422` | `UNPROCESSABLE` \| `AUTO_MERGE_FORBIDDEN` \| `AUTHZ_SCHEMA_CYCLE` | Domain invariant violation (`auto_merge_by_email=true`, cycle in the ReBAC graph, PKCE != `S256`). |
| `423` | `ACCOUNT_LOCKED` | Principal locked by failed attempts or offboarded via SCIM 2.0. |
| `429` | `RATE_LIMITED` | Exceeded `BotDefensePort` Tier 0 budget or timeout (`> 250 ms`) on the Argon2id semaphore. |
| `500` | `INTERNAL_ERROR` | Handled internal failure without leaking stacktrace, SQL or cryptographic material. |
| `503` | `DEPENDENCY_UNAVAILABLE` | Failure on `/ready` (PG16, HTTP KV v2 Vault or PQC KATs) or Circuit Breaker open in `FailClosed` mode. |

---

## 2. Summary Matrix of HTTP Endpoints (`:8460`) and gRPC RPCs (`:8461`)

| Module (`bc-*`) | Method & Path / RPC | Auth | Description |
|---|---|---|---|
| **Observability & PQC** | `GET /health` | Public | Liveness + `pqc_kat_verified` + active NIST suites. |
| **Observability & PQC** | `GET /ready` | Public | Real readiness (PG16, HTTP KV v2 Vault, Outbox lag, KATs). |
| **Observability & PQC** | `GET /api/v1/pqc/posture` | Session / Bearer | FIPS 203/204/205 cryptographic posture and `DALEK_VERSION` (`dalek 3.0.0`). |
| **Observability & PQC** | `GET /api/v1/pqc/cbom` | Session / Bearer (`iam:admin` / `iam:audit:read`) | Complete **CycloneDX 1.6 CBOM** cryptographic inventory. |
| **Tenants (`bc-tenants`)** | `POST /api/v1/bootstrap` | Unique Setup Token | Initial bootstrap of the root organization, master tenant and Argon2id admin. |
| **Tenants (`bc-tenants`)** | `GET\|POST /api/v1/tenants` | Bearer (`iam:admin` / `iam:tenants:write`) | Paginated list or provision of a new isolated tenant + initial `Ed25519` + `ML-DSA-65` pair. |
| **Tenants (`bc-tenants`)** | `GET\|POST /api/v1/tenants/{tenant_id}/apps` | Bearer (`iam:admin`) | Lists or registers an OIDC / OAuth 2.1 / S2S application on the tenant. |
| **Tenants (`bc-tenants`)** | `GET\|POST /api/v1/tenants/{tenant_id}/users`<br>`PATCH\|DELETE /api/v1/tenants/{tenant_id}/users/{principal_id}` | Session / Bearer (`iam:admin`) | Administration of users and roles in the tenant directory. |
| **Tenants (`bc-tenants`)** | `POST /api/v1/tenants/{tenant_id}/keys:rotate` | Bearer (`keys:rotate` / `iam:admin`) | Rotates tenant signing keys (`active -> retiring`, `next -> active`). |
| **Bot Defense (`bc-bot-defense`)** | `POST /api/v1/defense/challenge` | Public | Issues a Tier 0/1 challenge (single-use `nonce_hmac` or WCAG 2.1 AA attestation parameters, zero PoW). |
| **Bot Defense (`bc-bot-defense`)** | `POST /api/v1/defense/verify` | Public | Validates an `O(1)` proof (`Ed25519+ML-DSA-65` attestation, Passkey, Privacy Pass or Tier 2) without retaining PG16 and issues `X-Bot-Attestation`. |
| **OIDC Discovery** | `GET /t/{tenant_slug}/.well-known/openid-configuration` | Public | OIDC Core / OAuth 2.1 / PAR / RFC 8693 metadata of the tenant. |
| **OIDC Discovery** | `GET /t/{tenant_slug}/.well-known/jwks.json` | Public | RFC 7517 `OKP` public keys (`Ed25519` / `EdDSA`) for standard OIDC Relying Parties. |
| **PQC Discovery** | `GET /t/{tenant_slug}/.well-known/pqc-jwks.json` | Public | Composite `PQC-COMPOSITE` public keys (`Ed25519 + ML-DSA-65` + `SLH-DSA` anchor). |
| **AuthN (`bc-authn-oidc`)** | `POST /t/{tenant_slug}/authn/register` | Public + `BotDefensePort` | Registers a local principal (Argon2id bulkhead) when enabled in the tenant policy. |
| **AuthN (`bc-authn-oidc`)** | `POST /t/{tenant_slug}/authn/login` | Public + `BotDefensePort` | Authenticates a principal (Argon2id + optional TOTP) and sets the Phantom `256-bit` cookie (`135 B`). |
| **AuthN (`bc-authn-oidc`)** | `POST /t/{tenant_slug}/authn/logout` | Session / Bearer | Immediately revokes the current Phantom session (and optional Refresh family). |
| **AuthN (`bc-authn-oidc`)** | `GET /t/{tenant_slug}/authn/me` | Session / Bearer | Returns authenticated profile, `amr`, tenant, scopes and PQC transport metadata. |
| **Passkeys (`bc-authn-oidc`)** | `POST /t/{tenant_slug}/authn/passkeys/register/{begin,finish}` | Session / Bearer | FIDO2/WebAuthn Passkey registration ceremony bound to the principal. |
| **Passkeys (`bc-authn-oidc`)** | `POST /t/{tenant_slug}/authn/passkeys/authenticate/{begin,finish}` | Public + `BotDefensePort` | WebAuthn discoverable login / step-up MFA ceremony (`amr: ["passkey", "hwk"]`). |
| **OAuth 2.1 (`bc-authn-oidc`)** | `POST /t/{tenant_slug}/oauth2/par` | Client Auth | RFC 9126 Pushed Authorization Request requiring `code_challenge_method=S256`. |
| **OAuth 2.1 (`bc-authn-oidc`)** | `GET /t/{tenant_slug}/oauth2/authorize` | Session | Issues a single-use `authorization_code` (TTL `60 s`) bound to the PAR `request_uri` / PKCE `S256`. |
| **OAuth 2.1 & RFC 8693** | `POST /t/{tenant_slug}/oauth2/token` | Client Auth / Bearer | `authorization_code` (+PKCE `S256`), `refresh_token` (rotation + reuse family kill), `client_credentials` and **`urn:ietf:params:oauth:grant-type:token-exchange`** (issues 4-part `Ed25519+ML-DSA-65`). |
| **OAuth 2.1 (`bc-authn-oidc`)** | `POST /t/{tenant_slug}/oauth2/{introspect,revoke}` | Client Auth / S2S | RFC 7662 Introspection (Phantom, EdDSA and Hybrid PQC) and RFC 7009 Revocation. |
| **Federation (`bc-federation-scim`)** | `GET\|POST /api/v1/tenants/{tenant_id}/idps`<br>`POST /api/v1/tenants/{tenant_id}/scim/tokens` | Bearer (`iam:admin`) | Registers/lists Entra ID, AD LDAPS `:636`, GitHub, Google (`hd`) or Generic OIDC connectors (`auto_merge_by_email=false` forced) and issues SCIM tokens. |
| **Federation (`bc-federation-scim`)** | `POST /t/{tenant_slug}/federation/{idp_id}/exchange` | Public + `BotDefensePort` | Exchanges an OIDC assertion (PKCE `S256`) or LDAPS `:636` bind for a Phantom session without holding a PG16 connection on external I/O. |
| **SCIM 2.0 (`bc-federation-scim`)** | `GET\|POST /t/{tenant_slug}/scim/v2/Users`<br>`PATCH\|DELETE /t/{tenant_slug}/scim/v2/Users/{id}`<br>`GET\|POST /t/{tenant_slug}/scim/v2/Groups`<br>`DELETE /t/{tenant_slug}/scim/v2/Groups/{id}` | SCIM Bearer | RFC 7644 provisioning and **atomic offboarding** (`active=false` revokes all sessions, refresh tokens, JTIs and dynamic tuples). |
| **AuthZ (`bc-authz-zanzibar`)** | `PUT /api/v1/tenants/{tenant_id}/authz/schema` | Bearer (`iam:authz:write`) | Validates absence of DAG cycles and publishes a new RBAC/ReBAC/ABAC schema version. |
| **AuthZ (`bc-authz-zanzibar`)** | `POST /api/v1/tenants/{tenant_id}/authz/tuples:write` | Bearer (`iam:authz:write`) | Writes and removes tuples atomically and returns a new monotonic `zookie`. |
| **AuthZ (`bc-authz-zanzibar`)** | `POST /api/v1/tenants/{tenant_id}/authz/check` | Bearer / S2S (`iam:authz:check`) | Evaluates `(subject, relation, object, context, consistency_zookie)` at `p95 < 2 ms`. |
| **AuthZ (`bc-authz-zanzibar`)** | `POST /api/v1/tenants/{tenant_id}/authz/{batch-check,expand,list-objects}` | Bearer / S2S (`iam:authz:check`) | Vector check of up to `64` items, `Expand` explanation tree and filtered resource listing. |
| **Audit WORM (`bc-audit-worm`)** | `GET /api/v1/tenants/{tenant_id}/audit/anchors` | Bearer (`iam:audit:read`) | Lists Merkle batch receipts anchored with `Ed25519 + ML-DSA-65` and **`SLH-DSA` (FIPS 205)**. |
| **gRPC Fast-Path (`:8461`)** | `sovereign.iam.authz.v1.AuthzService/{Check,BatchCheck,Expand,ListObjects,LookupSubjects,WriteTuples,IntrospectToken}` | Bearer (EdDSA / Hybrid PQC) | Low-latency HTTP/2 binary channel for internal microservices. |

---

## 3. Critical Payload Detail

### 3.1. `POST /api/v1/defense/challenge` & `POST /api/v1/defense/verify` (`BotDefensePort`)
- **Invariant:** Zero visual puzzle, zero brute-force PoW loop, zero retained SQL query during an external call.
- **Request (`POST /api/v1/defense/challenge`):**
```json
{
  "tenant_slug": "acme-prod",
  "action": "authn_login",
  "client_capabilities": ["hmac_nonce_v1", "pqc_device_attest_v1", "webauthn_passkey_v1", "privacy_pass_v1"]
}
```
- **Response `200 OK`:**
```json
{
  "challenge_id": "0193cf91-1100-7000-9a00-001122334455",
  "required_tier": "tier0_nonce",
  "nonce_b64u": "8fK9mN2pQ4rS6tU8vW0xY2zA4bC6dE8fG0hI2jK4lM",
  "hmac_tag_b64u": "kL9pM2nQ5rT8vW1yZ4bC7eF0hJ3kM6pS9uX2zA5cE8",
  "accessible_instructions": "Verificacao automatica de integridade da requisicao sem interacao visual.",
  "expires_at": "2026-12-16T10:37:00Z"
}
```
- **Request (`POST /api/v1/defense/verify`):**
```json
{
  "challenge_id": "0193cf91-1100-7000-9a00-001122334455",
  "tenant_slug": "acme-prod",
  "action": "authn_login",
  "proof": {
    "kind": "pqc_device_attest_v1",
    "nonce_b64u": "8fK9mN2pQ4rS6tU8vW0xY2zA4bC6dE8fG0hI2jK4lM",
    "device_ed25519_pub_b64u": "...",
    "device_mldsa65_pub_b64u": "...",
    "ed25519_sig_b64u": "...",
    "mldsa65_sig_b64u": "..."
  }
}
```
- **Response `200 OK`:**
```json
{
  "attestation_token": "sat_v1.0193cf91-2200-7000-9b11-5566778899aa.signature_b64u",
  "verified_tier": "tier1_offline_pqc",
  "single_use": true,
  "expires_at": "2026-12-16T10:37:00Z"
}
```

### 3.2. `POST /t/{tenant_slug}/oauth2/token` — Tri-Modal Split-Token & RFC 8693 PQC
Supports `application/x-www-form-urlencoded` and `application/json`:
1. **`grant_type = "authorization_code"`:** Requires `code`, `redirect_uri`, `client_id` and `code_verifier` (`SHA-256(code_verifier) == code_challenge` `S256`). Returns `access_token` and `id_token` as **3-part RFC 7519 `EdDSA` JWT** (`~620 B`) + opaque single-use `refresh_token`.
2. **`grant_type = "urn:ietf:params:oauth:grant-type:token-exchange"` (RFC 8693 PQC S2S / Delegation):**
   - Input: `subject_token` (Phantom token, `EdDSA` JWT or previous Hybrid PQC), `subject_token_type`, `audience`, `scope` (space-separated list), `requested_token_type = "urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt"`, optional `actor_token` and `artifact_sha256` (`64 hex`).
   - Least-Privilege Rule: `effective_scopes = subject_permissions ∩ client_allowed_scopes ∩ requested_scopes` (rejects with `403 FORBIDDEN` if the intersection is empty).
   - Output `200 OK`:
```json
{
  "access_token": "eyJhbGciOiJFZDI1NTE5K01MLURTQS02NSIsInR5cCI6IlNvdmVyZWlnbkh5YnJpZFBQQyIsImtpZCI6ImtpZC0wMSIsInN1aXRlX2lkIjoibmlzdC1sMy1oeWJyaWQtdjEifQ.<payload>.<ed25519_86chars>.<mldsa65_4412chars>",
  "issued_token_type": "urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt",
  "token_type": "Bearer",
  "expires_in": 300,
  "scope": "orders:read orders:approve",
  "jti": "0193cf92-4400-7000-8c22-112233445566",
  "suite_id": "Ed25519+ML-DSA-65"
}
```

### 3.3. `POST /api/v1/tenants/{tenant_id}/authz/tuples:write` & `check` (`bc-authz-zanzibar`)
- **Atomic Write (`tuples:write`):**
```json
{
  "writes": [
    {
      "object": "folder:eng-specs",
      "relation": "editor",
      "subject": "group:platform-team#member",
      "caveat": {
        "name": "lan_or_passkey",
        "params": {
          "allowed_cidrs": ["10.20.30.0/24"],
          "required_amr": "passkey"
        }
      }
    }
  ],
  "deletes": []
}
```
- **Response `200 OK`:**
```json
{
  "zookie": "1048577",
  "written_count": 1,
  "deleted_count": 0,
  "committed_at": "2026-12-16T10:36:12Z"
}
```
- **Query (`check`):**
```json
{
  "subject": "user:0193cf80-0001-7000-8000-000000000001",
  "relation": "viewer",
  "object": "document:adr-pqc-01",
  "consistency": {
    "mode": "at_least_as_fresh",
    "zookie": "1048577"
  },
  "context": {
    "client_ip": "10.20.30.94",
    "amr": ["passkey"],
    "request_time": "2026-12-16T10:36:15Z"
  }
}
```
- **Response `200 OK`:**
```json
{
  "allowed": true,
  "evaluated_zookie": "1048577",
  "resolution_path": "rebac_graph",
  "visited_hops": 3,
  "latency_micros": 410
}
```

---

## 4. Hexagonal Port Contracts (Use Cases <-> Repositories / Infra)

These Rust traits define the boundary between `application/` and `adapters/` in the Bounded Contexts:

```rust
// crates/bc-bot-defense/src/domain/ports.rs
#[async_trait::async_trait]
pub trait BotDefensePort: Send + Sync {
    /// Runs in < 0.3 ms WITHOUT acquiring a PgPool connection before validation.
    async fn evaluate_request(&self, ctx: &DefenseRequestContext) -> Result<DefenseVerdict, KernelError>;
    async fn issue_challenge(&self, req: IssueChallengeInput) -> Result<IssuedChallenge, KernelError>;
    async fn verify_proof(&self, req: VerifyProofInput) -> Result<VerifiedAttestation, KernelError>;
}

#[async_trait::async_trait]
pub trait ExternalChallengeVerifierPort: Send + Sync {
    /// Isolated under PublicWanClient (DNS pinning, timeout <= 1500 ms, Circuit Breaker).
    async fn verify_external_token(
        &self,
        provider: ExternalVerifierKind,
        secret_vault_ref: &VaultRef,
        token: &str,
        remote_ip: &str,
    ) -> Result<bool, KernelError>;
}

// crates/bc-tenants/src/domain/ports.rs (schema: tenants)
#[async_trait::async_trait]
pub trait TenantRepository: Send + Sync {
    async fn create_tenant_with_keys(&self, input: NewTenantWithKeys) -> Result<TenantRecord, KernelError>;
    async fn find_tenant_by_slug(&self, slug: &str) -> Result<Option<TenantRecord>, KernelError>;
    async fn find_tenant_by_id(&self, tenant_id: TenantId) -> Result<Option<TenantRecord>, KernelError>;
    async fn list_tenants(&self, page: PaginationQuery) -> Result<(Vec<TenantRecord>, u64), KernelError>;
    async fn create_client_app(&self, input: NewClientApp) -> Result<ClientAppRecord, KernelError>;
    async fn find_client_app(&self, tenant_id: TenantId, client_id: &str) -> Result<Option<ClientAppRecord>, KernelError>;
    async fn rotate_signing_keys(&self, input: RotateTenantKeysInput) -> Result<Vec<SigningKeyMeta>, KernelError>;
    async fn list_verifying_keys(&self, tenant_id: TenantId) -> Result<Vec<SigningKeyMeta>, KernelError>;
}

// crates/bc-authn-oidc/src/domain/ports.rs (schema: authn)
#[async_trait::async_trait]
pub trait AuthnRepository: Send + Sync {
    async fn create_principal(&self, input: NewPrincipalInput) -> Result<PrincipalRecord, KernelError>;
    async fn find_principal_with_hash(&self, tenant_id: TenantId, email: &str) -> Result<Option<(PrincipalRecord, Option<String>)>, KernelError>;
    async fn create_phantom_session(&self, input: NewPhantomSession) -> Result<PhantomSessionRecord, KernelError>;
    async fn find_active_session_by_hash(&self, token_sha256: &str) -> Result<Option<AuthenticatedPrincipalView>, KernelError>;
    async fn revoke_session(&self, tenant_id: TenantId, session_id: SessionId) -> Result<(), KernelError>;
    async fn save_webauthn_credential(&self, cred: NewPasskeyCredential) -> Result<PasskeyCredentialRecord, KernelError>;
    async fn list_webauthn_credentials(&self, tenant_id: TenantId, principal_id: PrincipalId) -> Result<Vec<PasskeyCredentialRecord>, KernelError>;
    async fn update_webauthn_sign_count(&self, cred_id: &[u8], new_count: u32) -> Result<(), KernelError>;
    async fn store_par_request(&self, par: ParRequestRecord) -> Result<(), KernelError>;
    async fn consume_par_request(&self, tenant_id: TenantId, request_uri: &str) -> Result<Option<ParRequestRecord>, KernelError>;
    async fn store_auth_code(&self, code: AuthorizationCodeRecord) -> Result<(), KernelError>;
    async fn consume_auth_code(&self, tenant_id: TenantId, code_sha256: &str) -> Result<Option<AuthorizationCodeRecord>, KernelError>;
    /// If the refresh token already has `consumed_at != None`, atomically revokes the entire `family_id` and returns `RefreshReuseDetected`.
    async fn rotate_refresh_token(&self, input: RotateRefreshInput) -> Result<RefreshRotationOutcome, KernelError>;
    async fn revoke_all_for_principal(&self, tenant_id: TenantId, principal_id: PrincipalId, reason: &str) -> Result<u64, KernelError>;
}

// crates/bc-federation-scim/src/domain/ports.rs (schema: federation)
#[async_trait::async_trait]
pub trait FederationRepository: Send + Sync {
    async fn create_idp(&self, input: NewUpstreamIdp) -> Result<UpstreamIdpRecord, KernelError>;
    async fn list_idps(&self, tenant_id: TenantId, page: PaginationQuery) -> Result<(Vec<UpstreamIdpRecord>, u64), KernelError>;
    /// Binds strictly by `(tenant_id, idp_id, issuer, immutable_sub)`. NEVER auto-merges by email.
    async fn resolve_or_provision_federated_subject(&self, input: FederatedSubjectAssertion) -> Result<FederatedLinkRecord, KernelError>;
    async fn scim_upsert_user(&self, input: ScimUserUpsert) -> Result<ScimUserRecord, KernelError>;
    /// Runs SCIM offboarding + writes Outbox event `iam.principal.offboarded.v1` in the same ACID TX.
    async fn scim_offboard_user_atomic(&self, tenant_id: TenantId, external_or_principal_id: PrincipalId, correlation_id: CorrelationId) -> Result<(), KernelError>;
}

// crates/bc-authz-zanzibar/src/domain/ports.rs (schema: authz)
#[async_trait::async_trait]
pub trait AuthzTupleRepository: Send + Sync {
    async fn publish_validated_schema(&self, tenant_id: TenantId, dsl_source: &str, compiled_json: &serde_json::Value) -> Result<u32, KernelError>;
    async fn load_active_schema(&self, tenant_id: TenantId) -> Result<Option<CompiledAuthzSchema>, KernelError>;
    /// Persists writes/deletes and increments monotonic `zookie` in the same ACID transaction + Outbox `iam.authz.tuples_mutated.v1`.
    async fn write_tuples_atomic(&self, tenant_id: TenantId, writes: &[RelationTuple], deletes: &[RelationTupleKey]) -> Result<Zookie, KernelError>;
    async fn current_zookie(&self, tenant_id: TenantId) -> Result<Zookie, KernelError>;
    async fn read_direct_and_userset_tuples(&self, tenant_id: TenantId, object: &ObjectRef, relation: &str) -> Result<(Vec<RelationTuple>, Zookie), KernelError>;
    async fn read_subject_direct_roles(&self, tenant_id: TenantId, subject: &SubjectRef) -> Result<(Vec<String>, Zookie), KernelError>;
}

// crates/bc-audit-worm/src/domain/ports.rs (schema: audit)
#[async_trait::async_trait]
pub trait AuditLedgerRepository: Send + Sync {
    async fn append_chained_event(&self, event: NewAuditEvent) -> Result<ChainedAuditRecord, KernelError>;
    async fn fetch_unanchored_batch(&self, limit: u32) -> Result<Vec<ChainedAuditRecord>, KernelError>;
    async fn commit_slh_dsa_worm_anchor(&self, anchor: NewSlhDsaWormAnchor) -> Result<WormAnchorRecord, KernelError>;
    async fn list_worm_anchors(&self, tenant_id: TenantId, page: PaginationQuery) -> Result<(Vec<WormAnchorRecord>, u64), KernelError>;
}
```

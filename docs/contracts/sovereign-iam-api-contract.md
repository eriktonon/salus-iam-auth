# Contrato Canônico de API & Portas: Salus IAM Auth v1 (`v1.1.0` — Auth 2027)

> **Binds:** [SPEC.md](../../SPEC.md) · [ARCHITECTURE-SPINE.md](../../ARCHITECTURE-SPINE.md) · [openapi-v1.yaml](openapi-v1.yaml) · [authz-v1.proto](authz-v1.proto)  
> **Licença:** [Apache-2.0](../../LICENSE)  
> **Portal Interativo & Spec Live:** `GET /docs` (HTML5 Zero-CDN WCAG 2.1 AA) · `GET /openapi.yaml` · `GET /api/v1/openapi.yaml`  
> **Transporte Obrigatório em Produção:** HTTPS / HTTP2 gRPC sobre **TLS 1.3 `X25519MLKEM768`** (`rustls >= 0.23.46` + `aws-lc-rs`)  
> **Portas:** `:8460` (REST / OIDC / OAuth 2.1 / Hosted UI / Portal `/docs` / SCIM 2.0) · `:8461` (gRPC HTTP/2 Low-Latency AuthZ & Introspection) · `127.0.0.1:8462` (Loopback Metrics) · `127.0.0.1:8469` (PostgreSQL 16 TLS PQC)

---

## 1. Convenções Globais, Cabeçalhos e Envelope de Erro

### 1.1. Cabeçalhos Transversais
| Cabeçalho | Direção | Obrigatório | Semântica |
|---|---|---|---|
| `X-Correlation-Id` | Req / Resp | Gerado se ausente | UUID v7/v4 propagado nos logs, Outbox e respostas de erro. |
| `traceparent` | Req / Resp | Opcional | Contexto distribuído W3C Trace Context (`00-<trace_id>-<span_id>-01`). |
| `Idempotency-Key` | Req | Em mutações críticas | UUID garantindo idempotência em criação de tenant/app/rotação de chaves. |
| `X-Bootstrap-Token` | Req | `POST /api/v1/bootstrap` | Token único verificado em tempo constante (`IAM_BOOTSTRAP_SETUP_TOKEN`). |
| `X-Bot-Attestation` | Req | Rotas públicas protegidas | Ticket `O(1)` emitido por `/api/v1/defense/verify` ou nonce HMAC Tier 0. |
| `X-Authz-Zookie` | Req / Resp | Em escrita/leitura AuthZ | Token monotônico `u64` serializado em string decimal (`"1048576"`). |
| `Cookie: sovereign_iam_sid=...` | Req / Resp | Sessões Browser/Hosted UI/BFF | Token opaco Phantom `256-bit` (`43 chars` Base64URL, `~135 B` total no `Set-Cookie`, `HttpOnly; [Secure;] SameSite=Lax`, com `Secure` automático quando TLS ou `https://` está ativo). |
| `Authorization: Basic ...` | Req | `/oauth2/{par,token,introspect,revoke}` | `client_secret_basic` (RFC 6749 §2.3.1): `base64(urlencode(client_id):urlencode(client_secret))`. Não envie `client_secret` simultaneamente no body. |
| `Authorization: DPoP <at+jwt>` + `DPoP: <dpop+jwt>` | Req | Rotas OAuth 2.1 / S2S Sender-Constrained | RFC 9449 DPoP (`Ed25519`, `ML-DSA-65` `AKP` ou `MLDSA65-Ed25519-SHA512`) com `jti` single-use, `ath` e orçamento combinado `< 8.192 B` (`AD-11`). |

### 1.2. Envelope Padronizado de Erro (`4xx` / `5xx`)
Todas as rotas REST (exceto o endpoint RFC 6749 `/t/{tenant}/oauth2/token`, que retorna `{ "error", "error_description", "correlation_id" }` por conformidade OAuth 2.1) utilizam estritamente este envelope JSON `snake_case`:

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

| HTTP | Código `error` Padrão | Quando Usar |
|---|---|---|
| `400` | `VALIDATION_ERROR` | Payload malformado, campo obrigatório ausente ou formato inválido. |
| `401` | `UNAUTHORIZED` | Credencial ausente, expirada, assinatura PQC/EdDSA inválida ou sessão revogada. |
| `403` | `FORBIDDEN` \| `BOT_ATTESTATION_REQUIRED` | Sem permissão Zanzibar/RBAC, ou `BotDefensePort` exigiu elevação Tier 1/Tier 2. |
| `404` | `NOT_FOUND` | Tenant, aplicação, provedor IdP ou principal inexistente. |
| `409` | `CONFLICT` \| `NONCE_REPLAY_DETECTED` | Slug/identidade já cadastrada ou tentativa de replay de nonce/ticket single-use. |
| `422` | `UNPROCESSABLE` \| `AUTO_MERGE_FORBIDDEN` \| `AUTHZ_SCHEMA_CYCLE` | Violação de invariante de domínio (`auto_merge_by_email=true`, ciclo no grafo ReBAC, PKCE != `S256`). |
| `423` | `ACCOUNT_LOCKED` | Principal bloqueado por tentativas falhas ou desligado via SCIM 2.0. |
| `429` | `RATE_LIMITED` | Excedeu budget Tier 0 do `BotDefensePort` ou timeout (`> 250 ms`) no semáforo Argon2id. |
| `500` | `INTERNAL_ERROR` | Falha interna tratada sem vazar stacktrace, SQL ou material criptográfico. |
| `503` | `DEPENDENCY_UNAVAILABLE` | Falha em `/ready` (PG16, HTTP KV v2 Vault ou KATs PQC) ou Circuit Breaker aberto em modo `FailClosed`. |

---

## 2. Matriz Resumo de Endpoints HTTP (`:8460`) e RPCs gRPC (`:8461`)

| Módulo (`bc-*`) | Método & Path / RPC | Auth | Descrição |
|---|---|---|---|
| **Developer Portal** | `GET /docs` | Pública | Portal interativo Zero-CDN WCAG 2.1 AA para explorar rotas e copiar chamadas `curl`. |
| **Developer Portal** | `GET /openapi.yaml`<br>`GET /api/v1/openapi.yaml` | Pública | Contrato OpenAPI 3.1 YAML embarcado e servido diretamente pelo `iam-server`. |
| **Observability & PQC** | `GET /health` | Pública | Liveness + `pqc_kat_verified` + suítes NIST/Auth 2027 ativas. |
| **Observability & PQC** | `GET /ready` | Pública | Readiness real (PG16, HTTP KV v2 Vault, Outbox lag, KATs). |
| **Observability & PQC** | `GET /api/v1/pqc/posture` | Session / Bearer | Postura criptográfica FIPS 203/204/205 e `DALEK_VERSION` (`dalek 3.0.0`). |
| **Observability & PQC** | `GET /api/v1/pqc/cbom` | Session / Bearer (`iam:admin` / `iam:audit:read`) | Inventário criptográfico **CycloneDX 1.6 CBOM** completo. |
| **Tenants (`bc-tenants`)** | `POST /api/v1/bootstrap` | Setup Token Único | Bootstrap inicial da organização raiz, tenant mestre e admin Argon2id. |
| **Tenants (`bc-tenants`)** | `GET\|POST /api/v1/tenants` | Bearer (`iam:admin` / `iam:tenants:write`) | Lista paginada ou provisiona novo tenant isolado + par inicial `Ed25519` + `ML-DSA-65`. |
| **Tenants (`bc-tenants`)** | `GET\|POST /api/v1/tenants/{tenant_id}/apps` | Bearer (`iam:admin`) | Lista ou registra aplicação OIDC / OAuth 2.1 / S2S no tenant. |
| **Tenants (`bc-tenants`)** | `GET\|POST /api/v1/tenants/{tenant_id}/users`<br>`PATCH\|DELETE /api/v1/tenants/{tenant_id}/users/{principal_id}` | Session / Bearer (`iam:admin`) | Administração de usuários e papéis do diretório do tenant. |
| **Tenants (`bc-tenants`)** | `POST /api/v1/tenants/{tenant_id}/keys:rotate` | Bearer (`keys:rotate` / `iam:admin`) | Rotaciona chaves de assinatura do tenant (`active -> retiring`, `next -> active`). |
| **Bot Defense (`bc-bot-defense`)** | `POST /api/v1/defense/challenge` | Pública | Emite desafio Tier 0/1 (`nonce_hmac` single-use ou parâmetros de atestação WCAG 2.1 AA, zero PoW). |
| **Bot Defense (`bc-bot-defense`)** | `POST /api/v1/defense/verify` | Pública | Valida prova `O(1)` (atestação `Ed25519+ML-DSA-65`, Passkey, Privacy Pass ou Tier 2) sem reter PG16 e emite `X-Bot-Attestation`. |
| **Discovery OIDC** | `GET /t/{tenant_slug}/.well-known/openid-configuration` | Pública | Metadados OIDC Core / OAuth 2.1 / PAR / UserInfo / RFC 8693 / RFC 9449 DPoP do tenant. |
| **Discovery OIDC** | `GET /t/{tenant_slug}/.well-known/jwks.json` | Pública | Chaves públicas RFC 7517 `OKP` (`Ed25519` RFC 9864 / `EdDSA`) para Relying Parties OIDC padrão. |
| **Discovery PQC** | `GET /t/{tenant_slug}/.well-known/pqc-jwks.json` | Pública | Chaves públicas RFC 9964 `AKP` (`akp_keys`: `ML-DSA-65` e RFC 10073 `MLDSA65-Ed25519-SHA512`) + `PQC-COMPOSITE` + `SLH-DSA`. |
| **Hosted UI (`bc-authn-oidc`)** | `GET\|POST /t/{tenant_slug}/login` | Pública (CSRF + BotDefense) | Hosted Login SSR Zero-CDN WCAG 2.1 AA (Argon2id, TOTP atômico e Passkeys COSE `-8`/`-49`). |
| **Hosted UI (`bc-authn-oidc`)** | `GET\|POST /t/{tenant_slug}/consent` | Session (`sovereign_iam_sid`) | Tela SSR Zero-CDN WCAG 2.1 AA de aprovação de escopos OIDC (`authn.oidc_consents` quando `first_party_skip_consent=false`). |
| **AuthN (`bc-authn-oidc`)** | `POST /t/{tenant_slug}/authn/register` | Pública + `BotDefensePort` | Registra principal local (Argon2id bulkhead) quando habilitado na política do tenant. |
| **AuthN (`bc-authn-oidc`)** | `POST /t/{tenant_slug}/authn/login` | Pública + `BotDefensePort` | Autentica principal headless (Argon2id + TOTP opcional) e seta cookie Phantom `256-bit` (`~135 B`, `SameSite=Lax`). |
| **AuthN (`bc-authn-oidc`)** | `POST /t/{tenant_slug}/authn/logout` | Session / Bearer | Revoga imediatamente a sessão Phantom atual (e família Refresh opcional). |
| **AuthN (`bc-authn-oidc`)** | `GET /t/{tenant_slug}/authn/me` | Session / Bearer | Retorna perfil autenticado, `amr`, tenant, escopos e metadados de transporte PQC. |
| **Passkeys (`bc-authn-oidc`)** | `POST /t/{tenant_slug}/authn/passkeys/register/{begin,finish}` | Session / Bearer | Cerimônia FIDO2/WebAuthn de registro de Passkey vinculada ao principal. |
| **Passkeys (`bc-authn-oidc`)** | `POST /t/{tenant_slug}/authn/passkeys/authenticate/{begin,finish}` | Pública + `BotDefensePort` | Cerimônia WebAuthn discoverable login / step-up MFA (`amr: ["passkey", "hwk"]`). |
| **OAuth 2.1 (`bc-authn-oidc`)** | `POST /t/{tenant_slug}/oauth2/par` | Client Auth (+ `DPoP` opc.) | RFC 9126 Pushed Authorization Request exigindo `code_challenge_method=S256` e vínculo opcional `dpop_jkt`. |
| **OAuth 2.1 (`bc-authn-oidc`)** | `GET /t/{tenant_slug}/oauth2/authorize` | Session / Browser Redirect | Redireciona browser `Accept: text/html` sem sessão para `/t/{tenant_slug}/login` (ou `/consent`), ou emite `authorization_code` single-use (`302`). |
| **OAuth 2.1 & RFC 8693** | `POST /t/{tenant_slug}/oauth2/token` | Client Auth (+ `DPoP` opc.) | `authorization_code` (+PKCE `S256`), `refresh_token` (rotation + reuse family kill), `client_credentials` e **`urn:ietf:params:oauth:grant-type:token-exchange`** (3 partes **RFC 10073** / **RFC 9964 `AKP`**, `at+jwt` compacto `cnf.jkt` ou 4 partes legado). |
| **OIDC Core (`bc-authn-oidc`)** | `GET\|POST /t/{tenant_slug}/oauth2/userinfo` | Bearer / `DPoP` | OIDC Core §5.3 UserInfo (`sub`, `email`, `name`, `roles`, `groups`, `amr`) validando vínculo `cnf.jkt` quando sender-constrained. |
| **OAuth 2.1 (`bc-authn-oidc`)** | `POST /t/{tenant_slug}/oauth2/{introspect,revoke}` | Client Auth / S2S | RFC 7662 Introspection (Phantom, EdDSA, RFC 10073/AKP e Hybrid PQC) e RFC 7009 Revocation. |
| **Federação (`bc-federation-scim`)** | `GET\|POST /api/v1/tenants/{tenant_id}/idps`<br>`POST /api/v1/tenants/{tenant_id}/scim/tokens` | Bearer (`iam:admin`) | Cadastra/lista conectores Entra ID, AD LDAPS `:636`, GitHub, Google (`hd`) ou Generic OIDC (`auto_merge_by_email=false` forçado) e emite tokens SCIM. |
| **Federação (`bc-federation-scim`)** | `POST /t/{tenant_slug}/federation/{idp_id}/exchange` | Pública + `BotDefensePort` | Troca assertion OIDC (PKCE `S256`) ou bind LDAPS `:636` por sessão Phantom sem manter conexão PG16 no I/O externo. |
| **SCIM 2.0 (`bc-federation-scim`)** | `GET\|POST /t/{tenant_slug}/scim/v2/Users`<br>`PATCH\|DELETE /t/{tenant_slug}/scim/v2/Users/{id}`<br>`GET\|POST /t/{tenant_slug}/scim/v2/Groups`<br>`DELETE /t/{tenant_slug}/scim/v2/Groups/{id}` | SCIM Bearer | Provisionamento RFC 7644 e **offboarding atômico** (`active=false` revoga todas as sessões, refresh tokens, JTIs e tuplas dinâmicas). |
| **AuthZ (`bc-authz-zanzibar`)** | `PUT /api/v1/tenants/{tenant_id}/authz/schema` | Bearer (`iam:authz:write`) | Valida ausência de ciclos DAG e publica nova versão do schema RBAC/ReBAC/ABAC. |
| **AuthZ (`bc-authz-zanzibar`)** | `POST /api/v1/tenants/{tenant_id}/authz/tuples:write` | Bearer (`iam:authz:write`) | Escreve e remove tuplas atomicamente e retorna novo `zookie` monotônico. |
| **AuthZ (`bc-authz-zanzibar`)** | `POST /api/v1/tenants/{tenant_id}/authz/check` | Bearer / S2S (`iam:authz:check`) | Avalia `(subject, relation, object, context, consistency_zookie)` em `p95 < 2 ms`. |
| **AuthZ (`bc-authz-zanzibar`)** | `POST /api/v1/tenants/{tenant_id}/authz/{batch-check,expand,list-objects}` | Bearer / S2S (`iam:authz:check`) | Checagem vetorial até `64` itens, árvore de explicação `Expand` e listagem filtrada de recursos. |
| **Audit WORM (`bc-audit-worm`)** | `GET /api/v1/tenants/{tenant_id}/audit/anchors` | Bearer (`iam:audit:read`) | Lista recibos de lotes Merkle ancorados com `Ed25519 + ML-DSA-65` e **`SLH-DSA` (FIPS 205)**. |
| **gRPC Fast-Path (`:8461`)** | `sovereign.iam.authz.v1.AuthzService/{Check,BatchCheck,Expand,ListObjects,LookupSubjects,WriteTuples,IntrospectToken}` | Bearer (EdDSA / Hybrid PQC) | Canal binário HTTP/2 de baixa latência para microsserviços internos. |

---

## 3. Detalhamento dos Payloads Críticos

### 3.1. `POST /api/v1/defense/challenge` & `POST /api/v1/defense/verify` (`BotDefensePort`)
- **Invariante:** Zero puzzle visual, zero loop PoW brute-force, zero consulta SQL retida durante chamada externa.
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

### 3.2. `POST /t/{tenant_slug}/oauth2/token` — Quatro Modalidades Auth 2027, `DPoP` `< 8 KB` & RFC 8693
Suporta `application/x-www-form-urlencoded` e `application/json`, com autenticação via `Authorization: Basic` (`client_secret_basic`) ou `client_secret_post`:
1. **`grant_type = "authorization_code"`:** Exige `code`, `redirect_uri`, `client_id` e `code_verifier` (`SHA-256(code_verifier) == code_challenge` `S256`). Retorna `access_token` (`typ: "at+jwt"`, `token_use: "access"`) e `id_token` (`token_use: "id"`) em **JWS 3-partes `Ed25519`/`EdDSA`** (`~640 B`) + `refresh_token` opaco single-use.
2. **`grant_type = "client_credentials"` & `"urn:ietf:params:oauth:grant-type:token-exchange"` (S2S PQC & Delegação):**
   - `requested_token_type` seleciona a suíte de saída:
     - `urn:ietf:params:oauth:token-type:pqc-composite-jws`: JWS **3 partes RFC 10073** (`MLDSA65-Ed25519-SHA512`, `3.373 B` sig) — ideal com `DPoP` `Ed25519` (**Perfil 1 `~5,7 KB` `< 8 KB`**).
     - `urn:ietf:params:oauth:token-type:mldsa65-jws`: JWS **3 partes RFC 9964 `AKP`** (`ML-DSA-65`, `3.309 B` sig).
     - `urn:ietf:params:oauth:token-type:access_token` (com header `DPoP`): `at+jwt` compacto `EdDSA` (`~680 B`) carregando `cnf.jkt` pós-quântico — ideal com `DPoP` `ML-DSA-65` `AKP` (**Perfil 2 `~7,9 KB` `< 8 KB`**).
     - `urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt` (default retrocompatível): token composto legado de 4 partes (`Ed25519+ML-DSA-65`).
   - Regra de Menor Privilégio (RFC 8693): `effective_scopes = subject_permissions ∩ client_allowed_scopes ∩ requested_scopes` (rejeita com `403 FORBIDDEN` se interseção vazia).
   - Saída `200 OK` (exemplo RFC 10073 sender-constrained):
```json
{
  "access_token": "eyJhbGciOiJNTERTQTY1LUVkMjU1MTktU0hBNTEyIiwidHlwIjoiYXQrand0Iiwia2lkIjoia2lkLTAxIn0.<payload_with_cnf_jkt>.<rfc10073_4498chars>",
  "issued_token_type": "urn:ietf:params:oauth:token-type:pqc-composite-jws",
  "token_type": "DPoP",
  "expires_in": 300,
  "scope": "orders:read orders:approve",
  "jti": "0193cf92-4400-7000-8c22-112233445566",
  "suite_id": "MLDSA65-Ed25519-SHA512"
}
```

### 3.3. `POST /api/v1/tenants/{tenant_id}/authz/tuples:write` & `check` (`bc-authz-zanzibar`)
- **Escrita Atômica (`tuples:write`):**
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
- **Resposta `200 OK`:**
```json
{
  "zookie": "1048577",
  "written_count": 1,
  "deleted_count": 0,
  "committed_at": "2026-12-16T10:36:12Z"
}
```
- **Consulta (`check`):**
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
- **Resposta `200 OK`:**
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

## 4. Contratos de Porta Hexagonal (Use Cases <-> Repositórios / Infra)

Estas traits Rust definem a fronteira entre `application/` e `adapters/` nos Bounded Contexts:

```rust
// crates/bc-bot-defense/src/domain/ports.rs
#[async_trait::async_trait]
pub trait BotDefensePort: Send + Sync {
    /// Executa em < 0.3 ms SEM adquirir conexao PgPool antes da validacao.
    async fn evaluate_request(&self, ctx: &DefenseRequestContext) -> Result<DefenseVerdict, KernelError>;
    async fn issue_challenge(&self, req: IssueChallengeInput) -> Result<IssuedChallenge, KernelError>;
    async fn verify_proof(&self, req: VerifyProofInput) -> Result<VerifiedAttestation, KernelError>;
}

#[async_trait::async_trait]
pub trait ExternalChallengeVerifierPort: Send + Sync {
    /// Isolado sob PublicWanClient (DNS pinning, timeout <= 1500 ms, Circuit Breaker).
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
    /// Se o refresh token ja tiver `consumed_at != None`, revoga atomicamente toda a `family_id` e retorna `RefreshReuseDetected`.
    async fn rotate_refresh_token(&self, input: RotateRefreshInput) -> Result<RefreshRotationOutcome, KernelError>;
    async fn revoke_all_for_principal(&self, tenant_id: TenantId, principal_id: PrincipalId, reason: &str) -> Result<u64, KernelError>;
}

// crates/bc-federation-scim/src/domain/ports.rs (schema: federation)
#[async_trait::async_trait]
pub trait FederationRepository: Send + Sync {
    async fn create_idp(&self, input: NewUpstreamIdp) -> Result<UpstreamIdpRecord, KernelError>;
    async fn list_idps(&self, tenant_id: TenantId, page: PaginationQuery) -> Result<(Vec<UpstreamIdpRecord>, u64), KernelError>;
    /// Vincula estritamente por `(tenant_id, idp_id, issuer, immutable_sub)`. NUNCA faz auto-merge por email.
    async fn resolve_or_provision_federated_subject(&self, input: FederatedSubjectAssertion) -> Result<FederatedLinkRecord, KernelError>;
    async fn scim_upsert_user(&self, input: ScimUserUpsert) -> Result<ScimUserRecord, KernelError>;
    /// Executa offboarding SCIM + grava evento Outbox `iam.principal.offboarded.v1` na mesma TX ACID.
    async fn scim_offboard_user_atomic(&self, tenant_id: TenantId, external_or_principal_id: PrincipalId, correlation_id: CorrelationId) -> Result<(), KernelError>;
}

// crates/bc-authz-zanzibar/src/domain/ports.rs (schema: authz)
#[async_trait::async_trait]
pub trait AuthzTupleRepository: Send + Sync {
    async fn publish_validated_schema(&self, tenant_id: TenantId, dsl_source: &str, compiled_json: &serde_json::Value) -> Result<u32, KernelError>;
    async fn load_active_schema(&self, tenant_id: TenantId) -> Result<Option<CompiledAuthzSchema>, KernelError>;
    /// Persiste escritas/delecoes e incrementa `zookie` monotonico na mesma transacao ACID + Outbox `iam.authz.tuples_mutated.v1`.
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

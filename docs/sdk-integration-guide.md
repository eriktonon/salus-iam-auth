# Guia de Integração SDK e OIDC: Salus IAM Auth (runtime Sovereign IAM)

Este guia apresenta quatro receitas reproduzíveis para acoplar aplicações web/mobile, Relying Parties OIDC padrão (GitLab, Grafana, Kubernetes), microsserviços Rust/agentes de IA e provedores de identidade externos à API **Salus IAM Auth** (runtime **Sovereign IAM**, `:8460` HTTPS REST/OIDC/SCIM e `:8461` HTTP/2 gRPC AuthZ). Consumidores como Aegis e Wally West operam como Relying Party + PEP; ver [salus-consumer-contract.md](contracts/salus-consumer-contract.md).

> **Contratos de Referência:** [sovereign-iam-api-contract.md](contracts/sovereign-iam-api-contract.md) · [openapi-v1.yaml](contracts/openapi-v1.yaml) · [authz-v1.proto](contracts/authz-v1.proto) · [crates/iam-pqc-sdk](../crates/iam-pqc-sdk/src/lib.rs)

---

## Matriz de Escolha de Integração

| Perfil do Consumidor | Formato de Credencial | Verificação | Autorização Recomendada | Receita |
|---|---|---|---|---|
| **Web SPA / Mobile + BFF** | Cookie opaco Phantom `256-bit` (`sovereign_iam_sid`, `~135 B`) + OAuth 2.1 PAR/PKCE `S256` | Sessão no BFF (`/authn/me` ou `/oauth2/introspect`) | REST `/authz/check` ou tradução BFF -> S2S | [Receita 1](#receita-1-web-spa-e-bff-com-phantom-cookie-e-oidc-pkce-s256) |
| **Relying Party OIDC Padrão** (GitLab, Grafana, K8s, ArgoCD) | JWT RFC 7519 de **3 partes** `EdDSA` (`~620 B`) | `GET /t/{slug}/.well-known/jwks.json` (`OKP` `Ed25519`) | Claims `scope` / `direct_roles` OIDC padrão | [Receita 2](#receita-2-relying-parties-oidc-padrao-e-federacao-corporativa) |
| **Microsserviço S2S / Runner / Agente IA** | Token Composto PQC de **4 partes** `Ed25519+ML-DSA-65` (`~5,2 KB`, RFC 8693) | Offline Zero-DB (`< 0,25 ms`) via `iam-pqc-sdk` + `/.well-known/pqc-jwks.json` | gRPC `:8461` `AuthzService/Check` com `Zookie` (`< 2 ms`) | [Receita 3](#receita-3-microsservico-rust-e-agente-ia-com-rfc-8693-iam-pqc-sdk-e-zanzibar-zookie) |
| **Formulários Públicos** (Login, Signup, Recovery) | Ticket single-use `X-Bot-Attestation` (`TTL <= 120 s`) | `BotDefensePort` Server-Side pré-PG16 (`< 0,3 ms`) | Tiers 0 / 1 (LAN Offline WCAG 2.1 AA) / 2 (WAN opcional) | [Receita 4](#receita-4-protegendo-login-e-registro-com-botdefenseport-tiers-0-1-e-2) |

```mermaid
flowchart LR
    SPA["1. Browser SPA / BFF"] -->|"Cookie sovereign_iam_sid (135B) + PAR PKCE S256"| IAM["iam-server (:8460 HTTPS TLS 1.3 X25519MLKEM768)"]
    RP["2. GitLab / Grafana / K8s"] -->|"OIDC Discovery + 3-part EdDSA JWT"| IAM
    BFF_EX["3. BFF / Agente IA"] -->|"RFC 8693 Token Exchange"| IAM
    IAM -->|"4-part Ed25519+ML-DSA-65"| S2S["Microsservico Consumidor"]
    S2S -->|"verify_hybrid_pqc_token (< 0.25 ms, Zero-DB)"| SDK["iam-pqc-sdk + pqc-jwks.json"]
    S2S -->|"gRPC :8461 Check + X-Authz-Zookie (< 2 ms)"| GRPC["iam-server (:8461 HTTP/2 gRPC)"]
```

---

## Pré-requisito Comum: Criar Tenant e Registrar Aplicação Cliente

Antes de integrar qualquer cliente, provisione um tenant isolado (ou reutilize um existente) e registre o `client_id` com `Idempotency-Key`:

```bash
export IAM_URL="https://iam.example.internal:8460"
export ADMIN_TOKEN="<TOKEN_ADMIN_TENANTS_WRITE>"

# 1. Criar tenant isolado com chaves Ed25519 + ML-DSA-65 seladas pelo HttpKvVaultAdapter (Vault KV v2)
TENANT_RESP="$(curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X POST "${IAM_URL}/api/v1/tenants" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d '{
    "slug": "acme-prod",
    "display_name": "Acme Production Realm",
    "allow_self_registration": false,
    "session_ttl_seconds": 28800,
    "bot_defense_mode": "sovereign_lan_offline"
  }')"

export TENANT_ID="$(printf '%s' "${TENANT_RESP}" | jq -r '.id')"

# 2. Registrar aplicacao cliente (app_kind: public_spa_mobile | confidential_web | s2s_pqc_service)
curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X POST "${IAM_URL}/api/v1/tenants/${TENANT_ID}/apps" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "acme-portal-bff",
    "app_kind": "confidential_web",
    "redirect_uris": ["https://portal.acme.internal/auth/callback"],
    "allowed_grant_types": [
      "authorization_code",
      "refresh_token",
      "urn:ietf:params:oauth:grant-type:token-exchange"
    ],
    "allowed_scopes": ["openid", "profile", "email", "orders:read", "orders:approve"]
  }' | jq .
```

> **Atenção (`client_secret_once`):** Para `confidential_web` e `s2s_pqc_service`, o campo `client_secret_once` é retornado apenas na resposta `201 Created` e armazenado selado. Grave-o imediatamente no seu HTTP KV v2 Vault (HashiCorp Vault ou OpenBao).

---

## Receita 1: Web SPA e BFF com Phantom Cookie e OIDC PKCE `S256`

### Por que Phantom Cookie + OAuth 2.1 PAR/PKCE `S256`

Navegadores descartam cookies HTTP acima de `4.096 Bytes` (RFC 6265), o que inviabiliza gravar assinaturas `ML-DSA-65` (`3.309 B`) no header `Set-Cookie`. Para respeitar esse limite físico, o Salus IAM Auth emite no browser apenas o cookie opaco `sovereign_iam_sid` (`256 bits` CSPRNG, `43` caracteres Base64URL, `~135 B` totais com `HttpOnly; Secure; SameSite=Strict`) e persiste somente seu hash `SHA-256` em `authn.sessions`. OAuth 2.1 proíbe `Implicit Flow` e `PKCE plain`: todos os clientes (públicos e confidenciais) utilizam `code_challenge_method = "S256"` com **Pushed Authorization Requests (PAR, RFC 9126)**.

### Passo 1.1: Gerar Par PKCE `S256` e Registrar `PAR` (`POST /oauth2/par`)

```bash
# Gerar code_verifier (43..128 chars Base64URL) e code_challenge = BASE64URL(SHA256(verifier))
CODE_VERIFIER="$(openssl rand -base64 48 | tr '+/' '-_' | tr -d '=\n')"
CODE_CHALLENGE="$(printf '%s' "${CODE_VERIFIER}" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')"

PAR_RESP="$(curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X POST "${IAM_URL}/t/acme-prod/oauth2/par" \
  -H "Content-Type: application/json" \
  -d "{
    \"client_id\": \"acme-portal-bff\",
    \"client_secret\": \"${CLIENT_SECRET}\",
    \"redirect_uri\": \"https://portal.acme.internal/auth/callback\",
    \"response_type\": \"code\",
    \"scope\": \"openid profile email orders:read\",
    \"state\": \"$(uuidgen)\",
    \"nonce\": \"$(uuidgen)\",
    \"code_challenge\": \"${CODE_CHALLENGE}\",
    \"code_challenge_method\": \"S256\"
  }")"

REQUEST_URI="$(printf '%s' "${PAR_RESP}" | jq -r '.request_uri')"
# Exemplo: urn:ietf:params:oauth:request_uri:0193cf91-8800-7000-8a00-112233445566 (TTL 60 s)
```

### Passo 1.2: Autenticar Usuário (Argon2id ou Passkey FIDO2) e Receber Phantom Cookie

Obtenha primeiro um ticket `X-Bot-Attestation` (detalhado na [Receita 4](#receita-4-protegendo-login-e-registro-com-botdefenseport-tiers-0-1-e-2)) e execute o login:

```bash
# Opcao A: Login Argon2id (+ TOTP opcional) gravando Set-Cookie: sovereign_iam_sid=...
curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -c /tmp/phantom-cookie.jar \
  -X POST "${IAM_URL}/t/acme-prod/authn/login" \
  -H "Content-Type: application/json" \
  -H "X-Bot-Attestation: ${BOT_ATTESTATION_TOKEN}" \
  -d '{
    "email": "alice@acme.internal",
    "password": "<SENHA_USUARIO>",
    "totp_code": "123456"
  }' | jq .
```

Para login passwordless com **FIDO2 / WebAuthn Passkeys** (`amr: ["passkey", "hwk"]`):
1. `POST /t/acme-prod/authn/passkeys/authenticate/begin` -> retorna `{ "ceremony_id", "options", "expires_at" }`.
2. O browser executa `navigator.credentials.get({ publicKey: options })`.
3. `POST /t/acme-prod/authn/passkeys/authenticate/finish` enviando `{ "ceremony_id", "credential" }` -> valida `rp_id`, `origin` e incremento anti-clonagem de `sign_count`, emitindo o cookie `sovereign_iam_sid`.

### Passo 1.3: Emitir `authorization_code` e Trocar por Tokens no BFF

```bash
# 1. Autorizar apresentando o Phantom Cookie (retorna redirect 302 com ?code=...&state=...)
AUTH_CODE="$(curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -b /tmp/phantom-cookie.jar -D - -o /dev/null \
  "${IAM_URL}/t/acme-prod/oauth2/authorize?client_id=acme-portal-bff&request_uri=${REQUEST_URI}" \
  | awk -F'code=' '/^location:/I {split($2, a, "&"); gsub(/\r/, "", a[1]); print a[1]}')"

# 2. Trocar code + code_verifier S256 no BFF
TOKEN_RESP="$(curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X POST "${IAM_URL}/t/acme-prod/oauth2/token" \
  -H "Content-Type: application/json" \
  -d "{
    \"grant_type\": \"authorization_code\",
    \"client_id\": \"acme-portal-bff\",
    \"client_secret\": \"${CLIENT_SECRET}\",
    \"redirect_uri\": \"https://portal.acme.internal/auth/callback\",
    \"code\": \"${AUTH_CODE}\",
    \"code_verifier\": \"${CODE_VERIFIER}\"
  }")"
```

### Passo 1.4: Rotação Single-Use de Refresh Token e Logout (`AD-06`)

Todo `refresh_token` é **single-use** e pertence a uma `family_id`. Caso o BFF ou um atacante reapresente um `refresh_token` já rotacionado (`consumed_at IS NOT NULL`), o Salus IAM Auth dispara `REFRESH_TOKEN_REUSE_DETECTED` e revoga atomicamente toda a `family_id` junto com a sessão Phantom `sovereign_iam_sid` vinculada (`AD-06`). Garanta no BFF que chamadas concorrentes de refresh utilizem mutex por sessão. Para encerrar a sessão explicitamente, chame `POST /t/acme-prod/authn/logout` enviando o cookie `sovereign_iam_sid` (`204 No Content`).

---

## Receita 2: Relying Parties OIDC Padrão e Federação Corporativa

Sistemas externos que implementam apenas RFC 7519 (JWTs de 3 partes) consomem os endpoints OIDC padrão do tenant sem patches ou plugins customizados:

| Endpoint Público OIDC | URL por Tenant |
|---|---|
| OpenID Discovery 1.0 | `https://iam.example.internal:8460/t/{tenant_slug}/.well-known/openid-configuration` |
| JWKS Clássico (`OKP Ed25519` / `EdDSA`) | `https://iam.example.internal:8460/t/{tenant_slug}/.well-known/jwks.json` |

### 2.1. GitLab Self-Managed (`/etc/gitlab/gitlab.rb`)

```ruby
gitlab_rails['omniauth_allow_single_sign_on'] = ['openid_connect']
gitlab_rails['omniauth_block_auto_created_users'] = false
# Nunca habilite auto_link_user por email mutavel sem vinculo OIDC imutavel
gitlab_rails['omniauth_providers'] = [
  {
    name: 'openid_connect',
    label: 'Salus IAM Auth',
    args: {
      name: 'openid_connect',
      scope: ['openid', 'profile', 'email'],
      response_type: 'code',
      issuer: 'https://iam.example.internal:8460/t/acme-prod',
      discovery: true,
      client_auth_method: 'basic',
      uid_field: 'sub',
      pkce: true,
      client_options: {
        identifier: 'gitlab-oidc-rp',
        secret: '<VAULT_INJECTED_CLIENT_SECRET>',
        redirect_uri: 'https://gitlab.example.internal/users/auth/openid_connect/callback'
      }
    }
  }
]
```

### 2.2. Grafana (`/etc/grafana/grafana.ini`)

```ini
[auth.generic_oauth]
enabled = true
name = Salus IAM Auth
allow_sign_up = true
client_id = grafana-observability-rp
client_secret = $__file{/etc/secrets/sovereign_iam_client_secret}
scopes = openid profile email
auth_url = https://iam.example.internal:8460/t/acme-prod/oauth2/authorize
token_url = https://iam.example.internal:8460/t/acme-prod/oauth2/token
api_url = https://iam.example.internal:8460/t/acme-prod/authn/me
use_pkce = true
tls_client_ca = /etc/sovereign-iam/certs/internal-root-ca.crt
role_attribute_path = contains(direct_roles[*], 'role_admin') && 'Admin' || 'Viewer'
```

### 2.3. Kubernetes `kube-apiserver` (`AuthenticationConfiguration` OIDC)

```yaml
apiVersion: apiserver.config.k8s.io/v1beta1
kind: AuthenticationConfiguration
jwt:
  - issuer:
      url: https://iam.example.internal:8460/t/acme-prod
      audiences:
        - k8s-cluster-apiserver
      certificateAuthority: |
        -----BEGIN CERTIFICATE-----
        <CONTEUDO_INTERNAL_ROOT_CA_CRT>
        -----END CERTIFICATE-----
    claimMappings:
      username:
        claim: sub
        prefix: "salus:"
      groups:
        claim: direct_roles
        prefix: "iam:"
```

### 2.4. Federando IdPs Externos Upstream (`bc-federation-scim` Anti-Auto-Merge)

Quando o Salus IAM Auth atua como **Federation Broker** diante de diretórios corporativos externos (`entra_oidc_scim`, `ad_ldaps`, `github_oidc`, `google_oidc`, `generic_oidc`), o vínculo ocorre exclusivamente pela chave imutável `(tenant_id, idp_id, issuer, immutable_sub)`.

> **Invariante `AD-07`:** Enviar `"auto_merge_by_email": true` é rejeitado com `422 AUTO_MERGE_FORBIDDEN` (e bloqueado por `CHECK` no PostgreSQL 16) para eliminar *Account Takeover* por colisão de e-mail entre provedores.

| Provedor (`provider_kind`) | Claim Imutável (`immutable_subject_claim`) | Requisitos Adicionais Obrigatórios |
|---|---|---|
| `entra_oidc_scim` | `oid` | OIDC PKCE `S256` + `scim_bearer_vault_ref` opcional para offboarding SCIM 2.0 |
| `ad_ldaps` | `objectGUID` | Transporte LDAPS `:636` TLS + `base_dn` (escape automático RFC 4514/4515) |
| `github_oidc` | `id` (numérico) | Lista `allowed_github_orgs` restrita às organizações autorizadas |
| `google_oidc` | `sub` | `hosted_domain` (`hd`) obrigatório + validação `email_verified = true` |
| `generic_oidc` | `sub` | `issuer_or_ldaps_url` HTTPS validado sob `PublicWanClient` / `SovereignLanClient` |

```bash
# Exemplo: Cadastrar Microsoft Entra ID + SCIM 2.0 no tenant
curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X POST "${IAM_URL}/api/v1/tenants/${TENANT_ID}/idps" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "provider_kind": "entra_oidc_scim",
    "name": "corp-entra-id",
    "enabled": true,
    "issuer_or_ldaps_url": "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0",
    "client_id_or_bind_dn": "99999999-aaaa-bbbb-cccc-dddddddddddd",
    "immutable_subject_claim": "oid",
    "auto_merge_by_email": false,
    "secret_vault_ref": "sovereign-iam/tenants/acme-prod/entra-client-secret",
    "scim_bearer_vault_ref": "sovereign-iam/tenants/acme-prod/entra-scim-token"
  }' | jq .
```

---

## Receita 3: Microsserviço Rust e Agente IA com RFC 8693, `iam-pqc-sdk` e Zanzibar `Zookie`

Para chamadas service-to-service (S2S), runners de CI/CD e delegação humano-agente, troque a sessão de borda por um **Token Composto Pós-Quântico de 4 partes (`Ed25519 + ML-DSA-65`)** de vida curta (`60..900 s`) e valide-o offline sem tocar no banco de dados.

```mermaid
sequenceDiagram
    participant Ag as BFF ou Agente IA
    participant IAM as iam-server (:8460 / :8461)
    participant Svc as Microsservico Destino (iam-pqc-sdk)

    Ag->>IAM: POST /t/acme-prod/oauth2/token (RFC 8693 Token Exchange)
    IAM-->>Ag: 4-part SovereignHybridPQC (Ed25519 + ML-DSA-65, TTL 300s)
    Ag->>Svc: Chamada API + Authorization Bearer <4-part-token> + X-Authz-Zookie: 1048577
    Svc->>Svc: verify_hybrid_pqc_token offline (< 0.25 ms, dual-sig strict)
    Svc->>IAM: gRPC :8461 AuthzService/Check (subject, relation, object, zookie=1048577)
    IAM-->>Svc: CheckResponse (allowed=true, evaluated_zookie=1048577, 410 us)
    Svc-->>Ag: 200 OK
```

### Passo 3.1: Emitir Token Composto 4-Partes via RFC 8693 Token Exchange

O motor calcula a interseção estrita `effective_scopes = subject_permissions ∩ client_allowed_scopes ∩ requested_scopes`. Caso a interseção seja vazia, rejeita com `403 FORBIDDEN`. Para agentes ou pipelines, vincule opcionalmente `delegation_id` e o digest `artifact_sha256` do artefato autorizado:

```bash
HYBRID_RESP="$(curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X POST "${IAM_URL}/t/acme-prod/oauth2/token" \
  -H "Content-Type: application/json" \
  -d "{
    \"grant_type\": \"urn:ietf:params:oauth:grant-type:token-exchange\",
    \"client_id\": \"orders-agent-s2s\",
    \"client_secret\": \"${S2S_CLIENT_SECRET}\",
    \"subject_token\": \"${SUBJECT_ACCESS_OR_PHANTOM_TOKEN}\",
    \"subject_token_type\": \"urn:ietf:params:oauth:token-type:access_token\",
    \"requested_token_type\": \"urn:sovereign:params:oauth:token-type:pqc-hybrid-jwt\",
    \"audience\": \"orders-core-api\",
    \"scope\": \"orders:read orders:approve\",
    \"ttl_seconds\": 300,
    \"delegation_id\": \"0193cf95-0001-7000-8000-112233445566\",
    \"artifact_sha256\": \"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\"
  }")"

HYBRID_PQC_TOKEN="$(printf '%s' "${HYBRID_RESP}" | jq -r '.access_token')"
# Estrutura: <b64u_header>.<b64u_claims>.<b64u_ed25519_64B>.<b64u_mldsa65_3309B>
```

### Passo 3.2: Verificação Offline Zero-DB em Rust com `iam-pqc-sdk`

Adicione `iam-pqc-sdk` ao `Cargo.toml` do microsserviço consumidor (a crate não puxa `sqlx` nem drivers de banco). Cacheie o documento público `GET /t/{slug}/.well-known/pqc-jwks.json` em memória (atualizando a cada `5 min` ou quando encontrar um `kid` novo) e valide cada requisição em `< 0,25 ms`:

```rust
use chrono::Utc;
use iam_pqc_sdk::{
    AUTHZ_ZOOKIE_HEADER, SdkVerifyError, TokenVerificationOptions, ZookieConsistencyHelper,
    verify_eddsa_oidc_jwt, verify_hybrid_pqc_token,
};
use kernel_pqc::{JwtClaims, PqcJwksDocument, StandardJwksDocument};
use kernel_types::Zookie;

/// Valida um token composto 4-partes Ed25519 + ML-DSA-65 em modo fail-closed.
/// Se 1 bit de Ed25519 OU 1 bit de ML-DSA-65 for adulterado, retorna Err(SdkVerifyError).
pub fn authenticate_s2s_request(
    bearer_token: &str,
    cached_pqc_jwks: &PqcJwksDocument,
    raw_zookie_header: Option<&str>,
) -> Result<(JwtClaims, Option<Zookie>), SdkVerifyError> {
    let opts = TokenVerificationOptions::new(
        "https://iam.example.internal:8460/t/acme-prod",
        "orders-core-api",
        Utc::now(),
    );

    let claims = verify_hybrid_pqc_token(bearer_token, cached_pqc_jwks, &opts)?;

    let required_zookie = ZookieConsistencyHelper::parse_header_value(raw_zookie_header)
        .map_err(|e| SdkVerifyError::MalformedToken(format!("{AUTHZ_ZOOKIE_HEADER}: {e}")))?;

    Ok((claims, required_zookie))
}

/// Caso o endpoint tambem aceite JWTs OIDC padrao de 3 partes (EdDSA):
pub fn authenticate_oidc_eddsa_fallback(
    bearer_token: &str,
    cached_std_jwks: &StandardJwksDocument,
) -> Result<JwtClaims, SdkVerifyError> {
    let opts = TokenVerificationOptions::new(
        "https://iam.example.internal:8460/t/acme-prod",
        "orders-core-api",
        Utc::now(),
    );
    verify_eddsa_oidc_jwt(bearer_token, cached_std_jwks, &opts)
}
```

### Passo 3.3: Publicar Schema Zanzibar e Gravar Tuplas com `Zookie`

```bash
# 1. Publicar schema aciclico (rejeita ciclos relacionais com 422 AUTHZ_SCHEMA_CYCLE)
curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X PUT "${IAM_URL}/api/v1/tenants/${TENANT_ID}/authz/schema" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "schema_dsl": "definition user {}\ndefinition group { relation member: user }\ndefinition order {\n  relation approver: user | group#member with lan_or_passkey\n  permission approve = approver\n}\ncaveat lan_or_passkey(allowed_cidrs list<cidr>, required_amr string) {\n  client_ip in allowed_cidrs || required_amr in amr\n}"
  }' | jq .

# 2. Escrever tupla relacional e capturar o novo Zookie monotonico
WRITE_RESP="$(curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X POST "${IAM_URL}/api/v1/tenants/${TENANT_ID}/authz/tuples:write" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "writes": [
      {
        "object": "order:ord-2026-991",
        "relation": "approver",
        "subject": "group:treasury#member",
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
  }')"

LAST_ZOOKIE="$(printf '%s' "${WRITE_RESP}" | jq -r '.zookie')"
# Propagar no header HTTP X-Authz-Zookie para o cliente/BFF
```

### Passo 3.4: Consultar Autorização `< 2 ms` via REST (`:8460`) ou gRPC (`:8461`)

**Via REST (`:8460`):**
```bash
curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X POST "${IAM_URL}/api/v1/tenants/${TENANT_ID}/authz/check" \
  -H "Authorization: Bearer ${HYBRID_PQC_TOKEN}" \
  -H "X-Authz-Zookie: ${LAST_ZOOKIE}" \
  -H "Content-Type: application/json" \
  -d "{
    \"subject\": \"user:${PRINCIPAL_ID}\",
    \"relation\": \"approve\",
    \"object\": \"order:ord-2026-991\",
    \"consistency\": {
      \"mode\": \"at_least_as_fresh\",
      \"zookie\": \"${LAST_ZOOKIE}\"
    },
    \"context\": {
      \"client_ip\": \"10.20.30.94\",
      \"amr\": [\"passkey\"]
    }
  }" | jq .
```

**Via gRPC HTTP/2 Fast-Path (`:8461`, contrato [authz-v1.proto](contracts/authz-v1.proto)):**
- Utilize `sovereign.iam.authz.v1.AuthzService/Check` (checagem unitária) ou `AuthzService/BatchCheck` (até `64` itens compartilhando estado memoizado de travessia BFS na mesma chamada) sobre TLS 1.3 `X25519MLKEM768` (`kernel_pqc::build_pqc_tls_client_config`).
- Defina `Consistency { mode: CONSISTENCY_MODE_AT_LEAST_AS_FRESH, at_least_as_fresh_zookie: zookie.as_u64() }` sempre que avaliar permissões imediatamente após uma mutação de membro/grupo ou revogação de acesso.

---

## Receita 4: Protegendo Login e Registro com `BotDefensePort` (Tiers 0, 1 e 2)

Todas as rotas públicas sensíveis (`/t/{slug}/authn/login`, `/t/{slug}/authn/register`, `/t/{slug}/federation/{idp_id}/exchange`) são protegidas pelo `BotDefensePort` antes de tocar no PostgreSQL 16 ou no semáforo Argon2id.

### Modos de Operação por Tenant (`bot_defense_mode`)

| Modo Configurado no Tenant | Comportamento na Rede Local (`10.20.30.0/24`) | Comportamento sob Queda Total da WAN | Conformidade WCAG 2.1 AA |
|---|---|---|---|
| `sovereign_lan_offline` | Tiers 0 e 1 apenas (zero chamada externa) | `100%` funcional (`0` dependência WAN) | Sim (zero puzzle visual, zero PoW) |
| `adaptive_wan_tier2_fallback` | Tiers 0 e 1; Tier 2 apenas se `risk_score >= 75` | Circuit Breaker faz fallback automático para Tier 1 após 3 falhas (`<= 1,5 s`) | Sim |
| `strict_wan_fail_closed` | Signup público exposto na WAN | Bloqueia (`503 DEPENDENCY_UNAVAILABLE`) se Tier 2 estiver inacessível sob alto risco | Sim (via Privacy Pass / Passkey) |

### Passo 4.1: Solicitar Desafio (`POST /api/v1/defense/challenge`)

```bash
CHALLENGE_RESP="$(curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X POST "${IAM_URL}/api/v1/defense/challenge" \
  -H "Content-Type: application/json" \
  -d '{
    "tenant_slug": "acme-prod",
    "action": "authn_login",
    "client_capabilities": [
      "hmac_nonce_v1",
      "pqc_device_attest_v1",
      "webauthn_passkey_v1",
      "privacy_pass_v1"
    ]
  }')"

CHALLENGE_ID="$(printf '%s' "${CHALLENGE_RESP}" | jq -r '.challenge_id')"
REQUIRED_TIER="$(printf '%s' "${CHALLENGE_RESP}" | jq -r '.required_tier')"
NONCE_B64U="$(printf '%s' "${CHALLENGE_RESP}" | jq -r '.nonce_b64u')"
HMAC_TAG_B64U="$(printf '%s' "${CHALLENGE_RESP}" | jq -r '.hmac_tag_b64u')"
```

### Passo 4.2: Resolver Prova Conforme o `required_tier` (`POST /api/v1/defense/verify`)

#### Caso A: `required_tier == "tier0_nonce"` (Tráfego normal `< 0,1 ms`)
```bash
VERIFY_RESP="$(curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X POST "${IAM_URL}/api/v1/defense/verify" \
  -H "Content-Type: application/json" \
  -d "{
    \"challenge_id\": \"${CHALLENGE_ID}\",
    \"tenant_slug\": \"acme-prod\",
    \"action\": \"authn_login\",
    \"proof\": {
      \"kind\": \"hmac_nonce_v1\",
      \"nonce_b64u\": \"${NONCE_B64U}\",
      \"hmac_tag_b64u\": \"${HMAC_TAG_B64U}\"
    }
  }")"
```

#### Caso B: `required_tier == "tier1_offline_attest"` (`30 <= risk_score < 75` ou elevação LAN `< 0,25 ms`)
O cliente assina `nonce_b64u` com sua chave de dispositivo `Ed25519 + ML-DSA-65` sob o contexto `sovereign-iam-bot-attest-v1` (ou apresenta `webauthn_passkey_v1` / `privacy_pass_v1` RFC 9578):
```json
{
  "challenge_id": "0193cf91-1100-7000-9a00-001122334455",
  "tenant_slug": "acme-prod",
  "action": "authn_login",
  "proof": {
    "kind": "pqc_device_attest_v1",
    "nonce_b64u": "8fK9mN2pQ4rS6tU8vW0xY2zA4bC6dE8fG0hI2jK4lM",
    "device_ed25519_pub_b64u": "<32B_ED25519_PUB_B64U>",
    "device_mldsa65_pub_b64u": "<1952B_MLDSA65_PUB_B64U>",
    "ed25519_sig_b64u": "<64B_ED25519_SIG_B64U>",
    "mldsa65_sig_b64u": "<3309B_MLDSA65_SIG_B64U>"
  }
}
```

#### Caso C: `required_tier == "tier2_external_opt"` (`risk_score >= 75` em fluxo WAN opcional)
Envie `"kind": "external_tier2_v1"` com `"external_verifier_token": "<TOKEN>"`. O servidor valida via `PublicWanClient` com timeout rígido `<= 1.500 ms` e zero conexão `PgPool` emprestada.

### Passo 4.3: Anexar `X-Bot-Attestation` e Tratar Códigos de Erro

Extraia `attestation_token` (`sat_v1...`, uso único, `TTL <= 120 s`) da resposta do `/verify` e envie-o no header `X-Bot-Attestation` da requisição protegida.

| HTTP | Código `error` | Causa | Ação Esperada no Cliente / BFF |
|---|---|---|---|
| `403` | `BOT_ATTESTATION_REQUIRED` | Ticket ausente, expirado ou risco subiu exigindo Tier 1/Tier 2 | Chamar `/api/v1/defense/challenge`, cumprir o `required_tier` retornado e repetir com novo `X-Bot-Attestation`. |
| `409` | `NONCE_REPLAY_DETECTED` | O mesmo `attestation_token` ou `nonce_b64u` foi enviado mais de uma vez | Nunca reutilizar `X-Bot-Attestation` em retries HTTP; solicitar novo challenge por tentativa. |
| `429` | `RATE_LIMITED` | Excedeu budget RPS Tier 0 ou fila `> 250 ms` no semáforo Argon2id | Respeitar o header `Retry-After` (segundos) com jitter antes de nova tentativa. |

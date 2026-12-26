# Modelo de Dados, Diagrama ER & Guia de Tuning PostgreSQL 16: Salus IAM Auth v1

> **Última atualização:** 2026-12-26  
> **Status:** `v1.1.0` (Alinhado a [SPEC.md](../SPEC.md), [ARCHITECTURE-SPINE.md](../ARCHITECTURE-SPINE.md) `AD-02`..`AD-14` e [sovereign-iam-api-contract.md](contracts/sovereign-iam-api-contract.md))  
> **Engine & Transporte:** PostgreSQL 16 dedicado na porta **`:8469`**, `scram-sha-256` sobre **TLS 1.3 `X25519MLKEM768`** (`rustls >= 0.23.46` + `aws-lc-rs`)

---

## 1. Arquitetura de Isolamento Multi-Schema (`AD-03`) e Orçamento de Conexões

O banco de dados do **Salus IAM Auth** (runtime `sovereign-iam`) adota isolamento físico-lógico em **7 schemas PostgreSQL 16** mapeados `1:1` aos módulos do Cargo Workspace, contendo **27 tabelas** no total (`V1..V9`) + roles least-privilege (`V8`):

| Migration | Schema SQL | Crate Proprietária | Tabelas (`27` total) | Regra de Isolamento (`AD-03`) |
|---|---|---|---|---|
| `V1__kernel_outbox_and_inbox.sql` | `kernel` | `crates/kernel-outbox` | `outbox_events`, `dlq_events`, `inbox_dedup` | Zero FK externa; fila `FOR UPDATE SKIP LOCKED`. |
| `V2__tenants_and_signing_keys.sql` | `tenants` | `crates/bc-tenants` | `tenants`, `client_apps`, `signing_keys` | Chaves privadas seladas via Envelope PQC + AAD por tenant. |
| `V3__defense_nonces_and_attestations.sql` | `defense` | `crates/bc-bot-defense` | `consumed_nonces`, `client_device_keys`, `risk_policies` | `O(1)` single-use JTI replay ledger; zero pool hold em I/O Tier 2. |
| `V4__authn_principals_passkeys_oauth2.sql` | `authn` | `crates/bc-authn-oidc` | `principals`, `passkey_credentials`, `sessions`, `par_requests`, `authorization_codes`, `refresh_tokens`, `revoked_hybrid_jtis` | FKs compostas `(tenant_id, id)` intra-schema; zero tokens em texto claro. |
| `V5__federation_idps_and_scim.sql` | `federation` | `crates/bc-federation-scim` | `identity_providers`, `linked_identities`, `scim_tokens`, `scim_groups`, `scim_group_members` | `CHECK (auto_merge_by_email = FALSE)` obrigatório; Vault refs apenas. |
| `V6__authz_zanzibar_schemas_and_tuples.sql` | `authz` | `crates/bc-authz-zanzibar` | `authorization_schemas`, `tuples`, `tuple_changelog` | Índices `INCLUDE` covering para `< 2 ms` ReBAC + `zookie BIGSERIAL`. |
| `V7__audit_worm_hash_chain.sql` | `audit` | `crates/bc-audit-worm` | `events`, `worm_anchors` | Triggers WORM `audit.prevent_worm_mutation()` bloqueando `UPDATE`/`DELETE`/`TRUNCATE`. |
| `V8__least_privilege_db_roles.sql` | *(roles globais)* | *(infra PG16)* | `sovereign_iam_server_role`, `sovereign_iam_worker_role`, `sovereign_iam_auditor_ro_role` | Roles `NOLOGIN NOSUPERUSER` com timeouts determinísticos e permissão WORM append-only. |
| `V9__auth2027_dpop_xwing_and_consent.sql` | `authn` / `tenants` | `crates/bc-authn-oidc` + `bc-tenants` | `oidc_consents` (+ `require_dpop`, `first_party_skip_consent`, `dpop_jkt`, `totp_last_used_step`, suítes Auth 2027) | Zero FK cross-schema (`AD-03`, `AD-11..AD-14`). |

### Invariantes Estruturais Aplicadas
1. **Zero Cross-Schema Foreign Keys ou JOINs (`AD-03`):** Referências entre Bounded Contexts distintos (`tenant_id`, `principal_id` em `federation`/`defense`/`authz`/`audit`) usam `UUID NOT NULL` validados na camada de aplicação/composição, garantindo independência total de evolução e ausência de contenção de locks cruzados.
2. **Integridade Multi-Tenant Intra-Schema via FK Composta:** Dentro de schemas com hierarquias internas (`authn`, `federation`, `audit`), as tabelas-pai expõem `UNIQUE (tenant_id, id)` (ou `(tenant_id, chain_seq)`) e todas as FKs filhas referenciam `(tenant_id, parent_id)`, tornando impossível que um registro do `Tenant B` aponte para uma entidade do `Tenant A`.
3. **Orçamento Determinístico de Conexões:** `sovereign-iam-db` opera com `max_connections = 60`, consumido por `iam-server` (`max_connections = 20`), `iam-worker` (`max_connections = 8`) e margem reservada de `32` conexões para manutenção e backups (`scripts/db-backup.sh`). Nenhuma transação permanece aberta durante chamadas HTTP, LDAPS ou Vault externas.

---

## 2. Diagrama Entidade-Relacionamento (Mermaid ER: 7 Schemas / 26 Tabelas)

> **Notação:** As linhas sólidas representam **Foreign Keys físicas intra-schema**. As referências cruzadas entre Bounded Contexts (`tenant_id`, `principal_id`) operam por contrato de `UUID` sem FK cross-schema conforme `AD-03`.

```mermaid
erDiagram
    %% Schema 1: kernel
    kernel__outbox_events ||--o| kernel__dlq_events : "quarantined_as"

    %% Schema 2: tenants
    tenants__tenants ||--o{ tenants__client_apps : "registers"
    tenants__tenants ||--o{ tenants__signing_keys : "rotates"

    %% Schema 4: authn
    authn__principals ||--o{ authn__passkey_credentials : "enrolls"
    authn__principals ||--o{ authn__sessions : "authenticates"
    authn__principals ||--o{ authn__authorization_codes : "authorizes"
    authn__sessions ||--o{ authn__authorization_codes : "binds_session"
    authn__principals ||--o{ authn__refresh_tokens : "owns_family"
    authn__sessions ||--o{ authn__refresh_tokens : "ties_phantom"
    authn__refresh_tokens ||--o| authn__refresh_tokens : "rotates_from"

    %% Schema 5: federation
    federation__identity_providers ||--o{ federation__linked_identities : "asserts_subject"
    federation__identity_providers ||--o{ federation__scim_tokens : "scopes_scim"
    federation__identity_providers ||--o{ federation__scim_groups : "syncs_groups"
    federation__scim_groups ||--o{ federation__scim_group_members : "contains_member"
    federation__linked_identities ||--o{ federation__scim_group_members : "maps_identity"

    %% Schema 7: audit
    audit__events ||--o| audit__worm_anchors : "anchors_range"

    kernel__outbox_events {
        uuid id PK
        uuid tenant_id
        text spec_version
        text event_type
        text event_source
        jsonb payload
        uuid correlation_id
        bigint zookie
        text status
        integer attempt_count
        timestamptz next_attempt_at
        timestamptz created_at
        timestamptz updated_at
    }

    kernel__dlq_events {
        uuid id PK
        uuid outbox_event_id FK
        uuid tenant_id
        text event_type
        jsonb payload
        text failure_reason
        integer total_attempts
        text resolution_status
        timestamptz created_at
        timestamptz updated_at
    }

    kernel__inbox_dedup {
        uuid id PK
        uuid tenant_id
        text consumer_name UK
        text idempotency_key UK
        text request_payload_sha256
        smallint response_status_code
        timestamptz expires_at
        timestamptz created_at
        timestamptz updated_at
    }

    tenants__tenants {
        uuid id PK
        text slug UK
        text org_name
        text display_name
        text status
        boolean is_root_tenant
        integer session_ttl_seconds
        text mfa_policy
        text bot_defense_mode
        timestamptz created_at
        timestamptz updated_at
    }

    tenants__client_apps {
        uuid id PK
        uuid tenant_id FK
        text client_id UK
        text name
        text app_kind
        boolean pkce_required
        text pkce_challenge_method
        text_array allowed_grant_types
        text_array allowed_scopes
        timestamptz created_at
        timestamptz updated_at
    }

    tenants__signing_keys {
        uuid id PK
        uuid tenant_id FK
        text kid UK
        text key_purpose
        text suite_id
        text status
        jsonb public_jwk_pqc
        text vault_kek_ref
        bytea kem_encapsulated_key
        bytea encrypted_private_material
        timestamptz not_before
        timestamptz expires_at
    }

    defense__consumed_nonces {
        uuid id PK
        uuid tenant_id
        text nonce_jti_sha256 UK
        text nonce_kind
        text protected_action
        boolean tls_pqc_negotiated
        timestamptz consumed_at
        timestamptz expires_at
    }

    defense__client_device_keys {
        uuid id PK
        uuid tenant_id
        uuid principal_id
        text key_id UK
        text attestation_kind
        text suite_id
        text public_key_thumbprint_sha256 UK
        text status
        timestamptz created_at
        timestamptz updated_at
    }

    defense__risk_policies {
        uuid id PK
        uuid tenant_id UK
        text defense_mode
        integer tier0_ip_rps_limit
        smallint tier1_elevation_score
        smallint tier2_elevation_score
        smallint attestation_ttl_seconds
        text external_verifier_kind
        text wan_outage_fallback
        timestamptz updated_at
    }

    authn__principals {
        uuid id PK
        uuid tenant_id
        text principal_kind
        text email_normalized UK
        text display_name
        text password_argon2id_hash
        boolean mfa_totp_enabled
        text status
        timestamptz tokens_valid_after
        timestamptz created_at
        timestamptz updated_at
    }

    authn__passkey_credentials {
        uuid id PK
        uuid tenant_id FK
        uuid principal_id FK
        bytea credential_id UK
        bytea public_key_cose
        bigint sign_count
        text rp_id
        text status
        timestamptz created_at
        timestamptz updated_at
    }

    authn__sessions {
        uuid id PK
        uuid tenant_id FK
        uuid principal_id FK
        text token_sha256 UK
        text_array amr
        text transport_pqc_suite
        timestamptz expires_at
        timestamptz revoked_at
    }

    authn__par_requests {
        uuid id PK
        uuid tenant_id
        text client_id
        text request_uri UK
        text code_challenge_s256
        text code_challenge_method
        timestamptz consumed_at
        timestamptz expires_at
    }

    authn__authorization_codes {
        uuid id PK
        uuid tenant_id FK
        uuid principal_id FK
        uuid session_id FK
        text code_sha256 UK
        text code_challenge_s256
        timestamptz consumed_at
        timestamptz expires_at
    }

    authn__refresh_tokens {
        uuid id PK
        uuid tenant_id FK
        uuid principal_id FK
        uuid session_id FK
        uuid family_id
        uuid parent_token_id FK
        text token_sha256 UK
        timestamptz consumed_at
        timestamptz revoked_at
        timestamptz expires_at
    }

    authn__revoked_hybrid_jtis {
        uuid id PK
        uuid tenant_id
        uuid jti UK
        uuid principal_id
        text token_format
        timestamptz revoked_at
        timestamptz expires_at
    }

    federation__identity_providers {
        uuid id PK
        uuid tenant_id
        text provider_kind
        text name UK
        boolean enabled
        text immutable_subject_claim
        boolean auto_merge_by_email
        text secret_vault_ref
        timestamptz created_at
        timestamptz updated_at
    }

    federation__linked_identities {
        uuid id PK
        uuid tenant_id FK
        uuid idp_id FK
        uuid principal_id
        text issuer UK
        text immutable_sub UK
        text scim_external_id
        boolean active
        timestamptz updated_at
    }

    federation__scim_tokens {
        uuid id PK
        uuid tenant_id FK
        uuid idp_id FK
        text token_sha256 UK
        text status
        timestamptz expires_at
    }

    federation__scim_groups {
        uuid id PK
        uuid tenant_id FK
        uuid idp_id FK
        text external_id
        text display_name UK
        boolean active
    }

    federation__scim_group_members {
        uuid id PK
        uuid tenant_id FK
        uuid scim_group_id FK
        uuid principal_id
        uuid linked_identity_id FK
    }

    authz__authorization_schemas {
        uuid id PK
        uuid tenant_id
        integer schema_version UK
        text dsl_source
        jsonb compiled_ir
        boolean is_active
        timestamptz created_at
    }

    authz__tuples {
        uuid id PK
        uuid tenant_id
        text object_type
        text object_id
        text relation
        text subject_type
        text subject_id
        text subject_relation
        text caveat_name
        jsonb caveat_context
        bigint created_zookie
    }

    authz__tuple_changelog {
        bigserial zookie PK
        uuid tenant_id
        text operation
        text object_type
        text object_id
        text relation
        text subject_type
        text subject_id
        timestamptz committed_at
    }

    audit__events {
        uuid id PK
        uuid tenant_id
        bigint chain_seq UK
        text event_category
        text event_action
        text outcome
        text prev_event_hash
        text event_sha3_256 UK
        timestamptz occurred_at
    }

    audit__worm_anchors {
        uuid id PK
        uuid tenant_id FK
        bigint first_seq FK
        bigint last_seq FK
        integer event_count
        text merkle_root_sha3_256
        bytea ed25519_sig
        bytea mldsa65_sig
        bytea slh_dsa_shake_128f_sig
        timestamptz anchored_at
    }
```

---

## 3. Descrição das Entidades por Bounded Context

### 3.1. Schema `kernel` ([V1__kernel_outbox_and_inbox.sql](../migrations/V1__kernel_outbox_and_inbox.sql))
- **`kernel.outbox_events`**: Envelope `CloudEvents v1.0` gravado na mesma transação ACID da mutação de domínio (`iam.principal.offboarded.v1`, `iam.authz.tuples_mutated.v1`, `iam.keys.rotated.v1`). Drenado concorrentemente pelo `iam-worker` via `FOR UPDATE SKIP LOCKED`.
- **`kernel.dlq_events`**: Quarentena auditável com FK `fk_dlq_events_outbox_event` (`ON DELETE RESTRICT`) para entregas que esgotaram `max_attempts`.
- **`kernel.inbox_dedup`**: Tabela de deduplicação idempotente por `(tenant_id, consumer_name, idempotency_key)` para consumidores de eventos e mutações REST com header `Idempotency-Key`.

### 3.2. Schema `tenants` ([V2__tenants_and_signing_keys.sql](../migrations/V2__tenants_and_signing_keys.sql))
- **`tenants.tenants`**: Configuração isolada do realm, políticas de MFA/lockout, TTLs de sessão/tokens e modo do `BotDefensePort`. Índice único parcial `uq_tenants_single_root` garante idempotência atômica no `POST /api/v1/bootstrap`.
- **`tenants.client_apps`**: Relying Parties OIDC, SPAs públicos e clientes S2S PQC. Bloqueia no banco `Implicit` e `ROPC` (`chk_client_apps_grant_types_oauth21_strict`) e exige `pkce_required = TRUE` + `S256`.
- **`tenants.signing_keys`**: Ciclo de vida `next -> active -> retiring -> revoked` das chaves compostas `Ed25519 + ML-DSA-65` e `SLH-DSA-SHAKE-128f`. Armazena JWKs públicos pré-computados e material privado cifrado por envelope híbrido `X25519 + ML-KEM-768/1024 + AES-256-GCM` vinculado ao AAD canônico `tenant_id || key_purpose || kid`.

### 3.3. Schema `defense` ([V3__defense_nonces_and_attestations.sql](../migrations/V3__defense_nonces_and_attestations.sql))
- **`defense.consumed_nonces`**: Ledger de uso único (`UNIQUE (tenant_id, nonce_jti_sha256)`) com TTL curto (`<= 15 min`, tickets `<= 120 s`) impedindo ataques de replay em `O(1)`.
- **`defense.client_device_keys`**: Chaves públicas de dispositivos/agentes (`Ed25519 + ML-DSA-65`) e emissores `RFC 9578 Privacy Pass` para atestação Tier 1 100% offline na LAN e acessível (WCAG 2.1 AA).
- **`defense.risk_policies`**: Limiares de risco por tenant, rate-budgets Tier 0 e parâmetros de Circuit Breaker do verificador externo Tier 2 (`external_timeout_ms <= 1500`).

### 3.4. Schema `authn` ([V4__authn_principals_passkeys_oauth2.sql](../migrations/V4__authn_principals_passkeys_oauth2.sql))
- **`authn.principals`**: Identidades humanas, contas de serviço e agentes com hash PHC `$argon2id$`, estado MFA/lockout e marca d'água `tokens_valid_after` para corte instantâneo no offboarding.
- **`authn.passkey_credentials`**: Chaves públicas COSE FIDO2/WebAuthn e contador `sign_count` (`u32` em `BIGINT`) contra autenticadores clonados.
- **`authn.sessions`**: Sessões opacas **Phantom de 256 bits** (`~135 B` no cookie `sovereign_iam_sid`), persistindo exclusivamente `token_sha256` (`AD-04`).
- **`authn.par_requests` & `authn.authorization_codes`**: Estado efêmero OAuth 2.1 (`TTL <= 5 min`, padrão `60 s`) com `code_challenge_method = 'S256'` obrigatório.
- **`authn.refresh_tokens`**: Árvore de rotação single-use rastreada por `family_id` e `consumed_at`; qualquer reapresentação de token já consumido dispara revogação atômica de toda a família e da sessão Phantom associada (`AD-06`).
- **`authn.revoked_hybrid_jtis`**: Denylist de TTL curto (`<= 900 s`) para revogação explícita RFC 7009 e offboarding SCIM de tokens `Ed25519 + ML-DSA-65` e `EdDSA`.

### 3.5. Schema `federation` ([V5__federation_idps_and_scim.sql](../migrations/V5__federation_idps_and_scim.sql))
- **`federation.identity_providers`**: Conectores Entra ID (`oid`), AD LDAPS `:636` (`objectGUID`), GitHub (`id`), Google Workspace (`sub` + `hosted_domain` obrigatório) e Generic OIDC. Impede Account Takeover por colisão de e-mail via `CHECK (auto_merge_by_email = FALSE)`.
- **`federation.linked_identities`**: Vínculo canônico imutável `UNIQUE (tenant_id, idp_id, issuer, immutable_sub)`.
- **`federation.scim_tokens`, `scim_groups`, `scim_group_members`**: Provisionamento corporativo SCIM 2.0 RFC 7643/7644.

### 3.6. Schema `authz` ([V6__authz_zanzibar_schemas_and_tuples.sql](../migrations/V6__authz_zanzibar_schemas_and_tuples.sql))
- **`authz.authorization_schemas`**: Versões do DSL de autorização compiladas em IR JSONB acíclico (`uq_authorization_schemas_one_active` garante 1 schema ativo por tenant).
- **`authz.tuples`**: Tuplas Zanzibar `(tenant_id, object_type, object_id, relation, subject_type, subject_id, subject_relation)` com suporte a ABAC Caveats (`caveat_name`, `caveat_context JSONB`) e `subject_relation DEFAULT ''` (eliminando ambiguidade de `NULL` em índices B-tree).
- **`authz.tuple_changelog`**: Log monotônico `zookie BIGSERIAL PRIMARY KEY` registrando deltas `INSERT`/`DELETE` para consistência causal `at_least_as_fresh` (elimina o *New Enemy Problem*).

### 3.7. Schema `audit` ([V7__audit_worm_hash_chain.sql](../migrations/V7__audit_worm_hash_chain.sql)) e Roles ([V8__least_privilege_db_roles.sql](../migrations/V8__least_privilege_db_roles.sql))
- **`audit.events`**: Ledger WORM append-only encadeado criptograficamente por `(tenant_id, chain_seq)` e `prev_event_hash -> event_sha3_256` (gênese `repeat('0', 64)` em `chain_seq = 1`).
- **`audit.worm_anchors`**: Recibos Merkle `SHA3-256` por faixa `[first_seq, last_seq]` assinados com `Ed25519` (`64 B`) + `ML-DSA-65` (`3.309 B`) e ancorados assincronamente com **NIST FIPS 205 `SLH-DSA-SHAKE-128f`** (`17.088 B`). Ambas as tabelas possuem triggers `BEFORE UPDATE OR DELETE` e `BEFORE TRUNCATE` executando `audit.prevent_worm_mutation()`.
- **Roles Least-Privilege (`V8`)**: Provisiona `sovereign_iam_server_role`, `sovereign_iam_worker_role` e `sovereign_iam_auditor_ro_role` sem privilégio de escrita destrutiva em `audit.*`.

---

## 4. DQLs Críticas Parametrizadas (`sqlx`) & Planos `EXPLAIN (ANALYZE, BUFFERS)`

### 4.1. Dequeue Concorrente do Outbox (`FOR UPDATE SKIP LOCKED` — `AD-09`)
```sql
-- Executado pelo iam-worker (pool <= 8) sem bloquear iam-server
EXPLAIN (ANALYZE, BUFFERS)
WITH claimed AS (
    SELECT id
    FROM kernel.outbox_events
    WHERE status = 'pending'
      AND next_attempt_at <= NOW()
    ORDER BY next_attempt_at ASC, created_at ASC
    LIMIT 32
    FOR UPDATE SKIP LOCKED
)
UPDATE kernel.outbox_events o
SET status = 'processing',
    locked_by = $1,
    locked_at = NOW(),
    attempt_count = o.attempt_count + 1
FROM claimed c
WHERE o.id = c.id
RETURNING o.id, o.tenant_id, o.event_type, o.event_source, o.payload, o.correlation_id, o.traceparent, o.zookie;

-- Expected PostgreSQL 16 Plan:
-- Update on outbox_events o  (cost=1.58..42.10 rows=32 width=...) (actual time=0.19..0.34 ms rows=32 loops=1)
--   Buffers: shared hit=98 dirtied=12
--   CTE claimed
--     -> Limit  (cost=0.28..1.58 rows=32 width=22) (actual time=0.05..0.09 ms rows=32 loops=1)
--          -> LockRows  (actual time=0.05..0.08 ms rows=32 loops=1)
--               -> Index Scan using idx_outbox_events_pending_dispatch on outbox_events
--                     Index Cond: (next_attempt_at <= now())
```
- **Justificativa:** Como eventos `published` representam >99,9% do histórico, o índice parcial `WHERE status = 'pending'` mantém a B-tree ativa com apenas dezenas de páginas em RAM (`shared hit`, zero `Seq Scan` sobre histórico).

### 4.2. Prevenção Atômica `O(1)` de Replay de Nonce/JTI (`BotDefensePort` — `AD-05`)
```sql
-- 1 round-trip atomico: se retornar 0 linhas, o JTI ja foi consumido (409 NONCE_REPLAY_DETECTED)
EXPLAIN (ANALYZE, BUFFERS)
INSERT INTO defense.consumed_nonces (
    tenant_id, nonce_jti_sha256, nonce_kind, protected_action, client_ip_hash, tls_pqc_negotiated, expires_at
)
VALUES ($1, $2, $3, $4, $5, $6, NOW() + ($7::smallint * INTERVAL '1 second'))
ON CONFLICT ON CONSTRAINT uq_consumed_nonces_tenant_jti DO NOTHING
RETURNING id;

-- Expected PostgreSQL 16 Plan:
-- Insert on consumed_nonces  (cost=0.00..0.02 rows=1 width=16) (actual time=0.06..0.06 ms rows=1 loops=1)
--   Conflict Resolution: NOTHING
--   Conflict Arbiter Indexes: uq_consumed_nonces_tenant_jti
--   Buffers: shared hit=4 dirtied=2
```

### 4.3. Introspecção `O(1)` de Sessão Phantom `256-bit` (`Index Only Scan` — `AD-04`)
```sql
EXPLAIN (ANALYZE, BUFFERS)
SELECT s.id, s.tenant_id, s.principal_id, s.amr, s.scopes, s.transport_pqc_suite, s.expires_at
FROM authn.sessions s
WHERE s.token_sha256 = $1
  AND s.revoked_at IS NULL
  AND s.expires_at > NOW();

-- Expected PostgreSQL 16 Plan:
-- Index Only Scan using idx_sessions_active_token_covering on sessions s
--   (cost=0.29..1.41 rows=1 width=148) (actual time=0.04..0.04 ms rows=1 loops=1)
--   Index Cond: (token_sha256 = $1)
--   Filter: (expires_at > now())
--   Heap Fetches: 0
--   Buffers: shared hit=3
```

### 4.4. Zanzibar `Check` Fast-Path RBAC `O(1)` & Bounded-BFS Hop (`< 2 ms p95` — `AD-08`)
```sql
-- A) Fast-Path RBAC Direto (< 0.25 ms): tenant:<id>#role_<name>@user:<uid>
EXPLAIN (ANALYZE, BUFFERS)
SELECT caveat_name, caveat_context, created_zookie
FROM authz.tuples
WHERE tenant_id = $1
  AND object_type = 'tenant'
  AND subject_type = 'user'
  AND subject_relation = ''
  AND subject_id = $2
  AND relation = $3
  AND (expires_at IS NULL OR expires_at > NOW());

-- Expected Plan: Index Only Scan using idx_tuples_rbac_direct_fast_path (Heap Fetches: 0, ~0.03 ms)

-- B) Hop de Bounded-BFS ReBAC (Object -> Relation -> Direct & Userset Subjects)
EXPLAIN (ANALYZE, BUFFERS)
SELECT subject_type, subject_id, subject_relation, caveat_name, caveat_context, created_zookie
FROM authz.tuples
WHERE tenant_id = $1
  AND object_type = $2
  AND object_id = $3
  AND relation = $4
  AND (expires_at IS NULL OR expires_at > NOW());

-- Expected Plan: Index Only Scan using idx_tuples_forward_check_covering (Heap Fetches: 0, ~0.08 ms/hop)
```

### 4.5. Descoberta Zero-UPDATE de Eventos Não Ancorados para `SLH-DSA` (`AD-10`)
```sql
-- Zero UPDATE em audit.events (compativel com trigger WORM audit.prevent_worm_mutation)
EXPLAIN (ANALYZE, BUFFERS)
WITH watermark AS (
    SELECT COALESCE(MAX(last_seq), 0) AS anchored_seq
    FROM audit.worm_anchors
    WHERE tenant_id = $1
)
SELECT e.id, e.chain_seq, e.prev_event_hash, e.event_sha3_256, e.occurred_at
FROM audit.events e
CROSS JOIN watermark w
WHERE e.tenant_id = $1
  AND e.chain_seq > w.anchored_seq
ORDER BY e.chain_seq ASC
LIMIT 1000;

-- Expected PostgreSQL 16 Plan:
-- Limit  (cost=0.85..34.20 rows=1000 width=160) (actual time=0.07..0.41 ms rows=1000 loops=1)
--   -> Nested Loop  (actual time=0.07..0.33 ms rows=1000 loops=1)
--        -> Aggregate (InitPlan / Index Only Scan Backward on uq_worm_anchors_tenant_last_seq)
--        -> Index Scan using uq_audit_events_tenant_seq on events e
--              Index Cond: ((tenant_id = $1) AND (chain_seq > w.anchored_seq))
```

---

## 5. Análise Dialética de Índices, Concorrência, Locks e Tuning PostgreSQL 16

### 5.1. Contraponto Dialético: Índices Covering (`INCLUDE`) vs. Amplificação de Escrita (HOT Updates)
- **Tese:** Índices `INCLUDE` em `authz.tuples` e `authn.sessions` eliminam leituras aleatórias na heap (`Index Only Scan`), garantindo `p95 < 2.0 ms` em travessias ReBAC de 4 saltos a frio.
- **Antítese (Custo de Escrita & HOT):** Em PostgreSQL, incluir colunas no payload `INCLUDE` impede *Heap-Only Tuple (HOT)* updates caso qualquer coluna incluída seja alterada, além de aumentar o tamanho das folhas B-tree.
- **Síntese Aplicada:**
  1. Em `authz.tuples`, mutações seguem semântica Zanzibar (`INSERT` / `DELETE` atômico com incremento em `tuple_changelog`), onde `UPDATE` in-place é raro; logo o ganho de `Index Only Scan` em workloads `99% Read / 1% Write` domina amplamente.
  2. Em `authn.sessions`, `last_seen_at` **não** foi adicionada à cláusula `INCLUDE` de `idx_sessions_active_token_covering`, permitindo que atualizações periódicas de `last_seen_at` executem **HOT Updates** na mesma página de 8 KB sem reescrever entradas do índice.
  3. Nas migrations `V1..V9` aplicadas sobre volume recém-inicializado, `CREATE INDEX IF NOT EXISTS` executa dentro de bloco transacional ACID em `< 1 ms`. Para migrations `V10+` adicionando índices em tabelas quentes em produção, é **obrigatório** executar `CREATE INDEX CONCURRENTLY IF NOT EXISTS` fora de bloco de transação para evitar `SHARE` lock bloqueando escritas.

### 5.2. Parâmetros Recomendados do `postgresql.conf` (`sovereign-iam-db` em `:8469`)
```ini
# Conexoes & Seguranca Transporte PQC (Protecao de Pool)
listen_addresses = '*'
port = 5432
max_connections = 60                     # iam-server(20) + iam-worker(8) + admin/backup reserve(32)
password_encryption = 'scram-sha-256'
ssl = on
ssl_min_protocol_version = 'TLSv1.3'

# Memoria & Planejador NVMe (Alinhado ao teto de 1024M no docker-compose.yml; escale para 1GB/3GB em hosts dedicados >= 4GB)
shared_buffers = '256MB'
effective_cache_size = '768MB'
work_mem = '8MB'
maintenance_work_mem = '128MB'
random_page_cost = 1.1                   # SSD/NVMe local favorece Index Only Scans
effective_io_concurrency = 200

# Autovacuum Agressivo para Tabelas de Alta Rotatividade (outbox_events, consumed_nonces, sessions)
autovacuum_vacuum_scale_factor = 0.02
autovacuum_analyze_scale_factor = 0.01
autovacuum_naptime = '10s'

# Observabilidade & Protecao contra Transacoes Zumbis
shared_preload_libraries = 'pg_stat_statements'
idle_in_transaction_session_timeout = '3000ms'
lock_timeout = '1500ms'
statement_timeout = '5000ms'
```

---

## 6. Procedimento de Backup, Rollback e Seed Seguro de Desenvolvimento

### 6.1. Snapshot Pré-Migration (`scripts/db-backup.sh`) e Rollback Determinístico
```bash
# 1. Executar snapshot completo + validacao SHA-256 antes de qualquer DDL
DATABASE_URL="postgresql://${PGUSER}@127.0.0.1:8469/sovereign_iam?sslmode=prefer" \
  ./scripts/db-backup.sh --tag pre-release-v1

# 2. Em caso de reversao controlada, aplicar rollbacks na ordem inversa (V8 -> V1)
for v in 8 7 6 5 4 3 2 1; do
  psql "${DATABASE_URL}" --single-transaction -v ON_ERROR_STOP=1 \
    -f "migrations/rollback/V${v}__rollback.sql"
done
```

### 6.2. Seed Mínimo Idempotente de Desenvolvimento Local (Zero Segredos Reais)
> Em ambientes reais, utilize `POST /api/v1/bootstrap` para que o `kernel-pqc` gere chaves reais NIST FIPS 203/204/205 seladas via `HttpKvVaultAdapter` (HTTP KV v2 Vault: HashiCorp Vault / OpenBao) ou `IAM_PQC_MASTER_SEED_HEX`. Para testes locais isolados de DQL/índices no banco:

```sql
-- Dev-only synthetic fixture (RFC 2606 example.invalid, zero real secrets/keys)
INSERT INTO tenants.tenants (id, slug, org_name, display_name, is_root_tenant, bot_defense_mode)
VALUES (
    '0193cf80-0000-7000-8000-000000000001',
    'sovereign-dev',
    'Salus Lab Dev',
    'Salus Dev Realm',
    TRUE,
    'sovereign_lan_offline'
)
ON CONFLICT (slug) DO NOTHING;

INSERT INTO defense.risk_policies (tenant_id, defense_mode, attestation_ttl_seconds)
VALUES ('0193cf80-0000-7000-8000-000000000001', 'sovereign_lan_offline', 120)
ON CONFLICT (tenant_id) DO NOTHING;

WITH next_rev AS (
    INSERT INTO authz.tuple_changelog (
        tenant_id, operation, object_type, object_id, relation,
        subject_type, subject_id, subject_relation, correlation_id
    )
    VALUES (
        '0193cf80-0000-7000-8000-000000000001', 'INSERT', 'tenant', 'sovereign-dev', 'role_admin',
        'user', '0193cf80-0001-7000-8000-000000000001', '', '0193cf90-0000-7000-8000-000000000001'
    )
    RETURNING zookie
)
INSERT INTO authz.tuples (
    tenant_id, object_type, object_id, relation,
    subject_type, subject_id, subject_relation, created_zookie
)
SELECT
    '0193cf80-0000-7000-8000-000000000001', 'tenant', 'sovereign-dev', 'role_admin',
    'user', '0193cf80-0001-7000-8000-000000000001', '', zookie
FROM next_rev
ON CONFLICT ON CONSTRAINT uq_tuples_canonical_relationship DO NOTHING;
```

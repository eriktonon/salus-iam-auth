# Runbook Operacional SRE Day-2: Salus IAM Auth

Este runbook segue o padrão **Build-to-Manage** para operação em produção, validação preflight de host, migração de banco com snapshot verificado, rotação criptográfica em HTTP KV v2 Vault (HashiCorp Vault / OpenBao), desligamento emergencial SCIM 2.0, resposta a alertas Prometheus e auditoria forense WORM `SLH-DSA` do **Salus IAM Auth** (runtime `sovereign-iam`, portas `:8460..8469`).

> **Artefatos Vinculados:** [docker-compose.yml](../docker-compose.yml) · [deploy/preflight-check.sh](../deploy/preflight-check.sh) · [deploy/prometheus-alerts.yml](../deploy/prometheus-alerts.yml) · [scripts/db-backup.sh](../scripts/db-backup.sh) · [database-model.md](database-model.md)

---

## 1. Requisitos de Host, Limites de Recursos e SLOs

### 1.1. Postura de Memória e Swap de Hosts Linux

| Perfil do Host | Memória Física & Swap | Status no `deploy/preflight-check.sh` |
|---|---|---|
| Host Zero-Swap subdimensionado | `< 16.000 MiB` RAM total com `SwapTotal == 0` | Bloqueado (`EXIT_INSUFFICIENT_RAM = 71`) |
| Host com pouca memória livre | `MemAvailable < 2.560 MiB` | Bloqueado (`EXIT_INSUFFICIENT_RAM = 71`) |
| Host de produção recomendado | `>= 4 GiB` RAM com swap configurado (ou `>= 16 GiB` RAM em Zero-Swap) e `>= 2.560 MiB` livres | Aprovado (`:8460..8469`) |

### 1.2. Orçamento de Memória, Pools PostgreSQL 16 e SLOs

| Container | Porta(s) Host | Teto RAM / CPU | Pool PG16 | Invariante Operacional |
|---|---|---|---|---|
| `sovereign_iam_db` | `127.0.0.1:8469` | `1024 MiB` / `1.50` | `max_connections = 60` | `scram-sha-256`, `statement_timeout = 5000ms`, `idle_in_transaction_session_timeout = 3000ms` |
| `sovereign_iam_server` | `:8460`, `:8461`, `127.0.0.1:8462` | `768 MiB` / `2.00` | `max_conns = 20` | UID `10001`, `read_only: true`, semáforo Argon2id `8 * 64 MiB = 512 MiB` + `256 MiB` runtime |
| `sovereign_iam_worker` | *(nenhuma)* | `256 MiB` / `1.00` | `max_conns = 8` | UID `10001`, `read_only: true`, Outbox `SKIP LOCKED` (`500 ms`) e âncora `SLH-DSA` (`60 s` / `1000` eventos) |

**SLOs Monitorados (`127.0.0.1:8462/metrics`):**
- Disponibilidade mensal: `>= 99.95%`
- `AuthzService/Check`: `p95 < 0,5 ms` (cache `Zookie`) e `p95 < 2,0 ms` (4 saltos PG16 a frio)
- `BotDefensePort` Tier 0 / Tier 1: `< 0,3 ms` (`0` conexões PG16 retidas)
- Emissão RFC 8693 `Ed25519 + ML-DSA-65`: `p95 < 5,0 ms`
- Offboarding atômico SCIM 2.0: `p95 < 15,0 ms`

```mermaid
flowchart LR
    PRE["1. preflight-check.sh (RAM, Swap, Portas, Segredos, TLS)"] --> BKP["2. db-backup.sh (Dump + DDL + SHA-256 umask 077)"]
    BKP --> UP["3. docker compose up -d (UID 10001 Read-Only Rootfs)"]
    UP --> KAT["4. Probe /health e /ready (KATs FIPS 203/204/205 + Vault KV v2)"]
    KAT --> PROM["5. Prometheus :8462/metrics + S3 WORM / SIEM"]
```

---

## 2. Deploy e Rolling Upgrade (`deploy/preflight-check.sh`)

### 2.1. Tabela de Códigos de Bloqueio do Preflight

Execute sempre `./deploy/preflight-check.sh` antes de `docker compose up -d`:

| Exit Code | Gate Violado | Causa e Ação Corretiva |
|---|---|---|
| `0` | `PASS` | Memória, swap, portas `:8460..8469`, higiene do `.env` e certificado TLS aprovados. |
| `71` | `EXIT_INSUFFICIENT_RAM` | `MemAvailable < 2.560 MiB` (necessário para `1024M` DB + `768M` server + `256M` worker + `512M` SO) ou host Zero-Swap com `< 16.000 MiB` de RAM total. |
| `72` | `EXIT_PORT_CONFLICT` | Alguma porta entre `:8460..8469` já está ocupada (em atualização da própria stack, passe `--upgrade`). |
| `73` | `EXIT_ENV_UNSAFE` | Arquivo `.env` ainda contém marcadores `CHANGE_ME_*`. Injete segredos CSPRNG reais a partir do cofre de segredos. |
| `74` | `EXIT_TLS_INVALID` | `IAM_TLS_ENABLED=true` mas o certificado/chave está ausente, ilegível ou vence em `< 7 dias` (`604.800 s`). Rotacione o certificado antes do deploy. |

### 2.2. Procedimento de Deploy Inicial (Dia 0)

```bash
cd /opt/salus-iam-auth

# 1. Validar RAM, swap, faixa :8460..8469, .env e certificado X.509
./deploy/preflight-check.sh

# 2. Validar interpolacao fail-closed (${VAR:?}) do Compose e subir containers
docker compose config -q
docker compose up -d --build

# 3. Auditar autoteste PQC e dependencias criticas (exemplo com TLS habilitado)
curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  --resolve iam.example.internal:8460:127.0.0.1 \
  https://iam.example.internal:8460/health | jq .

curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  --resolve iam.example.internal:8460:127.0.0.1 \
  https://iam.example.internal:8460/ready | jq .
```

### 2.3. Procedimento de Rolling Upgrade (Com Stack Ativa)

```bash
cd /opt/salus-iam-auth

# 1. Preflight em modo --upgrade (permite portas :8460..8469 ja vinculadas pela stack)
./deploy/preflight-check.sh --upgrade

# 2. Se houver nova migration SQL, executar obrigatoriamente o snapshot antes (Secao 3)
DATABASE_URL="postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@127.0.0.1:8469/${POSTGRES_DB}?sslmode=prefer" \
  ./scripts/db-backup.sh --tag "pre-upgrade-$(date -u +%Y%m%d)"

# 3. Atualizar binarios iam-server e iam-worker preservando o volume sovereign_iam_pgdata
docker compose pull || docker compose build --pull
docker compose up -d --no-deps iam-server iam-worker

# 4. Confirmar metrica iam_pqc_kat_verified == 1 no endpoint loopback Prometheus
curl -fsS http://127.0.0.1:8462/metrics | grep -E '^iam_(pqc_kat_verified|db_pool_connections|outbox_pending_events)'
```

### 2.4. Graceful Shutdown Antes de Manutenção do Host

Antes de reiniciar o servidor Linux:
1. Drene os processos de aplicação antes do banco: `docker compose stop -t 30 iam-server iam-worker`.
2. Pare o PostgreSQL 16 garantindo flush completo do WAL: `docker compose stop -t 30 sovereign-iam-db`.
3. Após o retorno do host, confirme `/health`, `/ready` e `iam_pqc_kat_verified == 1` em `127.0.0.1:8462/metrics`.

---

## 3. Backup Pré-Migration e Rollback (`scripts/db-backup.sh`)

Nenhuma alteração DDL (`migrations/V1..V9` ou futuras `V10+`) nem script de rollback deve ser aplicado em `:8469` sem gerar e verificar um snapshot prévio.

### 3.1. Execução do Snapshot Pré-Migration (`umask 077`)

O utilitário [scripts/db-backup.sh](../scripts/db-backup.sh) arquiva todos os **7 schemas** (`kernel`, `tenants`, `defense`, `authn`, `federation`, `authz`, `audit`), gera o dump binário `--format=custom` (`--compress=6`), exporta o contrato DDL puro (`.schema.sql`), assina manifestos `.sha256` com permissão `0600` em `${BACKUP_DIR:-./backups}` e valida a tabela de conteúdo via `pg_restore --list`:

```bash
export DATABASE_URL="postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@127.0.0.1:8469/sovereign_iam?sslmode=prefer"

# 1. Gerar snapshot completo + validacao automatica SHA-256 e pg_restore --list
./scripts/db-backup.sh --tag pre-v9-migration

# 2. Auditar integridade de um arquivo existente sob demanda (sem conectar ao banco)
./scripts/db-backup.sh --verify-only ./backups/sovereign-iam-pre-v9-migration-<TIMESTAMP>.dump
```

> **Regra para Migrations Futuras (`V9+`) em Tabelas Quentes:** Qualquer novo índice em `authn.sessions`, `authz.tuples`, `defense.consumed_nonces` ou `kernel.outbox_events` deve usar `CREATE INDEX CONCURRENTLY IF NOT EXISTS` fora de bloco transacional para não adquirir lock `SHARE` sobre logins ativos.

### 3.2. Reversão Controlada de Migrations e Restore Físico

```bash
# Opcao A: Reverter uma migration especifica via script deterministico de rollback
psql "${DATABASE_URL}" --single-transaction -v ON_ERROR_STOP=1 \
  -f migrations/rollback/V8__rollback.sql

# Opcao B: Restauracao integral a partir de um dump verificado
./scripts/db-backup.sh --verify-only "${DUMP_PATH}"
docker compose stop iam-server iam-worker
pg_restore --clean --if-exists --no-owner --no-privileges \
  --dbname="${DATABASE_URL}" "${DUMP_PATH}"
docker compose start iam-server iam-worker
```

---

## 4. HTTP KV v2 Vault (HashiCorp Vault / OpenBao), Master Seed PQC e Rotação de Chaves (`keys:rotate`)

### 4.1. Arquitetura KEK / Master Seed e AAD por Tenant (`AD-02`)

- O `HttpKvVaultAdapter` (`HttpKvVaultConfig`) comunica-se com o endpoint configurado em `IAM_VAULT_URL` (ex.: `https://10.20.30.10:8200`, rotas `/v1/secret/data/<vault_path>` e `/v1/sys/health`) através do `SovereignLanClient` (allowlist `IAM_LAN_ALLOWLIST_CIDR=10.20.30.0/24` + Root CA `/etc/sovereign-iam/certs/internal-root-ca.crt`, timeout `1.500 ms`).
- A Master Seed PQC (`IAM_PQC_MASTER_SEED_HEX`) exige ao menos **`64 bytes` (`128` hex chars)** em produção (ou `>= 32 bytes` expandidos deterministically via `HKDF-SHA3-256`) carregados em `Zeroizing<Vec<u8>>` com separação explícita de domínio (`sovereign-iam-sig-master-v1`).
- Todo material privado em `tenants.signing_keys` é cifrado via **Hybrid Envelope Encryption** (`X25519 3.0.0 + ML-KEM-768 -> HKDF-SHA3-256 -> AES-256-GCM`) vinculado ao AAD canônico `tenant_id || key_purpose || kid`. Qualquer tentativa de decriptar uma chave usando `tenant_id` divergente falha fechado (`PqcError::DecryptionFailed`).

### 4.2. Rotação Zero-Downtime de Chaves de Assinatura por Tenant (`POST .../keys:rotate`)

Execute trimestralmente ou imediatamente diante de suspeita de exposição de credencial do tenant:

```bash
export IAM_URL="https://iam.example.internal:8460"

# 1. Disparar rotacao atomica (requer Bearer Hybrid PQC com escopo keys:rotate ou iam:admin)
ROTATE_RESP="$(curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X POST "${IAM_URL}/api/v1/tenants/${TENANT_ID}/keys:rotate" \
  -H "Authorization: Bearer ${HYBRID_ADMIN_TOKEN}" \
  -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json")"

printf '%s\n' "${ROTATE_RESP}" | jq .
# Retorno esperado: { "tenant_id": "...", "new_active_key_id": "...", "retiring_key_id": "...", "rotated_at": "..." }
```

**Ciclo de Vida e Verificação Pós-Rotação:**
1. A chave anterior passa de `active` para `retiring`; a nova chave assume `active` e passa a assinar todos os novos JWTs `EdDSA` e tokens compostos `Ed25519 + ML-DSA-65`.
2. Durante a janela de graça (`SuiteStatus::Retiring` retorna `is_verifiable() == true`), ambos os endpoints `/t/{slug}/.well-known/jwks.json` e `/t/{slug}/.well-known/pqc-jwks.json` publicam `active` + `retiring`, evitando falsos `401` em tokens ainda dentro do TTL (`<= 900 s`).
3. O evento `iam.keys.rotated.v1` é gravado em `kernel.outbox_events` para invalidar caches JWKS downstream.
4. Confirme a atualização no inventário **CycloneDX 1.6 CBOM**:
   ```bash
   curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
     -H "Authorization: Bearer ${HYBRID_ADMIN_TOKEN}" \
     "${IAM_URL}/api/v1/pqc/cbom" | jq '.components[] | {name, version}'
   ```

### 4.3. Renovação de `IAM_VAULT_TOKEN` e Certificados TLS

1. Emita novo token efêmero AppRole no HTTP KV v2 Vault (HashiCorp Vault / OpenBao) com acesso restrito ao mount `sovereign-iam/pqc-kek`.
2. Caso o certificado X.509 de `:8460`/`:8461` esteja a `< 21 dias` do vencimento, substitua `/etc/sovereign-iam/certs/iam-server.{crt,key}` (`chmod 0400` para UID `10001`).
3. Valide com `./deploy/preflight-check.sh --upgrade` (confirma validade `>= 7 dias`) e recrie os containers de aplicação com `docker compose up -d --force-recreate --no-deps iam-server iam-worker`.

### 4.4. Rotação Online Sem Downtime da Master Seed Raiz (`salus keys rewrap-master`)

Quando a política de governança criptográfica exigir rotação da KEK raiz (`IAM_PQC_MASTER_SEED_HEX`) sem interromper logins, emissão OAuth 2.1/DPoP ou validação de JWKS:

```bash
# 1. Gerar nova seed CSPRNG de 64 bytes (128 hex chars) e executar snapshot pre-rewrap
NEW_MASTER_SEED_HEX="$(openssl rand -hex 64)"
./scripts/db-backup.sh --tag "pre-master-rewrap-$(date -u +%Y%m%d)"

# 2. Habilitar janela dual-seed no iam-server:
#    - IAM_PQC_MASTER_SEED_PREVIOUS_HEX recebe a seed anterior
#    - IAM_PQC_MASTER_SEED_HEX recebe NEW_MASTER_SEED_HEX
#    Novas escritas cifram com a seed nova; envelopes antigos decifram via previous_kek.

# 3. Validar 100% dos envelopes em modo --dry-run (nenhuma mutacao em disco ou PostgreSQL)
salus keys rewrap-master \
  --old-seed-hex "${OLD_MASTER_SEED_HEX}" \
  --new-seed-hex "${NEW_MASTER_SEED_HEX}" \
  --database-url "${DATABASE_URL}" \
  --local-vault-dir /var/lib/salus/vault \
  --dry-run | jq .

# 4. Executar re-wrap atomico (BEGIN ... FOR UPDATE ... COMMIT em tenants.signing_keys
#    + escrita atomica 0600 com fsync e reabertura verificada antes do rename em disco)
salus keys rewrap-master \
  --old-seed-hex "${OLD_MASTER_SEED_HEX}" \
  --new-seed-hex "${NEW_MASTER_SEED_HEX}" \
  --database-url "${DATABASE_URL}" \
  --local-vault-dir /var/lib/salus/vault | jq .
# Saida esperada: {"status":"ok","local_files_rewrapped":N,"db_rows_rewrapped":M,"dry_run":false}

# 5. Remover IAM_PQC_MASTER_SEED_PREVIOUS_HEX e concluir o rolling restart dos pods/containers
```

---

## 5. Offboarding Corporativo de Emergência via SCIM 2.0

Em caso de desligamento imediato de colaborador, comprometimento de estação ou revogação de agente S2S, acione o endpoint SCIM 2.0 do tenant. A mutação corta todos os vetores de sessão na mesma transação ACID (`p95 < 15 ms`):

```bash
# 1. Desativar principal via SCIM 2.0 PATCH (active = false)
curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt \
  -X PATCH "https://iam.example.internal:8460/t/${TENANT_SLUG}/scim/v2/Users/${PRINCIPAL_ID}" \
  -H "Authorization: Bearer ${SCIM_PROVISIONING_TOKEN}" \
  -H "Content-Type: application/scim+json" \
  -d '{
    "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
    "Operations": [
      { "op": "replace", "path": "active", "value": false }
    ]
  }' | jq .
```

**Checklist de Verificação Pós-Offboarding (`:8469`):**
```sql
-- Confirmar que zero sessoes Phantom ou Refresh Tokens restam ativos para o principal:
SELECT
  (SELECT status FROM authn.principals WHERE tenant_id = $1 AND id = $2) AS principal_status,
  (SELECT COUNT(*) FROM authn.sessions WHERE tenant_id = $1 AND principal_id = $2 AND revoked_at IS NULL) AS active_phantom_sessions,
  (SELECT COUNT(*) FROM authn.refresh_tokens WHERE tenant_id = $1 AND principal_id = $2 AND revoked_at IS NULL AND consumed_at IS NULL) AS active_refresh_tokens,
  (SELECT COUNT(*) FROM kernel.outbox_events WHERE tenant_id = $1 AND event_type = 'iam.principal.offboarded.v1' AND payload->>'principal_id' = $2::text) AS outbox_offboard_events;
-- Esperado: principal_status = 'offboarded', active_phantom_sessions = 0, active_refresh_tokens = 0, outbox_offboard_events >= 1
```

---

## 6. Playbooks de Resposta a Incidentes ([deploy/prometheus-alerts.yml](../deploy/prometheus-alerts.yml))

Todos os alertas abaixo são avaliados a partir de `127.0.0.1:8462/metrics`.

### 6.1. `SovereignIamPqcKatVerificationFailed` (`critical` · `AD-02`)
Gatilho PromQL: `iam_pqc_kat_verified < 1` (`for: 0m`). Indica falha no autoteste NIST FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA-65`) ou FIPS 205 (`SLH-DSA`); a instância permanece isolada e fail-closed.

1. Remova imediatamente a instância do balanceador/proxy de borda (`:8460` / `:8461`).
2. Compare o digest SHA-256 da imagem em execução com o artefato oficial publicado pelo CI (`docker inspect --format='{{index .RepoDigests 0}}' sovereign_iam_server`).
3. Verifique integridade de entropia do SO e saúde do HTTP KV v2 Vault (`curl -fsS --cacert /etc/sovereign-iam/certs/internal-root-ca.crt https://10.20.30.10:8200/v1/sys/health`), reimplantando uma release verificada.

### 6.2. `SovereignIamRefreshTokenReuseAttackDetected` (`critical` · `AD-06`)
Gatilho PromQL: `increase(iam_refresh_token_reuse_detected_total[5m]) > 0` (`for: 0m`). Indica reapresentação de um `refresh_token` single-use já consumido; o servidor já revogou automaticamente toda a `family_id` e a sessão Phantom associada.

1. Consulte o evento forense em `audit.events`:
   ```sql
   SELECT tenant_id, actor_principal_id, client_ip, correlation_id, event_payload, occurred_at
   FROM audit.events
   WHERE event_action = 'REFRESH_TOKEN_REUSE_DETECTED'
   ORDER BY occurred_at DESC LIMIT 20;
   ```
2. Correlacione `client_ip` e `correlation_id` no SIEM central (`IAM_WAZUH_SYSLOG_ENDPOINT`) para distinguir condição de corrida em BFF sem mutex (mesmo IP/sessão em `< 50 ms`) de exfiltração real (IP/ASN divergente).
3. Se confirmado roubo de token, execute offboarding/lockout SCIM (Seção 5) e exija re-enrollment de Passkey FIDO2.

### 6.3. `SovereignIamTlsCertificateExpiringSoon` (`warning` `< 21d`) e `SovereignIamTlsCertificateExpiryCritical` (`critical` `< 7d`)
Gatilho PromQL: `((iam_tls_certificate_not_after_timestamp_seconds - time()) / 86400) < 21` (warning) ou `< 7` (critical).

1. Emita novo certificado leaf TLS 1.3 via PKI interna ou ACME DNS-01.
2. Substitua o par em `IAM_TLS_CERT_PATH` / `IAM_TLS_KEY_PATH`, execute `./deploy/preflight-check.sh --upgrade` e recrie `iam-server`.
3. Confirme o novo `not_after` via `GET /api/v1/pqc/cbom` e handshake `openssl s_client -connect 127.0.0.1:8460 -tls1_3`.

### 6.4. `SovereignIamArgon2BulkheadSaturated` (`warning`) e `SovereignIamArgon2BulkheadRejectingLogins` (`critical` · `AD-03`)
Gatilho PromQL: `iam_argon2_semaphore_available == 0` por `1m` (warning) ou `rate(iam_argon2_semaphore_rejected_total[2m]) > 0.5` (critical). Os `8` slots concorrentes de Argon2id (`512 MiB` teto) estão ocupados e requisições esperando `> 250 ms` recebem `429 RATE_LIMITED` para proteger o container contra OOM.

1. Inspecione `iam_bot_defense_decisions_total{tier,verdict}` em `:8462/metrics` para identificar o tenant alvo de credential stuffing.
2. Reduza `tier1_elevation_score` em `defense.risk_policies` do tenant afetado para exigir atestação criptográfica Tier 1 offline (`Ed25519+ML-DSA-65` ou Passkey) antes do Argon2id.
3. Se o pico for tráfego humano legítimo (ex.: abertura de turno corporativo), escale horizontalmente uma segunda instância stateless de `iam-server`.

### 6.5. `SovereignIamPostgresPoolExhaustionRisk` (`critical` · `AD-03`)
Gatilho PromQL: Utilização de pool `> 85%` (`iam-server=20`, `iam-worker=8`) ou `iam_db_pool_connections_wait_ms > 50` por `2m`.

1. Inspecione sessões ativas e locks no PostgreSQL 16 (`127.0.0.1:8469`):
   ```sql
   SELECT pid, usename, state, wait_event_type, wait_event,
          NOW() - query_start AS duration, left(query, 140) AS query_preview
   FROM pg_stat_activity
   WHERE datname = 'sovereign_iam' AND state <> 'idle'
   ORDER BY duration DESC;
   ```
2. Confirme que `idle_in_transaction_session_timeout = 3000ms` e `statement_timeout = 5000ms` estão ativos (`SHOW statement_timeout;`).
3. Caso alguma query anômala bloqueie linhas, encerre o PID (`SELECT pg_terminate_backend(<pid>);`) e investigue traces caso haja qualquer suspeita de retenção de conexão durante I/O externo.

### 6.6. `SovereignIamOutboxLagHigh` (`warning` `> 250`) e `SovereignIamOutboxLagCritical` (`critical` `> 1000` · `AD-09`)
Gatilho PromQL: `iam_outbox_pending_events > 250` (`2m`) ou `> 1000` (`5m`), indicando atraso na propagação de invalidações `Zookie`, offboarding SCIM outbound e webhooks assinados.

1. Verifique saúde e logs do daemon background: `docker compose ps iam-worker && docker compose logs --tail=200 iam-worker`.
2. Audite falhas de entrega e eventos movidos para Dead-Letter Queue (`kernel.dlq_events`):
   ```sql
   SELECT event_type, failure_reason, COUNT(*) AS total
   FROM kernel.dlq_events
   WHERE resolution_status = 'quarantined'
   GROUP BY event_type, failure_reason
   ORDER BY total DESC;
   ```
3. Se um endpoint de webhook externo lento estiver esgotando tentativas, o Circuit Breaker do `PublicWanClient` abrirá; desabilite temporariamente o assinante degradado e reinicie `iam-worker` se necessário (`docker compose restart iam-worker`).

### 6.7. `SovereignIamWormAnchorStalled` (`warning` · `AD-10`)
Gatilho PromQL: `iam_outbox_pending_events > 0 and increase(iam_worm_anchors_sealed_total[15m]) == 0` por `5m`.

1. Verifique nos logs do `iam-worker` falhas de comunicação com o HTTP KV v2 Vault (`IAM_VAULT_URL`) ao desencapsular a chave `SLH-DSA-SHAKE-128f` ou indisponibilidade do Object Storage WORM (`IAM_WORM_S3_ENDPOINT`, bucket `sovereign-iam-worm`).
2. Confirme que existem eventos não ancorados aguardando selagem (query da Seção 7.1). Assim que o Vault e o storage WORM normalizarem, o `iam-worker` sela os lotes acumulados em blocos de `1.000` eventos sem perda na cadeia.

### 6.8. `SovereignIamZanzibarCheckLatencySloBurn` (`warning` · `AD-08`)
Gatilho PromQL: `p95` de `iam_authz_check_duration_seconds_bucket` `> 0.002` (`2,0 ms`) por `3m`.

1. Identifique o label `path` afetado (`rbac`, `rebac_cache` ou `rebac_pg`).
2. Se `rebac_pg` estiver alto, verifique `iam_authz_zookie_lag` e confirme que o PostgreSQL 16 está executando `Index Only Scan` com `Heap Fetches: 0` em `authz.tuples`:
   ```sql
   SELECT relname, idx_scan, seq_scan, n_dead_tup, last_autovacuum
   FROM pg_stat_user_tables
   WHERE schemaname = 'authz';
   ```
3. Se `n_dead_tup` estiver elevado após carga massiva de deleção de tuplas, dispare `VACUUM (ANALYZE) authz.tuples;` para restaurar o Visibility Map dos índices covering.

---

## 7. Verificação Forense da Auditoria Hash-Chained e Âncoras WORM `SLH-DSA`

### 7.1. Auditoria SQL Read-Only da Cadeia `SHA3-256` (`audit.events`)

As tabelas `audit.events` e `audit.worm_anchors` possuem triggers `BEFORE UPDATE OR DELETE` e `BEFORE TRUNCATE` (`audit.prevent_worm_mutation()`), além de permissões `SELECT` exclusivas na role `sovereign_iam_auditor_ro_role`. Execute a consulta abaixo para detectar qualquer lacuna de `chain_seq` ou quebra de elo `prev_event_hash -> event_sha3_256`:

```sql
WITH ordered AS (
    SELECT
        tenant_id,
        chain_seq,
        prev_event_hash,
        event_sha3_256,
        LAG(chain_seq) OVER (PARTITION BY tenant_id ORDER BY chain_seq ASC) AS expected_prev_seq,
        LAG(event_sha3_256) OVER (PARTITION BY tenant_id ORDER BY chain_seq ASC) AS expected_prev_hash
    FROM audit.events
)
SELECT tenant_id, chain_seq, prev_event_hash, expected_prev_hash
FROM ordered
WHERE (chain_seq = 1 AND prev_event_hash <> repeat('0', 64))
   OR (chain_seq > 1 AND (expected_prev_seq IS DISTINCT FROM chain_seq - 1 OR prev_event_hash IS DISTINCT FROM expected_prev_hash));
-- Resultado obrigatorio em cadeia integra: 0 linhas retornadas.
```

### 7.2. Verificação Criptográfica Offline de Âncoras `SLH-DSA-SHAKE-128f` (FIPS 205)

Cada registro retornado por `GET /api/v1/tenants/{tenant_id}/audit/anchors` (e replicado no bucket WORM `s3://sovereign-iam-worm` em `IAM_WORM_S3_ENDPOINT`) carrega assinatura dupla: `Ed25519 (64 B) + ML-DSA-65 (3.309 B)` (FIPS 204) combinada com `SLH-DSA-SHAKE-128f (17.088 B)` (FIPS 205, segurança puramente baseada em funções de hash SHAKE-128, resistente tanto a computadores quânticos quanto a eventuais avanços criptoanalíticos em reticulados).

Auditores externos verificam o recibo completamente offline usando a função `verify_worm_batch_anchor_proof` da crate [crates/iam-pqc-sdk](../crates/iam-pqc-sdk/src/lib.rs):

```rust
use iam_pqc_sdk::{WormBatchAnchorProof, verify_worm_batch_anchor_proof};
use kernel_pqc::PqcCompositeJwk;

/// Verifica offline o transcript canonico:
/// "sovereign-iam-worm-batch-v1|<tenant_id>|<first_seq>|<last_seq>|<event_count>|..."
/// Falha fechado se Ed25519, ML-DSA-65 OU SLH-DSA-SHAKE-128f (17.088 B) divergir.
pub fn audit_exported_worm_anchor(
    proof: &WormBatchAnchorProof,
    tenant_composite_jwk: &PqcCompositeJwk,
    expected_slh_dsa_pub_b64u: &str,
) -> Result<(), String> {
    verify_worm_batch_anchor_proof(proof, tenant_composite_jwk, expected_slh_dsa_pub_b64u)
        .map_err(|err| format!("WORM_VERIFICATION_FAILED: {err}"))
}
```

### 7.3. Teste de Não-Regressão da Imutabilidade WORM

Em homologação ou auditoria periódica, confirme que o trigger `audit.prevent_worm_mutation()` continua ativo sem mutar dados (usando `ROLLBACK` explícito):

```sql
BEGIN;
DELETE FROM audit.events WHERE chain_seq = 1;
-- Deve abortar imediatamente com:
-- ERROR: WORM_IMMUTABILITY_VIOLATION: DELETE on audit.events is strictly prohibited (AD-10)
ROLLBACK;
```

### 7.4. Auditoria dos Checkpoints de Replicação WORM S3 Object Lock e Syslog RFC 5424

Quando `IAM_WORM_S3_ACCESS_KEY`/`IAM_WORM_S3_SECRET_KEY` e/ou `IAM_WAZUH_SYSLOG_ENDPOINT` (`tls://...:6514` ou `tcp://...:1514`) estão ativos no `iam-worker`, acompanhe o cursor persistido por `(sink_kind, tenant_id)` frente ao último `last_seq` selado:

```sql
SELECT
    w.tenant_id,
    MAX(w.last_seq) AS max_anchored_seq,
    COALESCE(MAX(cp.last_sequence_num) FILTER (WHERE cp.sink_kind = 's3_object_lock'), 0) AS s3_replicated_seq,
    COALESCE(MAX(cp.last_sequence_num) FILTER (WHERE cp.sink_kind = 'rfc5424_syslog'), 0) AS syslog_exported_seq,
    COALESCE(MAX(cp.retry_count), 0) AS max_retry_count
FROM audit.worm_anchors w
LEFT JOIN audit.worm_replication_checkpoints cp
    ON cp.tenant_id = w.tenant_id
GROUP BY w.tenant_id
ORDER BY w.tenant_id ASC;
```

Guia completo de Kubernetes HA, PgBouncer, Rate-Limit Distribuído e WORM S3: [docs/ha-pgbouncer-worm-s3-guide.md](ha-pgbouncer-worm-s3-guide.md).

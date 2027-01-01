# Guia Operacional Multi-Réplica HA: Kubernetes Restricted, PgBouncer, Rate-Limit Distribuído, WORM S3 e Re-Wrap Online de Master Seed (`v1.3.0`)

Este guia operacional cobre a escala horizontal e a conformidade forense externa do Salus IAM Auth `v1.3.0` em clusters Kubernetes multi-réplica. O escopo inclui manifestos `PodSecurity: restricted`, pooling transacional com PgBouncer, rate-limiting determinístico entre pods, replicação automática WORM para S3 Object Lock e Syslog TLS 1.3 RFC 5424, além da rotação sem downtime da KEK raiz via `salus keys rewrap-master`.

Consulte também [runbook-sre.md](runbook-sre.md), [database-model.md](database-model.md), [02-operacao-e-deploy/roadmap-limites-e-features.md](02-operacao-e-deploy/roadmap-limites-e-features.md) e [04-criptografia-pos-quantica/worm-hash-chain-e-slh-dsa.md](04-criptografia-pos-quantica/worm-hash-chain-e-slh-dsa.md).

## 1. Topologia de Referência em Alta Disponibilidade

```mermaid
flowchart LR
    LB["Ingress L7 / Envoy TLS 1.3"] --> S1["iam-server Pod 1 (UID 10001, scratch)"]
    LB --> S2["iam-server Pod 2..N (UID 10001, scratch)"]
    S1 --> PGB["PgBouncer (pool_mode = transaction)"]
    S2 --> PGB
    W["iam-worker Singleton / Lease"] --> PGB
    PGB --> PG["PostgreSQL 16 Primario (7 Schemas + V11)"]
    S1 -. "Leitura Opcional" .-> PGR["PostgreSQL 16 Read Replica"]
    W --> S3["S3 Object Lock (COMPLIANCE / SigV4)"]
    W --> SIEM["Syslog SIEM TLS 1.3 RFC 5424 / 6587"]
```

## 2. Deploy Kubernetes `PodSecurity: restricted` (`k8s/`)

Tanto `iam-server` quanto `iam-worker` rodam em imagens OCI zero-OpenSSL e sem shell (`FROM scratch`) sob UID/GID `10001:10001` e `readOnlyRootFilesystem: true`. Como `/bin/sh` e `curl` não existem no container final, os probes de liveness e readiness invocam diretamente o binário `/usr/local/bin/salus healthcheck`:

| Componente | Réplicas | Security Context (`restricted`) | Probe Nativo | Teto de Recursos |
| :--- | :--- | :--- | :--- | :--- |
| `iam-server` | `2..N` (`HPA` + `PDB minAvailable: 1`) | `runAsNonRoot: true`, `runAsUser: 10001`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `seccompProfile: RuntimeDefault`, `drop: ["ALL"]` | `["/usr/local/bin/salus", "healthcheck"]` | `768Mi` RAM (`512Mi` semáforo Argon2id + `256Mi` runtime), `2000m` CPU |
| `iam-worker` | `1` (`SKIP LOCKED` + cursor persistido) | Mesmo perfil restrito; zero `Service` ou `hostPort` exposto | `["/usr/local/bin/salus", "healthcheck", "--worker"]` | `256Mi` RAM, `1000m` CPU |

Aplique os manifestos com enforcement nativo do admission controller `restricted`:

```bash
kubectl apply -k k8s/
kubectl rollout status -n salus-iam deployment/salus-pgbouncer
kubectl rollout status -n salus-iam deployment/salus-iam-server
kubectl rollout status -n salus-iam deployment/salus-iam-worker
```

## 3. PgBouncer em Modo Transacional e Roteamento de Read Replica

Sem pooler transacional, escalar `iam-server` para `10` réplicas com `IAM_SERVER_DB_MAX_CONNS=20` aloca `200` processos backend diretos no PostgreSQL 16. O PgBouncer (`pool_mode = transaction`) multiplexa centenas de conexões dos pods stateless sobre um pool físico fixo (`default_pool_size = 32`).

### 3.1. Parâmetros Obrigatórios no PgBouncer e no `sqlx`

1. Configure `pool_mode = transaction`, `auth_type = scram-sha-256`, `max_client_conn = 500`, `default_pool_size = 32` e `ignore_startup_parameters = extra_float_digits,options` no `pgbouncer.ini`.
2. Defina `IAM_DB_POOL_MODE=transaction` (ou `IAM_DB_STATEMENT_CACHE_CAPACITY=0`) no `iam-server` ao operar atrás de PgBouncer transacional. Isso zera o cache de prepared statements por sessão e evita falhas `prepared statement "sqlx_s_1" does not exist` ao alternar conexões físicas entre transações.
3. Configure `IAM_READ_REPLICA_DATABASE_URL` quando desejar descarregar `GET /t/{slug}/.well-known/jwks.json`, `GET /t/{slug}/oauth2/userinfo` e consultas `Check` somente leitura do Zanzibar em réplicas de leitura, mantendo mutações OAuth 2.1 PAR/code/refresh e leituras com `Zookie` estrito no nó primário.

## 4. Rate-Limiting Distribuído entre Réplicas

Em nó único, o `SlidingWindowRateLimiter` mantém contadores em memória por processo. Em clusters com `N` pods de `iam-server` atrás de balanceador L7 round-robin, ative o backend compartilhado sobre a tabela `UNLOGGED` `defense.distributed_rate_buckets` (`Migration V11`) ou hash consistente por IP de cliente no Envoy/Ingress. Com isso, `IAM_BOT_TIER0_RPS_LIMIT` aplica o teto exato no cluster inteiro sem multiplicar a janela por `N` e sem gerar amplificação de WAL no PostgreSQL 16.

## 5. Replicador Automático WORM S3 Object Lock e Syslog TLS 1.3 RFC 5424 (`iam-worker`)

A cada `IAM_WORM_ANCHOR_INTERVAL_SECS` (padrão `60 s`), o `iam-worker` sela lotes pendentes de `audit.events` em `audit.worm_anchors` com assinatura dupla `Ed25519 + ML-DSA-65` e NIST FIPS 205 `SLH-DSA-SHAKE-128f` (`17.088 B`), replicando em seguida cada âncora via `WormReplicationService`.

### 5.1. Variáveis de Ambiente (`iam-worker`)

| Variável | Padrão | Finalidade |
| :--- | :--- | :--- |
| `IAM_WORM_S3_ENDPOINT` | `https://s3-worm.salus.internal:9000` | Endpoint S3 com Object Lock (AWS S3, MinIO, Ceph RGW). |
| `IAM_WORM_BUCKET` | `sovereign-iam-worm` | Bucket pré-criado com Object Lock ativo. |
| `IAM_WORM_S3_REGION` | `us-east-1` | Região vinculada ao escopo de assinatura `AWS4-HMAC-SHA256`. |
| `IAM_WORM_S3_ACCESS_KEY` | *(vazio = inativo)* | Access Key ID (`s3:PutObject`, `s3:PutObjectRetention`). |
| `IAM_WORM_S3_SECRET_KEY` | *(vazio = inativo)* | Secret Key mantida em `Zeroizing<String>` (`[REDACTED]` em `Debug`). |
| `IAM_WORM_S3_CA_CERT_PATH` | *(opcional)* | Bundle PEM da Root CA interna para endpoints S3 TLS 1.3. |
| `IAM_WORM_OBJECT_LOCK_MODE` | `COMPLIANCE` | `COMPLIANCE` (imutável inclusive para root) ou `GOVERNANCE`. |
| `IAM_WORM_RETENTION_DAYS` | `365` | Retenção (`1..36500` dias) enviada em `x-amz-object-lock-retain-until-date`. |
| `IAM_WORM_RETRY_BASE_MS` | `500` | Base do backoff exponencial (`10..30000 ms`, teto `60 s`). |
| `IAM_WAZUH_SYSLOG_ENDPOINT` | *(opcional)* | `tls://siem.corp.internal:6514` (TLS 1.3 `X25519MLKEM768`) ou `tcp://127.0.0.1:1514`. |
| `IAM_WAZUH_SYSLOG_CA_CERT_PATH` | *(opcional)* | Bundle PEM da Root CA do coletor Syslog TLS. |

### 5.2. Formato de Fio e Garantias de Entrega

O exportador S3 Object Lock assina requisições `AWS4-HMAC-SHA256` em Rust puro e envia o recibo JSON canônico em `PUT /{bucket}/worm-anchors/{tenant_id}/seq-{last_seq:012}-{anchor_id}.json` com `x-amz-content-sha256` (Hex), `x-amz-checksum-sha256` (Base64), `x-amz-object-lock-mode` e `x-amz-object-lock-retain-until-date`. Se o servidor S3 devolver `x-amz-checksum-sha256`, o `iam-worker` valida igualdade exata do digest antes de avançar `last_sequence_num` em `audit.worm_replication_checkpoints`.

O exportador Syslog RFC 5424 aplica framing octet-counted RFC 6587 (`<byte_len> <134>1 <iso8601_ms> salus-iam iam-worker - WORM_ANCHOR [salusWorm@49300 tenant_id="..." anchor_id="..." first_seq="..." seq="..." merkle_sha3="..." slh_dsa_alg="SLH-DSA-SHAKE-128f" payload_sha256="..."] <json_summary>`).

Os dois destinos mantêm cursores `(sink_kind, tenant_id)`, `retry_count`, `last_error` e timers de backoff independentes. Uma resposta `503` no S3 ou janela de manutenção no SIEM nunca reverte as âncoras locais no PostgreSQL e nunca reenvia sequências já confirmadas após a recuperação.

## 6. Rotação Online da Master Seed Raiz (`salus keys rewrap-master`)

A rotação das chaves de assinatura de cada tenant usa `POST /api/v1/tenants/{id}/keys:rotate`. Quando a governança exigir rotacionar a semente KEK raiz (`IAM_PQC_MASTER_SEED_HEX`) que cifra todos os envelopes `MAL-BIND` v2 em `tenants.signing_keys` e no `LocalSealedVaultAdapter`, siga as quatro etapas sem downtime descritas a seguir.

### Etapa 1: Gerar Nova Seed de 64 Bytes e Snapshot do PostgreSQL

```bash
NEW_SEED_HEX="$(openssl rand -hex 64)"
./scripts/db-backup.sh --tag "pre-kek-rewrap-$(date -u +%Y%m%d)"
```

### Etapa 2: Rolling Update Dual-Seed no `iam-server`

Injete ambas as seeds no Secret ou ambiente do `iam-server` e execute o rolling restart:
- `IAM_PQC_MASTER_SEED_HEX="${NEW_SEED_HEX}"` define a KEK primária usada em todas as novas escritas.
- `IAM_PQC_MASTER_SEED_PREVIOUS_HEX="${OLD_SEED_HEX}"` define a KEK secundária acionada automaticamente ao abrir envelopes pré-rotação.

Sessões ativas, trocas de tokens e endpoints JWKS permanecem disponíveis sem interrupção durante o rollout.

### Etapa 3: Dry-Run e Re-Wrap Atômico via `salus keys rewrap-master`

```bash
# 1. Validacao --dry-run (decifra e verifica round-trip de cada linha/arquivo sem gravar)
salus keys rewrap-master \
  --old-seed-hex "${OLD_SEED_HEX}" \
  --new-seed-hex "${NEW_SEED_HEX}" \
  --database-url "${DATABASE_URL}" \
  --local-vault-dir /var/lib/salus/vault \
  --dry-run

# 2. Execucao atomica (transacao SQL unica BEGIN ... FOR UPDATE ... COMMIT + rename atomico 0600)
salus keys rewrap-master \
  --old-seed-hex "${OLD_SEED_HEX}" \
  --new-seed-hex "${NEW_SEED_HEX}" \
  --database-url "${DATABASE_URL}" \
  --local-vault-dir /var/lib/salus/vault
```

Confira o relatório JSON emitido na saída padrão:

```json
{"status":"ok","local_files_rewrapped":2,"db_rows_rewrapped":6,"dry_run":false}
```

Cada registro de `tenants.signing_keys` é decifrado, re-cifrado sob a nova KEK primária, atualizado na mesma transação `BEGIN ... COMMIT` e relido + reaberto dentro da transação antes do commit (com rollback integral caso qualquer linha falhe na comparação em tempo constante). Cada arquivo `.json`/`.seal` em `--local-vault-dir` é gravado em arquivo temporário `0600` com `fsync`, relido do disco e validado antes do `rename`.

### Etapa 4: Aposentar `IAM_PQC_MASTER_SEED_PREVIOUS_HEX`

Remova `IAM_PQC_MASTER_SEED_PREVIOUS_HEX` dos Secrets do Kubernetes e do `.env`, conclua o rolling restart de `iam-server` e `iam-worker` e revogue a seed antiga no cofre de segredos.

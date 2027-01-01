# Changelog

Todas as mudanças notáveis do Salus IAM Auth entram neste arquivo.

O formato segue [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/). O versionamento segue [Semantic Versioning](https://semver.org/lang/pt-BR/).

## [1.3.0] - 2026-12-31

### English

#### Added

- **Kubernetes `PodSecurity: restricted` HA Blueprint, PgBouncer Pooling & Distributed Rate Limiting (`salus-iam-auth#1`):**
  - Production Kubernetes manifests (`k8s/`) for multi-replica `iam-server` (`replicas: 2..N`, `PodDisruptionBudget`, `TopologySpreadConstraints`, `HorizontalPodAutoscaler`, `NetworkPolicy`) and singleton `iam-worker` running Distroless `FROM scratch` as UID `10001` with `readOnlyRootFilesystem: true` and native `salus healthcheck` probes.
  - Transaction-mode PgBouncer compatibility (`pool_mode = transaction` with configurable `sqlx` statement-cache capacity and optional read-replica routing) plus shared distributed rate-limiting across pods (`Migration V11`).
- **Automated S3 Object Lock WORM Replicator & TLS 1.3 RFC 5424 Syslog Exporter (`salus-iam-auth#2`, `bc-audit-worm` & `iam-worker`):**
  - Pure-Rust AWS Signature Version 4 (`AWS4-HMAC-SHA256`) S3 Object Lock exporter in `iam-worker` (`PUT /{bucket}/worm-anchors/{tenant_id}/seq-{last_seq:012}-{anchor_id}.json`) enforcing `x-amz-object-lock-mode` (`COMPLIANCE`/`GOVERNANCE`), `x-amz-object-lock-retain-until-date`, dual `x-amz-checksum-sha256` (Base64) + `x-amz-content-sha256` (Hex) digests, and exponential-backoff cursor persistence in `audit.worm_replication_checkpoints`.
  - RFC 5424 + RFC 6587 octet-counted Syslog exporter over hybrid post-quantum TLS 1.3 (`tls://host:6514`, `X25519MLKEM768`) or TCP (`tcp://host:1514`) streaming `SLH-DSA-SHAKE-128f` WORM receipts to Wazuh/SIEM collectors.
- **Zero-Downtime Online Root Master-Seed Rotation (`salus-iam-auth#2`, `kernel-vault`, `iam-server` & `salus-cli`):**
  - Dual-seed fallback (`IAM_PQC_MASTER_SEED_HEX` + `IAM_PQC_MASTER_SEED_PREVIOUS_HEX`) in `PqcEnvelopeVault`, encrypting all new envelopes with the primary KEK while transparently opening pre-rotation envelopes without session or JWKS downtime.
  - New `salus keys rewrap-master` subcommand (`--old-seed-hex`, `--new-seed-hex`, `--database-url`, `--local-vault-dir`, `--dry-run`) executing single-transaction PostgreSQL `BEGIN ... FOR UPDATE ... COMMIT` re-encryption of `tenants.signing_keys` and atomic `0600` pre-rename verified re-wrapping on `LocalSealedVaultAdapter`.
  - New bilingual HA & WORM operational guides (`docs/en/ha-pgbouncer-worm-s3-guide.md` and `docs/ha-pgbouncer-worm-s3-guide.md`).

### Português (PT-BR)

#### Added

- **Manifestos Kubernetes `PodSecurity: restricted` HA, PgBouncer e Rate-Limit Distribuído (`salus-iam-auth#1`):**
  - Manifestos Kubernetes de produção (`k8s/`) para `iam-server` multi-réplica (`replicas: 2..N`, `PodDisruptionBudget`, `TopologySpreadConstraints`, `HorizontalPodAutoscaler`, `NetworkPolicy`) e `iam-worker` sobre imagem Distroless `FROM scratch` (UID `10001`, `readOnlyRootFilesystem: true` e probes nativos `salus healthcheck`).
  - Compatibilidade homologada com PgBouncer transacional (`pool_mode = transaction`, controle de statement cache no `sqlx` e réplica de leitura opcional) e rate-limiting compartilhado entre pods (`Migration V11`).
- **Replicador Automático WORM S3 Object Lock e Exportador Syslog TLS 1.3 RFC 5424 (`salus-iam-auth#2`, `bc-audit-worm` & `iam-worker`):**
  - Exportador S3 Object Lock `AWS4-HMAC-SHA256` puro em Rust no `iam-worker` (`PUT /{bucket}/worm-anchors/{tenant_id}/seq-{last_seq:012}-{anchor_id}.json`) com `x-amz-object-lock-mode` (`COMPLIANCE`/`GOVERNANCE`), `x-amz-object-lock-retain-until-date`, validação dupla `x-amz-checksum-sha256` (Base64) + `x-amz-content-sha256` (Hex) e cursor idempotente com backoff exponencial em `audit.worm_replication_checkpoints`.
  - Exportador Syslog RFC 5424 + framing octet-counted RFC 6587 sobre TLS 1.3 pós-quântico (`tls://host:6514`, `X25519MLKEM768`) ou TCP (`tcp://host:1514`) para Wazuh/SIEM.
- **Rotação Online Sem Downtime da Master Seed Raiz (`salus-iam-auth#2`, `kernel-vault`, `iam-server` & `salus-cli`):**
  - Fallback dual-seed (`IAM_PQC_MASTER_SEED_HEX` + `IAM_PQC_MASTER_SEED_PREVIOUS_HEX`) no `PqcEnvelopeVault`, cifrando novos registros com a seed primária e abrindo envelopes legados sem indisponibilidade de sessões ou JWKS.
  - Novo comando `salus keys rewrap-master` (`--old-seed-hex`, `--new-seed-hex`, `--database-url`, `--local-vault-dir`, `--dry-run`) realizando re-wrap transacional `BEGIN ... FOR UPDATE ... COMMIT` em `tenants.signing_keys` e escrita atômica `0600` verificada antes do `rename` no `LocalSealedVaultAdapter`.
  - Novos guias operacionais bilíngues (`docs/ha-pgbouncer-worm-s3-guide.md` e `docs/en/ha-pgbouncer-worm-s3-guide.md`).

## [1.2.1] - 2026-12-29

### Added

- **Bootstrap Declarativo 1-Comando para Wally West CI/CD (`salus-cli` & `examples/wally-west-bootstrap.json`):**
  - `salus bootstrap apply` propaga `allowed_audiences` no registro de client apps, prioriza correspondência idempotente por `name` e emite automaticamente `<slug>-s2s.env` (`0600`) com `SALUS_S2S_*` e `WALLY_SALUS_*` ao lado de `<slug>-oidc.env` e `salus-agent-creds.json`.
  - Novo manifesto oficial `examples/wally-west-bootstrap.json` (`wally-west-console` + `wally-west-s2s-pqc` com `allowed_audiences: ["wally-west-api", "sovereign-iam-api"]` e 3 perfis RBAC/SoD `admin`, `devops` e `approver`) e receitas passo a passo atualizadas em `docs/05-integracao-de-produtos/wally-west-aegis-e-novos-produtos.md` e `docs/en/05-integracao-de-produtos/wally-west-aegis-e-novos-produtos.md` (`v1.2.1`).
- **Esteira Automatizada de Release OCI GHCR e Pacotes Linux x86_64 (`.github/workflows/release.yml`):**
  - Novo workflow disparado por tags semver `v*`, verificando invariantes de versão (`Cargo.toml`, `Dockerfile`, `docs/manifest.json`, `docs/en/manifest.json`, `openapi-v1.yaml`), executando smoke-test real dos containers rootless (`verify_nist_kats()`, `/health`, `/docs` e `salus kat-bench`), publicando `ghcr.io/eriktonon/salus-iam-auth:<semver>` + `ghcr.io/eriktonon/salus-iam-worker:<semver>` (`:latest`) e anexando `salus-iam-auth-<semver>-linux-x86_64.tar.gz`, a CLI standalone `salus-<semver>` e `SHA256SUMS` na release.

### Fixed

- **Índice B-Tree de Chaves Pós-Quânticas de Dispositivo (`V10__fix_pqc_device_keys_btree_overflow.sql` + `V10__rollback.sql`):**
  - Reconstrução idempotente de `defense.idx_client_device_keys_active_lookup` removendo `mldsa65_pub_b64u` (`1.952 B` brutos / `2.603 B` Base64URL) e `privacy_pass_pub_b64u` do payload `INCLUDE`, mantendo as tuplas do índice B-Tree `< 200 B` (abaixo do limite `BTMaxItemSize` de `2.704 B` do PostgreSQL 16).
- **Ordenação Determinística de `initdb` no PostgreSQL 16 e Coerência Bilíngue (`32 + 32` guias):**
  - Montagem numerada `01_V1__...` a `10_V10__...` em `/docker-entrypoint-initdb.d/` tanto em `docker-compose.yml` quanto em `docker-compose.quickstart.yml`, eliminando falha lexicográfica ASCII (`V10` antes de `V1`) em volumes novos do PostgreSQL 16.
  - Saneamento completo de idioma nos `32` guias em inglês (`docs/en/`) e `32` guias em português (`docs/`), com zero vazamento de termos misturados ou IPs privados.

## [1.2.0] - 2026-12-27

### Added

- **Ciclo de Vida Completo de Client Apps (`P0-1`, `bc-tenants` & `iam-server`):**
  - Novos endpoints administrativos autenticados em `/api/v1/tenants/{tenant_id}/apps/{client_id}` (`PATCH` para atualizar `status`, `allowed_scopes`, `allowed_audiences` e `access_token_ttl_seconds` `60..900`; `DELETE` para revogação lógica idempotente com limpeza do segredo) e `POST /api/v1/tenants/{tenant_id}/apps/{client_id}:rotate-secret` (rotação imediata de `client_secret` Argon2id com devolução única e invalidação instantânea do segredo anterior).
  - Validação estrita de `allowed_audiences` (RFC 3986 / identificadores sem wildcard, até 32 audiências), `access_token_ttl_seconds` (`60..900`) e bloqueio de grants privilegiados em clientes de plugins, com trilha de auditoria WORM (`CLIENT_APP_UPDATED`, `CLIENT_APP_SECRET_ROTATED`, `CLIENT_APP_REVOKED`) e contrato atualizado em `docs/contracts/openapi-v1.yaml`.
  - Nova suíte de integração E2E real contra PostgreSQL 16 (`bins/iam-server/tests/pg16_client_lifecycle_test.rs`) validando todas as migrations, `PATCH`, `:rotate-secret`, `DELETE`, `allowed_audiences` e trilha WORM.
- **Enforcement de `allowed_audiences` em OAuth 2.1 S2S e RFC 8693 (`P0-2`, `bc-authn-oidc`):**
  - `grant_type=client_credentials` e `grant_type=urn:ietf:params:oauth:grant-type:token-exchange` validam a audiência solicitada contra a allowlist `allowed_audiences` do client app, rejeitando desvios com `400 invalid_target` (impedindo escalonamento lateral entre serviços ou plugins como `aud=wally-west-api`).
  - Retrocompatibilidade preservada para clientes legados com `allowed_audiences=[]` (emissão permitida com log de aviso estruturado para migração assistida).

## [1.1.1] - 2026-12-26

### Added

- **Portal Interativo Zero-CDN da API (`/docs`) e OpenAPI 3.1 Live (`/openapi.yaml` & `/api/v1/openapi.yaml`):**
  - Explorador interativo server-rendered bilíngue (`?lang=pt|en` + `Accept-Language`) com CSP `default-src 'none'` + nonce CSPRNG de 128 bits, WCAG 2.1 AA e cookbook poliglota 5 minutos (Node.js, Python, Go, Rust `iam-pqc-sdk` e `cURL`/`salus`), acompanhado de `32/32` guias bilíngues em `docs/` e `docs/en/`.

## [1.1.0] - 2026-12-26

### Added

- **Padrão Pós-Quântico Auth 2027 (`AD-11`..`AD-13`):**
  - KEM híbrido **CFRG X-Wing** (`draft-connolly-cfrg-xwing-kem-11`, `ML-KEM-768 + X25519`, rótulo `0x5c2e2f2f5e5c`) e **`ENVELOPE_VERSION_V2`** aderente a **NIST SP 800-227 `MAL-BIND`** (`MAL-BIND-K-CT` / `MAL-BIND-K-PK` vinculando `SHA3-256(ek_mlkem) || SHA3-256(ct_mlkem)` no `HKDF-SHA3-256` e AAD por tenant no `AES-256-GCM`).
  - Assinaturas compostas não-separáveis **RFC 10073** (`id-MLDSA65-Ed25519-SHA512`, OID `1.3.6.1.5.5.7.6.48`, JWS de 3 partes com assinatura de `3.373 B` sobre representante `SHA-512` `M'` e subchave `Ed25519` isolada por HKDF), chaves públicas **RFC 9964 `kty: "AKP"`** (`akp_keys` em `/.well-known/pqc-jwks.json` + thumbprint §6) e algoritmo **RFC 9864 `alg: "Ed25519"`**.
  - OAuth 2.1 *sender-constrained* via **RFC 9449 DPoP** + **RFC 9700** (`dpop_jkt` persistido em `authn.par_requests`, `authn.authorization_codes` e `authn.refresh_tokens`, claim `cnf.jkt`, verificador `iam_pqc_sdk::verify_dpop_proof` e guarda fail-closed `< 8.192 B` de cabeçalhos HTTP).
  - Decodificador WebAuthn CBOR COSE para Passkeys pós-quânticas **`alg: -49` (`ML-DSA-65` `AKP`)** ao lado de `alg: -8` (`Ed25519`), endpoint OIDC Core §5.3 `/t/{slug}/oauth2/userinfo` e proteção atômica anti-replay de TOTP via `authn.principals.totp_last_used_step` (`Migration V9` + `V9__rollback.sql`, totalizando `27` tabelas).
- **Quickstart Comunitário `< 60 s`, `LocalSealedVaultAdapter`, `salus-cli` & Hosted Login UI (`AD-14`):**
  - Hosted Login & OIDC Consent UI server-rendered Zero-CDN **WCAG 2.1 AA / WCAG 2.2 SC 3.3.8** (`/t/{slug}/login`, `/t/{slug}/oauth2/authorize`, `authn.oidc_consents`, `first_party_skip_consent`, CSP estrito `'self'`).
  - `LocalSealedVaultAdapter` (`IAM_VAULT_MODE=local_sealed_file`, permissões `0700`/`0600`) e `docker-compose.quickstart.yml` eliminando exigência de cluster Vault externo no Dia Zero.
  - Binário CLI `salus` (`bins/salus-cli`): `quickstart init`, `bootstrap apply` (com `examples/community-demo-bootstrap.json` e `examples/lastro-bootstrap.json`), `dpop proof`, `token exchange --dpop`, `verify token`, `verify dpop` e `kat-bench`.
  - Utilitário de Disaster Recovery `scripts/db-restore.sh` (validação fail-closed `SHA-256` e TOC, snapshot pré-restore, `pg_restore --single-transaction`, reaplicação das roles V8 e asserção pós-restore dos `7` schemas e `4` triggers WORM).
- **Documentação Científica e Operacional Bilíngue (`30` guias em `docs/` e `docs/en/`, `manifest.json` `1.1.0`):**
  - Novo dossiê científico `04-criptografia-pos-quantica/padrao-auth-2027-xwing-rfc10073-e-dpop.md` (PT/EN).
  - Novo guia `02-operacao-e-deploy/quickstart-60s-salus-cli-e-hosted-login.md` (PT/EN).
  - Receita poliglota de referência com o **Lastro (`backup-control`)** (verificador Go puro `cloudflare/circl` em `28,4 µs` + Hosted Login Four-Eyes + agente Rust `backup-agent --salus-creds` `ML-DSA-65` DPoP) e atualização de `docs/contracts/openapi-v1.yaml` (`v1.1.0`).

### Fixed & Changed

- Atualizado `fips204` para `0.5.2` em `Cargo.lock` (mitigando `RUSTSEC-2026-0707`).
- `verify_nist_kats()` promovido para autotestes determinísticos sem `OsRng` com digests `SHA3-256` de resposta conhecida cravados em `kat_vectors.rs` (incluindo rejeição implícita `ML-KEM-768` e isolamento de subchave `RFC 10073`).
- `bc-bot-defense` vincula criptograficamente o `required_tier` na verificação do nonce HMAC stateless.
- `:8462/metrics` passa a exportar `iam_refresh_token_reuse_detected_total`, `iam_security_events_total{event="REFRESH_TOKEN_REUSE_DETECTED"}`, `iam_tls_certificate_not_after_timestamp_seconds`, `iam_db_pool_connections_wait_ms` e histogramas `iam_authz_check_duration_seconds`.

## [1.0.0] - 2026-12-24

### Added

- Árvore documental bilíngue: guias em português em `docs/` indexados por `docs/manifest.json`, e guias em inglês em `docs/en/` indexados por `docs/en/manifest.json`. Os slugs são iguais nas duas línguas. Cada guia traz frontmatter `title`, `slug`, `category`, `order` e `version: "1.0.0"`.
- Catálogo operacional com 28 guias por idioma (aprofundados e novos): instalação, TLS, backup, hardening, alertas, PostgreSQL, OAuth 2.1, Passkeys, login Phantom, diretório admin, SCIM, federação, PQC, Zanzibar, receitas SDK e BotDefense. O roadmap único fica em `docs/02-operacao-e-deploy/roadmap-limites-e-features.md` e no espelho `docs/en/`.
- Plano de controle IAM headless em Rust 2024 e PostgreSQL 16: IdP OAuth 2.1 / OIDC, SCIM 2.0, BotDefense e AuthZ Zanzibar nas portas `:8460`, `:8461` e `127.0.0.1:8462`.
- Split-Token em três modalidades: cookie Phantom `sovereign_iam_sid`, JWT `EdDSA` de 3 partes e token composto `Ed25519+ML-DSA-65` de 4 partes via RFC 8693.
- Autoteste fail-closed NIST FIPS 203/204/205 no boot, CycloneDX 1.6 CBOM em `GET /api/v1/pqc/cbom` e crate `iam-pqc-sdk` para verificação offline.
- Snapshot PostgreSQL 16 com `scripts/db-backup.sh` (dump custom, DDL e manifesto SHA-256).
- Rotação de chaves de assinatura por tenant em `POST /api/v1/tenants/{id}/keys:rotate`, coberta por teste e2e.

### Notes

- O template `.env.example` sobe com `IAM_TLS_ENABLED=false`. TLS 1.3 `X25519MLKEM768` existe no código e entra em operação quando a flag e os certificados estão ativos.
- Restore do banco permanece `pg_restore` manual no runbook. Não há `scripts/db-restore.sh` nem ensaio automatizado de restore ponta a ponta.
- `IAM_WORM_S3_ENDPOINT` e `IAM_WORM_BUCKET` aparecem no template e no Compose. Nenhum arquivo `.rs` lê essas variáveis. A ancoragem SLH-DSA persiste no repositório de auditoria.
- Rotação e reencrypt de `IAM_PQC_MASTER_SEED_HEX` não existem no código.
- Hosted Login UI, console web, login federado por redirect no browser, HTTP/3 e PKCS#11 HSM permanecem no roadmap.
- Os contratos longos (`docs/contracts/*`, `docs/database-model.md`, `docs/sdk-integration-guide.md`, `docs/runbook-sre.md`) continuam sendo a referência profunda. Os guias operacionais apontam para esses arquivos e não duplicam o OpenAPI.
- O slug antigo `botdefense-passkeys-scim-e-offboarding` foi substituído por `botdefense-tiers-e-attestacao`. Passkeys, SCIM e diretório ganharam guias próprios.
- `verify_nist_kats()` é autoteste fail-closed de roundtrip interno, não vetor ACVP publicado. `IAM_PQC_STRICT_KAT` e `IAM_TLS_HYBRID_GROUP` não são lidos pelo Rust. `/health` anuncia `X25519MLKEM768` mesmo com TLS desligado. BotDefense ainda não amarra `required_tier` no verify.

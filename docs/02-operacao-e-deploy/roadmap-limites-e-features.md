---
title: "Roadmap, limites e features ainda não suportadas"
slug: "roadmap-limites-e-features"
sidebar_position: 7
category: "operacao-e-deploy"
order: 7
version: "1.3.0"
---

# Roadmap, limites e features ainda não suportadas

A `v1.3.0` expande o perfil **Auth 2027** (`v1.1.0`/`v1.2.1`) para operação multi-réplica em alta disponibilidade e conformidade forense externa: manifestos Kubernetes `PodSecurity: restricted` (`k8s/`), pooling transacional PgBouncer (`pool_mode = transaction` com compatibilidade de statement cache no `sqlx`), rate-limiting distribuído entre réplicas, replicador automático WORM S3 Object Lock (`AWS4-HMAC-SHA256`, `COMPLIANCE`/`GOVERNANCE`, `x-amz-checksum-sha256` e checkpoint idempotente em `audit.worm_replication_checkpoints`), exportador Syslog TLS 1.3 / TCP RFC 5424 (`RFC 6587` octet-counted) no `iam-worker` e rotação online sem downtime da semente mestre raiz (`IAM_PQC_MASTER_SEED_PREVIOUS_HEX` + `salus keys rewrap-master`).

Esta página lista exclusivamente o que permanece fora de escopo, desabilitado por padrão nos templates locais ou planejado para releases futuras.

## Limites e roadmap abertos na `v1.3.0`

| Item | Estado | Motivo |
| :--- | :--- | :--- |
| TLS ligado por padrão nos templates locais | Limite | `.env.example` e `docker-compose.quickstart.yml` sobem com `IAM_TLS_ENABLED=false` para avaliação local imediata. O código TLS 1.3 `X25519MLKEM768` entra em vigor quando `IAM_TLS_ENABLED=true` e certificados válidos estão montados. |
| Volume default de certificados no `docker-compose.yml` | Gap | `docker-compose.yml` mantém o bind mount de certificados comentado por padrão para não falhar em hosts sem `/etc/sovereign-iam/certs`. Habilitar TLS no Compose exige descomentar o volume. |
| Login federado por redirect no browser (`idp_hint` + callback OAuth) | Roadmap | Plano em [docs/plans/2026-12-20-federated-login-oidc-and-http3.md](../plans/2026-12-20-federated-login-oidc-and-http3.md). A Hosted Login UI cobre login local Argon2id, Passkeys FIDO2, TOTP e consentimento OIDC; federação upstream segue via `POST /t/{slug}/federation/{idp_id}/exchange`. |
| Verificador upstream HTTP/LDAPS live no composition root default | Gap | `iam-server` instancia `DeterministicUpstreamVerifier` por padrão; conectores de rede ativa para Entra ID / AD LDAPS `:636` exigem injeção explícita de adaptador. |
| Console Web Administrativo Multi-Tenant (SPA) | Roadmap | A stack inclui Hosted Login & Consent UI (`/t/{slug}/login` e `/t/{slug}/consent`) e o Portal Interativo da API (`GET /docs` e `GET /openapi.yaml`), enquanto a administração de tenants, apps, usuários, SCIM e schemas Zanzibar permanece via REST/gRPC e `salus-cli`. |
| Ingestão de arquivos JSON externos do harness NIST ACVP | Limite | `verify_nist_kats()` verifica digests `SHA3-256` determinísticos de resposta conhecida (`kat_vectors.rs`, zero chamadas a `OsRng`) no boot, sem ler arquivos JSON externos do servidor ACVP. |
| Variáveis documentais do `.env.example` não lidas diretamente em `.rs` | Gap | `IAM_PQC_STRICT_KAT` (KATs rodam sempre fail-closed), `IAM_TLS_HYBRID_GROUP` (`X25519MLKEM768` prioritário fixo no `rustls`) e `IAM_TLS_MIN_VERSION` (TLS 1.3 fixo) permanecem declarativas no template. |
| HTTP/3 (QUIC) e adaptador PKCS#11 HSM | Roadmap | Transporte opera em HTTP/1.1 e HTTP/2 gRPC sobre TLS 1.3 `X25519MLKEM768`; `SecretStorePort` suporta `HttpKvVaultAdapter` e `LocalSealedVaultAdapter`, sem driver PKCS#11. |

## Gaps encerrados na `v1.3.0`

A topologia Kubernetes `PodSecurity: restricted` (`k8s/`) entrega `iam-server` multi-réplica (`replicas: 2..N` com `PodDisruptionBudget`, `HorizontalPodAutoscaler`, `NetworkPolicy` e probes nativos `salus healthcheck`), PgBouncer em `pool_mode = transaction` estabilizando conexões físicas no PostgreSQL 16 e rate-limiting compartilhado em `defense.distributed_rate_buckets` ([docs/ha-pgbouncer-worm-s3-guide.md](../ha-pgbouncer-worm-s3-guide.md)).

O `iam-worker` passa a replicar cada recibo `audit.worm_anchors` (`SLH-DSA-SHAKE-128f` + `Ed25519+ML-DSA-65`) via `PUT` S3 Object Lock assinado com `AWS4-HMAC-SHA256` (`COMPLIANCE`/`GOVERNANCE`, `x-amz-object-lock-retain-until-date`, `x-amz-checksum-sha256` Base64 e `x-amz-content-sha256` Hex) e via Syslog RFC 5424 / RFC 6587 sobre TLS 1.3 (`X25519MLKEM768`) ou TCP, mantendo watermarks idempotentes em `audit.worm_replication_checkpoints`.

A rotação online da master seed raiz opera sem downtime através do fallback dual-seed (`IAM_PQC_MASTER_SEED_HEX` + `IAM_PQC_MASTER_SEED_PREVIOUS_HEX`) no `PqcEnvelopeVault` combinado ao subcomando `salus keys rewrap-master`, que re-empacota `tenants.signing_keys` em transação única `BEGIN ... FOR UPDATE ... COMMIT` e arquivos `0600` do `LocalSealedVaultAdapter` com verificação round-trip em tempo constante. O pipeline CI também audita `Cargo.lock` e as imagens Distroless `FROM scratch` com `OSV-Scanner` e `Trivy`.

## Gaps da `v1.0.0` encerrados na `v1.1.0` / `v1.2.1`

- Portal Interativo Zero-CDN da API (`GET /docs` & `GET /openapi.yaml`) e `32` guias bilíngues (`docs/` e `docs/en/`).
- Hosted Login & OIDC Consent UI Zero-CDN WCAG 2.1 AA (`/t/{slug}/login`, `/t/{slug}/consent`, Passkeys, TOTP anti-replay `totp_last_used_step`).
- Quickstart `< 60 s` sem Vault externo (`LocalSealedVaultAdapter`, `docker-compose.quickstart.yml` e `salus-cli`).
- Script de restore fail-closed (`scripts/db-restore.sh`) validando `7` schemas e `4` triggers WORM.
- Padrão Auth 2027 PQC (CFRG X-Wing + `MAL-BIND` v2, RFC 10073, RFC 9964 `AKP`, RFC 9864 `Ed25519`, RFC 9449 DPoP `< 8 KB`) e ciclo de vida completo de client apps OAuth 2.1 (`allowed_audiences`, `:rotate-secret`).

## Como ler o restante da documentação

Os `32` guias numerados e o guia operacional de HA ([docs/ha-pgbouncer-worm-s3-guide.md](../ha-pgbouncer-worm-s3-guide.md)) descrevem procedimentos implementados e testados no código da `v1.3.0`. Quando qualquer referência externa sugerir login federado por redirect no browser, console web admin SPA, HTTP/3 ou PKCS#11 HSM como funcionalidades prontas, prevalece a tabela aberta acima.

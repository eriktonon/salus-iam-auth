---
title: "Roadmap, limites e features ainda não suportadas"
slug: "roadmap-limites-e-features"
sidebar_position: 7
category: "operacao-e-deploy"
order: 7
version: "1.1.0"
---

# Roadmap, limites e features ainda não suportadas

A `v1.1.0` entrega o perfil de referência **Auth 2027** sobre o plano de controle da `v1.0.0`: X-Wing + envelope `MAL-BIND` v2, assinaturas compostas não-separáveis RFC 10073 (`MLDSA65-Ed25519-SHA512`), chaves RFC 9964 `AKP` e RFC 9864 `Ed25519`, OAuth 2.1 sender-constrained via RFC 9449 DPoP (`< 8.192 B`), Hosted Login e Consent UI Zero-CDN WCAG 2.1 AA, Portal Interativo Zero-CDN da API (`GET /docs` e `GET /openapi.yaml`), `LocalSealedVaultAdapter`, CLI `salus` (`< 60 s`), restore verificado (`scripts/db-restore.sh`), KATs determinísticos com digests `SHA3-256` cravados, correção de `fips204 0.5.2` (`RUSTSEC-2026-0707`), binding de `required_tier` no BotDefense e séries Prometheus completas em `:8462/metrics`.

Esta página permanece como o único inventário do que ainda não tem suporte, do que o template não habilita por padrão e do que continua no roadmap. Não trate um item da tabela de limites abaixo como procedimento pronto de produção.

## Limites e roadmap abertos na `v1.1.0`

| Item | Estado | Motivo |
| :--- | :--- | :--- |
| TLS ligado por padrão nos templates locais | Limite | `.env.example` e `docker-compose.quickstart.yml` sobem com `IAM_TLS_ENABLED=false` para avaliação local imediata. O código TLS 1.3 `X25519MLKEM768` existe e entra em vigor quando `IAM_TLS_ENABLED=true` e certificados válidos estão montados. |
| Volume default de certificados no `docker-compose.yml` | Gap | `docker-compose.yml` não monta `./certs` por padrão em `/etc/sovereign-iam/certs`. Habilitar TLS no container exige bind mount explícito. |
| Rotação e reencrypt de `IAM_PQC_MASTER_SEED_HEX` | Roadmap | Chaves de assinatura de tenant rotacionam sem downtime via `POST /api/v1/tenants/{id}/keys:rotate`. A rotação online com re-empacotamento da master seed raiz ainda não possui API ou comando CLI. |
| Exportação externa S3 Object Lock e Syslog (`IAM_WORM_S3_ENDPOINT`, `IAM_WORM_BUCKET`, `IAM_WAZUH_SYSLOG_ENDPOINT`) | Roadmap | As variáveis constam no `.env.example`. As âncoras `SLH-DSA-SHAKE-128f` são seladas e persistidas em `audit.worm_anchors` no PostgreSQL 16 (protegidas por 4 triggers WORM), sem replicador S3/Syslog nativo no `iam-worker` atual. |
| Login federado por redirect no browser (`idp_hint` + callback OAuth) | Roadmap | Plano em [docs/plans/2026-12-20-federated-login-oidc-and-http3.md](../plans/2026-12-20-federated-login-oidc-and-http3.md). A Hosted Login UI cobre login local Argon2id, Passkeys FIDO2, TOTP e consentimento OIDC; federação upstream segue via `POST /t/{slug}/federation/{idp_id}/exchange`. |
| Verificador upstream HTTP/LDAPS live no composition root default | Gap | `iam-server` instancia `DeterministicUpstreamVerifier` por padrão; conectores de rede ativa para Entra ID / AD LDAPS `:636` não vêm habilitados no binário default sem injeção de adaptador. |
| Console Web Administrativo Multi-Tenant (SPA) | Roadmap | A `v1.1.0` inclui Hosted Login & Consent UI (`/t/{slug}/login` e `/t/{slug}/consent`) e o Portal Interativo da API (`GET /docs` e `GET /openapi.yaml`), enquanto a administração de tenants, apps, usuários, SCIM e schemas Zanzibar permanece via REST/gRPC e `salus-cli`. |
| Ingestão de arquivos JSON externos do harness NIST ACVP | Limite | `verify_nist_kats()` verifica digests `SHA3-256` determinísticos de resposta conhecida (`kat_vectors.rs`, zero chamadas a `OsRng`) no boot, mas não lê arquivos externos de vetores JSON do servidor ACVP. |
| Variáveis documentais do `.env.example` não lidas diretamente em `.rs` | Gap | `IAM_PQC_STRICT_KAT` (os KATs rodam sempre em modo fail-closed), `IAM_TLS_HYBRID_GROUP` (`X25519MLKEM768` é prioritário fixo no provider `rustls`) e `IAM_TLS_MIN_VERSION` (TLS 1.3 fixo) permanecem no template apenas como documentação declarativa. |
| HTTP/3 (QUIC) e adaptador PKCS#11 HSM | Roadmap | Transporte atual opera em HTTP/1.1 e HTTP/2 gRPC sobre TLS 1.3 `X25519MLKEM768`; `SecretStorePort` suporta `HttpKvVaultAdapter` e `LocalSealedVaultAdapter`, sem driver PKCS#11. |
| Manifests Kubernetes, units `systemd`, receita HA multi-réplica e `cargo audit` no CI | Gap | O runtime empacotado no repositório usa Docker Compose (`docker-compose.yml` e `docker-compose.quickstart.yml`). CI valida fronteiras de crates, `dalek 3.x` e `DOCS_INTEGRITY_OK`, sem step `cargo audit`. |

## Gaps da `v1.0.0` encerrados na `v1.1.0`

- ✅ **Portal Interativo Zero-CDN da API (`GET /docs` & `GET /openapi.yaml`):** Explorador HTML5 WCAG 2.1 AA embarcado no `iam-server` (CSP `'self'`, zero CDN) servindo a especificação OpenAPI 3.1 ao vivo em `/openapi.yaml` e `/api/v1/openapi.yaml`, aliado a `32` guias bilíngues (`docs/` e `docs/en/`).
- ✅ **Hosted Login & OIDC Consent UI Zero-CDN WCAG 2.1 AA:** Fluxo SSR em `/t/{slug}/login`, `/t/{slug}/consent` e `/t/{slug}/oauth2/authorize` com Passkeys, TOTP anti-replay (`totp_last_used_step`), `authn.oidc_consents` e `first_party_skip_consent` (`Migration V9`, `27` tabelas).
- ✅ **Quickstart `< 60 s` sem Vault externo:** `LocalSealedVaultAdapter` (`IAM_VAULT_MODE=local_sealed_file`), `docker-compose.quickstart.yml` e `bins/salus-cli` (`salus quickstart init`, `bootstrap apply`, `token exchange --dpop`, `dpop proof`, `verify`, `kat-bench`).
- ✅ **Script de restore fail-closed (`scripts/db-restore.sh`):** Validação prévia de manifesto `SHA-256` e TOC, snapshot de segurança pré-restore, `pg_restore --single-transaction`, reaplicação das roles V8 e asserção pós-restore dos `7` schemas e `4` triggers WORM.
- ✅ **Padrão Auth 2027 PQC & DPoP `< 8 KB`:** CFRG X-Wing + NIST SP 800-227 `MAL-BIND` (`ENVELOPE_VERSION_V2`), RFC 10073 `id-MLDSA65-Ed25519-SHA512` (com subchave `Ed25519` isolada), RFC 9964 `AKP` (`akp_keys`), RFC 9864 `Ed25519`, COSE `-49` Passkeys, `/oauth2/userinfo` e RFC 9449 DPoP.
- ✅ **KATs determinísticos, `fips204 0.5.2`, BotDefense `required_tier` e métricas Prometheus:** Digests `SHA3-256` cravados em `kat_vectors.rs`, atualização `fips204 = 0.5.2` (`RUSTSEC-2026-0707`), binding HMAC do tier exigido em `bc-bot-defense` e exportação das séries de reuso de refresh, certificado TLS, wait do pool e histograma `iam_authz_check_duration_seconds` em `:8462/metrics`.

## Como ler o restante da documentação

Os `32` guias desta árvore descrevem exclusivamente procedimentos suportados pelo código e scripts da `v1.1.0`. Quando qualquer referência externa sugerir replicação S3 WORM automática, login federado por redirect no browser, console web admin SPA ou rotação online da master seed como funcionalidades prontas, prevalece esta página.

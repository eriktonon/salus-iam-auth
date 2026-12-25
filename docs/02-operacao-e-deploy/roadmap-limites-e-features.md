---
title: "Roadmap, limites e features ainda não suportadas"
slug: "roadmap-limites-e-features"
sidebar_position: 7
category: "operacao-e-deploy"
order: 7
version: "1.0.0"
---

# Roadmap, limites e features ainda não suportadas

A `v1.0.0` entrega o plano de controle headless, Compose, KATs, Split-Token, BotDefense, SCIM, Zanzibar, backup verificado e a árvore `docs/` + `docs/en/`. Esta página é o único inventário do que ainda não tem suporte, do que o template não liga por padrão, e do que ainda não foi ensaiado de ponta a ponta.

Não trate um item desta lista como procedimento de produção.

Os outros guias descrevem o comportamento atual e apontam para cá. Contratos longos, modelo ER, guia SDK, runbook SRE, relatório de auditoria, ADR e planos continuam nos arquivos canônicos. Esta página não duplica OpenAPI.

## Features e roadmap

| Item | Estado | Motivo |
| :--- | :--- | :--- |
| TLS ligado por padrão no template | Limite | `.env.example` tem `IAM_TLS_ENABLED=false`. O código TLS 1.3 `X25519MLKEM768` existe. Instância HTTP não negocia TLS. |
| Volume de certificados no Compose | Gap | `docker-compose.yml` não monta `./certs` nem outro bind em `/etc/sovereign-iam/certs`. TLS no container exige mount explícito. |
| Restore com script e ensaio ponta a ponta | Gap | Backup: `scripts/db-backup.sh`. Restore: `pg_restore` manual no runbook. Sem `db-restore.sh` e sem teste de restore. |
| Rotação e reencrypt de `IAM_PQC_MASTER_SEED_HEX` | Feature | O código lê a seed. Não há API nem script de rotação. |
| Exportação S3 Object Lock (`IAM_WORM_S3_ENDPOINT`, `IAM_WORM_BUCKET`) | Feature | Variáveis no template e no Compose. Nenhum `.rs` as lê. Âncora SLH-DSA persiste em `audit.worm_anchors`. |
| Login federado por redirect no browser | Roadmap | Plano em [docs/plans/2026-12-20-federated-login-oidc-and-http3.md](../plans/2026-12-20-federated-login-oidc-and-http3.md). `POST .../federation/{idp_id}/exchange` aceita JSON. Não há fluxo `idp_hint` + callback. |
| Verificador upstream HTTP/LDAPS no composition root | Gap | `iam-server` monta `DeterministicUpstreamVerifier`. Asserções precisam estar pré-registradas nesse adaptador. Conector de rede de produção não está no processo padrão. |
| HTTP/3 | Roadmap | O plano registra a decisão de não adotar agora. Transporte atual é HTTP/1.1, ou TLS 1.3 quando a flag está ligada. |
| PKCS#11 HSM | Roadmap | `ARCHITECTURE-SPINE.md` adia o adaptador. `SecretStorePort` isola o cofre. |
| Hosted Login UI e console web multi-tenant | Roadmap | `GET /oauth2/authorize` exige sessão Phantom e devolve JSON `401` sem ela. |
| Portal `#/docs` | Limite | O Salus é headless. A documentação pública vive em `docs/` e `docs/en/`, indexada pelos manifests. Não há portal web. |
| Autotestes ACVP/NIST publicados | Gap | `verify_nist_kats()` faz roundtrip interno com seeds fixos e fault injection. Não consome vetores ACVP. |
| `IAM_PQC_STRICT_KAT` e `IAM_TLS_HYBRID_GROUP` lidos pelo runtime | Gap | As duas variáveis estão no template. Nenhum `.rs` as lê. O boot sempre roda o KAT. TLS usa `IAM_TLS_ENABLED` e os caminhos de certificado. |
| Outras variáveis de template sem leitor Rust | Gap | Sem leitor em `.rs`: `IAM_TLS_MIN_VERSION`, `IAM_WORM_ANCHOR_INTERVAL_SECS`, `IAM_WORM_ANCHOR_BATCH_EVENTS`, `IAM_WAZUH_SYSLOG_ENDPOINT`, `IAM_ARGON2_*`, `IAM_SERVER_DB_MAX_CONNS`, `IAM_WORKER_DB_MAX_CONNS`, `IAM_LAN_ALLOWLIST_CIDR`, `IAM_BOT_TIER0_RPS_LIMIT`, `IAM_BOT_TIER2_TIMEOUT_MS`. Pools ficam fixos em 20 e 8. Argon2id usa `production_default()`. Worker ancora a cada tick do outbox com lote interno 256. |
| `/health` omitir `X25519MLKEM768` com TLS desligado | Gap | O health anuncia a suíte TLS compilada mesmo em HTTP. |
| BotDefense amarrar `required_tier` no verify | Gap | O challenge devolve `required_tier`. O verify aceita prova HMAC Tier 0 mesmo quando o challenge pediu Tier 1. |
| Séries Prometheus pedidas pelos alertas e ausentes em `/metrics` | Gap | `deploy/prometheus-alerts.yml` referencia reuse de refresh, `not_after` TLS, wait do pool e histograma de Check. O renderer atual não exporta essas séries. |
| `fips204` no patch RustSec | Dependência | `Cargo.lock` resolve `fips204 0.5.1`. O advisory RUSTSEC-2026-0707 pede `>= 0.5.2`. |
| `CHANGELOG.md` e `CONTRIBUTING.md` no mesmo idioma | Documentação | Changelog desta release está em português. `CONTRIBUTING.md` segue em inglês. |
| Manifests Kubernetes | Gap | Não há pasta nem YAML de Deployment/Service/Ingress neste repositório. |
| Unidade systemd | Gap | Não há unit file. O runtime documentado é Docker Compose. |
| HA multi-server | Gap | Não há receita de réplicas, sticky session de Phantom, nem failover de worker. Um `iam-server` e um `iam-worker` por stack Compose. |
| `cargo audit` no CI | Gap | `.github/workflows/ci.yml` e `.gitlab-ci.yml` não executam `cargo audit` nesta árvore. |

## O que já está suportado

Estes caminhos têm código e, quando indicado, teste:

- Subida Compose, preflight e bootstrap com slug escolhido pelo operador
- `/health` com `pqc_kat_verified`, JWKS `EdDSA`/`OKP`/`Ed25519`, JWKS `PQC-COMPOSITE`
- BotDefense challenge/verify com nonce HMAC; Privacy Pass e Passkeys com teste em `bc-bot-defense` e `bc-authn-oidc`
- Split-Token, RFC 8693, `iam-pqc-sdk`, Zanzibar e Zookie
- `POST /api/v1/tenants/{id}/keys:rotate` com teste e2e
- Backup `db-backup.sh` com verificação SHA-256 e `pg_restore --list`
- Âncora WORM SLH-DSA no `iam-worker`, leitura em `GET /api/v1/tenants/{id}/audit/anchors`
- Verificação offline de âncora com `verify_worm_batch_anchor_proof` no `iam-pqc-sdk`
- TLS PQC quando `IAM_TLS_ENABLED=true` e os certificados estão legíveis no processo
- Diretório admin `/api/v1/tenants/{id}/users`, SCIM 2.0 e cadastro de IdP com anti-auto-merge

## Como ler o restante da documentação

Os guias desta árvore descrevem o comportamento atual. Quando um texto antigo apresentar S3 WORM, restore automatizado, Hosted Login UI, conector LDAPS live ou rotação da master seed como caminho pronto, prevalece esta página.

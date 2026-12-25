# Changelog

Todas as mudanças notáveis do Salus IAM Auth entram neste arquivo.

O formato segue [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/). O versionamento segue [Semantic Versioning](https://semver.org/lang/pt-BR/).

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

# Changelog

Todas as mudanças notáveis do Salus IAM Auth entram neste arquivo.

O formato segue [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/). O versionamento segue [Semantic Versioning](https://semver.org/lang/pt-BR/).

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

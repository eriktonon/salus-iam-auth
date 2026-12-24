# ADR: Salus IAM Auth como facade da API Sovereign IAM e Aegis como RP/PEP

- **Status:** Aceito
- **Data:** 2026-12-17
- **Produto:** Salus IAM Auth (runtime `sovereign-iam`, licença [Apache-2.0](../../LICENSE), repositório `https://github.com/eriktonon/salus-iam-auth.git`)

## Contexto

A Aegis Platform v2 autenticava localmente com cookie `aegis_session` e token `AegisHybridPQC` (`aegis-hybrid-sig-v1`). O Salus IAM Auth emite `SovereignHybridPQC` (`sovereign-iam-hybrid-jwt-v1`). Os contextos de domínio não se verificam mutuamente. Como a Hosted Login UI do Salus fica no Roadmap (`GET /oauth2/authorize` responde `401` JSON sem sessão Phantom ativa) e um token híbrido de `~5,2 KB` não cabe em cookie RFC 6265, o consumidor web opera via BFF.

## Decisão

1. **Salus IAM Auth** é o nome público de produto e API. Os identificadores internos de crates, cookie `sovereign_iam_sid`, URNs e portas `:8460..8469` permanecem inalterados para compatibilidade de runtime.
2. Aplicações consumidoras como a Aegis atuam exclusivamente como **Relying Party + Policy Enforcement Point (PEP)**. A emissão de sessão, hashing de senha, federação e mint de tokens saem do backend consumidor após período de dual-run.
3. No navegador, o consumidor mantém um BFF same-origin no próprio control-plane; o cookie da aplicação passa a representar apenas a sessão opaca do BFF, nunca um IdP autônomo.
4. Nas APIs S2S e humanas, os serviços aceitam Bearer `EdDSA` de 3 partes ou `SovereignHybridPQC` de 4 partes, validados offline conforme o contrato da crate [crates/iam-pqc-sdk](../../crates/iam-pqc-sdk/src/lib.rs) (`verify_eddsa_oidc_jwt` e `verify_hybrid_pqc_token`). Quando um workspace consumidor legado ainda utiliza `dalek 2.x`, ele pode encapsular o mesmo protocolo de verificação bilateral em uma crate PEP dedicada até concluir o upgrade para `dalek 3.0.0`.
5. Autorização de identidade e relações organizacionais consulta `Check` no Salus IAM Auth (`:8460` REST ou `:8461` gRPC). Invariantes locais de recurso (RLS, políticas OPA específicas do domínio) permanecem no serviço consumidor.
6. Hosted Login UI fica planejada para a Fase 3 (Roadmap). Até lá, o login opera em modo headless via BFF integrado ao `BotDefensePort`.
7. A migração de consumidores existentes ocorre sob flag de dual-run (`AEGIS_AUTH_LEGACY`) até que todos os runners S2S passem a trocar tokens no Salus via RFC 8693.

## Consequências

- O middleware de verificação nos serviços consumidores permanece ativo e fail-closed, delegando a emissão ao Salus IAM Auth.
- Assinaturas criptográficas de proveniência de artefatos específicas do consumidor permanecem independentes do contexto `sovereign-iam-hybrid-jwt-v1`.
- Novos serviços consomem diretamente o contrato documentado em [../contracts/salus-consumer-contract.md](../contracts/salus-consumer-contract.md).

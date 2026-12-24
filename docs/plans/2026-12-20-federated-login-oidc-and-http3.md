<!--
Status: PLANEJADO (Fase 2) - aguardando definicoes da secao 7 antes da execucao do P0.
Data do desenho: 2026-12-20.
Licenca: Apache-2.0
-->

# Salus IAM Auth: Login Federado por Prioridade (GitHub -> Google -> Backlog Keycloak/AD) + Decisão HTTP/3

> [!IMPORTANT]
> **Resumo:** o modelo de dados de federação já está pronto (`V5`), mas o fluxo interativo de redirecionamento OAuth/OIDC no navegador faz parte da **Fase 2**: na `v1.0.0`, o composition root injeta um verificador determinístico por padrão e o `:8460` inicia com `IAM_TLS_ENABLED=false` em desenvolvimento local. **HTTP/3 nativo: não adotar agora.** O ganho de segurança pós-quântica vem do TLS 1.3 com `X25519MLKEM768`; habilitar TLS 1.3 com certificado válido em `:8460` é pré-requisito tanto para PQC em trânsito quanto para callbacks HTTPS exigidos por Google e Entra ID.

## 0. Prioridades (GitHub -> Google -> Backlog Keycloak / AD)

| Prioridade | Escopo | Por que nessa ordem | Dependência externa | Estimativa |
|---|---|---|---|---|
| **P0 — Fundação** (bloqueia tudo) | TLS 1.3 `X25519MLKEM768` + domínio em `:8460`; migration `V9`; `login_transactions`; verificador HTTP real com boot fail-closed; `idp_hint` + callback; `GET /federation/providers`; BFF do Wally West como RP OIDC; IdP mock (`wiremock`) nos testes | Sem HTTPS nenhum provedor externo funciona no browser. O cookie de sessão do Salus sai com `Secure` ([authn.rs](../../bins/iam-server/src/handlers/authn.rs#L230)), e navegadores o descartam em `http://` | Domínio + certificado TLS | ~1,2 mil LOC Rust + ~300 Elixir + ~200 SPA |
| **P1 — GitHub** | Adapter `github_oauth` (OAuth App, callback `https://`), `id` numérico, e-mail verificado, cerca por org e/ou allowlist de usuários, teams -> papéis, vinculação explícita, aba **Provedores de Identidade** e **Contas vinculadas** no consumidor | Fluxo direto para equipes de engenharia com organizações GitHub existentes | Criar OAuth App no GitHub | ~400 LOC |
| **P2 — Google** | Adapter `oidc_upstream` genérico (reaproveitado no P3), cliente OAuth no Google Cloud, modo **`hd` (Workspace)** ou **allowlist de e-mails** | OIDC padrão: o adapter genérico serve depois para Keycloak/Entra/ADFS com mínimo código adicional | Projeto Google Cloud + tela de consentimento + domínio com TLD público | ~350 LOC |
| **P3 — Backlog sob demanda** | Keycloak (`keycloak_oidc`), Entra ID, AD on-prem/Samba AD, OIDC Back-Channel Logout, grupos do Google (Admin SDK) | Evita custo operacional desnecessário (JVM de ~1 GB ou Domain Controller dedicado) em ambientes que ainda não possuem esses diretórios ativos | Depende do ambiente | ~200 a 400 LOC cada |

> [!NOTE]
> O P3 fica **desenhado mas não implementado** na entrega inicial da Fase 2. O enum, os CHECKs da `V9` e o roteador de verificadores já nascem preparados (`keycloak_oidc`, `entra_oidc_scim`, `ad_ldaps`), permitindo adicionar qualquer conector posterior apenas como novo adapter, sem nova migration nem quebra de contrato.

---

## 1. Diagnóstico do estado atual (achados no repositório `v1.0.0`)

| # | Achado | Evidência | Impacto |
|---|---|---|---|
| D1 | Schema de federação pronto: 5 tipos de provedor, sujeito imutável e `auto_merge_by_email` proibido por `CHECK` | [V5__federation_idps_and_scim.sql](../../migrations/V5__federation_idps_and_scim.sql) | Reaproveitar e estender na `V9` |
| D2 | Porta `UpstreamIdpVerifierPort` existe, mas o composition root padrão injeta `DeterministicUpstreamVerifier` (asserções pré-registradas em memória) | [state.rs](../../bins/iam-server/src/state.rs), [deterministic_verifier.rs](../../crates/bc-federation-scim/src/adapters/deterministic_verifier.rs) | Exige adapter HTTP/LDAPS real para conectar IdPs externos em produção |
| D3 | `POST /t/{t}/federation/{idp}/exchange` opera via JSON esperando que o BFF já possua `code` + `code_verifier`, sem gerenciar `state`, `nonce` ou redirect HTTP | [federation_scim.rs](../../bins/iam-server/src/handlers/federation_scim.rs) | Inadequado para fluxo direto de navegador sem transação `state` server-side |
| D4 | O acceptor TLS PQC existe (`load_optional_pqc_tls_acceptor`), mas `IAM_TLS_ENABLED` inicia como `false` no template local | [main.rs](../../bins/iam-server/src/main.rs) | Em produção é obrigatório ativar `IAM_TLS_ENABLED=true` (ou terminação TLS 1.3), pois Google e Entra recusam redirect URI sem HTTPS ou com IP cru |
| D5 | Consumidores headless autenticam via proxy JSON (`POST /api/v1/auth/login`) | [salus-consumer-contract.md](../contracts/salus-consumer-contract.md) | Login federado exige redirect no browser, portanto o BFF consumidor atua como RP OIDC (Auth Code + PKCE `S256`) |

---

## 2. Pontos cegos e fronteiras de segurança

1. **"AD" é ambíguo e muda o protocolo:**
   - **Microsoft Entra ID (nuvem):** OIDC padrão, federação completa com SSO e MFA gerenciados pelo provedor upstream.
   - **AD on-prem via LDAPS `:636`:** *não é SSO web*. A credencial passa pelo Salus para bind no Domain Controller, exigindo `BotDefensePort` Tier 1 e política rígida de lockout.
   - **AD on-prem com ADFS:** OIDC via `generic_oidc`.
2. **GitHub usa OAuth2 + REST para login de usuário, não OIDC Discovery.** O adapter dedicado (`github_oauth`) consulta `/user`, `/user/emails` e `/user/orgs`.
3. **Fronteira criptográfica clássica no elo upstream.** As asserções emitidas por Google, Microsoft ou GitHub são assinadas com chaves clássicas (`RS256` ou `ES256`). O Salus reemite tokens híbridos `Ed25519 + ML-DSA-65` para a malha interna, mas a garantia da autenticação federada permanece limitada à força criptográfica do provedor upstream. Mitigações: descartar tokens upstream imediatamente após extrair os claims verificados e registrar o grupo TLS negociado (`iam_upstream_tls_kx_group`).
4. **Anti-auto-merge vs. experiência do usuário:** se `admin@example.internal` tentar entrar via Google com o mesmo e-mail sem vínculo prévio, o login é bloqueado intencionalmente (`409 AUTO_MERGE_FORBIDDEN`). O fluxo explícito de vinculação autenticada ("Vincular Conta") é obrigatório.
5. **JIT sem cerca expõe o tenant.** Google sem `hd` ou allowlist aceitaria qualquer conta pública; GitHub com JIT exige `allowed_github_orgs` ou allowlist explícita de IDs numéricos não vazia.
6. **Keycloak como provedor upstream, não como substituto.** O [SPEC.md](../../SPEC.md) detalha as capacidades exclusivas do Salus (PQC nativo, Zanzibar com `Zookie`, `BotDefensePort`). Quando uma organização parceira já opera um realm Keycloak, ele entra como mais um `provider_kind` upstream (`keycloak_oidc`), mantendo o Salus como emissor dos tokens híbridos e motor de políticas.

---

## 3. Arquitetura alvo: `idp_hint` sobre o OAuth 2.1 do Salus

O Relying Party (Wally West ou qualquer outro consumidor) nunca fala diretamente com Google, GitHub ou Microsoft. Ele fala exclusivamente com o Salus. O botão "Entrar com Google" dispara um `PAR` contendo `idp_hint=<idp_id>`, preservando o desacoplamento do IAM.

```mermaid
sequenceDiagram
    participant B as Navegador
    participant RP as Consumer BFF
    participant S as Salus IAM :8460
    participant U as Upstream (Google/GitHub/Entra)
    B->>RP: GET /api/v1/auth/oidc/start?idp=google
    RP->>S: POST /oauth2/par (client auth, PKCE, idp_hint)
    S-->>RP: request_uri
    RP-->>B: 302 /oauth2/authorize?request_uri=...
    B->>S: GET /oauth2/authorize
    S->>S: cria login_transaction (state, nonce, PKCE selado, binding cookie)
    S-->>B: 302 upstream authorize (state, nonce, code_challenge S256)
    B->>U: login + consentimento (MFA do upstream)
    U-->>B: 302 /t/{tenant}/federation/{idp}/callback?code&state&iss
    B->>S: GET callback
    S->>S: consome state (1x), valida binding cookie
    S->>U: POST token endpoint (fora de TX SQL para nao reter pool PG16)
    S->>S: valida id_token (iss, aud, nonce, exp, alg allowlist, hd/tid/org)
    S->>S: resolve linked_identity pelo sujeito imutavel, JIT ou 409
    S-->>B: 302 RP callback?code=salus_code&iss=salus
    B->>RP: GET /api/v1/auth/oidc/callback
    RP->>S: POST /oauth2/token (code + verifier)
    S-->>RP: access/id token EdDSA ou hibrido Ed25519+ML-DSA-65
    RP-->>B: Set-Cookie sessao BFF (HttpOnly, Secure, SameSite)
```

### 3.1 Matriz por provedor

| Provedor | Protocolo | Sujeito imutável | Validações obrigatórias | Grupos -> papéis Zanzibar | Prioridade |
|---|---|---|---|---|---|
| **GitHub** | OAuth2 + PKCE + REST | `id` numérico | e-mail primário verificado (`/user/emails`), membro de `allowed_github_orgs` **ou** `id` na allowlist de usuários | Teams (`read:org`) -> papel | **P1** |
| **Google** (Workspace ou Gmail) | OIDC + PKCE S256 | `sub` | `iss=https://accounts.google.com`, `aud`, `nonce`, `email_verified=true`, e **`hd == configurado` ou e-mail na allowlist** | Papel default + vínculo manual | **P2** |
| **Keycloak** (realm self-hosted) | OIDC + PKCE S256 (+ PAR opcional) | `sub` (UUID no realm) | `iss == https://<host>/realms/<realm>` exato, `aud`/`azp == client_id`, `nonce`, `email_verified` | `realm_access.roles` / `resource_access.<client>.roles` -> papel | P3 |
| **Microsoft Entra ID** | OIDC v2 + PKCE | `oid` + `tid` | `iss` com `tid` fixo (**proibido** `/common` sem pinning de `tid`), `aud`, `nonce` | App Roles ou `groups` (tratando overage `> 200`) | P3 |
| **AD on-prem** | LDAPS `:636` (bind de serviço -> busca -> bind do usuário) | `objectGUID` | escape RFC 4514/4515 ([ldap_escape.rs](../../crates/bc-federation-scim/src/domain/ldap_escape.rs)), CA pinada, BotDefense Tier 1 + lockout | `memberOf` com `LDAP_MATCHING_RULE_IN_CHAIN` | P3 |
| ADFS / OIDC genérico | OIDC + PKCE | `sub` | issuer na allowlist + guarda anti-SSRF do `kernel-http-guard` | claims configuráveis | Incluso após P2 (`generic_oidc`) |

### 3.2 Keycloak: Caminho A vs. Caminho B (P3)

| Critério | **A — Keycloak como provedor upstream** (ao lado de Google/GitHub/Entra) | **B — Keycloak como broker intermediário único** |
|---|---|---|
| Saltos no login | 1 (Salus -> upstream) | 2 (Salus -> Keycloak -> upstream) |
| Sujeito imutável no Salus | O identificador nativo do provedor original (`oid`, `id`, `sub`) | Apenas o `sub` interno do Keycloak, perdendo rastreabilidade direta |
| Superfície de operação | Apenas o adapter `keycloak_oidc` em Rust | +1 serviço Java (JVM ~512 MB a 1 GB RAM e banco dedicado) no caminho crítico de todos os logins |
| Política anti-auto-merge e cercas (`hd`, org, `tid`) | Aplicadas uniformemente no Salus | Duplicadas ou delegadas fora do Salus |
| Logout | Back-Channel Logout direto por provedor | Logout encadeado em 2 níveis |

> [!TIP]
> **Veredito: Caminho A sob demanda (P3).** Quando houver um realm Keycloak parceiro para federar, ele entra como `provider_kind = keycloak_oidc` e o Salus permanece como ponto único de política. Nos testes automatizados de P0 a P2, um servidor OIDC simulado (`wiremock`) valida discovery, JWKS e rotação de chaves sem exigir JVM em CI.

Regras específicas do adapter `keycloak_oidc`:
- **Issuer fixo** `https://<host>/realms/<realm>` validado por `CHECK` SQL, impedindo aceitação de tokens de outro realm no mesmo host.
- **Validação estrita de `aud` no `id_token`:** como o `access_token` padrão do Keycloak traz `aud=account`, o Salus valida exclusivamente o `id_token` (`aud`/`azp == client_id`) e nunca aceita `access_token` upstream como prova de identidade.
- **OIDC Back-Channel Logout:** endpoint `POST /t/{t}/federation/{idp}/backchannel-logout` validando `logout_token` (`iss`, `aud`, `events`, `sid`/`sub`, `jti` single-use) e revogando sessões Phantom vinculadas.

---

## 4. Mudanças planejadas por camada

### 4.1 Banco: `V9__federation_login_flow.sql` (+ rollback e backup prévio com `./scripts/db-backup.sh`)

- **Nova tabela `federation.login_transactions`:** `state_sha256` (`UNIQUE`), `nonce_sha256`, `pkce_verifier_sealed` (AES-256-GCM via `kernel-vault`), `browser_binding_sha256`, `salus_authz_request_ref`, `link_principal_id` (fluxo de vinculação explícita), `expires_at` (`<= 10 min`), `consumed_at` (uso único). Expurgo assíncrono pelo `iam-worker`.
- **Extensão de `federation.identity_providers`:** `jit_mode` (`disabled` | `allowlist` | `domain`), `default_role`, `group_role_mappings JSONB`, `display_label`, `button_order`, `entra_tenant_id`, `allowed_emails TEXT[]`, `allowed_github_user_ids BIGINT[]`.
- **Novos `CHECK`s:** GitHub com JIT exige `allowed_github_orgs` ou `allowed_github_user_ids` não vazio; Entra exige `entra_tenant_id`; Google exige `hd` preenchido ou `allowed_emails` não vazio com `email_verified = TRUE` obrigatório; Keycloak exige `issuer_or_ldaps_url` no formato `/realms/<realm>`.
- **Tabela `federation.backchannel_logout_jtis`:** prevenção de replay de `logout_token` por `jti` + `expires_at`.

### 4.2 Rust: `bc-federation-scim` + `iam-server` (limite `<= 299` LOC por arquivo `.rs` mantido)

| Arquivo planejado | Responsabilidade |
|---|---|
| `domain/login_transaction.rs` | Invariantes de TTL, uso único e browser binding |
| `domain/ports.rs` (extensão) | `UpstreamAuthorizationPort` (`build_authorize_url`, `exchange_code`) e `UpstreamMetadataCache` |
| `adapters/oidc_upstream.rs` | Discovery + JWKS com cache e rotação por `kid`, validação de `id_token` (allowlist `RS256`/`ES256`, rejeita `none`/`HS*`) sobre `kernel-http-guard` |
| `adapters/keycloak_oidc.rs` | Issuer fixo por realm, validação exclusiva de `id_token` e mapeamento de roles |
| `handlers/federation_backchannel.rs` | OIDC Back-Channel Logout |
| `adapters/entra_oidc.rs` | Pinning de `tid`, App Roles e tratamento de overage de grupos |
| `adapters/github_oauth.rs` | Troca de code OAuth2, `/user`, `/user/emails`, orgs e teams |
| `adapters/ldaps_bind.rs` | Bind LDAPS `:636` com `rustls`, busca e conversão `objectGUID` -> UUID |
| `adapters/verifier_router.rs` | Despacho por `ProviderKind`; **boot fail-closed** se o verificador simulado estiver ativo em modo produção (`IAM_ENV=production`) |
| `handlers/federation_login.rs` | `GET /t/{t}/federation/{idp}/callback` + suporte a `idp_hint` em `/oauth2/authorize` e parâmetro `iss` (RFC 9207) |
| `handlers/federation_public.rs` | `GET /t/{t}/federation/providers` (metadados públicos de rótulo e ordem dos botões) |
| `handlers/federation_links.rs` | `GET/POST/DELETE /t/{t}/authn/me/links` (vinculação explícita autenticada) |

### 4.3 Rede e Egress

- O container `iam-server` precisa de saída HTTPS (`:443`) via `PublicWanClient` para os endpoints dos provedores habilitados (`accounts.google.com`, `oauth2.googleapis.com`, `www.googleapis.com`, `login.microsoftonline.com`, `github.com`, `api.github.com`) ou saída controlada via `SovereignLanClient` (`10.20.30.0/24`) para Keycloak interno / LDAPS `:636`.

---

## 5. HTTP/3: Caminho A vs. B vs. C

| Critério | **A — HTTP/3 nativo no `iam-server`** (`quinn` + `h3`) | **B — HTTP/1.1+2 na origem; HTTP/3 no reverse proxy de borda** | **C — HTTP/1.1+2 com TLS 1.3 PQC nativo em `:8460`** |
|---|---|---|---|
| Ganho criptográfico PQC | Zero adicional sobre TLS 1.3 `X25519MLKEM768` | Zero adicional | Total: ativa `X25519MLKEM768` fim a fim na origem |
| Maturidade do ecossistema Rust | Crates `h3` ainda pré-`1.0` com churn de API | Reverse proxies maduros (Caddy, Envoy, NGINX) | `rustls >= 0.23.46` + `aws-lc-rs` estável e já integrado |
| Compatibilidade de clientes S2S | Poucos clientes S2S negociam HTTP/3 por padrão | Transparente | Nativo em todos os SDKs HTTP/1.1 e gRPC HTTP/2 |
| 0-RTT QUIC | Precisa permanecer **desabilitado** em `/token`, `/login` e `/callback` contra replay | Desabilitado em rotas mutáveis | N/A |
| Custo operacional e manutenção | +600 a 900 LOC, firewall UDP/443 e observabilidade QUIC | Configuração opcional de borda | Mínimo (certificado X.509 + `IAM_TLS_ENABLED=true`) |

> [!TIP]
> **Veredito Recomendado: Caminho C na origem (e Caminho B opcional na borda WAN).** Habilitar TLS 1.3 `X25519MLKEM768` em `:8460` entrega proteção pós-quântica real em trânsito sem introduzir dependências QUIC pré-`1.0` no binário crítico de autenticação.

---

## 6. Fases de Execução Planejadas (Fase 2)

| Prioridade / Fase | Escopo Técnico | Entrega Verificável |
|---|---|---|
| **P0 · Fase 2.0 (Serial)** | Spike PKCE GitHub + limites Google OAuth, contrato OpenAPI atualizado, migration `V9` + `V9__rollback.sql` | Contrato e DDL congelados |
| **P0 · Fase 2.1** | Certificado X.509 válido, `IAM_TLS_ENABLED=true` em `:8460`, `WALLY_SALUS_ISSUER_URL` em `https://` | `/api/v1/pqc/posture` reportando TLS 1.3 `X25519MLKEM768` ativo |
| **P0 · Fase 2.2 (Paralela)** | `login_transactions` + `verifier_router` + `idp_hint`/callback em Rust + fluxo Auth Code/PKCE no BFF consumidor | Fluxo federado ponta a ponta contra IdP OIDC simulado (`wiremock`) |
| **P1 · Fase 2.3 (GitHub)** | Adapter `github_oauth`, cercas por org/usuário, vinculação explícita, testes de segurança (CSRF/mix-up/ATO) | Login federado GitHub homologado |
| **P2 · Fase 2.4 (Google)** | Adapter `oidc_upstream`, validação `hd` / allowlist, suíte E2E de regressão | Login federado Google homologado |
| **P3 · Sob Demanda** | Adapters `keycloak_oidc`, `entra_oidc`, `ldaps_bind` e Back-Channel Logout conforme necessidade operacional | Conectores corporativos adicionais |

### 6.1 Critérios de aceite (amostra)

- **Dado** um IdP Google com `hd=empresa.example`, **quando** um usuário `@gmail.com` conclui o login no Google, **então** o Salus responde `403 HD_MISMATCH` e nenhum principal é criado.
- **Dado** um `state` já consumido, **quando** o callback é repetido, **então** `400 STATE_REPLAYED` e evento registrado na auditoria WORM.
- **Dado** um principal local `x@empresa.example` sem vínculo, **quando** o login federado retorna o mesmo e-mail, **então** `409 AUTO_MERGE_FORBIDDEN`, e após vinculação explícita na sessão autenticada o login subsequente funciona.
- **Dado** um usuário GitHub fora de `allowed_github_orgs`, **então** `403 ORG_NOT_ALLOWED`.
- **Dado** `IAM_ENV=production` com verificador simulado, **então** o `iam-server` aborta na subida (fail-closed).
- **Dado** o Salus servido sem TLS (`IAM_TLS_ENABLED=false` sem proxy HTTPS confiável) com IdP federado ativo em produção, **então** o boot falha com `FEDERATION_REQUIRES_TLS`.

---

## 7. Checklist de Configuração Pré-Deploy (Fase 2)

1. **Domínio HTTPS e Certificado:** definir FQDN com TLD válido (exigido pelo Google OAuth, que recusa IPs crus) e estratégia de emissão X.509 (Let's Encrypt DNS-01 ou CA corporativa interna).
2. **Cerca GitHub:** definir se a autorização utilizará organização (`allowed_github_orgs`, ex.: `<sua-org-github>`), allowlist de IDs de usuários (`allowed_github_user_ids`, ex.: `<seu-usuario-github>`) ou ambas.
3. **Cerca Google:** definir uso de Google Workspace (`hd`) ou allowlist explícita de e-mails verificados (`allowed_emails`).
4. **Política JIT:** definir provisionamento automático no primeiro login federado (com papel inicial restrito) vs. acesso exclusivo para contas previamente provisionadas/vinculadas.

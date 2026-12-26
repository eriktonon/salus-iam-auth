---
title: "Padrão Auth 2027: X-Wing, RFC 10073, RFC 9964 e DPoP Pós-Quântico"
slug: "padrao-auth-2027-xwing-rfc10073-e-dpop"
sidebar_position: 6
category: "criptografia-pos-quantica"
order: 6
version: "1.1.0"
---

# Padrão Auth 2027: X-Wing, RFC 10073, RFC 9964 e DPoP Pós-Quântico

A `v1.1.0` do Salus IAM Auth implementa o perfil de referência **Auth 2027** (`AD-11`..`AD-14` em [ARCHITECTURE-SPINE.md](../../ARCHITECTURE-SPINE.md)): encapsulamento híbrido **CFRG X-Wing** combinado ao envelope **NIST SP 800-227 `MAL-BIND`** (`ENVELOPE_VERSION_V2`), assinaturas compostas não-separáveis **RFC 10073** (`id-MLDSA65-Ed25519-SHA512`), chaves públicas **RFC 9964 `AKP`** e **RFC 9864 `Ed25519`**, tokens OAuth 2.1 *sender-constrained* via **RFC 9449 DPoP** sob orçamento estrito de cabeçalhos HTTP (`< 8.192 B`), prontidão **COSE `-49`** para Passkeys pós-quânticas e autotestes determinísticos de resposta conhecida (**KATs**) antes da abertura de portas TCP.

Este documento especifica as construções matemáticas executadas por `crates/kernel-pqc`, `crates/kernel-vault`, `crates/bc-authn-oidc` e `crates/iam-pqc-sdk`, correlacionando cada primitiva às normas NIST/IETF e à literatura revisada por pares.

---

## 1. Combinadores KEM Híbridos: X-Wing e Envelope `MAL-BIND` v2

### Base normativa e acadêmica

Um combinador KEM híbrido precisa preservar indistinguibilidade sob ataque de texto cifrado escolhido (**IND-CCA2**) enquanto pelo menos um dos algoritmos componentes (`ML-KEM-768` em reticulados modulares ou `X25519` sobre Curve25519) permanecer seguro. Giacon, Heuer e Poettering (*PKC 2018*, *"KEM Combiners"*) demonstraram que concatenar segredos compartilhados sem vincular o contexto de texto cifrado falha sob desempacotamento malicioso; Bindel et al. (*PQCrypto 2019*, *"Hybrid Key Encapsulation Mechanisms and Authenticated Key Exchange"*) formalizaram a exigência de *transcript binding* na função de derivação.

Para acordos efêmeros e chaves de transporte, Barbosa, Connolly, Schwabe, Westerbaan et al. (*IACR Communications in Cryptology / CiC 2024*, *"X-Wing: The Hybrid KEM You've Been Looking For"*, formalizado em `draft-connolly-cfrg-xwing-kem-11`) exploram uma propriedade estrutural do **NIST FIPS 203** (agosto de 2024): a transformação Fujisaki-Okamoto com rejeição implícita ($\text{FO}^{\not\perp}$) do `ML-KEM-768` já absorve $H(\text{ek}_M)$ e $\text{ct}_M$ na derivação interna do segredo $\text{ss}_M$, satisfazendo **C2PRI** (*Ciphertext Second-Preimage Resistance*). Isso permite ao combinador **X-Wing** (`crates/kernel-pqc/src/application/xwing.rs`) hashear explicitamente apenas a transcrição `X25519` junto ao rótulo de `6` bytes `0x5c2e2f2f5e5c` (`\.//^\`):

$$\text{ss}_{\text{X-Wing}} = \text{SHA3-256}\big(\text{ss}_M \parallel \text{ss}_X \parallel \text{ct}_X \parallel \text{pk}_X \parallel \texttt{0x5c2e2f2f5e5c}\big)$$

| Parâmetro X-Wing (`SUITE_KEM_XWING`) | Tamanho em Bytes | Composição |
| :--- | :---: | :--- |
| Seed privada expandida via `SHAKE256` | `32 B` $\rightarrow$ `96 B` | `d_mlkem (32 B) \|\| z_mlkem (32 B) \|\| sk_x25519 (32 B)` |
| Chave pública (`XWING_PK_LEN`) | `1.216 B` | `ek_MLKEM768 (1.184 B) \|\| pk_X25519 (32 B)` |
| Ciphertext (`XWING_CT_LEN`) | `1.120 B` | `ct_MLKEM768 (1.088 B) \|\| ct_X25519 (32 B)` |
| Segredo compartilhado (`XWING_SS_LEN`) | `32 B` | Saída `SHA3-256` em `Zeroizing<[u8; 32]>` |

### Por que o cofre multi-tenant exige `ENVELOPE_VERSION_V2` (`MAL-BIND`)

Cremers, Dax e Medinger (*ACM CCS 2024*, *"Keeping Up with the KEMs: Stronger Security Notions for KEMs and Automated Analysis of KEM-based Protocols"*) e o **NIST SP 800-227** (*Recommendations for Key-Encapsulation Mechanisms*, setembro de 2025) demonstraram que protocolos de armazenamento de longo prazo e ambientes multi-tenant estão expostos a substituições adversariais de chaves públicas ou parâmetros de geração onde `C2PRI` isolado não garante vínculo unívoco entre o segredo derivado $K$, a chave pública destinatária $\text{pk}$ (**`MAL-BIND-K-PK`**) e o texto cifrado completo $\text{ct}$ (**`MAL-BIND-K-CT`**).

Para blindar o selamento de chaves privadas de assinatura em `tenants.signing_keys` e no `LocalSealedVaultAdapter` / `HttpKvVaultAdapter`, o `ENVELOPE_VERSION_V2` (`crates/kernel-pqc/src/application/kem_combiner.rs` e `domain/envelope.rs`) vincula explicitamente os digests `SHA3-256` tanto da chave de encapsulamento `ek_mlkem` quanto do ciphertext `ct_mlkem`:

$$\text{transcript}_{\text{v2}} = \text{SHA3-256}\big(\text{len}_{u16}(\text{kid}) \parallel \text{kid} \parallel \text{eph}_X \parallel \text{pk}_X \parallel \text{SHA3-256}(\text{ek}_M) \parallel \text{SHA3-256}(\text{ct}_M)\big)$$

$$K_{\text{AEAD}} = \text{HKDF-SHA3-256}\big(\text{salt} = \text{suite\_id},\; \text{ikm} = \text{ss}_X \parallel \text{ss}_M,\; \text{info} = \texttt{"sovereign-iam-hkem-v2|"} \parallel \text{transcript}_{\text{v2}}\big)$$

O cifrador `AES-256-GCM` autentica ainda o AAD canônico prefixado por comprimento (`"sovereign-iam-aad-v1|" || len_u16(tenant_id) || tenant_id || len_u16(purpose) || purpose || len_u16(record_id) || record_id`). Qualquer adulteração de `1` bit em `tenant_id`, `ek_M` ou `ct_M` invalida a tag GCM em tempo constante (`PqcError::DecryptionFailed`), enquanto `unseal_raw_parts` mantém fallback de leitura transparente para envelopes `v1` durante janelas de rotação.

---

## 2. Assinaturas Compostas Não-Separáveis e JWK `AKP` (`RFC 10073`, `RFC 9964`, `RFC 9864`)

### Propriedades BUFF, não-separabilidade forte e isolamento de subchave

Assinaturas híbridas ingênuas que apenas anexam duas assinaturas independentes sobre a mesma mensagem bruta sofrem ataques de *component stripping* (Bindel et al., *PQCrypto 2017*, *"Transitioning to a Quantum-Resistant Public Key Infrastructure"*): um adversário pode extrair a metade `Ed25519` ou `ML-DSA-65` e reapresentá-la como assinatura individual válida em outro protocolo. Adicionalmente, Cremers, Düzlü, Fiedler, Fischlin e Janson (*IEEE S&P 2021*, *"BUFFing signature schemes beyond unforgeability and the case of post-quantum signatures"*) estabeleceram a necessidade de propriedades **BUFF** (*Beyond Unforgeability Features*: posse exclusiva `S-CEO`, assinatura vinculada à mensagem `MBS` e não-reassinabilidade), enquanto Devevey, Guerreau e Roméas (*PQCrypto 2026*) provaram a redução EUF-CMA de construções compostas pré-hasheadas quando as subchaves clássicas não são reutilizadas fora do combinador.

O Salus v1.1.0 adota três padrões complementares em `crates/kernel-pqc/src/application/rfc10073.rs` e `domain/suites.rs`:

1. **RFC 10073 (novembro de 2026 — `id-MLDSA65-Ed25519-SHA512`, OID `1.3.6.1.5.5.7.6.48`, JOSE `alg: "MLDSA65-Ed25519-SHA512"`):**
   Ambos os algoritmos assinam o representante pré-hasheado de `127` bytes (quando `ctx = ""` em JWS):
   $$M' = \underbrace{\texttt{"CompositeAlgorithmSignatures2025"}}_{32\text{ B (Prefix)}} \parallel \underbrace{\texttt{"COMPSIG-MLDSA65-Ed25519-SHA512"}}_{30\text{ B (Label)}} \parallel \text{len}_{u8}(ctx) \parallel ctx \parallel \text{SHA-512}(M)$$
   O componente **NIST FIPS 204** `ML-DSA-65` assina $M'$ passando o próprio `Label` de `30` bytes como string de contexto FIPS 204, e o componente `Ed25519` (`ed25519-dalek 3.0.0`, `verify_strict`) assina o mesmo $M'$. O resultado é uma assinatura única concatenada de **`3.373 B`** (`3.309 B` `ML-DSA-65` `||` `64 B` `Ed25519`), serializada como **JWS RFC 7515 padrão de 3 partes** (`typ: "at+jwt"`).
2. **Isolamento criptográfico da subchave `Ed25519`:**
   Em `HybridSigner::from_secret_seed_pair`, a chave `Ed25519` usada dentro do RFC 10073 nunca é a mesma chave `Ed25519` exposta em `/.well-known/jwks.json` para Relying Parties OIDC clássicos. O `HybridSigner` deriva `composite_ed25519_sk` via `HKDF-SHA3-256(salt = "salus-rfc10073-subkey-v1", ikm = ed_seed, info = key_id)`, e o KAT de boot falha fechado se `ed25519_pub == composite_ed25519_pub`.
3. **RFC 9964 (maio de 2026 — `kty: "AKP"`) e RFC 9864 (`alg: "Ed25519"`):**
   O endpoint `/t/{slug}/.well-known/pqc-jwks.json` exporta o vetor `akp_keys` no formato *Algorithm Key Pair* (`kty: "AKP"`, sem jamais serializar `priv`), publicando entradas `#mldsa65` (`alg: "ML-DSA-65"`, `pub: 1.952 B`) e `#composite` (`alg: "MLDSA65-Ed25519-SHA512"`, `pub: 1.984 B`), alinhadas aos identificadores COSE `-48` (`ML-DSA-44`), `-49` (`ML-DSA-65`) e `-50` (`ML-DSA-87`). O thumbprint canônico (**RFC 9964 §6**) segue a ordem lexicográfica estrita:
   $$\text{jkt}_{\text{AKP}} = \text{Base64URL}\Big(\text{SHA-256}\big(\texttt{\{"alg":"}\langle\text{alg}\rangle\texttt{","kty":"AKP","pub":"}\langle\text{pub\_b64u}\rangle\texttt{"\}}\big)\Big)$$
   Para clientes clássicos, `sign_ed25519_jwt_with_alg_and_typ` suporta o algoritmo totalmente especificado `"Ed25519"` (**RFC 9864**) mantendo leitura retrocompatível de `"EdDSA"` e dos tokens compostos de 4 partes da `v1.0.0`.

---

## 3. OAuth 2.1 Pós-Quântico Sender-Constrained (`DPoP < 8 KB`)

### KEMTLS vs. DPoP na camada de aplicação

Schwabe, Stebila e Wiggers (*ACM CCS 2020*, *"Post-Quantum TLS Without Handshake Signatures"*) demonstraram como o **KEMTLS** reduz bytes de handshake substituindo assinaturas de certificado por desencapsulamento KEM implícito. Em arquiteturas SaaS e Kubernetes reais, contudo, a sessão TLS 1.3 (`X25519MLKEM768`) quase sempre termina em um reverse proxy L7 (NGINX, Envoy, Cloudflare ou AWS ALB), desfazendo o vínculo de canal antes que a requisição alcance o Resource Server.

Para cumprir a **RFC 9700** (*Best Current Practice for OAuth 2.0 Security*, janeiro de 2025) fim a fim através de proxies L7, o Salus vincula toda a linhagem OAuth 2.1 à chave pública do cliente via **RFC 9449 (DPoP)**:
- **RFC 9126 (PAR):** `POST /t/{slug}/oauth2/par` grava `authn.par_requests.dpop_jkt`.
- **Authorization Code & Refresh Rotation:** `authn.authorization_codes.dpop_jkt` e `authn.refresh_tokens.dpop_jkt` impedem injeção de código ou uso cruzado de refresh token sob outra chave DPoP.
- **RFC 9068 (`at+jwt`) & RFC 8693 (Token Exchange):** Os access tokens emitidos carregam `cnf: { "jkt": "<thumbprint>" }`, exigindo em cada chamada à API uma prova single-use `typ: "dpop+jwt"` com `htm`, `htu` canônico (sem query/fragment), `iat`, `jti` e `ath = Base64URL(SHA-256(access_token))`.

```mermaid
sequenceDiagram
    participant Ag as Agente / Cliente PQC
    participant IdP as Salus IAM (:8460)
    participant RS as Resource Server (iam-pqc-sdk / Go circl)

    Ag->>IdP: POST /t/{slug}/oauth2/token + Header DPoP (typ=dpop+jwt, jwk=AKP/OKP)
    IdP->>IdP: Verifica assinatura DPoP, jti single-use e computa jkt (RFC 9964 §6 / RFC 7638)
    IdP-->>Ag: 200 OK { token_type: "DPoP", access_token (at+jwt com cnf.jkt) }
    Ag->>RS: POST /api/v1/jobs + Authorization: DPoP <at+jwt> + DPoP: <proof com ath>
    RS->>RS: Verifica at+jwt offline + DPoP sig + ct_eq(jkt, cnf.jkt) + ct_eq(ath, sha256(at)) + JTI cache
    RS-->>Ag: 201 Created
```

### Orçamento físico de cabeçalhos HTTP (`< 8.192 Bytes`)

Proxies reversos impõem limites rígidos por linha ou bloco de cabeçalho HTTP (`8.192 B` default em NGINX `large_client_header_buffers 4 8k` e Envoy `max_request_headers_kb`, `16 KB` por header em AWS ALB). Em uma prova DPoP `ML-DSA-65`, a chave pública (`1.952 B` $\rightarrow$ `2.603` chars Base64URL) e a assinatura (`3.309 B` $\rightarrow$ `4.412` chars Base64URL) somam **`~7.265 B`** de material criptográfico em codificação simples (e **`~8.223 B`** quando `header.jwk.pub` sofre segunda passagem Base64URL dentro do segmento protegido JWS RFC 9449 §4.2). Empilhar ingenuamente um `at+jwt` composto PQC (`~5.129 B`) com uma prova `DPoP` `ML-DSA-65` ultrapassa **`13,3 KB`**, disparando `HTTP 431 Request Header Fields Too Large` ou `502 Bad Gateway` na borda.

O Salus resolve essa restrição física com dois perfis determinísticos validados por `MAX_DPOP_COMBINED_HEADER_BYTES = 8_192` (`bins/salus-cli/src/cmd_token_dpop.rs` e `AD-11`):

| Perfil de Transporte Sender-Constrained | `Authorization: DPoP <at+jwt>` | Material `DPoP` (`pub` + `claims` + `sig`) | Soma Criptográfica / Wire JWS | Compatibilidade de Borda L7 |
| :--- | :---: | :---: | :---: | :--- |
| **1. `at+jwt` RFC 10073 Composto + `DPoP` `Ed25519` (`salus token exchange --dpop`)** | `~5.149 B` (`3.373 B` sig) | `~481 B` (`32 B` `OKP` + `64 B` sig) | **`~5.630 B`** | ✅ Passa em qualquer proxy `8 KB` (`< 8.192 B`) |
| **2. `at+jwt` Compacto (`cnf.jkt` PQC) + `DPoP` `ML-DSA-65` (`backup-agent --salus-creds`)** | `~680 B` (`cnf.jkt` `AKP`) | `~7.265 B` (1x b64u) / `~8.229 B` (2x b64u inline JWK) | **`~7.965 B`** (1x) / **`~8.930 B`** (inline JWK) | ✅ `< 8 KB` criptográfico; inline JWK opera direto em Go `net/http` ou buffer `16 KB` |
| **❌ Empilhamento Ingênuo (`at+jwt` RFC 10073 + `DPoP` `ML-DSA-65`)** | `~5.149 B` | `~7.265 B`..`~8.229 B` | **`~12.414 B`..`~13.378 B`** | ❌ Rejeitado fail-closed (`DPOP_HEADER_BUDGET_EXCEEDED` / `HTTP 431`) |

No **Perfil 2**, o access token compacto (`~680 B`) atua como portador autenticado do thumbprint pós-quântico `cnf.jkt` (**RFC 9964 §6**), enquanto a prova de posse por requisição é integralmente pós-quântica (`ML-DSA-65` FIPS 204).

---

## 4. Física do Navegador, Passkeys COSE `-49` e Anti-Bot Acessível

1. **Limite de Cookies `4.096 B` (`draft-ietf-httpbis-rfc6265bis-22`):**
   Navegadores descartam cookies acima de `4.096 B` por atributo completo. O Salus jamais grava assinaturas `ML-DSA-65` (`4.412` chars Base64URL) em `Set-Cookie`: sessões web usam o cookie opaco Phantom `sovereign_iam_sid` (`256` bits CSPRNG, **`~135 B`** totais) com `HttpOnly; [Secure;] SameSite=Lax` (compatível com redirecionamentos top-level de SSO OIDC na `rfc6265bis-22`, enquanto mutações da Hosted UI validam token CSRF assinado por HMAC).
2. **Passkeys Pós-Quânticas WebAuthn COSE `-49` (`crates/bc-authn-oidc/src/application/passkey_cose.rs`):**
   O decodificador CBOR `decode_cose_passkey_pubkey` aceita tanto chaves clássicas `OKP` `Ed25519` (`kty = 1`, `alg = -8`, `crv = 6`, `32 B`) quanto chaves pós-quânticas `AKP` `ML-DSA-65` (`kty = 7`, `alg = -49`, prefixo CBOR canônico `a3 01 07 03 38 30 20 59 07 a0` seguido dos `1.952 B` da chave pública FIPS 204), além do bloqueio atômico anti-replay de TOTP via `authn.principals.totp_last_used_step` (**RFC 6238 §5.2**).
3. **Acessibilidade WCAG 2.2 SC 3.3.8 AA e Privacy Pass vs. Device Attestation:**
   Desafios visuais e cognitivos violam o critério **W3C WCAG 2.2 SC 3.3.8 (*Accessible Authentication — Minimum*, Nível AA)** e criam dependência externa de WAN. No Tier 1 offline (`< 0,25 ms`, zero conexões PostgreSQL retidas), o `bc-bot-defense` suporta duas provas criptográficas não-visuais:
   - **RFC 9576 / RFC 9577 / RFC 9578 (Privacy Pass):** Tokens pré-emitidos não-correlacionáveis (*unlinkable*), indicados para navegadores preservando anonimato entre sessões.
   - **PQC Device Attestation (`pqc_device_attest_v1`):** Assinatura híbrida `Ed25519 + ML-DSA-65` vinculada ao `challenge_id`, `origin` e `timestamp_unix` por chaves de estação/agente matriculadas no tenant.

---

## 5. Hardening contra Side-Channels e KATs Determinísticos

- **Mitigação KyberSlash (Bernstein, Chou & Kannwischer, *IACR TCHES 2025*, *"KyberSlash: Exploiting secret-dependent division timings in Kyber implementations"*):** As primitivas `ML-KEM-768/1024` (`fips203`) eliminam instruções de divisão inteira dependentes de segredo em favor de reduções modulares constantes de Barrett/Montgomery.
- **Mitigação `RUSTSEC-2026-0707` e `RUSTSEC-2026-0620`:** O `Cargo.lock` fixa **`fips204 = "0.5.2"`** (endurecimento de tempo constante na amostragem por rejeição e verificação de hints do `ML-DSA-65`) e **`ed25519-dalek = "3.0.0"` / `x25519-dalek = "3.0.0"`**, mantendo todas as seeds e chaves privadas dentro de wrappers `Zeroizing<T>` e comparações sensíveis em `subtle::ConstantTimeEq`.
- **Autotestes Pré-Operacionais Determinísticos (`FIPS 140-3 IG 10.3.A`):** Em `crates/kernel-pqc/src/application/kat.rs` e `kat_vectors.rs`, `verify_nist_kats()` executa **zero chamadas ao CSPRNG do sistema operacional** antes do `bind` TCP. Cada primitiva (`ML-KEM-768` incluindo o digest de rejeição implícita `KAT_MLKEM768_IMPLICIT_REJECT_SS_SHA3_256`, `ML-KEM-1024`, `ML-DSA-65`, `SLH-DSA-SHAKE-128f`, `X-Wing` e `RFC 10073`) é gerada a partir de seeds fixas e comparada byte a byte em tempo constante contra digests `SHA3-256` cravados no binário.

Para reproduzir os KATs e medir a latência local em microssegundos:

```bash
salus kat-bench --iterations 200
```

---

## 6. Referências Normativas e Científicas

1. **NIST FIPS 203** (agosto de 2024): *Module-Lattice-Based Key-Encapsulation Mechanism Standard (`ML-KEM`)*.
2. **NIST FIPS 204** (agosto de 2024): *Module-Lattice-Based Digital Signature Standard (`ML-DSA`)*.
3. **NIST FIPS 205** (agosto de 2024): *Stateless Hash-Based Digital Signature Standard (`SLH-DSA`)*.
4. **NIST SP 800-227** (setembro de 2025): *Recommendations for Key-Encapsulation Mechanisms (`MAL-BIND-K-CT`, `MAL-BIND-K-PK`)*.
5. **Giacon, F., Heuer, F., & Poettering, B.** (*PKC 2018*): *"KEM Combiners"*, LNCS 10769, pp. 190–218.
6. **Bindel, N., Brendel, J., Fischlin, M., Goncalves, B., & Stebila, D.** (*PQCrypto 2019*): *"Hybrid Key Encapsulation Mechanisms and Authenticated Key Exchange"*, LNCS 11505.
7. **Barbosa, M., Connolly, D., Dao, Q., Grilo, A. B., Kelsey, J., Kwiatkowski, K., Schwabe, P., Westerbaan, B., et al.** (*IACR CiC 2024* / `draft-connolly-cfrg-xwing-kem-11`): *"X-Wing: The Hybrid KEM You've Been Looking For"*.
8. **Cremers, C., Dax, A., & Medinger, N.** (*ACM CCS 2024*): *"Keeping Up with the KEMs: Stronger Security Notions for KEMs and Automated Analysis of KEM-based Protocols"*.
9. **Bindel, N., Herath, U., McKague, M., & Stebila, D.** (*PQCrypto 2017*): *"Transitioning to a Quantum-Resistant Public Key Infrastructure"*, LNCS 10346.
10. **Cremers, C., Düzlü, S., Fiedler, R., Fischlin, M., & Janson, C.** (*IEEE S&P 2021*): *"BUFFing signature schemes beyond unforgeability and the case of post-quantum signatures"*.
11. **Devevey, J., Guerreau, M., & Roméas, T.** (*PQCrypto 2026*): *Formal EUF-CMA & Non-Separability Analysis of Pre-Hashed Composite Signatures*.
12. **IETF RFC 10073** (novembro de 2026): *Composite ML-DSA for Use in X.509 Public Key Infrastructure and JOSE (`id-MLDSA65-Ed25519-SHA512`, OID `1.3.6.1.5.5.7.6.48`)*.
13. **IETF RFC 9964** (maio de 2026): *Algorithm Key Pair (`AKP`) Key Type for JOSE and COSE (`ML-DSA-44/65/87`, COSE `-48/-49/-50`, §6 JWK Thumbprint)*.
14. **IETF RFC 9864**: *Fully-Specified Algorithms for JOSE and COSE (`alg: "Ed25519"`)*.
15. **IETF RFC 9449**, **RFC 9700** (janeiro de 2025), **RFC 9126**, **RFC 9068** e **RFC 8693**: *OAuth 2.0 DPoP, Security BCP, PAR, JWT Access Tokens & Token Exchange*.
16. **Schwabe, P., Stebila, D., & Wiggers, T.** (*ACM CCS 2020*): *"Post-Quantum TLS Without Handshake Signatures"* (KEMTLS).
17. **IETF `draft-ietf-httpbis-rfc6265bis-22`**, **W3C WCAG 2.2 SC 3.3.8 (Level AA)** e **IETF RFC 9576–9578** (*Privacy Pass Architecture & Issuance Protocols*).
18. **Bernstein, D. J., Chou, T., & Kannwischer, M. J.** (*IACR TCHES 2025*): *"KyberSlash: Exploiting secret-dependent division timings in Kyber implementations"*.

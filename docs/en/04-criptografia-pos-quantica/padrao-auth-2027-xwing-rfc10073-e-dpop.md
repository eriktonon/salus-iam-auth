---
title: "Auth 2027 Standard: X-Wing, RFC 10073, RFC 9964 and Post-Quantum DPoP"
slug: "padrao-auth-2027-xwing-rfc10073-e-dpop"
sidebar_position: 6
category: "criptografia-pos-quantica"
order: 6
version: "1.1.0"
---

# Auth 2027 Standard: X-Wing, RFC 10073, RFC 9964 and Post-Quantum DPoP

Salus IAM Auth `v1.1.0` implements the **Auth 2027** post-quantum reference profile (`AD-11`..`AD-14` in [ARCHITECTURE-SPINE.md](../../../ARCHITECTURE-SPINE.md)): **CFRG X-Wing** hybrid key encapsulation paired with the **NIST SP 800-227 `MAL-BIND`** (`ENVELOPE_VERSION_V2`) key-wrapping combiner, **RFC 10073** non-separable composite signatures (`id-MLDSA65-Ed25519-SHA512`), **RFC 9964 `AKP`** and **RFC 9864 `Ed25519`** public keys, **RFC 9449 DPoP** sender-constrained OAuth 2.1 tokens within a strict `< 8,192 B` HTTP header budget, **COSE `-49`** post-quantum Passkey verification, and pre-operational deterministic Known-Answer Tests (**KATs**) executed before TCP socket bind.

This guide documents the exact mathematical constructions running inside `crates/kernel-pqc`, `crates/kernel-vault`, `crates/bc-authn-oidc`, and `crates/iam-pqc-sdk`, linking every design choice to NIST/IETF standards and peer-reviewed cryptography literature.

---

## 1. Hybrid KEM Combiners: X-Wing and `MAL-BIND` Envelope v2

### Normative and academic foundation

A hybrid KEM combiner must preserve indistinguishability under adaptive chosen-ciphertext attack (**IND-CCA2**) as long as at least one component KEM (`ML-KEM-768` over module lattices or `X25519` over Curve25519) remains unbroken. Giacon, Heuer, and Poettering (*PKC 2018*, *"KEM Combiners"*) showed that naive concatenation of shared secrets without ciphertext context fails under chosen-ciphertext manipulation; Bindel et al. (*PQCrypto 2019*, *"Hybrid Key Encapsulation Mechanisms and Authenticated Key Exchange"*) formalized transcript binding requirements in hybrid KDF constructions.

For ephemeral key agreement, Barbosa, Connolly, Schwabe, Westerbaan et al. (*IACR Communications in Cryptology / CiC 2024*, *"X-Wing: The Hybrid KEM You've Been Looking For"*, specified in `draft-connolly-cfrg-xwing-kem-11`) leverage an internal property of **NIST FIPS 203** (August 2024): the Fujisaki-Okamoto transform with implicit rejection ($\text{FO}^{\not\perp}$) inside `ML-KEM-768` already hashes $H(\text{ek}_M)$ and $\text{ct}_M$ when deriving $\text{ss}_M$, satisfying **C2PRI** (*Ciphertext Second-Preimage Resistance*). Consequently, **X-Wing** (`crates/kernel-pqc/src/application/xwing.rs`) hashes only the `X25519` ciphertext and recipient public key alongside the 6-byte domain label `0x5c2e2f2f5e5c` (`\.//^\`):

$$\text{ss}_{\text{X-Wing}} = \text{SHA3-256}\big(\text{ss}_M \parallel \text{ss}_X \parallel \text{ct}_X \parallel \text{pk}_X \parallel \texttt{0x5c2e2f2f5e5c}\big)$$

| X-Wing Parameter (`SUITE_KEM_XWING`) | Byte Length | Layout |
| :--- | :---: | :--- |
| Private seed expanded via `SHAKE256` | `32 B` $\rightarrow$ `96 B` | `d_mlkem (32 B) \|\| z_mlkem (32 B) \|\| sk_x25519 (32 B)` |
| Public key (`XWING_PK_LEN`) | `1,216 B` | `ek_MLKEM768 (1,184 B) \|\| pk_X25519 (32 B)` |
| Ciphertext (`XWING_CT_LEN`) | `1,120 B` | `ct_MLKEM768 (1,088 B) \|\| ct_X25519 (32 B)` |
| Shared secret (`XWING_SS_LEN`) | `32 B` | `SHA3-256` output held in `Zeroizing<[u8; 32]>` |

### Why multi-tenant Vault storage requires `ENVELOPE_VERSION_V2` (`MAL-BIND`)

Cremers, Dax, and Medinger (*ACM CCS 2024*, *"Keeping Up with the KEMs: Stronger Security Notions for KEMs and Automated Analysis of KEM-based Protocols"*) and **NIST SP 800-227** (*Recommendations for Key-Encapsulation Mechanisms*, September 2025) demonstrated that multi-tenant key storage and long-lived envelopes face adversarial key-substitution and re-encapsulation attacks where `C2PRI` alone does not guarantee unique binding between the derived symmetric key $K$, the recipient public key $\text{pk}$ (**`MAL-BIND-K-PK`**), and the full ciphertext $\text{ct}$ (**`MAL-BIND-K-CT`**).

When sealing tenant private signing keys in `tenants.signing_keys` and inside `LocalSealedVaultAdapter` / `HttpKvVaultAdapter`, `ENVELOPE_VERSION_V2` (`crates/kernel-pqc/src/application/kem_combiner.rs` and `domain/envelope.rs`) explicitly binds `SHA3-256` digests of both `ek_mlkem` and `ct_mlkem`:

$$\text{transcript}_{\text{v2}} = \text{SHA3-256}\big(\text{len}_{u16}(\text{kid}) \parallel \text{kid} \parallel \text{eph}_X \parallel \text{pk}_X \parallel \text{SHA3-256}(\text{ek}_M) \parallel \text{SHA3-256}(\text{ct}_M)\big)$$

$$K_{\text{AEAD}} = \text{HKDF-SHA3-256}\big(\text{salt} = \text{suite\_id},\; \text{ikm} = \text{ss}_X \parallel \text{ss}_M,\; \text{info} = \texttt{"sovereign-iam-hkem-v2|"} \parallel \text{transcript}_{\text{v2}}\big)$$

`AES-256-GCM` then authenticates canonical length-prefixed per-tenant AAD (`"sovereign-iam-aad-v1|" || len_u16(tenant_id) || tenant_id || len_u16(purpose) || purpose || len_u16(record_id) || record_id`). Any 1-bit modification to `tenant_id`, `ek_M`, or `ct_M` fails closed in constant time (`PqcError::DecryptionFailed`), while `unseal_raw_parts` retains transparent decryption fallback for `v1` envelopes during rolling upgrades.

---

## 2. Non-Separable Composite & Pure PQC Signatures (`RFC 10073`, `RFC 9964`, `RFC 9864`)

### BUFF properties, strong non-separability, and subkey isolation

Ad-hoc dual signatures that sign the same raw payload independently with two algorithms are vulnerable to *component stripping* (Bindel et al., *PQCrypto 2017*, *"Transitioning to a Quantum-Resistant Public Key Infrastructure"*): an attacker can detach the classical `Ed25519` or post-quantum `ML-DSA-65` signature and replay it as a standalone assertion. In parallel, Cremers, Düzlü, Fiedler, Fischlin, and Janson (*IEEE S&P 2021*, *"BUFFing signature schemes beyond unforgeability and the case of post-quantum signatures"*) formalized **BUFF** security (*Beyond Unforgeability Features*: Exclusive Ownership `S-CEO`, Message-Bound Signatures `MBS`, and Non-Resignability), and Devevey, Guerreau, and Roméas (*PQCrypto 2026*) proved tight EUF-CMA and strong non-separability bounds for pre-hashed composite signatures when component keys are domain-isolated.

Salus `v1.1.0` enforces three normative specifications in `crates/kernel-pqc/src/application/rfc10073.rs` and `domain/suites.rs`:

1. **RFC 10073 (November 2026 — `id-MLDSA65-Ed25519-SHA512`, OID `1.3.6.1.5.5.7.6.48`, JOSE `alg: "MLDSA65-Ed25519-SHA512"`):**
   Both component algorithms sign the 127-byte pre-hashed message representative (when `ctx = ""` in JWS):
   $$M' = \underbrace{\texttt{"CompositeAlgorithmSignatures2025"}}_{32\text{ B (Prefix)}} \parallel \underbrace{\texttt{"COMPSIG-MLDSA65-Ed25519-SHA512"}}_{30\text{ B (Label)}} \parallel \text{len}_{u8}(ctx) \parallel ctx \parallel \text{SHA-512}(M)$$
   The **NIST FIPS 204** `ML-DSA-65` signer signs $M'$ passing the 30-byte `Label` as its FIPS 204 domain context, while `Ed25519` (`ed25519-dalek 3.0.0`, `verify_strict`) signs the identical $M'$. The concatenated **`3,373 B`** signature (`3,309 B` `ML-DSA-65` `||` `64 B` `Ed25519`) is emitted as a standard **3-part RFC 7515 JWS** (`typ: "at+jwt"`).
2. **Cryptographic `Ed25519` subkey isolation:**
   In `HybridSigner::from_secret_seed_pair`, the `Ed25519` subkey bound to RFC 10073 is never the standalone `Ed25519` key published in `/.well-known/jwks.json`. Instead, `composite_ed25519_sk` is derived via `HKDF-SHA3-256(salt = "salus-rfc10073-subkey-v1", ikm = ed_seed, info = key_id)`. Boot KATs abort startup if `ed25519_pub == composite_ed25519_pub`.
3. **RFC 9964 (May 2026 — `kty: "AKP"`) and RFC 9864 (`alg: "Ed25519"`):**
   `GET /t/{slug}/.well-known/pqc-jwks.json` publishes an `akp_keys` array using the *Algorithm Key Pair* format (`kty: "AKP"`, never exporting `priv`), exposing `#mldsa65` (`alg: "ML-DSA-65"`, `pub: 1,952 B`) and `#composite` (`alg: "MLDSA65-Ed25519-SHA512"`, `pub: 1,984 B`), aligned with COSE algorithm identifiers `-48` (`ML-DSA-44`), `-49` (`ML-DSA-65`), and `-50` (`ML-DSA-87`). The canonical JWK Thumbprint (**RFC 9964 §6**) hashes the lexicographically ordered members:
   $$\text{jkt}_{\text{AKP}} = \text{Base64URL}\Big(\text{SHA-256}\big(\texttt{\{"alg":"}\langle\text{alg}\rangle\texttt{","kty":"AKP","pub":"}\langle\text{pub\_b64u}\rangle\texttt{"\}}\big)\Big)$$
   For classical tokens, `sign_ed25519_jwt_with_alg_and_typ` supports the fully-specified `"Ed25519"` identifier (**RFC 9864**) while preserving read-path verification for `"EdDSA"` and `v1.0.0` 4-part `SovereignHybridPQC` tokens.

---

## 3. Post-Quantum Sender-Constrained OAuth 2.1 (`DPoP < 8 KB` Header Budget)

### KEMTLS vs. application-layer DPoP across L7 proxies

Schwabe, Stebila, and Wiggers (*ACM CCS 2020*, *"Post-Quantum TLS Without Handshake Signatures"*) showed how **KEMTLS** eliminates handshake signatures in favor of implicit KEM decapsulation. In production cloud and Kubernetes deployments, however, TLS 1.3 (`X25519MLKEM768`) almost always terminates at an L7 ingress proxy (NGINX, Envoy, Cloudflare, or AWS ALB), breaking transport-layer channel binding before requests reach downstream microservices.

To enforce **RFC 9700** (*Best Current Practice for OAuth 2.0 Security*, January 2025) end to end across L7 proxies, Salus binds the full OAuth 2.1 lifecycle to the presenter keypair via **RFC 9449 (DPoP)**:
- **RFC 9126 (PAR):** `POST /t/{slug}/oauth2/par` records `authn.par_requests.dpop_jkt`.
- **Authorization Code & Refresh Rotation:** `authn.authorization_codes.dpop_jkt` and `authn.refresh_tokens.dpop_jkt` prevent code injection and cross-key refresh replay.
- **RFC 9068 (`at+jwt`) & RFC 8693 (Token Exchange):** Issued access tokens carry `cnf: { "jkt": "<thumbprint>" }`, requiring a single-use `typ: "dpop+jwt"` proof binding `htm`, canonical `htu` (query and fragment stripped), `iat`, `jti`, and `ath = Base64URL(SHA-256(access_token))`.

```mermaid
sequenceDiagram
    participant Ag as PQC Agent / Client
    participant IdP as Salus IAM (:8460)
    participant RS as Resource Server (iam-pqc-sdk / Go circl)

    Ag->>IdP: POST /t/{slug}/oauth2/token + DPoP Header (typ=dpop+jwt, jwk=AKP/OKP)
    IdP->>IdP: Verify DPoP sig, single-use jti, and compute jkt (RFC 9964 §6 / RFC 7638)
    IdP-->>Ag: 200 OK { token_type: "DPoP", access_token (at+jwt with cnf.jkt) }
    Ag->>RS: POST /api/v1/jobs + Authorization: DPoP <at+jwt> + DPoP: <proof with ath>
    RS->>RS: Offline verify at+jwt + DPoP sig + ct_eq(jkt, cnf.jkt) + ct_eq(ath, sha256(at)) + JTI cache
    RS-->>Ag: 201 Created
```

### The `< 8,192-Byte` HTTP header budget

Reverse proxies enforce strict per-header and total header buffer limits (`8,192 B` default in NGINX `large_client_header_buffers 4 8k` and Envoy `max_request_headers_kb`; `16 KB` per header in AWS ALB). An `ML-DSA-65` DPoP proof embeds a `1,952 B` public key (`2,603` Base64URL chars) and a `3,309 B` signature (`4,412` Base64URL chars), totaling **`~7,265 B`** of single-encoded cryptographic material (and **`~8,223 B`** on the wire when `header.jwk.pub` undergoes a second Base64URL pass inside the RFC 9449 §4.2 JWS protected header). Naively pairing a full PQC composite `at+jwt` (`~5,129 B`) with an `ML-DSA-65` `DPoP` proof exceeds **`13.3 KB`**, causing immediate `HTTP 431 Request Header Fields Too Large` or `502 Bad Gateway` rejections at the ingress tier.

Salus prevents header overflow via two deterministic profiles enforced by `MAX_DPOP_COMBINED_HEADER_BYTES = 8_192` (`bins/salus-cli/src/cmd_token_dpop.rs` and `AD-11`):

| Sender-Constrained Transport Profile | `Authorization: DPoP <at+jwt>` | `DPoP` Material (`pub` + `claims` + `sig`) | Cryptographic Sum / JWS Wire | L7 Proxy Compatibility |
| :--- | :---: | :---: | :---: | :--- |
| **1. RFC 10073 Composite `at+jwt` + `Ed25519` `DPoP` (`salus token exchange --dpop`)** | `~5,149 B` (`3,373 B` sig) | `~481 B` (`32 B` `OKP` + `64 B` sig) | **`~5,630 B`** | ✅ Fits every default `8 KB` proxy (`< 8,192 B`) |
| **2. Compact `at+jwt` (PQC `cnf.jkt`) + `ML-DSA-65` `DPoP` (`backup-agent --salus-creds`)** | `~680 B` (PQC `AKP` `cnf.jkt`) | `~7,265 B` (1x b64u) / `~8,229 B` (2x b64u inline JWK) | **`~7,965 B`** (1x) / **`~8,930 B`** (inline JWK) | ✅ `< 8 KB` cryptographic payload; inline JWK runs over direct Go `net/http` or `16 KB` ingress buffers |
| **❌ Naive PQC Stacking (RFC 10073 `at+jwt` + `ML-DSA-65` `DPoP`)** | `~5,149 B` | `~7,265 B`..`~8,229 B` | **`~12,414 B`..`~13,378 B`** | ❌ Rejected fail-closed (`DPOP_HEADER_BUDGET_EXCEEDED` / `HTTP 431`) |

In **Profile 2**, the compact `~680 B` `at+jwt` carries the post-quantum **RFC 9964 §6** `cnf.jkt` thumbprint while every per-request proof of possession is signed with pure post-quantum `ML-DSA-65` (FIPS 204).

---

## 4. Browser Physics, COSE `-49` Passkeys, and Accessible Anti-Bot

1. **The `4,096 B` Cookie Ceiling (`draft-ietf-httpbis-rfc6265bis-22`):**
   Browsers drop cookies exceeding `4,096 B` across name, value, and attributes. Salus never serializes `ML-DSA-65` signatures (`4,412` Base64URL chars) into `Set-Cookie`; web sessions use the opaque 256-bit CSPRNG Phantom cookie `sovereign_iam_sid` (**`~135 B`** total) with `HttpOnly; [Secure;] SameSite=Lax` (compatible with top-level OIDC SSO redirects under `rfc6265bis-22`, while Hosted UI form submissions validate HMAC-bound CSRF tokens).
2. **Post-Quantum WebAuthn Passkeys via COSE `-49` (`crates/bc-authn-oidc/src/application/passkey_cose.rs`):**
   `decode_cose_passkey_pubkey` decodes both classical `OKP` `Ed25519` (`kty = 1`, `alg = -8`, `crv = 6`, `32 B`) and post-quantum `AKP` `ML-DSA-65` (`kty = 7`, `alg = -49`, canonical 10-byte CBOR header `a3 01 07 03 38 30 20 59 07 a0` followed by the `1,952 B` FIPS 204 public key), paired with atomic single-step TOTP anti-replay via `authn.principals.totp_last_used_step` (**RFC 6238 §5.2**).
3. **WCAG 2.2 SC 3.3.8 AA Accessibility and Privacy Pass vs. Device Attestation:**
   Visual and cognitive CAPTCHAs violate **W3C WCAG 2.2 SC 3.3.8 (*Accessible Authentication — Minimum*, Level AA)** and create an internet SPOF on private networks. In offline Tier 1 (`< 0.25 ms`, zero held PostgreSQL connections), `bc-bot-defense` verifies two non-visual cryptographic proofs:
   - **RFC 9576 / RFC 9577 / RFC 9578 (Privacy Pass):** Unlinkable pre-issued tokens preserving browser privacy across origin redemptions.
   - **PQC Device Attestation (`pqc_device_attest_v1`):** Composite `Ed25519 + ML-DSA-65` device signature bound to `challenge_id`, `origin`, and `timestamp_unix` for enrolled workstations and autonomous agents.

---

## 5. Side-Channel Hardening and Deterministic KATs

- **KyberSlash Mitigation (Bernstein, Chou & Kannwischer, *IACR TCHES 2025*, *"KyberSlash: Exploiting secret-dependent division timings in Kyber implementations"*):** `ML-KEM-768/1024` (`fips203`) avoids secret-dependent integer divisions, using constant-time Barrett/Montgomery modular reductions.
- **`RUSTSEC-2026-0707` and `RUSTSEC-2026-0620` Hardening:** `Cargo.lock` pins **`fips204 = "0.5.2"`** (constant-time hint and rejection-sampling hardening for `ML-DSA-65`) alongside **`ed25519-dalek = "3.0.0"` / `x25519-dalek = "3.0.0"`**, wrapping secret material in `Zeroizing<T>` and comparing digests via `subtle::ConstantTimeEq`.
- **Pre-Operational Deterministic Self-Tests (`FIPS 140-3 IG 10.3.A`):** In `crates/kernel-pqc/src/application/kat.rs` and `kat_vectors.rs`, `verify_nist_kats()` executes with **zero OS-random calls** prior to TCP socket bind. Every primitive (`ML-KEM-768` including the implicit-rejection digest `KAT_MLKEM768_IMPLICIT_REJECT_SS_SHA3_256`, `ML-KEM-1024`, `ML-DSA-65`, `SLH-DSA-SHAKE-128f`, `X-Wing`, and `RFC 10073`) runs from fixed seeds and compares outputs against pinned `SHA3-256` Known-Answer Digests.

Run the deterministic KAT suite and measure local p50/p95 latency in microseconds:

```bash
salus kat-bench --iterations 200
```

---

## 6. Normative and Scientific References

1. **NIST FIPS 203** (August 2024): *Module-Lattice-Based Key-Encapsulation Mechanism Standard (`ML-KEM`)*.
2. **NIST FIPS 204** (August 2024): *Module-Lattice-Based Digital Signature Standard (`ML-DSA`)*.
3. **NIST FIPS 205** (August 2024): *Stateless Hash-Based Digital Signature Standard (`SLH-DSA`)*.
4. **NIST SP 800-227** (September 2025): *Recommendations for Key-Encapsulation Mechanisms (`MAL-BIND-K-CT`, `MAL-BIND-K-PK`)*.
5. **Giacon, F., Heuer, F., & Poettering, B.** (*PKC 2018*): *"KEM Combiners"*, LNCS 10769, pp. 190–218.
6. **Bindel, N., Brendel, J., Fischlin, M., Goncalves, B., & Stebila, D.** (*PQCrypto 2019*): *"Hybrid Key Encapsulation Mechanisms and Authenticated Key Exchange"*, LNCS 11505.
7. **Barbosa, M., Connolly, D., Dao, Q., Grilo, A. B., Kelsey, J., Kwiatkowski, K., Schwabe, P., Westerbaan, B., et al.** (*IACR CiC 2024* / `draft-connolly-cfrg-xwing-kem-11`): *"X-Wing: The Hybrid KEM You've Been Looking For"*.
8. **Cremers, C., Dax, A., & Medinger, N.** (*ACM CCS 2024*): *"Keeping Up with the KEMs: Stronger Security Notions for KEMs and Automated Analysis of KEM-based Protocols"*.
9. **Bindel, N., Herath, U., McKague, M., & Stebila, D.** (*PQCrypto 2017*): *"Transitioning to a Quantum-Resistant Public Key Infrastructure"*, LNCS 10346.
10. **Cremers, C., Düzlü, S., Fiedler, R., Fischlin, M., & Janson, C.** (*IEEE S&P 2021*): *"BUFFing signature schemes beyond unforgeability and the case of post-quantum signatures"*.
11. **Devevey, J., Guerreau, M., & Roméas, T.** (*PQCrypto 2026*): *Formal EUF-CMA & Non-Separability Analysis of Pre-Hashed Composite Signatures*.
12. **IETF RFC 10073** (November 2026): *Composite ML-DSA for Use in X.509 Public Key Infrastructure and JOSE (`id-MLDSA65-Ed25519-SHA512`, OID `1.3.6.1.5.5.7.6.48`)*.
13. **IETF RFC 9964** (May 2026): *Algorithm Key Pair (`AKP`) Key Type for JOSE and COSE (`ML-DSA-44/65/87`, COSE `-48/-49/-50`, §6 JWK Thumbprint)*.
14. **IETF RFC 9864**: *Fully-Specified Algorithms for JOSE and COSE (`alg: "Ed25519"`)*.
15. **IETF RFC 9449**, **RFC 9700** (January 2025), **RFC 9126**, **RFC 9068**, and **RFC 8693**: *OAuth 2.0 DPoP, Security BCP, PAR, JWT Access Tokens & Token Exchange*.
16. **Schwabe, P., Stebila, D., & Wiggers, T.** (*ACM CCS 2020*): *"Post-Quantum TLS Without Handshake Signatures"* (KEMTLS).
17. **IETF `draft-ietf-httpbis-rfc6265bis-22`**, **W3C WCAG 2.2 SC 3.3.8 (Level AA)**, and **IETF RFC 9576–9578** (*Privacy Pass Architecture & Issuance Protocols*).
18. **Bernstein, D. J., Chou, T., & Kannwischer, M. J.** (*IACR TCHES 2025*): *"KyberSlash: Exploiting secret-dependent division timings in Kyber implementations"*.

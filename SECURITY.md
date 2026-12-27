# Security Policy

## Supported Versions

Security fixes and cryptographic advisories are published for the active `1.2.x` release line:

| Version | Supported | Notes |
|---|---|---|
| `1.2.x` | Yes | Active Auth 2027 Post-Quantum, OAuth 2.1, Client Lifecycle & Audience Allowlists series |
| `1.1.x` | Security fixes only | Upgrade recommended to `1.2.x` |
| `<= 1.0.x` | No | Legacy `v1.0.x` & pre-release development snapshots |

---

## Reporting a Vulnerability

**Do not open a public GitHub issue or public Pull Request for suspected security vulnerabilities.**

Report vulnerabilities privately through **GitHub Private Vulnerability Reporting** at:

`https://github.com/eriktonon/salus-iam-auth/security/advisories/new`

Include the following details in your report so maintainers can reproduce and triage the issue quickly:
1. Affected crate, binary, endpoint, or SQL migration (`kernel-*`, `iam-pqc-sdk`, `bc-*`, `iam-server`, `iam-worker`, or `migrations/V*`).
2. Step-by-step minimal reproduction (request payload, configuration flags, or Rust test case) without exposing production credentials.
3. Security impact assessment (for example: authentication bypass, signature verification flaw, cross-tenant IDOR, SSRF bypass, Zanzibar authorization graph bypass, or secret material leak).

### Coordinated Disclosure Targets

| Milestone | Target Window |
|---|---|
| Initial acknowledgment | Within `48 hours` |
| Technical triage and severity classification | Within `5 business days` |
| Remediation patch and advisory publication | Within `14 days` for Critical/High findings; `30 days` for Medium/Low findings |

---

## Cryptographic Scope

Salus IAM Auth combines standardized NIST Post-Quantum Cryptography with modern classical primitives in hybrid fail-closed constructions (`crates/kernel-pqc`, `crates/kernel-vault`, `crates/iam-pqc-sdk`):

| Security Layer | Active Algorithms & Parameters | Implementation Crates |
|---|---|---|
| **Transport TLS 1.3** | `X25519MLKEM768` hybrid post-quantum key exchange (`TLS 1.3` minimum, zero OpenSSL) | `rustls >= 0.23.46`, `tokio-rustls 0.26`, `aws-lc-rs` |
| **Envelope Encryption (KEK/DEK)** | `X25519 + ML-KEM-768 / ML-KEM-1024` -> `HKDF-SHA3-256` -> `AES-256-GCM` bound to canonical AAD `tenant_id \|\| purpose \|\| record_id`, anchored in HTTP KV v2 Vault (HashiCorp Vault / OpenBao) | `fips203 0.5` (NIST FIPS 203), `x25519-dalek 3.0`, `hkdf`, `aes-gcm` |
| **Composite S2S & Attestation Signatures** | `Ed25519 (64 B) + ML-DSA-65 (3,309 B)` with domain separation (`sovereign-iam-hybrid-jwt-v1`, `sovereign-iam-webhook-v1`, `sovereign-iam-bot-attest-v1`) | `fips204 0.5` (NIST FIPS 204), `ed25519-dalek 3.0` |
| **Classical OIDC JWS** | `EdDSA` (`Ed25519` strict verification, 3-part RFC 7519 JWTs for standard OIDC Relying Parties) | `ed25519-dalek 3.0` |
| **Immutable WORM Audit Anchors** | `SHA3-256` hash chain + Merkle Root signed with `Ed25519 + ML-DSA-65` and stateless hash-based `SLH-DSA-SHAKE-128f` (`17,088 B`, context `sovereign-iam-worm-anchor-v1`) | `slh-dsa 0.2` (NIST FIPS 205), `sha3`, `blake3` |
| **Password Hashing** | `Argon2id` (`64 MiB` memory, `t = 3` iterations, `p = 1` parallelism) behind an 8-slot memory semaphore (`<= 512 MiB` RAM ceiling) | `argon2 0.5` (`zeroize`) |
| **Secret Zeroization & Constant-Time Checks** | Automatic memory wiping on drop (`Zeroizing<T>`) and constant-time comparisons for bootstrap tokens, PKCE digests, and HMAC tags | `zeroize 1.8+`, `subtle 2.6` |

### Federation Upstream Trust Boundary

When federating identities from external providers (GitHub, Google, Microsoft Entra ID, Keycloak, or Active Directory LDAPS), upstream identity assertions are signed with the upstream provider's classical keys (`RS256` or `ES256`). Salus IAM Auth validates those assertions over TLS 1.3 and re-issues post-quantum hybrid `Ed25519 + ML-DSA-65` tokens to internal services, so end-to-end authentication assurance for a federated login remains bounded by the cryptographic strength and operational security of the configured upstream Identity Provider.

---

## Enforced Security Invariants

1. **Fail-Closed Startup KATs (`AD-02`):** Both `iam-server` and `iam-worker` execute NIST FIPS 203, FIPS 204, and FIPS 205 Known Answer Tests (`verify_nist_kats()`) prior to opening TCP listeners, aborting immediately on any vector failure.
2. **Bilateral Hybrid Token Verification (`AD-04`):** `iam-pqc-sdk::verify_hybrid_pqc_token` requires both `Ed25519::verify_strict` and `ML-DSA-65` signatures to succeed; corruption of either signature fails closed. Browser cookies carry only 256-bit opaque Phantom tokens (`sovereign_iam_sid`, `~135 B`, `HttpOnly; Secure; SameSite=Strict`), persisted exclusively as `SHA-256` digests.
3. **Strict OAuth 2.1 & Refresh Family Revocation (`AD-06`):** Implicit flow and `PKCE plain` are rejected. Authorization Code grants require `code_challenge_method = S256` and exact `redirect_uri` matching (`https://` or RFC 8252 loopback). Presenting an already-consumed `refresh_token` revokes the entire `family_id` and linked Phantom session atomically (`REFRESH_TOKEN_REUSE_DETECTED`).
4. **Anti-Auto-Merge Federation & Atomic SCIM 2.0 Offboarding (`AD-07`):** Federated subjects bind strictly by `(tenant_id, idp_id, issuer, immutable_sub)`. `auto_merge_by_email` is forbidden at both the domain layer (`422 AUTO_MERGE_FORBIDDEN`) and PostgreSQL (`CHECK (auto_merge_by_email = FALSE)`). SCIM deactivation (`active = false` or `DELETE`) revokes sessions, refresh tokens, and hybrid JTIs in a single ACID transaction.
5. **Pre-Database BotDefense & Proxy Anti-Spoofing (`AD-05`):** Public authentication routes require single-use `X-Bot-Attestation` verification before borrowing a PostgreSQL connection or Argon2id slot. `X-Forwarded-For` and `X-Real-Ip` are ignored unless `IAM_TRUST_PROXY_HEADERS=true` and the TCP peer IP belongs to `IAM_TRUSTED_PROXIES`.
6. **DNS-Pinned Anti-SSRF Outbound Guard (`AD-09`):** External HTTP calls execute exclusively through `kernel-http-guard::PublicWanClient`, blocking RFC 1918, loopback, link-local, CGNAT, cloud IMDS (`169.254.0.0/16`), IPv4-mapped IPv6, NAT64 (`64:ff9b::/96`), `.internal`/`.local` suffixes, and HTTP redirects.
7. **Multi-Tenant Isolation, WORM Ledger & Hardened Containers (`AD-03`, `AD-10`):** All SQL queries in `sqlx` are statically parameterized; PostgreSQL triggers (`audit.prevent_worm_mutation()`) and least-privilege roles (`V8`) forbid `UPDATE`, `DELETE`, and `TRUNCATE` on `audit.*`; runtime containers run rootless (`10001:10001`) on a read-only root filesystem (`cap_drop: [ALL]`, `no-new-privileges:true`, Full RELRO, `BIND_NOW`, non-executable stack).

For the line-by-line white-box audit checklist and remediation evidence, see [docs/security-audit-report.md](docs/security-audit-report.md).

# ADR: Salus IAM Auth as the Sovereign IAM API facade and Aegis as RP/PEP

- **Status:** Accepted
- **Date:** 2026-12-17
- **Product:** Salus IAM Auth (runtime `sovereign-iam`, license [Apache-2.0](../../../LICENSE), repository `https://github.com/eriktonon/salus-iam-auth.git`)

## Context

Aegis Platform v2 authenticated locally with cookie `aegis_session` and token `AegisHybridPQC` (`aegis-hybrid-sig-v1`). Salus IAM Auth issues `SovereignHybridPQC` (`sovereign-iam-hybrid-jwt-v1`). The domain contexts do not verify each other. Because the Salus Hosted Login UI remains on the Roadmap (`GET /oauth2/authorize` responds `401` JSON without an active Phantom session) and a hybrid token of `~5.2 KB` does not fit in an RFC 6265 cookie, the web consumer operates through a BFF.

## Decision

1. **Salus IAM Auth** is the public product and API name. Internal crate identifiers, cookie `sovereign_iam_sid`, URNs and ports `:8460..8469` remain unchanged for runtime compatibility.
2. Consumer applications such as Aegis act exclusively as **Relying Party + Policy Enforcement Point (PEP)**. Session issuance, password hashing, federation and token minting leave the consumer backend after a dual-run period.
3. In the browser, the consumer keeps a same-origin BFF on its own control plane; the application cookie then represents only the opaque BFF session, never an autonomous IdP.
4. On S2S and human APIs, services accept 3-part Bearer `EdDSA` or 4-part `SovereignHybridPQC`, validated offline according to the crate contract [crates/iam-pqc-sdk](../../../crates/iam-pqc-sdk/src/lib.rs) (`verify_eddsa_oidc_jwt` and `verify_hybrid_pqc_token`). When a legacy consumer workspace still uses `dalek 2.x`, it may wrap the same bilateral verification protocol in a dedicated PEP crate until the upgrade to `dalek 3.0.0` is complete.
5. Identity authorization and organizational relations query `Check` on Salus IAM Auth (`:8460` REST or `:8461` gRPC). Local resource invariants (RLS, domain-specific OPA policies) remain in the consumer service.
6. Hosted Login UI is planned for Phase 3 (Roadmap). Until then, login operates in headless mode via a BFF integrated with `BotDefensePort`.
7. Migration of existing consumers occurs under a dual-run flag (`AEGIS_AUTH_LEGACY`) until every S2S runner exchanges tokens on Salus via RFC 8693.

## Consequences

- The verification middleware on consumer services remains active and fail-closed, delegating issuance to Salus IAM Auth.
- Consumer-specific artifact provenance cryptographic signatures remain independent of the `sovereign-iam-hybrid-jwt-v1` context.
- New services consume the contract documented in [../contracts/salus-consumer-contract.md](../contracts/salus-consumer-contract.md) directly.

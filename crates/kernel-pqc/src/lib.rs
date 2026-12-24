#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod adapters;
pub mod application;
pub mod domain;

pub use adapters::tls::{
    build_pqc_crypto_provider, build_pqc_tls_client_config, build_pqc_tls_server_config,
};
pub use application::anchor::{
    SLH_DSA_SHAKE_128F_N, SLH_DSA_SHAKE_128F_PK_LEN, SLH_DSA_SHAKE_128F_SIG_LEN, WormAnchorReceipt,
    WormAnchorSigner,
};
pub use application::kat::{
    KatFaultInjection, KatReport, verify_nist_kats, verify_nist_kats_with_probe,
};
pub use application::kem::{
    HybridEncapsulation, HybridKem, HybridKemKeyPair, HybridKemPublicKey, MLKEM768_CT_LEN,
    MLKEM768_DK_LEN, MLKEM768_EK_LEN, MLKEM1024_CT_LEN, MLKEM1024_DK_LEN, MLKEM1024_EK_LEN,
    MlKemVariant,
};
pub use application::seed::{
    MIN_PQC_MASTER_SEED_BYTES, MIN_SEED_INPUT_ENTROPY_BYTES, derive_master_seed_from_vault_token,
    derive_seed_32, fill_os_random, load_pqc_master_seed, parse_pqc_master_seed_hex,
};
pub use application::signer::{
    HybridSignature, HybridSigner, HybridVerifyingKey, MLDSA65_PRIVKEY_LEN, MLDSA65_PUBKEY_LEN,
    MLDSA65_SIG_LEN,
};
pub use application::tokens::{
    EdDsaJwtHeader, HybridJwtHeader, JwtClaims, sign_eddsa_jwt, sign_hybrid_pqc_token,
};
pub use domain::cbom::{
    CbomComponent, CbomCryptoProperties, CbomDocument, CbomKeyAsset, generate_cyclonedx_cbom,
};
pub use domain::envelope::{
    AES_GCM_NONCE_LEN, ENVELOPE_VERSION_V1, PqcSealedEnvelope, RawSealedParts,
    canonical_envelope_aad,
};
pub use domain::error::PqcError;
pub use domain::suites::{
    CTX_BOT_ATTEST, CTX_HYBRID_JWT, CTX_WEBHOOK_SIG, CTX_WORM_ANCHOR, CryptoSuiteRegistry,
    DALEK_VERSION, PqcCompositeJwk, PqcJwksDocument, PqcPostureResponse, SUITE_ANCHOR_SLH,
    SUITE_KEM_768, SUITE_KEM_1024, SUITE_SIG_EDDSA, SUITE_SIG_HYBRID, SUITE_TLS_HYBRID,
    StandardJwksDocument, StandardOidcJwk, SuiteStatus,
};

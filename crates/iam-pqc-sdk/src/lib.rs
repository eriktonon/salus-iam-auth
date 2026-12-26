#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod application;
pub mod domain;

pub use application::dpop_verifier::{VerifiedDpopProof, canonicalize_dpop_htu, verify_dpop_proof};
pub use application::eddsa_verifier::verify_eddsa_oidc_jwt;
pub use application::hybrid_verifier::{verify_hybrid_pqc_token, verify_pqc_access_token};
#[allow(deprecated)]
pub use application::worm_verifier::verify_worm_payload_receipt;
pub use application::worm_verifier::{
    WormBatchAnchorProof, build_canonical_worm_batch_transcript, verify_worm_batch_anchor_proof,
    verify_worm_payload_receipt_pinned,
};
pub use application::zookie_guard::{
    AUTHZ_ZOOKIE_HEADER, CausalReadRoute, ZookieConsistencyHelper,
};
pub use domain::options::{SdkVerifyError, TokenVerificationOptions};

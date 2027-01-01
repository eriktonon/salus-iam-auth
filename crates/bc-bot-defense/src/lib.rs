#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod adapters;
pub mod application;
pub mod domain;

pub use adapters::http_tier2::HttpExternalChallengeVerifier;
pub use adapters::memory_store::{
    InMemoryDeviceKeyRegistry, InMemoryNonceReplayStore, InMemoryRiskPolicyStore,
};
pub use adapters::pg_store::{PgDefenseRepository, PostgresDistributedRateLimiter};
pub use application::circuit_breaker::{CircuitBreakerState, Tier2CircuitBreaker};
pub use application::hmac_nonce::HmacChallengeAuthority;
pub use application::rate_limiter::{SharedMemoryDistributedRateLimiter, SlidingWindowRateLimiter};
pub use application::service::BotDefenseService;
pub use application::tier1_attestation::{
    build_device_attestation_transcript, build_privacy_pass_transcript,
    compute_composite_key_thumbprint, issue_privacy_pass_token, verify_tier1_device_attestation,
    verify_tier1_privacy_pass,
};
pub use domain::models::{
    BotAttestationTicket, ClientCapability, DefenseMode, DefenseProof, DefenseRequestContext,
    DefenseTier, DefenseVerdict, EnrolledDeviceKey, ExternalVerifierKind, IssueChallengeInput,
    IssuedChallenge, NonceKind, ProtectedAction, TenantRiskPolicy, VerifiedAttestation,
    VerifyProofInput, WanOutageFallback,
};
pub use domain::ports::{
    BotDefensePort, ConsumeNonceRecord, DeviceKeyRegistryPort, ExternalChallengeVerifierPort,
    NonceReplayStorePort, RateEvaluation, RateLimiterPort, RiskPolicyRepositoryPort,
};

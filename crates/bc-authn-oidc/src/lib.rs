#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod adapters;
pub mod application;
pub mod domain;

pub use adapters::memory_repo::InMemoryAuthnRepository;
pub use adapters::pg_repo::PgAuthnRepository;
pub use application::argon2_bulkhead::Argon2Bulkhead;
pub use application::authn_service::{AuthnService, LoginInput, LoginOutcome, RegisterInput};
pub use application::oauth21_service::OAuth21Service;
pub use application::passkey_ceremony::{
    COSE_ALG_EDDSA, COSE_ALG_ES256, COSE_ALG_MLDSA65, MAX_ACTIVE_PASSKEY_CEREMONIES,
    PasskeyChallengeIssued, PasskeyCredParam, PasskeyUserEntity, default_pqc_pub_key_cred_params,
};
pub use application::passkey_crypto::{
    DecodedPasskeyPublicKey, build_authenticator_data, decode_cose_okp_ed25519_pubkey,
    decode_cose_passkey_pubkey, encode_cose_akp_mldsa65_pubkey, encode_cose_okp_ed25519_pubkey,
    verify_passkey_signature,
};
pub use application::passkeys::{
    PasskeyAuthFinishInput, PasskeyRegisterFinishInput, PasskeyService,
};
pub use application::token_grants::{
    GRANT_TOKEN_EXCHANGE, TOKEN_TYPE_MLDSA65_JWS, TOKEN_TYPE_PQC_COMPOSITE_JWS,
    TOKEN_TYPE_PQC_HYBRID, compute_oidc_at_hash_s512,
};
pub use application::totp::{
    generate_totp_code_6, verify_totp_code_6, verify_totp_code_6_returning_step,
};
pub use domain::models::{
    AuthenticatedPrincipalView, IssuedPhantomCookie, NewPasskeyCredential, NewPhantomSession,
    NewPrincipalInput, OidcPrincipalClaims, PHANTOM_SESSION_COOKIE_NAME, PasskeyCredentialRecord,
    PhantomSessionRecord, PrincipalKind, PrincipalRecord, PrincipalStatus,
    build_phantom_set_cookie_header, build_phantom_set_cookie_header_with_policy,
    extract_phantom_cookie_token, sha256_hex_digest,
};
pub use domain::oauth_models::{
    AuthCodeRecord, AuthorizationCodeRecord, AuthorizeCodeInput, AuthorizeCodeIssued,
    IntrospectionOutput, OAuthClientContext, OidcConsentRecord, ParCreatedOutput, ParRecord,
    ParRequestInput, ParRequestRecord, RefreshRotationOutcome, RefreshTokenRecord,
    RotateRefreshInput, TokenFormat, TokenGrantInput, TokenIssuedOutput,
};
pub use domain::ports::{
    AuthnRepository, AuthnRepository as AuthnRepositoryPort, TenantOAuthContextPort,
};

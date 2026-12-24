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
pub use application::passkey_crypto::{
    build_authenticator_data, decode_cose_okp_ed25519_pubkey, encode_cose_okp_ed25519_pubkey,
};
pub use application::passkeys::{
    PasskeyAuthFinishInput, PasskeyChallengeIssued, PasskeyRegisterFinishInput, PasskeyService,
};
pub use application::totp::{generate_totp_code_6, verify_totp_code_6};
pub use domain::models::{
    AuthenticatedPrincipalView, IssuedPhantomCookie, NewPasskeyCredential, NewPhantomSession,
    NewPrincipalInput, PHANTOM_SESSION_COOKIE_NAME, PasskeyCredentialRecord, PhantomSessionRecord,
    PrincipalKind, PrincipalRecord, PrincipalStatus, build_phantom_set_cookie_header,
    extract_phantom_cookie_token, sha256_hex_digest,
};
pub use domain::oauth_models::{
    AuthorizationCodeRecord, AuthorizeCodeInput, AuthorizeCodeIssued, IntrospectionOutput,
    OAuthClientContext, ParCreatedOutput, ParRequestInput, ParRequestRecord,
    RefreshRotationOutcome, RefreshTokenRecord, RotateRefreshInput, TokenFormat, TokenGrantInput,
    TokenIssuedOutput,
};
pub use domain::ports::{AuthnRepository, TenantOAuthContextPort};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signature as EdSignature, VerifyingKey};
use kernel_pqc::{MLDSA65_SIG_LEN, fill_os_random, verify_mldsa65_raw};
use kernel_types::{KernelError, PrincipalId, SessionId, TenantId};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub use crate::application::passkey_cose::{
    DecodedPasskeyPublicKey, decode_cose_okp_ed25519_pubkey, decode_cose_passkey_pubkey,
    encode_cose_akp_mldsa65_pubkey, encode_cose_okp_ed25519_pubkey,
};
use crate::domain::models::{
    IssuedPhantomCookie, NewPhantomSession, build_phantom_set_cookie_header, sha256_hex_digest,
};
use crate::domain::ports::AuthnRepository;

pub const FLAG_USER_PRESENT: u8 = 0x01;
pub const FLAG_USER_VERIFIED: u8 = 0x04;

/// Verifies either an `Ed25519` (`64 B`) or `ML-DSA-65` (`3309 B`) WebAuthn assertion signature (`F-16`).
pub fn verify_passkey_signature(
    pubkey: &DecodedPasskeyPublicKey,
    signed_payload: &[u8],
    sig_bytes: &[u8],
) -> Result<Vec<String>, KernelError> {
    match pubkey {
        DecodedPasskeyPublicKey::Ed25519(pk_bytes) => {
            let vk = VerifyingKey::from_bytes(pk_bytes)
                .map_err(|_| KernelError::Unauthorized("invalid stored Passkey key".to_owned()))?;
            let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
                KernelError::Unauthorized("Ed25519 Passkey signature must be 64 B".to_owned())
            })?;
            vk.verify_strict(signed_payload, &EdSignature::from_bytes(&sig_arr))
                .map_err(|_| {
                    KernelError::Unauthorized(
                        "Passkey Ed25519 cryptographic verification failed".to_owned(),
                    )
                })?;
            Ok(vec!["passkey".to_owned(), "hwk".to_owned()])
        }
        DecodedPasskeyPublicKey::MlDsa65(pk_bytes) => {
            if sig_bytes.len() != MLDSA65_SIG_LEN {
                return Err(KernelError::Unauthorized(format!(
                    "ML-DSA-65 Passkey signature must be {MLDSA65_SIG_LEN} B"
                )));
            }
            verify_mldsa65_raw(pk_bytes, signed_payload, b"", sig_bytes).map_err(|_| {
                KernelError::Unauthorized(
                    "Passkey ML-DSA-65 cryptographic verification failed".to_owned(),
                )
            })?;
            Ok(vec![
                "passkey".to_owned(),
                "hwk".to_owned(),
                "pqc".to_owned(),
            ])
        }
    }
}

#[must_use]
pub fn build_authenticator_data(rp_id: &str, user_verified: bool, sign_count: u32) -> Vec<u8> {
    let mut data = Vec::with_capacity(37);
    data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    let flags = if user_verified {
        FLAG_USER_PRESENT | FLAG_USER_VERIFIED
    } else {
        FLAG_USER_PRESENT
    };
    data.push(flags);
    data.extend_from_slice(&sign_count.to_be_bytes());
    data
}

#[derive(Debug, Deserialize)]
struct WebAuthnClientData {
    #[serde(rename = "type")]
    ceremony_type: String,
    challenge: String,
    origin: String,
}

pub(crate) fn verify_client_and_auth_data(
    expected_challenge_b64u: &str,
    expected_rp_id: &str,
    expected_origin: &str,
    expected_type: &str,
    client_data_b64u: &str,
    auth_data_b64u: &str,
) -> Result<(Vec<u8>, Vec<u8>, u32), KernelError> {
    let client_raw = URL_SAFE_NO_PAD
        .decode(client_data_b64u)
        .map_err(|_| KernelError::Unauthorized("invalid clientDataJSON b64u".to_owned()))?;
    let parsed: WebAuthnClientData = serde_json::from_slice(&client_raw)
        .map_err(|_| KernelError::Unauthorized("malformed clientDataJSON".to_owned()))?;
    if parsed.ceremony_type != expected_type || parsed.origin != expected_origin {
        return Err(KernelError::Unauthorized(
            "WebAuthn origin or type mismatch".to_owned(),
        ));
    }
    if !bool::from(
        parsed
            .challenge
            .as_bytes()
            .ct_eq(expected_challenge_b64u.as_bytes()),
    ) {
        return Err(KernelError::Unauthorized(
            "WebAuthn challenge mismatch".to_owned(),
        ));
    }
    let auth_raw = URL_SAFE_NO_PAD
        .decode(auth_data_b64u)
        .map_err(|_| KernelError::Unauthorized("invalid authenticatorData b64u".to_owned()))?;
    if auth_raw.len() < 37 {
        return Err(KernelError::Unauthorized(
            "authenticatorData < 37 bytes".to_owned(),
        ));
    }
    let expected_rp_hash = Sha256::digest(expected_rp_id.as_bytes());
    if !bool::from(auth_raw[..32].ct_eq(expected_rp_hash.as_slice())) {
        return Err(KernelError::Unauthorized(
            "WebAuthn rpIdHash mismatch".to_owned(),
        ));
    }
    let flags = auth_raw[32];
    if (flags & (FLAG_USER_PRESENT | FLAG_USER_VERIFIED))
        != (FLAG_USER_PRESENT | FLAG_USER_VERIFIED)
    {
        return Err(KernelError::Unauthorized(
            "WebAuthn UP+UV flags required".to_owned(),
        ));
    }
    let count = u32::from_be_bytes([auth_raw[33], auth_raw[34], auth_raw[35], auth_raw[36]]);
    Ok((client_raw, auth_raw, count))
}

pub(crate) async fn mint_phantom_cookie_session(
    repo: &dyn AuthnRepository,
    tenant_id: TenantId,
    principal_id: PrincipalId,
    amr: Vec<String>,
    ttl_seconds: i64,
    client_ip: Option<String>,
    now: DateTime<Utc>,
) -> Result<IssuedPhantomCookie, KernelError> {
    let mut raw_bytes = [0u8; 32];
    fill_os_random(&mut raw_bytes);
    let raw_token = URL_SAFE_NO_PAD.encode(raw_bytes);
    let token_sha256 = sha256_hex_digest(&raw_token);
    let clamped_ttl = ttl_seconds.clamp(300, 86_400);
    let expires_at = now + Duration::seconds(clamped_ttl);

    let session = repo
        .create_phantom_session(NewPhantomSession {
            id: SessionId::new(),
            tenant_id,
            principal_id,
            token_sha256,
            amr,
            scopes: vec![
                "openid".to_owned(),
                "profile".to_owned(),
                "email".to_owned(),
            ],
            transport_pqc_suite: "X25519MLKEM768".to_owned(),
            client_ip,
            issued_at: now,
            expires_at,
        })
        .await?;
    let set_cookie_header = build_phantom_set_cookie_header(&raw_token, clamped_ttl)?;
    Ok(IssuedPhantomCookie {
        raw_token,
        set_cookie_header,
        session,
    })
}

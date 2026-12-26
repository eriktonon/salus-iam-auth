use ed25519_dalek::{Signature as EdSignature, Signer as EdSigner, SigningKey, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer as PqcSigner, Verifier as PqcVerifier};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::application::signer::{MLDSA65_PRIVKEY_LEN, MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN};
use crate::domain::error::PqcError;

/// Exact RFC 10073 domain separator (`32` B).
pub const RFC10073_PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
/// Exact RFC 10073 algorithm label for `id-MLDSA65-Ed25519-SHA512` (`30` B, OID `1.3.6.1.5.5.7.6.48`).
pub const RFC10073_LABEL_MLDSA65_ED25519_SHA512: &[u8; 30] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
/// Composite public key size: `pk_mldsa (1952 B) || composite_ed25519_pub (32 B)` = `1984` B.
pub const RFC10073_COMPOSITE_PK_LEN: usize = MLDSA65_PUBKEY_LEN + 32;
/// Composite signature size: `sig_mldsa (3309 B) || sig_ed (64 B)` = `3373` B.
pub const RFC10073_COMPOSITE_SIG_LEN: usize = MLDSA65_SIG_LEN + 64;

/// Builds the RFC 10073 pre-hashed representative message:
/// `M' = PREFIX || LABEL || [ctx.len() as u8] || ctx || SHA-512(msg)`.
pub fn build_rfc10073_representative_message(msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, PqcError> {
    let ctx_len = u8::try_from(ctx.len()).map_err(|_| {
        PqcError::InvalidInput("RFC 10073 context must not exceed 255 bytes".to_owned())
    })?;
    let ph = Sha512::digest(msg);
    let mut m_prime = Vec::with_capacity(32 + 30 + 1 + ctx.len() + 64);
    m_prime.extend_from_slice(RFC10073_PREFIX);
    m_prime.extend_from_slice(RFC10073_LABEL_MLDSA65_ED25519_SHA512);
    m_prime.push(ctx_len);
    m_prime.extend_from_slice(ctx);
    m_prime.extend_from_slice(&ph);
    Ok(m_prime)
}

/// Produces a hedged RFC 10073 `id-MLDSA65-Ed25519-SHA512` composite signature (`3373` B).
pub(crate) fn rfc10073_sign_hedged(
    mldsa65_sk_bytes: &[u8],
    composite_ed25519_sk: &SigningKey,
    msg: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, PqcError> {
    let m_prime = build_rfc10073_representative_message(msg, ctx)?;
    let sk_arr = Zeroizing::new(
        <[u8; MLDSA65_PRIVKEY_LEN]>::try_from(mldsa65_sk_bytes)
            .map_err(|_| PqcError::Signing("invalid ML-DSA-65 sk length".to_owned()))?,
    );
    let pqc_sk = ml_dsa_65::PrivateKey::try_from_bytes(*sk_arr)
        .map_err(|e| PqcError::Signing(format!("ML-DSA-65 sk parse: {e}")))?;
    let sig_mldsa = pqc_sk
        .try_sign(&m_prime, RFC10073_LABEL_MLDSA65_ED25519_SHA512)
        .map_err(|e| PqcError::Signing(format!("RFC 10073 ML-DSA-65 sign: {e}")))?;
    let sig_ed = composite_ed25519_sk.sign(&m_prime).to_bytes();

    let mut out = Vec::with_capacity(RFC10073_COMPOSITE_SIG_LEN);
    out.extend_from_slice(&sig_mldsa);
    out.extend_from_slice(&sig_ed);
    Ok(out)
}

/// Produces a deterministic RFC 10073 `id-MLDSA65-Ed25519-SHA512` composite signature (`3373` B)
/// using a fixed 32-byte ML-DSA signing randomness seed (used exclusively for NIST ACVP / KAT verification).
pub(crate) fn rfc10073_sign_deterministic(
    mldsa65_sk_bytes: &[u8],
    composite_ed25519_sk: &SigningKey,
    mldsa_rnd: &[u8; 32],
    msg: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, PqcError> {
    let m_prime = build_rfc10073_representative_message(msg, ctx)?;
    let sk_arr = Zeroizing::new(
        <[u8; MLDSA65_PRIVKEY_LEN]>::try_from(mldsa65_sk_bytes)
            .map_err(|_| PqcError::Signing("invalid ML-DSA-65 sk length".to_owned()))?,
    );
    let pqc_sk = ml_dsa_65::PrivateKey::try_from_bytes(*sk_arr)
        .map_err(|e| PqcError::Signing(format!("ML-DSA-65 sk parse: {e}")))?;
    let sig_mldsa = pqc_sk
        .try_sign_with_seed(mldsa_rnd, &m_prime, RFC10073_LABEL_MLDSA65_ED25519_SHA512)
        .map_err(|e| PqcError::Signing(format!("RFC 10073 deterministic ML-DSA-65 sign: {e}")))?;
    let sig_ed = composite_ed25519_sk.sign(&m_prime).to_bytes();

    let mut out = Vec::with_capacity(RFC10073_COMPOSITE_SIG_LEN);
    out.extend_from_slice(&sig_mldsa);
    out.extend_from_slice(&sig_ed);
    Ok(out)
}

/// Verifies a non-separable RFC 10073 `id-MLDSA65-Ed25519-SHA512` signature (`3373` B) against a `1984`-byte composite public key.
/// Fails closed if EITHER `ML-DSA-65` OR `Ed25519` strict verification fails.
pub fn rfc10073_verify(
    composite_pk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    composite_sig: &[u8],
) -> Result<(), PqcError> {
    if composite_pk.len() != RFC10073_COMPOSITE_PK_LEN {
        return Err(PqcError::InvalidInput(format!(
            "RFC 10073 composite public key must be {RFC10073_COMPOSITE_PK_LEN} B, got {}",
            composite_pk.len()
        )));
    }
    if composite_sig.len() != RFC10073_COMPOSITE_SIG_LEN {
        return Err(PqcError::Verification(format!(
            "RFC 10073 composite signature must be {RFC10073_COMPOSITE_SIG_LEN} B, got {}",
            composite_sig.len()
        )));
    }

    let m_prime = build_rfc10073_representative_message(msg, ctx)?;
    verify_mldsa65_raw(
        &composite_pk[..MLDSA65_PUBKEY_LEN],
        &m_prime,
        RFC10073_LABEL_MLDSA65_ED25519_SHA512,
        &composite_sig[..MLDSA65_SIG_LEN],
    )?;

    let mut ed_pk_arr = [0u8; 32];
    ed_pk_arr.copy_from_slice(&composite_pk[MLDSA65_PUBKEY_LEN..]);
    let mut ed_sig_arr = [0u8; 64];
    ed_sig_arr.copy_from_slice(&composite_sig[MLDSA65_SIG_LEN..]);

    let ed_vk = VerifyingKey::from_bytes(&ed_pk_arr)
        .map_err(|e| PqcError::Verification(format!("RFC 10073 Ed25519 vk parse: {e}")))?;
    ed_vk
        .verify_strict(&m_prime, &EdSignature::from_bytes(&ed_sig_arr))
        .map_err(|_| {
            PqcError::Verification("RFC 10073 Ed25519 strict verification failed".to_owned())
        })
}

/// Verifies a standalone NIST FIPS 204 `ML-DSA-65` signature (`3309` B) against a `1952`-byte public key.
pub fn verify_mldsa65_raw(
    pk_bytes: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig_bytes: &[u8],
) -> Result<(), PqcError> {
    let pk_arr: [u8; MLDSA65_PUBKEY_LEN] = pk_bytes.try_into().map_err(|_| {
        PqcError::InvalidInput(format!(
            "ML-DSA-65 public key must be {MLDSA65_PUBKEY_LEN} B"
        ))
    })?;
    let sig_arr: [u8; MLDSA65_SIG_LEN] = sig_bytes.try_into().map_err(|_| {
        PqcError::Verification(format!("ML-DSA-65 signature must be {MLDSA65_SIG_LEN} B"))
    })?;
    let pqc_pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
        .map_err(|e| PqcError::Verification(format!("ML-DSA-65 pk parse: {e}")))?;
    if !pqc_pk.verify(msg, &sig_arr, ctx) {
        return Err(PqcError::Verification(
            "ML-DSA-65 signature verification failed".to_owned(),
        ));
    }
    Ok(())
}

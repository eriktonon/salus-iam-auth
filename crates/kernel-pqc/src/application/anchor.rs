use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use slh_dsa::{Shake128f, Signature, SigningKey, VerifyingKey};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::application::seed::{MIN_PQC_MASTER_SEED_BYTES, derive_seed_32, fill_os_random};
use crate::domain::error::PqcError;
use crate::domain::suites::{CTX_WORM_ANCHOR, SUITE_ANCHOR_SLH};

pub const SLH_DSA_SHAKE_128F_N: usize = 16;
pub const SLH_DSA_SHAKE_128F_PK_LEN: usize = 32;
pub const SLH_DSA_SHAKE_128F_SIG_LEN: usize = 17_088;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WormAnchorReceipt {
    pub suite_id: String,
    pub key_id: String,
    pub blake3_hex: String,
    pub sha3_256_hex: String,
    pub slh_dsa_pub_b64u: String,
    pub slh_dsa_sig_b64u: String,
}

/// Long-term stateless hash-based WORM anchor signer using NIST FIPS 205 `SLH-DSA-SHAKE-128f` (`AD-02`, `AD-10`).
pub struct WormAnchorSigner {
    key_id: String,
    signing_key: SigningKey<Shake128f>,
    verifying_key: VerifyingKey<Shake128f>,
}

impl WormAnchorSigner {
    #[must_use]
    pub fn generate(key_id: impl Into<String>) -> Self {
        let mut sk_seed = Zeroizing::new([0u8; SLH_DSA_SHAKE_128F_N]);
        let mut sk_prf = Zeroizing::new([0u8; SLH_DSA_SHAKE_128F_N]);
        let mut pk_seed = [0u8; SLH_DSA_SHAKE_128F_N];
        fill_os_random(sk_seed.as_mut());
        fill_os_random(sk_prf.as_mut());
        fill_os_random(&mut pk_seed);

        Self::from_deterministic_seeds(key_id, &sk_seed, &sk_prf, &pk_seed)
    }

    pub fn from_master_seed(
        key_id: impl Into<String>,
        master_seed: &[u8],
    ) -> Result<Self, PqcError> {
        if master_seed.len() < MIN_PQC_MASTER_SEED_BYTES {
            return Err(PqcError::InvalidInput(format!(
                "PQC master seed must be at least {MIN_PQC_MASTER_SEED_BYTES} bytes, got {}",
                master_seed.len()
            )));
        }
        let kid = key_id.into();
        let salt = b"sovereign-iam-slh-dsa-master-v1";
        let s1 = derive_seed_32(salt, master_seed, format!("{kid}|sk_seed").as_bytes())?;
        let s2 = derive_seed_32(salt, master_seed, format!("{kid}|sk_prf").as_bytes())?;
        let s3 = derive_seed_32(salt, master_seed, format!("{kid}|pk_seed").as_bytes())?;
        let mut sk_seed = Zeroizing::new([0u8; SLH_DSA_SHAKE_128F_N]);
        let mut sk_prf = Zeroizing::new([0u8; SLH_DSA_SHAKE_128F_N]);
        let mut pk_seed = [0u8; SLH_DSA_SHAKE_128F_N];
        sk_seed.copy_from_slice(&s1[..SLH_DSA_SHAKE_128F_N]);
        sk_prf.copy_from_slice(&s2[..SLH_DSA_SHAKE_128F_N]);
        pk_seed.copy_from_slice(&s3[..SLH_DSA_SHAKE_128F_N]);
        Ok(Self::from_deterministic_seeds(
            kid, &sk_seed, &sk_prf, &pk_seed,
        ))
    }

    #[must_use]
    pub fn from_deterministic_seeds(
        key_id: impl Into<String>,
        sk_seed: &[u8; SLH_DSA_SHAKE_128F_N],
        sk_prf: &[u8; SLH_DSA_SHAKE_128F_N],
        pk_seed: &[u8; SLH_DSA_SHAKE_128F_N],
    ) -> Self {
        let signing_key = SigningKey::<Shake128f>::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
        let verifying_key = slh_dsa::signature::Keypair::verifying_key(&signing_key);
        Self {
            key_id: key_id.into(),
            signing_key,
            verifying_key,
        }
    }

    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    #[must_use]
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.verifying_key.to_vec()
    }

    #[must_use]
    pub fn public_key_b64u(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.verifying_key.to_vec())
    }

    /// Signs a canonical Merkle WORM transcript directly with `SLH-DSA-SHAKE-128f` (`17088` B).
    pub fn sign_raw_transcript(&self, transcript: &[u8]) -> Result<Vec<u8>, PqcError> {
        let mut opt_rand = Zeroizing::new([0u8; SLH_DSA_SHAKE_128F_N]);
        fill_os_random(opt_rand.as_mut());
        let sig = self
            .signing_key
            .try_sign_with_context(transcript, CTX_WORM_ANCHOR, Some(opt_rand.as_ref()))
            .map_err(|e| PqcError::Signing(format!("SLH-DSA-SHAKE-128f sign failed: {e}")))?;
        Ok(sig.to_vec())
    }

    pub fn verify_raw_transcript(
        public_key_bytes: &[u8],
        transcript: &[u8],
        sig_bytes: &[u8],
    ) -> Result<(), PqcError> {
        if sig_bytes.len() != SLH_DSA_SHAKE_128F_SIG_LEN {
            return Err(PqcError::Verification(format!(
                "SLH-DSA-SHAKE-128f signature must be {SLH_DSA_SHAKE_128F_SIG_LEN} B, got {}",
                sig_bytes.len()
            )));
        }
        let vk = VerifyingKey::<Shake128f>::try_from(public_key_bytes)
            .map_err(|e| PqcError::Verification(format!("SLH-DSA vk parse: {e}")))?;
        let sig = Signature::<Shake128f>::try_from(sig_bytes)
            .map_err(|e| PqcError::Verification(format!("SLH-DSA sig parse: {e}")))?;
        vk.try_verify_with_context(transcript, CTX_WORM_ANCHOR, &sig)
            .map_err(|_| {
                PqcError::Verification("SLH-DSA-SHAKE-128f verification failed".to_owned())
            })
    }

    pub fn anchor_payload(&self, payload: &[u8]) -> Result<WormAnchorReceipt, PqcError> {
        let blake3_hash = blake3::hash(payload);
        let sha3_hash = Sha3_256::digest(payload);
        let transcript = build_anchor_transcript(blake3_hash.as_bytes(), &sha3_hash);
        let sig_bytes = self.sign_raw_transcript(&transcript)?;

        Ok(WormAnchorReceipt {
            suite_id: SUITE_ANCHOR_SLH.to_owned(),
            key_id: self.key_id.clone(),
            blake3_hex: blake3_hash.to_hex().to_string(),
            sha3_256_hex: hex::encode(sha3_hash),
            slh_dsa_pub_b64u: self.public_key_b64u(),
            slh_dsa_sig_b64u: URL_SAFE_NO_PAD.encode(sig_bytes),
        })
    }

    pub fn verify_receipt(
        public_key_bytes: &[u8],
        payload: &[u8],
        receipt: &WormAnchorReceipt,
    ) -> Result<(), PqcError> {
        if receipt.suite_id != SUITE_ANCHOR_SLH {
            return Err(PqcError::Verification(format!(
                "unsupported WORM receipt suite_id '{}' (expected {SUITE_ANCHOR_SLH})",
                receipt.suite_id
            )));
        }
        let receipt_pub = URL_SAFE_NO_PAD
            .decode(&receipt.slh_dsa_pub_b64u)
            .map_err(|e| PqcError::Verification(format!("SLH-DSA pub b64u decode: {e}")))?;
        if !bool::from(receipt_pub.as_slice().ct_eq(public_key_bytes)) {
            return Err(PqcError::Verification(
                "SLH-DSA public key mismatch against receipt".to_owned(),
            ));
        }

        let expected_blake3 = blake3::hash(payload);
        let expected_sha3 = Sha3_256::digest(payload);
        let exp_b3_hex = expected_blake3.to_hex();
        let exp_s3_hex = hex::encode(expected_sha3);
        if !bool::from(receipt.blake3_hex.as_bytes().ct_eq(exp_b3_hex.as_bytes()))
            || !bool::from(receipt.sha3_256_hex.as_bytes().ct_eq(exp_s3_hex.as_bytes()))
        {
            return Err(PqcError::Verification(
                "WORM digest mismatch (BLAKE3 or SHA3-256)".to_owned(),
            ));
        }
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(&receipt.slh_dsa_sig_b64u)
            .map_err(|e| PqcError::Verification(format!("SLH-DSA sig b64u decode: {e}")))?;
        let transcript = build_anchor_transcript(expected_blake3.as_bytes(), &expected_sha3);
        Self::verify_raw_transcript(public_key_bytes, &transcript, &sig_bytes)
    }
}

fn build_anchor_transcript(blake3_bytes: &[u8; 32], sha3_bytes: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(24 + 32 + sha3_bytes.len());
    msg.extend_from_slice(b"sovereign-iam-worm-v1|");
    msg.extend_from_slice(blake3_bytes);
    msg.extend_from_slice(sha3_bytes);
    msg
}

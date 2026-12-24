use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signer, SigningKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as PqcSigner};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

use crate::application::seed::{derive_seed_32, fill_os_random};
pub use crate::application::verifier::{HybridSignature, HybridVerifyingKey};
use crate::domain::error::PqcError;
use crate::domain::suites::{CTX_HYBRID_JWT, CTX_WEBHOOK_SIG, SUITE_SIG_HYBRID, SuiteStatus};

pub const MLDSA65_PUBKEY_LEN: usize = 1952;
pub const MLDSA65_PRIVKEY_LEN: usize = 4032;
pub const MLDSA65_SIG_LEN: usize = 3309;

/// Composite Hybrid Signer combining `Ed25519 (dalek 3.0.0)` + `NIST FIPS 204 ML-DSA-65`.
pub struct HybridSigner {
    key_id: String,
    suite_id: String,
    ed_seed: Zeroizing<[u8; 32]>,
    xi_seed: Zeroizing<[u8; 32]>,
    ed25519_sk: SigningKey,
    mldsa65_pk: Vec<u8>,
    mldsa65_sk: Zeroizing<Vec<u8>>,
    not_before: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

impl HybridSigner {
    pub fn generate(key_id: impl Into<String>) -> Result<Self, PqcError> {
        let mut seeds = Zeroizing::new([0u8; 64]);
        fill_os_random(seeds.as_mut());
        let now = Utc::now();
        Self::from_secret_seed_pair(
            key_id,
            seeds.as_ref(),
            now - Duration::seconds(60),
            now + Duration::days(90),
        )
    }

    pub fn from_master_seed(
        key_id: impl Into<String>,
        master_seed: &[u8],
    ) -> Result<Self, PqcError> {
        let key_id_str = key_id.into();
        let salt = b"sovereign-iam-sig-master-v1";
        let ed_seed = derive_seed_32(
            salt,
            master_seed,
            format!("{key_id_str}|ed25519|{SUITE_SIG_HYBRID}").as_bytes(),
        )?;
        let xi_seed = derive_seed_32(
            salt,
            master_seed,
            format!("{key_id_str}|mldsa65|{SUITE_SIG_HYBRID}").as_bytes(),
        )?;
        let mut combined = Zeroizing::new([0u8; 64]);
        combined[..32].copy_from_slice(ed_seed.as_ref());
        combined[32..].copy_from_slice(xi_seed.as_ref());
        let now = Utc::now();
        Self::from_secret_seed_pair(
            key_id_str,
            combined.as_ref(),
            now - Duration::seconds(60),
            now + Duration::days(90),
        )
    }

    pub fn from_secret_seed_pair(
        key_id: impl Into<String>,
        seed_pair: &[u8],
        not_before: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Result<Self, PqcError> {
        if seed_pair.len() != 64 {
            return Err(PqcError::InvalidInput(
                "hybrid signer seed pair must be 64 bytes".to_owned(),
            ));
        }
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        let mut xi_seed = Zeroizing::new([0u8; 32]);
        ed_seed.copy_from_slice(&seed_pair[..32]);
        xi_seed.copy_from_slice(&seed_pair[32..]);
        let ed25519_sk = SigningKey::from_bytes(&ed_seed);
        let (pqc_pk, pqc_sk) = ml_dsa_65::KG::keygen_from_seed(&xi_seed);
        let pqc_sk_bytes = Zeroizing::new(pqc_sk.into_bytes());

        Ok(Self {
            key_id: key_id.into(),
            suite_id: SUITE_SIG_HYBRID.to_owned(),
            ed_seed,
            xi_seed,
            ed25519_sk,
            mldsa65_pk: pqc_pk.into_bytes().to_vec(),
            mldsa65_sk: Zeroizing::new(pqc_sk_bytes.as_slice().to_vec()),
            not_before,
            expires_at,
        })
    }

    #[must_use]
    pub fn export_secret_seed_pair(&self) -> Zeroizing<[u8; 64]> {
        let mut out = Zeroizing::new([0u8; 64]);
        out[..32].copy_from_slice(self.ed_seed.as_ref());
        out[32..].copy_from_slice(self.xi_seed.as_ref());
        out
    }

    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    #[must_use]
    pub fn suite_id(&self) -> &str {
        &self.suite_id
    }

    #[must_use]
    pub fn verifying_key(&self) -> HybridVerifyingKey {
        HybridVerifyingKey {
            key_id: self.key_id.clone(),
            suite_id: self.suite_id.clone(),
            ed25519_pub: self.ed25519_sk.verifying_key().to_bytes(),
            mldsa65_pub: self.mldsa65_pk.clone(),
            status: SuiteStatus::Active,
            not_before: self.not_before,
            expires_at: self.expires_at,
        }
    }

    #[must_use]
    pub fn sign_classical_ed25519(&self, message: &[u8]) -> [u8; 64] {
        self.ed25519_sk.sign(message).to_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> Result<HybridSignature, PqcError> {
        self.sign_with_context(message, CTX_HYBRID_JWT)
    }

    pub fn sign_with_context(
        &self,
        message: &[u8],
        mldsa_context: &[u8],
    ) -> Result<HybridSignature, PqcError> {
        let classical_ed25519 = self.sign_classical_ed25519(message);
        let pqc_sig = self.sign_mldsa65_raw(message, mldsa_context)?;
        Ok(HybridSignature {
            classical_ed25519,
            pqc_mldsa65: pqc_sig,
        })
    }

    pub fn sign_webhook_mldsa65(&self, raw_body: &[u8]) -> Result<String, PqcError> {
        let digest = Sha3_256::digest(raw_body);
        let pqc_sig = self.sign_mldsa65_raw(&digest, CTX_WEBHOOK_SIG)?;
        Ok(URL_SAFE_NO_PAD.encode(pqc_sig))
    }

    fn sign_mldsa65_raw(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, PqcError> {
        let sk_arr = Zeroizing::new(
            <[u8; MLDSA65_PRIVKEY_LEN]>::try_from(self.mldsa65_sk.as_slice())
                .map_err(|_| PqcError::Signing("invalid ML-DSA-65 sk length".to_owned()))?,
        );
        let pqc_sk = ml_dsa_65::PrivateKey::try_from_bytes(*sk_arr)
            .map_err(|e| PqcError::Signing(format!("ML-DSA-65 sk parse: {e}")))?;
        let sig = pqc_sk
            .try_sign(msg, ctx)
            .map_err(|e| PqcError::Signing(format!("ML-DSA-65 sign: {e}")))?;
        Ok(sig.to_vec())
    }
}

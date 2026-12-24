use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature as EdSignature, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier as PqcVerifier};

use crate::application::signer::{MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN};
use crate::domain::error::PqcError;
use crate::domain::suites::{
    CTX_HYBRID_JWT, PqcCompositeJwk, SUITE_SIG_HYBRID, StandardOidcJwk, SuiteStatus,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridSignature {
    pub classical_ed25519: [u8; 64],
    pub pqc_mldsa65: Vec<u8>,
}

impl HybridSignature {
    #[must_use]
    pub fn classical_b64u(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.classical_ed25519)
    }

    #[must_use]
    pub fn pqc_b64u(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.pqc_mldsa65)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridVerifyingKey {
    pub key_id: String,
    pub suite_id: String,
    pub ed25519_pub: [u8; 32],
    pub mldsa65_pub: Vec<u8>,
    pub status: SuiteStatus,
    pub not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl HybridVerifyingKey {
    #[must_use]
    pub fn to_standard_oidc_jwk(&self) -> StandardOidcJwk {
        StandardOidcJwk {
            kty: "OKP".to_owned(),
            crv: "Ed25519".to_owned(),
            alg: "EdDSA".to_owned(),
            key_use: "sig".to_owned(),
            kid: self.key_id.clone(),
            x: URL_SAFE_NO_PAD.encode(self.ed25519_pub),
        }
    }

    #[must_use]
    pub fn to_composite_jwk(&self) -> PqcCompositeJwk {
        PqcCompositeJwk {
            kid: self.key_id.clone(),
            kty: "PQC-COMPOSITE".to_owned(),
            alg: SUITE_SIG_HYBRID.to_owned(),
            suite_id: self.suite_id.clone(),
            status: self.status,
            ed25519_pub_b64u: URL_SAFE_NO_PAD.encode(self.ed25519_pub),
            mldsa65_pub_b64u: URL_SAFE_NO_PAD.encode(&self.mldsa65_pub),
            not_before: self.not_before,
            expires_at: self.expires_at,
        }
    }

    pub fn from_composite_jwk(jwk: &PqcCompositeJwk) -> Result<Self, PqcError> {
        let ed_vec = URL_SAFE_NO_PAD
            .decode(&jwk.ed25519_pub_b64u)
            .map_err(|e| PqcError::InvalidInput(format!("invalid ed25519 jwk: {e}")))?;
        let ed25519_pub: [u8; 32] = ed_vec
            .try_into()
            .map_err(|_| PqcError::InvalidInput("ed25519 public key must be 32 B".to_owned()))?;
        let mldsa65_pub = URL_SAFE_NO_PAD
            .decode(&jwk.mldsa65_pub_b64u)
            .map_err(|e| PqcError::InvalidInput(format!("invalid mldsa65 jwk: {e}")))?;
        if mldsa65_pub.len() != MLDSA65_PUBKEY_LEN {
            return Err(PqcError::InvalidInput(format!(
                "ML-DSA-65 public key must be {MLDSA65_PUBKEY_LEN} B"
            )));
        }
        Ok(Self {
            key_id: jwk.kid.clone(),
            suite_id: jwk.suite_id.clone(),
            ed25519_pub,
            mldsa65_pub,
            status: jwk.status,
            not_before: jwk.not_before,
            expires_at: jwk.expires_at,
        })
    }

    pub fn verify_classical_ed25519(
        &self,
        msg: &[u8],
        sig_bytes: &[u8; 64],
    ) -> Result<(), PqcError> {
        let ed_vk = VerifyingKey::from_bytes(&self.ed25519_pub)
            .map_err(|e| PqcError::Verification(format!("ed25519 vk parse: {e}")))?;
        ed_vk
            .verify_strict(msg, &EdSignature::from_bytes(sig_bytes))
            .map_err(|_| PqcError::Verification("Ed25519 strict verification failed".to_owned()))
    }

    pub fn verify_with_context(
        &self,
        message: &[u8],
        mldsa_context: &[u8],
        sig: &HybridSignature,
    ) -> Result<(), PqcError> {
        self.verify_classical_ed25519(message, &sig.classical_ed25519)?;
        let pk_arr: [u8; MLDSA65_PUBKEY_LEN] =
            self.mldsa65_pub.as_slice().try_into().map_err(|_| {
                PqcError::InvalidInput("ML-DSA-65 pubkey length mismatch".to_owned())
            })?;
        let sig_arr: [u8; MLDSA65_SIG_LEN] =
            sig.pqc_mldsa65.as_slice().try_into().map_err(|_| {
                PqcError::Verification("ML-DSA-65 signature length mismatch".to_owned())
            })?;
        let pqc_pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
            .map_err(|e| PqcError::Verification(format!("ML-DSA-65 pk parse: {e}")))?;
        if !pqc_pk.verify(message, &sig_arr, mldsa_context) {
            return Err(PqcError::Verification(
                "ML-DSA-65 verification failed".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn verify(&self, message: &[u8], sig: &HybridSignature) -> Result<(), PqcError> {
        self.verify_with_context(message, CTX_HYBRID_JWT, sig)
    }
}

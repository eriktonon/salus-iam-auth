use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature as EdSignature, VerifyingKey};

use crate::application::rfc10073::{
    RFC10073_COMPOSITE_PK_LEN, rfc10073_verify, verify_mldsa65_raw,
};
use crate::application::signer::MLDSA65_PUBKEY_LEN;
use crate::domain::error::PqcError;
use crate::domain::suites::{
    AkpJwk, CTX_HYBRID_JWT, PqcCompositeJwk, PqcJwksDocument, SUITE_SIG_HYBRID,
    SUITE_SIG_MLDSA65_AKP, SUITE_SIG_RFC10073, StandardOidcJwk, SuiteStatus,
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
    pub composite_ed25519_pub: [u8; 32],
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
            composite_ed25519_pub_b64u: Some(URL_SAFE_NO_PAD.encode(self.composite_ed25519_pub)),
            not_before: self.not_before,
            expires_at: self.expires_at,
        }
    }

    pub fn composite_public_key_bytes(&self) -> Result<[u8; RFC10073_COMPOSITE_PK_LEN], PqcError> {
        if self.mldsa65_pub.len() != MLDSA65_PUBKEY_LEN {
            return Err(PqcError::InvalidInput(format!(
                "ML-DSA-65 public key must be {MLDSA65_PUBKEY_LEN} B"
            )));
        }
        let mut out = [0u8; RFC10073_COMPOSITE_PK_LEN];
        out[..MLDSA65_PUBKEY_LEN].copy_from_slice(&self.mldsa65_pub);
        out[MLDSA65_PUBKEY_LEN..].copy_from_slice(&self.composite_ed25519_pub);
        Ok(out)
    }

    /// Exports RFC 9964 `AKP` JWKs: `#mldsa65` (`1952` B) and `#composite` (`1984` B).
    pub fn to_akp_jwks(&self) -> Result<Vec<AkpJwk>, PqcError> {
        let comp_pk = self.composite_public_key_bytes()?;
        Ok(vec![
            AkpJwk {
                kty: "AKP".to_owned(),
                alg: SUITE_SIG_MLDSA65_AKP.to_owned(),
                key_use: "sig".to_owned(),
                kid: format!("{}#mldsa65", self.key_id),
                pub_b64u: URL_SAFE_NO_PAD.encode(&self.mldsa65_pub),
                status: self.status,
                not_before: self.not_before,
                expires_at: self.expires_at,
            },
            AkpJwk {
                kty: "AKP".to_owned(),
                alg: SUITE_SIG_RFC10073.to_owned(),
                key_use: "sig".to_owned(),
                kid: format!("{}#composite", self.key_id),
                pub_b64u: URL_SAFE_NO_PAD.encode(comp_pk),
                status: self.status,
                not_before: self.not_before,
                expires_at: self.expires_at,
            },
        ])
    }

    pub fn from_composite_jwk(jwk: &PqcCompositeJwk) -> Result<Self, PqcError> {
        let ed_vec = URL_SAFE_NO_PAD
            .decode(&jwk.ed25519_pub_b64u)
            .map_err(|e| PqcError::InvalidInput(format!("invalid ed25519 jwk: {e}")))?;
        let ed25519_pub: [u8; 32] = ed_vec
            .try_into()
            .map_err(|_| PqcError::InvalidInput("ed25519 public key must be 32 B".to_owned()))?;
        let composite_ed25519_pub = match &jwk.composite_ed25519_pub_b64u {
            Some(raw) => URL_SAFE_NO_PAD
                .decode(raw)
                .map_err(|e| PqcError::InvalidInput(format!("invalid composite ed25519 jwk: {e}")))?
                .try_into()
                .map_err(|_| {
                    PqcError::InvalidInput("composite ed25519 public key must be 32 B".to_owned())
                })?,
            None => ed25519_pub,
        };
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
            composite_ed25519_pub,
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
        verify_mldsa65_raw(&self.mldsa65_pub, message, mldsa_context, &sig.pqc_mldsa65)
    }

    pub fn verify(&self, message: &[u8], sig: &HybridSignature) -> Result<(), PqcError> {
        self.verify_with_context(message, CTX_HYBRID_JWT, sig)
    }

    pub fn verify_rfc10073_composite(
        &self,
        message: &[u8],
        ctx: &[u8],
        composite_sig: &[u8],
    ) -> Result<(), PqcError> {
        let comp_pk = self.composite_public_key_bytes()?;
        rfc10073_verify(&comp_pk, message, ctx, composite_sig)
    }

    pub fn verify_mldsa65_akp(&self, message: &[u8], sig: &[u8]) -> Result<(), PqcError> {
        verify_mldsa65_raw(&self.mldsa65_pub, message, b"", sig)
    }
}

impl PqcJwksDocument {
    /// Builds `PqcJwksDocument` from active/retiring `HybridVerifyingKey`s, populating both
    /// legacy `keys` and RFC 9964 `akp_keys` (`#mldsa65` 1952 B and `#composite` 1984 B).
    #[must_use]
    pub fn from_verifying_keys(vks: &[HybridVerifyingKey]) -> Self {
        let mut keys = Vec::with_capacity(vks.len());
        let mut akp_keys = Vec::with_capacity(vks.len().saturating_mul(2));
        for vk in vks {
            if vk.status.is_verifiable() {
                keys.push(vk.to_composite_jwk());
                if let Ok(mut akp) = vk.to_akp_jwks() {
                    akp_keys.append(&mut akp);
                }
            }
        }
        Self { keys, akp_keys }
    }
}

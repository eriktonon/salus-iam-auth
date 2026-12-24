use fips203::traits::{Decaps, Encaps, SerDes};
use fips203::{ml_kem_768, ml_kem_1024};
use hkdf::Hkdf;
use sha3::Sha3_256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use crate::application::seed::{
    derive_seed_32, fill_os_random, ml_kem_keygen_random, ml_kem_keygen_seeded,
};
use crate::domain::error::PqcError;
use crate::domain::suites::{SUITE_KEM_768, SUITE_KEM_1024};

pub const MLKEM768_EK_LEN: usize = 1184;
pub const MLKEM768_DK_LEN: usize = 2400;
pub const MLKEM768_CT_LEN: usize = 1088;
pub const MLKEM1024_EK_LEN: usize = 1568;
pub const MLKEM1024_DK_LEN: usize = 3168;
pub const MLKEM1024_CT_LEN: usize = 1568;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlKemVariant {
    MlKem768,
    MlKem1024,
}

impl MlKemVariant {
    #[must_use]
    pub const fn suite_id(self) -> &'static str {
        match self {
            Self::MlKem768 => SUITE_KEM_768,
            Self::MlKem1024 => SUITE_KEM_1024,
        }
    }
}

#[derive(Debug, Clone)]
pub struct HybridKemPublicKey {
    pub key_id: String,
    pub variant: MlKemVariant,
    pub x25519_pub: [u8; 32],
    pub ml_kem_ek: Vec<u8>,
}

/// Hybrid X25519 (`dalek 3.0.0`) + NIST FIPS 203 ML-KEM-768/1024 keypair.
pub struct HybridKemKeyPair {
    key_id: String,
    variant: MlKemVariant,
    x25519_secret: X25519StaticSecret,
    x25519_pub: [u8; 32],
    ml_kem_ek: Vec<u8>,
    ml_kem_dk: Zeroizing<Vec<u8>>,
}

pub struct HybridEncapsulation {
    pub x25519_ephemeral_pub: [u8; 32],
    pub ml_kem_ciphertext: Vec<u8>,
    pub shared_key: Zeroizing<[u8; 32]>,
}

impl HybridKemKeyPair {
    pub fn generate(key_id: impl Into<String>, variant: MlKemVariant) -> Result<Self, PqcError> {
        let mut x_seed = Zeroizing::new([0u8; 32]);
        fill_os_random(x_seed.as_mut());
        let x25519_secret = X25519StaticSecret::from(*x_seed);
        let x25519_pub = X25519PublicKey::from(&x25519_secret).to_bytes();

        let (ml_kem_ek, ml_kem_dk) = ml_kem_keygen_random(variant)?;
        Ok(Self {
            key_id: key_id.into(),
            variant,
            x25519_secret,
            x25519_pub,
            ml_kem_ek,
            ml_kem_dk,
        })
    }

    pub fn from_master_seed(
        key_id: impl Into<String>,
        variant: MlKemVariant,
        master_seed: &[u8],
    ) -> Result<Self, PqcError> {
        let key_id = key_id.into();
        let suite = variant.suite_id();
        let salt = b"sovereign-iam-kem-master-v1";
        let x_seed = derive_seed_32(
            salt,
            master_seed,
            format!("{key_id}|x25519|{suite}").as_bytes(),
        )?;
        let d_seed = derive_seed_32(
            salt,
            master_seed,
            format!("{key_id}|mlkem-d|{suite}").as_bytes(),
        )?;
        let z_seed = derive_seed_32(
            salt,
            master_seed,
            format!("{key_id}|mlkem-z|{suite}").as_bytes(),
        )?;

        let x25519_secret = X25519StaticSecret::from(*x_seed);
        let x25519_pub = X25519PublicKey::from(&x25519_secret).to_bytes();
        let (ml_kem_ek, ml_kem_dk) = ml_kem_keygen_seeded(variant, *d_seed, *z_seed);
        Ok(Self {
            key_id,
            variant,
            x25519_secret,
            x25519_pub,
            ml_kem_ek,
            ml_kem_dk,
        })
    }

    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    #[must_use]
    pub const fn variant(&self) -> MlKemVariant {
        self.variant
    }

    #[must_use]
    pub fn public_key(&self) -> HybridKemPublicKey {
        HybridKemPublicKey {
            key_id: self.key_id.clone(),
            variant: self.variant,
            x25519_pub: self.x25519_pub,
            ml_kem_ek: self.ml_kem_ek.clone(),
        }
    }
}

/// Hybrid Key Encapsulation Mechanism: `X25519 + ML-KEM-768/1024 -> HKDF-SHA3-256`.
pub struct HybridKem;

impl HybridKem {
    pub fn encapsulate(recipient: &HybridKemPublicKey) -> Result<HybridEncapsulation, PqcError> {
        let mut eph_seed = Zeroizing::new([0u8; 32]);
        fill_os_random(eph_seed.as_mut());
        let eph_secret = X25519StaticSecret::from(*eph_seed);
        let eph_pub = X25519PublicKey::from(&eph_secret).to_bytes();

        let peer_pub = X25519PublicKey::from(recipient.x25519_pub);
        let x25519_shared = eph_secret.diffie_hellman(&peer_pub);
        if !x25519_shared.was_contributory() {
            return Err(PqcError::Encapsulation(
                "X25519 peer public key produced non-contributory shared secret".to_owned(),
            ));
        }
        let x25519_ss = Zeroizing::new(x25519_shared.to_bytes());

        let (ml_ss, ml_ct) = match recipient.variant {
            MlKemVariant::MlKem768 => {
                let ek_arr: [u8; MLKEM768_EK_LEN] =
                    recipient.ml_kem_ek.as_slice().try_into().map_err(|_| {
                        PqcError::InvalidInput("ML-KEM-768 ek must be 1184 B".to_owned())
                    })?;
                let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
                    .map_err(|e| PqcError::Encapsulation(format!("ML-KEM-768 ek parse: {e}")))?;
                let (ssk, ct) = ek
                    .try_encaps()
                    .map_err(|e| PqcError::Encapsulation(format!("ML-KEM-768 encaps: {e}")))?;
                (Zeroizing::new(ssk.into_bytes()), ct.into_bytes().to_vec())
            }
            MlKemVariant::MlKem1024 => {
                let ek_arr: [u8; MLKEM1024_EK_LEN] =
                    recipient.ml_kem_ek.as_slice().try_into().map_err(|_| {
                        PqcError::InvalidInput("ML-KEM-1024 ek must be 1568 B".to_owned())
                    })?;
                let ek = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr)
                    .map_err(|e| PqcError::Encapsulation(format!("ML-KEM-1024 ek parse: {e}")))?;
                let (ssk, ct) = ek
                    .try_encaps()
                    .map_err(|e| PqcError::Encapsulation(format!("ML-KEM-1024 encaps: {e}")))?;
                (Zeroizing::new(ssk.into_bytes()), ct.into_bytes().to_vec())
            }
        };

        let shared_key = derive_hybrid_key(
            recipient.variant.suite_id().as_bytes(),
            &x25519_ss,
            &ml_ss,
            &eph_pub,
            &recipient.x25519_pub,
        )?;

        Ok(HybridEncapsulation {
            x25519_ephemeral_pub: eph_pub,
            ml_kem_ciphertext: ml_ct,
            shared_key,
        })
    }

    pub fn decapsulate(
        keypair: &HybridKemKeyPair,
        x25519_ephemeral_pub: &[u8; 32],
        ml_kem_ciphertext: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, PqcError> {
        let eph_pub = X25519PublicKey::from(*x25519_ephemeral_pub);
        let x25519_shared = keypair.x25519_secret.diffie_hellman(&eph_pub);
        if !x25519_shared.was_contributory() {
            return Err(PqcError::Decapsulation(
                "X25519 ephemeral public key produced non-contributory shared secret".to_owned(),
            ));
        }
        let x25519_ss = Zeroizing::new(x25519_shared.to_bytes());

        let ml_ss = match keypair.variant {
            MlKemVariant::MlKem768 => {
                let dk_arr = Zeroizing::new(
                    <[u8; MLKEM768_DK_LEN]>::try_from(keypair.ml_kem_dk.as_slice()).map_err(
                        |_| PqcError::Decapsulation("invalid ML-KEM-768 dk length".to_owned()),
                    )?,
                );
                let ct_arr: [u8; MLKEM768_CT_LEN] = ml_kem_ciphertext.try_into().map_err(|_| {
                    PqcError::InvalidInput("ML-KEM-768 ct must be 1088 B".to_owned())
                })?;
                let dk = ml_kem_768::DecapsKey::try_from_bytes(*dk_arr)
                    .map_err(|e| PqcError::Decapsulation(format!("ML-KEM-768 dk parse: {e}")))?;
                let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
                    .map_err(|e| PqcError::Decapsulation(format!("ML-KEM-768 ct parse: {e}")))?;
                let ssk = dk
                    .try_decaps(&ct)
                    .map_err(|e| PqcError::Decapsulation(format!("ML-KEM-768 decaps: {e}")))?;
                Zeroizing::new(ssk.into_bytes())
            }
            MlKemVariant::MlKem1024 => {
                let dk_arr = Zeroizing::new(
                    <[u8; MLKEM1024_DK_LEN]>::try_from(keypair.ml_kem_dk.as_slice()).map_err(
                        |_| PqcError::Decapsulation("invalid ML-KEM-1024 dk length".to_owned()),
                    )?,
                );
                let ct_arr: [u8; MLKEM1024_CT_LEN] =
                    ml_kem_ciphertext.try_into().map_err(|_| {
                        PqcError::InvalidInput("ML-KEM-1024 ct must be 1568 B".to_owned())
                    })?;
                let dk = ml_kem_1024::DecapsKey::try_from_bytes(*dk_arr)
                    .map_err(|e| PqcError::Decapsulation(format!("ML-KEM-1024 dk parse: {e}")))?;
                let ct = ml_kem_1024::CipherText::try_from_bytes(ct_arr)
                    .map_err(|e| PqcError::Decapsulation(format!("ML-KEM-1024 ct parse: {e}")))?;
                let ssk = dk
                    .try_decaps(&ct)
                    .map_err(|e| PqcError::Decapsulation(format!("ML-KEM-1024 decaps: {e}")))?;
                Zeroizing::new(ssk.into_bytes())
            }
        };

        derive_hybrid_key(
            keypair.variant.suite_id().as_bytes(),
            &x25519_ss,
            &ml_ss,
            x25519_ephemeral_pub,
            &keypair.x25519_pub,
        )
    }
}

fn derive_hybrid_key(
    suite_id: &[u8],
    x25519_ss: &[u8; 32],
    ml_kem_ss: &[u8; 32],
    eph_pub: &[u8; 32],
    recipient_pub: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(x25519_ss);
    ikm[32..].copy_from_slice(ml_kem_ss);

    let hkdf = Hkdf::<Sha3_256>::new(Some(suite_id), ikm.as_ref());
    let mut info = Vec::with_capacity(24 + 64);
    info.extend_from_slice(b"sovereign-iam-hkem-v1");
    info.extend_from_slice(eph_pub);
    info.extend_from_slice(recipient_pub);

    let mut out = Zeroizing::new([0u8; 32]);
    hkdf.expand(&info, out.as_mut())
        .map_err(|_| PqcError::Encapsulation("HKDF-SHA3-256 expand failed".to_owned()))?;
    Ok(out)
}

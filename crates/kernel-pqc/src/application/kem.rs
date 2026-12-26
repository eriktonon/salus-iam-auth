use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use crate::application::kem_combiner::{
    decaps_ml_kem, derive_hybrid_key_v1, derive_hybrid_key_v2, encaps_ml_kem,
};
use crate::application::seed::{
    MIN_PQC_MASTER_SEED_BYTES, derive_seed_32, fill_os_random, ml_kem_keygen_random,
    ml_kem_keygen_seeded,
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
        if master_seed.len() < MIN_PQC_MASTER_SEED_BYTES {
            return Err(PqcError::InvalidInput(format!(
                "PQC master seed must be at least {MIN_PQC_MASTER_SEED_BYTES} bytes"
            )));
        }
        let key_id = key_id.into();
        let suite = variant.suite_id();
        let salt = b"sovereign-iam-kem-master-v1";
        let drv = |tag: &str| {
            derive_seed_32(
                salt,
                master_seed,
                format!("{key_id}|{tag}|{suite}").as_bytes(),
            )
        };
        let x25519_secret = X25519StaticSecret::from(*drv("x25519")?);
        let x25519_pub = X25519PublicKey::from(&x25519_secret).to_bytes();
        let (ml_kem_ek, ml_kem_dk) =
            ml_kem_keygen_seeded(variant, *drv("mlkem-d")?, *drv("mlkem-z")?);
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
    pub const fn x25519_pub(&self) -> &[u8; 32] {
        &self.x25519_pub
    }

    #[must_use]
    pub fn ml_kem_ek(&self) -> &[u8] {
        &self.ml_kem_ek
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

pub(crate) type RawKemSecrets = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

/// Hybrid Key Encapsulation Mechanism (`X25519 + ML-KEM-768/1024 -> NIST SP 800-227 MAL-BIND HKDF-SHA3-256`).
pub struct HybridKem;

impl HybridKem {
    pub fn encapsulate(recipient: &HybridKemPublicKey) -> Result<HybridEncapsulation, PqcError> {
        Self::encapsulate_versioned(recipient, true)
    }

    pub fn encapsulate_v1(recipient: &HybridKemPublicKey) -> Result<HybridEncapsulation, PqcError> {
        Self::encapsulate_versioned(recipient, false)
    }

    fn encapsulate_versioned(
        recipient: &HybridKemPublicKey,
        use_mal_bind_v2: bool,
    ) -> Result<HybridEncapsulation, PqcError> {
        let mut eph_seed = Zeroizing::new([0u8; 32]);
        fill_os_random(eph_seed.as_mut());
        let eph_secret = X25519StaticSecret::from(*eph_seed);
        let eph_pub = X25519PublicKey::from(&eph_secret).to_bytes();
        let x25519_shared = eph_secret.diffie_hellman(&X25519PublicKey::from(recipient.x25519_pub));
        if !x25519_shared.was_contributory() {
            return Err(PqcError::Encapsulation(
                "X25519 peer public key produced non-contributory shared secret".to_owned(),
            ));
        }
        let x25519_ss = Zeroizing::new(x25519_shared.to_bytes());
        let (ml_ss, ml_ct) = encaps_ml_kem(recipient.variant, &recipient.ml_kem_ek)?;
        let suite = recipient.variant.suite_id().as_bytes();
        let shared_key = if use_mal_bind_v2 {
            derive_hybrid_key_v2(
                suite,
                &recipient.key_id,
                &x25519_ss,
                &ml_ss,
                &eph_pub,
                &recipient.x25519_pub,
                &recipient.ml_kem_ek,
                &ml_ct,
            )?
        } else {
            derive_hybrid_key_v1(suite, &x25519_ss, &ml_ss, &eph_pub, &recipient.x25519_pub)?
        };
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
        let (x_ss, ml_ss) =
            Self::decapsulate_raw_secrets(keypair, x25519_ephemeral_pub, ml_kem_ciphertext)?;
        derive_hybrid_key_v2(
            keypair.variant.suite_id().as_bytes(),
            &keypair.key_id,
            &x_ss,
            &ml_ss,
            x25519_ephemeral_pub,
            &keypair.x25519_pub,
            &keypair.ml_kem_ek,
            ml_kem_ciphertext,
        )
    }

    pub fn decapsulate_v1(
        keypair: &HybridKemKeyPair,
        x25519_ephemeral_pub: &[u8; 32],
        ml_kem_ciphertext: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, PqcError> {
        let (x_ss, ml_ss) =
            Self::decapsulate_raw_secrets(keypair, x25519_ephemeral_pub, ml_kem_ciphertext)?;
        derive_hybrid_key_v1(
            keypair.variant.suite_id().as_bytes(),
            &x_ss,
            &ml_ss,
            x25519_ephemeral_pub,
            &keypair.x25519_pub,
        )
    }

    pub(crate) fn decapsulate_raw_secrets(
        keypair: &HybridKemKeyPair,
        x25519_ephemeral_pub: &[u8; 32],
        ml_kem_ciphertext: &[u8],
    ) -> Result<RawKemSecrets, PqcError> {
        let x25519_shared = keypair
            .x25519_secret
            .diffie_hellman(&X25519PublicKey::from(*x25519_ephemeral_pub));
        if !x25519_shared.was_contributory() {
            return Err(PqcError::Decapsulation(
                "X25519 ephemeral public key produced non-contributory shared secret".to_owned(),
            ));
        }
        let x25519_ss = Zeroizing::new(x25519_shared.to_bytes());
        let ml_ss = decaps_ml_kem(keypair.variant, &keypair.ml_kem_dk, ml_kem_ciphertext)?;
        Ok((x25519_ss, ml_ss))
    }
}

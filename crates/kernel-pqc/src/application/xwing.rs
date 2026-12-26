use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_256, Shake256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use crate::application::kem::{MLKEM768_CT_LEN, MLKEM768_DK_LEN, MLKEM768_EK_LEN};
use crate::application::seed::{MIN_PQC_MASTER_SEED_BYTES, derive_seed_32, fill_os_random};
use crate::domain::error::PqcError;
use crate::domain::suites::SUITE_KEM_XWING;

pub const XWING_SEED_LEN: usize = 32;
pub const XWING_PK_LEN: usize = MLKEM768_EK_LEN + 32; // 1216 B
pub const XWING_CT_LEN: usize = MLKEM768_CT_LEN + 32; // 1120 B
pub const XWING_SS_LEN: usize = 32;
/// Exact CFRG X-Wing label `0x5c2e2f2f5e5c` (`\.//^\`).
pub const XWING_LABEL: &[u8; 6] = b"\\.//^\\";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XWingPublicKey {
    pub key_id: String,
    pub bytes: [u8; XWING_PK_LEN],
}

/// Exact CFRG X-Wing (`draft-connolly-cfrg-xwing-kem-11`: `ML-KEM-768 + X25519`) hybrid KEM keypair.
pub struct XWingKeyPair {
    key_id: String,
    seed: Zeroizing<[u8; XWING_SEED_LEN]>,
    ml_kem_ek: [u8; MLKEM768_EK_LEN],
    ml_kem_dk: Zeroizing<Vec<u8>>,
    x25519_secret: X25519StaticSecret,
    x25519_pub: [u8; 32],
}

impl XWingKeyPair {
    pub fn generate(key_id: impl Into<String>) -> Self {
        let mut seed = Zeroizing::new([0u8; XWING_SEED_LEN]);
        fill_os_random(seed.as_mut());
        Self::from_seed(key_id, &seed)
    }

    #[must_use]
    pub fn from_seed(key_id: impl Into<String>, seed: &[u8; XWING_SEED_LEN]) -> Self {
        let mut xof = Shake256::default();
        Update::update(&mut xof, seed);
        let mut reader = xof.finalize_xof();
        let mut expanded = Zeroizing::new([0u8; 96]);
        reader.read(expanded.as_mut());

        let mut d_mlkem = Zeroizing::new([0u8; 32]);
        let mut z_mlkem = Zeroizing::new([0u8; 32]);
        let mut sk_x25519 = Zeroizing::new([0u8; 32]);
        d_mlkem.copy_from_slice(&expanded[0..32]);
        z_mlkem.copy_from_slice(&expanded[32..64]);
        sk_x25519.copy_from_slice(&expanded[64..96]);

        let (ek, dk) = ml_kem_768::KG::keygen_from_seed(*d_mlkem, *z_mlkem);
        let dk_bytes = Zeroizing::new(dk.into_bytes());
        let x25519_secret = X25519StaticSecret::from(*sk_x25519);
        let x25519_pub = X25519PublicKey::from(&x25519_secret).to_bytes();

        let mut kept_seed = Zeroizing::new([0u8; XWING_SEED_LEN]);
        kept_seed.copy_from_slice(seed);

        Self {
            key_id: key_id.into(),
            seed: kept_seed,
            ml_kem_ek: ek.into_bytes(),
            ml_kem_dk: Zeroizing::new(dk_bytes.as_slice().to_vec()),
            x25519_secret,
            x25519_pub,
        }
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
        let derived = derive_seed_32(
            b"sovereign-iam-xwing-master-v1",
            master_seed,
            format!("{kid}|{SUITE_KEM_XWING}").as_bytes(),
        )?;
        Ok(Self::from_seed(kid, &derived))
    }

    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    #[must_use]
    pub fn export_seed(&self) -> Zeroizing<[u8; XWING_SEED_LEN]> {
        self.seed.clone()
    }

    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; XWING_PK_LEN] {
        let mut pk = [0u8; XWING_PK_LEN];
        pk[..MLKEM768_EK_LEN].copy_from_slice(&self.ml_kem_ek);
        pk[MLKEM768_EK_LEN..].copy_from_slice(&self.x25519_pub);
        pk
    }

    #[must_use]
    pub fn public_key(&self) -> XWingPublicKey {
        XWingPublicKey {
            key_id: self.key_id.clone(),
            bytes: self.public_key_bytes(),
        }
    }

    pub fn encapsulate(
        pk_bytes: &[u8],
    ) -> Result<(Zeroizing<[u8; XWING_SS_LEN]>, [u8; XWING_CT_LEN]), PqcError> {
        let mut eseed = Zeroizing::new([0u8; 64]);
        fill_os_random(eseed.as_mut());
        Self::encapsulate_deterministic(pk_bytes, &eseed)
    }

    pub fn encapsulate_deterministic(
        pk_bytes: &[u8],
        eseed: &[u8; 64],
    ) -> Result<(Zeroizing<[u8; XWING_SS_LEN]>, [u8; XWING_CT_LEN]), PqcError> {
        if pk_bytes.len() != XWING_PK_LEN {
            return Err(PqcError::InvalidInput(format!(
                "X-Wing public key must be {XWING_PK_LEN} B, got {}",
                pk_bytes.len()
            )));
        }
        let mut pk_m = [0u8; MLKEM768_EK_LEN];
        let mut pk_x = [0u8; 32];
        pk_m.copy_from_slice(&pk_bytes[..MLKEM768_EK_LEN]);
        pk_x.copy_from_slice(&pk_bytes[MLKEM768_EK_LEN..]);

        let mut m_seed = Zeroizing::new([0u8; 32]);
        let mut ek_x_seed = Zeroizing::new([0u8; 32]);
        m_seed.copy_from_slice(&eseed[..32]);
        ek_x_seed.copy_from_slice(&eseed[32..]);

        let ek = ml_kem_768::EncapsKey::try_from_bytes(pk_m)
            .map_err(|e| PqcError::Encapsulation(format!("X-Wing ML-KEM-768 ek parse: {e}")))?;
        let (ss_m, ct_m) = ek.encaps_from_seed(&m_seed);
        let ss_m_bytes = Zeroizing::new(ss_m.into_bytes());

        let eph_x = X25519StaticSecret::from(*ek_x_seed);
        let ct_x = X25519PublicKey::from(&eph_x).to_bytes();
        let shared_x = eph_x.diffie_hellman(&X25519PublicKey::from(pk_x));
        if !shared_x.was_contributory() {
            return Err(PqcError::Encapsulation(
                "X-Wing X25519 peer public key is non-contributory".to_owned(),
            ));
        }
        let ss_x_bytes = Zeroizing::new(shared_x.to_bytes());
        let ss = xwing_combine(&ss_m_bytes, &ss_x_bytes, &ct_x, &pk_x);

        let mut ct = [0u8; XWING_CT_LEN];
        ct[..MLKEM768_CT_LEN].copy_from_slice(&ct_m.into_bytes());
        ct[MLKEM768_CT_LEN..].copy_from_slice(&ct_x);
        Ok((ss, ct))
    }

    pub fn decapsulate(&self, ct_bytes: &[u8]) -> Result<Zeroizing<[u8; XWING_SS_LEN]>, PqcError> {
        if ct_bytes.len() != XWING_CT_LEN {
            return Err(PqcError::InvalidInput(format!(
                "X-Wing ciphertext must be {XWING_CT_LEN} B, got {}",
                ct_bytes.len()
            )));
        }
        let mut ct_m_arr = [0u8; MLKEM768_CT_LEN];
        let mut ct_x = [0u8; 32];
        ct_m_arr.copy_from_slice(&ct_bytes[..MLKEM768_CT_LEN]);
        ct_x.copy_from_slice(&ct_bytes[MLKEM768_CT_LEN..]);

        let dk_arr = Zeroizing::new(
            <[u8; MLKEM768_DK_LEN]>::try_from(self.ml_kem_dk.as_slice())
                .map_err(|_| PqcError::Decapsulation("invalid X-Wing ML-KEM-768 dk".to_owned()))?,
        );
        let dk = ml_kem_768::DecapsKey::try_from_bytes(*dk_arr)
            .map_err(|e| PqcError::Decapsulation(format!("X-Wing dk parse: {e}")))?;
        let ct_m = ml_kem_768::CipherText::try_from_bytes(ct_m_arr)
            .map_err(|e| PqcError::Decapsulation(format!("X-Wing ct parse: {e}")))?;
        let ss_m = Zeroizing::new(
            dk.try_decaps(&ct_m)
                .map_err(|e| PqcError::Decapsulation(format!("X-Wing decaps: {e}")))?
                .into_bytes(),
        );

        let shared_x = self
            .x25519_secret
            .diffie_hellman(&X25519PublicKey::from(ct_x));
        if !shared_x.was_contributory() {
            return Err(PqcError::Decapsulation(
                "X-Wing X25519 ephemeral key is non-contributory".to_owned(),
            ));
        }
        let ss_x = Zeroizing::new(shared_x.to_bytes());
        Ok(xwing_combine(&ss_m, &ss_x, &ct_x, &self.x25519_pub))
    }
}

/// CFRG X-Wing combiner: `SHA3-256(ss_mlkem || ss_x25519 || ct_x25519 || pk_x25519 || b"\\.//^\\")`.
#[must_use]
pub fn xwing_combine(
    ss_mlkem: &[u8; 32],
    ss_x25519: &[u8; 32],
    ct_x25519: &[u8; 32],
    pk_x25519: &[u8; 32],
) -> Zeroizing<[u8; XWING_SS_LEN]> {
    let mut hasher = Sha3_256::new();
    Digest::update(&mut hasher, ss_mlkem);
    Digest::update(&mut hasher, ss_x25519);
    Digest::update(&mut hasher, ct_x25519);
    Digest::update(&mut hasher, pk_x25519);
    Digest::update(&mut hasher, XWING_LABEL);
    Zeroizing::new(hasher.finalize().into())
}

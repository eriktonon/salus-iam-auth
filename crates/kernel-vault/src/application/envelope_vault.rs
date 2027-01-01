use kernel_pqc::{
    HybridKemKeyPair, MlKemVariant, PqcError, PqcSealedEnvelope, RawSealedParts,
    canonical_envelope_aad,
};
use kernel_types::TenantId;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::domain::error::VaultError;

/// Client-side Hybrid PQC Key Encryption Key (KEK) wrapper (`X25519 + ML-KEM-768 -> HKDF-SHA3-256 -> AES-256-GCM`)
/// with optional zero-downtime `previous_kek` fallback for online master-seed rotation.
pub struct PqcEnvelopeVault {
    kek: HybridKemKeyPair,
    previous_kek: Option<HybridKemKeyPair>,
    vault_kek_ref: String,
}

impl PqcEnvelopeVault {
    pub fn generate(
        key_id: impl Into<String>,
        vault_kek_ref: impl Into<String>,
        variant: MlKemVariant,
    ) -> Result<Self, VaultError> {
        let kek = HybridKemKeyPair::generate(key_id, variant)?;
        Ok(Self {
            kek,
            previous_kek: None,
            vault_kek_ref: vault_kek_ref.into(),
        })
    }

    pub fn from_master_seed(
        key_id: impl Into<String>,
        vault_kek_ref: impl Into<String>,
        variant: MlKemVariant,
        master_seed: &[u8],
    ) -> Result<Self, VaultError> {
        let kek = HybridKemKeyPair::from_master_seed(key_id, variant, master_seed)?;
        Ok(Self {
            kek,
            previous_kek: None,
            vault_kek_ref: vault_kek_ref.into(),
        })
    }

    pub fn from_dual_master_seeds(
        key_id: impl Into<String>,
        vault_kek_ref: impl Into<String>,
        variant: MlKemVariant,
        current_seed: &[u8],
        previous_seed: &[u8],
    ) -> Result<Self, VaultError> {
        let key_id_str = key_id.into();
        Self::from_master_seed(key_id_str.clone(), vault_kek_ref, variant, current_seed)?
            .with_previous_master_seed(key_id_str, variant, previous_seed)
    }

    pub fn with_previous_master_seed(
        mut self,
        key_id: impl Into<String>,
        variant: MlKemVariant,
        previous_seed: &[u8],
    ) -> Result<Self, VaultError> {
        let prev_kek = HybridKemKeyPair::from_master_seed(key_id, variant, previous_seed)?;
        self.previous_kek = Some(prev_kek);
        Ok(self)
    }

    #[must_use]
    pub const fn has_previous_kek(&self) -> bool {
        self.previous_kek.is_some()
    }

    #[must_use]
    pub fn vault_kek_ref(&self) -> &str {
        &self.vault_kek_ref
    }

    #[must_use]
    pub fn key_id(&self) -> &str {
        self.kek.key_id()
    }

    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<PqcSealedEnvelope, VaultError> {
        Ok(PqcSealedEnvelope::seal(
            &self.kek.public_key(),
            plaintext,
            aad,
        )?)
    }

    pub fn seal_v1(&self, plaintext: &[u8], aad: &[u8]) -> Result<PqcSealedEnvelope, VaultError> {
        Ok(PqcSealedEnvelope::seal_v1(
            &self.kek.public_key(),
            plaintext,
            aad,
        )?)
    }

    pub fn unseal(
        &self,
        envelope: &PqcSealedEnvelope,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        match envelope.unseal(&self.kek, aad) {
            Ok(pt) => Ok(pt),
            Err(primary_err) => {
                if let Some(ref prev_kek) = self.previous_kek
                    && matches!(
                        primary_err,
                        PqcError::DecryptionFailed(_) | PqcError::Decapsulation(_)
                    )
                    && let Ok(pt) = envelope.unseal(prev_kek, aad)
                {
                    return Ok(pt);
                }
                Err(VaultError::Crypto(primary_err))
            }
        }
    }

    pub fn seal_tenant_record_raw(
        &self,
        tenant_id: TenantId,
        purpose: &str,
        record_id: &str,
        plaintext: &[u8],
    ) -> Result<RawSealedParts, VaultError> {
        let aad = canonical_envelope_aad(tenant_id, purpose, record_id);
        Ok(PqcSealedEnvelope::seal_raw_parts(
            &self.kek.public_key(),
            plaintext,
            &aad,
        )?)
    }

    pub fn unseal_tenant_record_raw(
        &self,
        tenant_id: TenantId,
        purpose: &str,
        record_id: &str,
        parts: &RawSealedParts,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let aad = canonical_envelope_aad(tenant_id, purpose, record_id);
        match PqcSealedEnvelope::unseal_raw_parts(&self.kek, parts, &aad) {
            Ok(pt) => Ok(pt),
            Err(primary_err) => {
                if let Some(ref prev_kek) = self.previous_kek
                    && matches!(
                        primary_err,
                        PqcError::DecryptionFailed(_) | PqcError::Decapsulation(_)
                    )
                    && let Ok(pt) = PqcSealedEnvelope::unseal_raw_parts(prev_kek, parts, &aad)
                {
                    return Ok(pt);
                }
                Err(VaultError::Crypto(primary_err))
            }
        }
    }

    /// Atomically unseals `envelope` (via current or previous KEK), re-seals under `target_vault`
    /// primary KEK (`MAL-BIND` v2), and verifies bit-for-bit constant-time round-trip integrity.
    pub fn rewrap_envelope(
        &self,
        target_vault: &PqcEnvelopeVault,
        envelope: &PqcSealedEnvelope,
        aad: &[u8],
    ) -> Result<PqcSealedEnvelope, VaultError> {
        let plaintext = self.unseal(envelope, aad)?;
        let rewrapped = target_vault.seal(plaintext.as_slice(), aad)?;
        let verified = rewrapped.unseal(&target_vault.kek, aad)?;
        verify_constant_time_plaintext(plaintext.as_slice(), verified.as_slice())?;
        Ok(rewrapped)
    }

    /// Atomically unseals raw tenant signing-key parts (via current or previous KEK), re-seals under
    /// `target_vault` primary KEK (`MAL-BIND` v2), and verifies constant-time round-trip equality.
    pub fn rewrap_tenant_record_raw(
        &self,
        target_vault: &PqcEnvelopeVault,
        tenant_id: TenantId,
        purpose: &str,
        record_id: &str,
        parts: &RawSealedParts,
    ) -> Result<RawSealedParts, VaultError> {
        let plaintext = self.unseal_tenant_record_raw(tenant_id, purpose, record_id, parts)?;
        let rewrapped = target_vault.seal_tenant_record_raw(
            tenant_id,
            purpose,
            record_id,
            plaintext.as_slice(),
        )?;
        let aad = canonical_envelope_aad(tenant_id, purpose, record_id);
        let verified = PqcSealedEnvelope::unseal_raw_parts(&target_vault.kek, &rewrapped, &aad)?;
        verify_constant_time_plaintext(plaintext.as_slice(), verified.as_slice())?;
        Ok(rewrapped)
    }
}

fn verify_constant_time_plaintext(expected: &[u8], actual: &[u8]) -> Result<(), VaultError> {
    if expected.len() != actual.len() || !bool::from(expected.ct_eq(actual)) {
        return Err(VaultError::Backend(
            "rewrap round-trip constant-time verification mismatch".to_owned(),
        ));
    }
    Ok(())
}

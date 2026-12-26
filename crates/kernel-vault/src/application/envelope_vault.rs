use kernel_pqc::{
    HybridKemKeyPair, MlKemVariant, PqcSealedEnvelope, RawSealedParts, canonical_envelope_aad,
};
use kernel_types::TenantId;
use zeroize::Zeroizing;

use crate::domain::error::VaultError;

/// Client-side Hybrid PQC Key Encryption Key (KEK) wrapper (`X25519 + ML-KEM-768 -> HKDF-SHA3-256 -> AES-256-GCM`).
pub struct PqcEnvelopeVault {
    kek: HybridKemKeyPair,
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
            vault_kek_ref: vault_kek_ref.into(),
        })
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
        Ok(envelope.unseal(&self.kek, aad)?)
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
        Ok(PqcSealedEnvelope::unseal_raw_parts(&self.kek, parts, &aad)?)
    }
}

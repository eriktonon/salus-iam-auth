use kernel_types::KernelError;
use thiserror::Error;

/// Cryptographic error taxonomy for NIST FIPS 203/204/205, dalek 3.0.0, and AEAD envelopes.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PqcError {
    #[error("key generation failed: {0}")]
    KeyGeneration(String),

    #[error("KEM encapsulation failed: {0}")]
    Encapsulation(String),

    #[error("KEM decapsulation failed: {0}")]
    Decapsulation(String),

    #[error("AEAD encryption/decryption failed: {0}")]
    DecryptionFailed(String),

    #[error("signature creation failed: {0}")]
    Signing(String),

    #[error("signature verification failed: {0}")]
    Verification(String),

    #[error("NIST Known-Answer Test (KAT) failed: {0}")]
    KatFailure(String),

    #[error("TLS 1.3 PQC configuration failed: {0}")]
    TlsConfig(String),

    #[error("invalid cryptographic input: {0}")]
    InvalidInput(String),
}

impl From<PqcError> for KernelError {
    fn from(err: PqcError) -> Self {
        match err {
            PqcError::Verification(msg) | PqcError::DecryptionFailed(msg) => {
                Self::Unauthorized(msg)
            }
            PqcError::InvalidInput(msg) => Self::validation(msg),
            PqcError::KatFailure(msg) => Self::ServiceUnavailable(msg),
            PqcError::KeyGeneration(msg)
            | PqcError::Encapsulation(msg)
            | PqcError::Decapsulation(msg)
            | PqcError::Signing(msg)
            | PqcError::TlsConfig(msg) => Self::Internal(msg),
        }
    }
}

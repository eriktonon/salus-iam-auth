use kernel_pqc::PqcError;
use kernel_types::KernelError;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VaultError {
    #[error("secret not found: {0}")]
    NotFound(String),

    #[error("vault invalid input: {0}")]
    InvalidInput(String),

    #[error("vault envelope crypto error: {0}")]
    Crypto(#[from] PqcError),

    #[error("vault backend unavailable: {0}")]
    Backend(String),
}

impl From<VaultError> for KernelError {
    fn from(err: VaultError) -> Self {
        match err {
            VaultError::NotFound(m) => Self::NotFound(m),
            VaultError::InvalidInput(m) => Self::validation(m),
            VaultError::Crypto(e) => Self::from(e),
            VaultError::Backend(m) => Self::ServiceUnavailable(m),
        }
    }
}

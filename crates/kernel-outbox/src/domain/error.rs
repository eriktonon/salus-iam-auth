use kernel_types::KernelError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum OutboxError {
    #[error("invalid outbox event: {0}")]
    InvalidEvent(String),

    #[error("database error in kernel.outbox: {0}")]
    Database(#[from] sqlx::Error),
}

impl From<OutboxError> for KernelError {
    fn from(err: OutboxError) -> Self {
        match err {
            OutboxError::InvalidEvent(m) => Self::validation(m),
            OutboxError::Database(e) => Self::Internal(format!("outbox db error: {e}")),
        }
    }
}

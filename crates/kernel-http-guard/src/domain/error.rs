use kernel_types::KernelError;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HttpGuardError {
    #[error("invalid URL: {0}")]
    InvalidUrl(String),

    #[error("SSRF blocked: {0}")]
    SsrfBlocked(String),

    #[error("target outside Sovereign LAN allowlist: {0}")]
    LanNotAllowlisted(String),

    #[error("DNS resolution failed: {0}")]
    DnsResolution(String),

    #[error("HTTP client build failed: {0}")]
    ClientBuild(String),

    #[error("HTTP transport failed: {0}")]
    Transport(String),

    #[error("response exceeded maximum byte budget ({max_bytes} B)")]
    ResponseTooLarge { max_bytes: usize },
}

impl From<HttpGuardError> for KernelError {
    fn from(err: HttpGuardError) -> Self {
        match err {
            HttpGuardError::InvalidUrl(m) => Self::validation(m),
            HttpGuardError::SsrfBlocked(m) | HttpGuardError::LanNotAllowlisted(m) => {
                Self::Forbidden(m)
            }
            HttpGuardError::ResponseTooLarge { max_bytes } => {
                Self::PayloadTooLarge(format!("upstream response exceeded {max_bytes} bytes"))
            }
            HttpGuardError::DnsResolution(m) | HttpGuardError::Transport(m) => {
                Self::ServiceUnavailable(m)
            }
            HttpGuardError::ClientBuild(m) => Self::Internal(m),
        }
    }
}

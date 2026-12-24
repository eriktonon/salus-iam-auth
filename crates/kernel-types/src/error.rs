use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::ids::CorrelationId;

/// Canonical HTTP error envelope (`openapi-v1.yaml#/components/schemas/ApiError`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiErrorEnvelope {
    pub error: String,
    pub message: String,
    pub correlation_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fields: Option<BTreeMap<String, String>>,
}

/// Shared domain/application error taxonomy mapped cleanly to HTTP status codes.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum KernelError {
    #[error("validation error: {message}")]
    Validation {
        message: String,
        fields: Option<BTreeMap<String, String>>,
    },

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("unprocessable: {0}")]
    Unprocessable(String),

    #[error("domain error ({code}): {message}")]
    Domain {
        status: u16,
        code: &'static str,
        message: String,
        fields: Option<BTreeMap<String, String>>,
    },

    #[error("account locked: {0}")]
    Locked(String),

    #[error("payload too large: {0}")]
    PayloadTooLarge(String),

    #[error("rate limited: {0}")]
    RateLimited(String),

    #[error("dependency unavailable: {0}")]
    ServiceUnavailable(String),

    #[error("internal error: {0}")]
    Internal(String),
}

impl KernelError {
    #[must_use]
    pub fn validation(message: impl Into<String>) -> Self {
        Self::Validation {
            message: message.into(),
            fields: None,
        }
    }

    #[must_use]
    pub fn validation_field(field: impl Into<String>, reason: impl Into<String>) -> Self {
        let mut fields = BTreeMap::new();
        fields.insert(field.into(), reason.into());
        Self::Validation {
            message: "Invalid input payload".to_owned(),
            fields: Some(fields),
        }
    }

    #[must_use]
    pub fn forbidden_code(code: &'static str, message: impl Into<String>) -> Self {
        Self::Domain {
            status: 403,
            code,
            message: message.into(),
            fields: None,
        }
    }

    #[must_use]
    pub fn conflict_code(
        code: &'static str,
        message: impl Into<String>,
        fields: Option<BTreeMap<String, String>>,
    ) -> Self {
        Self::Domain {
            status: 409,
            code,
            message: message.into(),
            fields,
        }
    }

    #[must_use]
    pub fn unprocessable_code(
        code: &'static str,
        message: impl Into<String>,
        fields: Option<BTreeMap<String, String>>,
    ) -> Self {
        Self::Domain {
            status: 422,
            code,
            message: message.into(),
            fields,
        }
    }

    #[must_use]
    pub const fn status_code(&self) -> u16 {
        match self {
            Self::Validation { .. } => 400,
            Self::Unauthorized(_) => 401,
            Self::Forbidden(_) => 403,
            Self::NotFound(_) => 404,
            Self::Conflict(_) => 409,
            Self::PayloadTooLarge(_) => 413,
            Self::Unprocessable(_) => 422,
            Self::Domain { status, .. } => *status,
            Self::Locked(_) => 423,
            Self::RateLimited(_) => 429,
            Self::ServiceUnavailable(_) => 503,
            Self::Internal(_) => 500,
        }
    }

    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::Validation { .. } => "VALIDATION_ERROR",
            Self::Unauthorized(_) => "UNAUTHORIZED",
            Self::Forbidden(_) => "FORBIDDEN",
            Self::NotFound(_) => "NOT_FOUND",
            Self::Conflict(_) => "CONFLICT",
            Self::PayloadTooLarge(_) => "PAYLOAD_TOO_LARGE",
            Self::Unprocessable(_) => "UNPROCESSABLE",
            Self::Domain { code, .. } => code,
            Self::Locked(_) => "ACCOUNT_LOCKED",
            Self::RateLimited(_) => "RATE_LIMITED",
            Self::ServiceUnavailable(_) => "DEPENDENCY_UNAVAILABLE",
            Self::Internal(_) => "INTERNAL_ERROR",
        }
    }

    /// Converts error into safe client-facing `ApiErrorEnvelope` without leaking internal stacktraces or SQL.
    #[must_use]
    pub fn to_envelope(&self, correlation_id: CorrelationId) -> ApiErrorEnvelope {
        let (message, fields) = match self {
            Self::Validation { message, fields }
            | Self::Domain {
                message, fields, ..
            } => (message.clone(), fields.clone()),
            Self::Internal(_) => ("An internal error occurred".to_owned(), None),
            Self::Unauthorized(m)
            | Self::Forbidden(m)
            | Self::NotFound(m)
            | Self::Conflict(m)
            | Self::Unprocessable(m)
            | Self::Locked(m)
            | Self::PayloadTooLarge(m)
            | Self::RateLimited(m)
            | Self::ServiceUnavailable(m) => (m.clone(), None),
        };
        ApiErrorEnvelope {
            error: self.error_code().to_owned(),
            message,
            correlation_id: correlation_id.into_uuid(),
            fields,
        }
    }
}

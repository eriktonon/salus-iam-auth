use axum::Json;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use kernel_types::{CorrelationId, KernelError};

/// Axum HTTP responder mapping `KernelError` into `ApiErrorEnvelope` with `X-Correlation-Id`.
#[derive(Debug)]
pub struct HttpApiError {
    pub error: KernelError,
    pub correlation_id: CorrelationId,
}

impl HttpApiError {
    #[must_use]
    pub const fn new(error: KernelError, correlation_id: CorrelationId) -> Self {
        Self {
            error,
            correlation_id,
        }
    }
}

impl IntoResponse for HttpApiError {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.error.status_code())
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        if status.is_server_error() {
            tracing::error!(
                correlation_id = %self.correlation_id,
                code = self.error.error_code(),
                error = %self.error,
                "handled server error"
            );
        }
        let envelope = self.error.to_envelope(self.correlation_id);
        let mut resp = (status, Json(envelope)).into_response();
        if matches!(self.error, KernelError::RateLimited(_))
            && let Ok(hv) = http::HeaderValue::from_str("2")
        {
            resp.headers_mut().insert(http::header::RETRY_AFTER, hv);
        }
        if let Ok(hv) = http::HeaderValue::from_str(&self.correlation_id.to_string()) {
            resp.headers_mut()
                .insert(crate::adapters::correlation::CORRELATION_ID_HEADER, hv);
        }
        resp
    }
}

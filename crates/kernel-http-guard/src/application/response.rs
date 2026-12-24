use http::{HeaderMap, StatusCode};

use crate::domain::error::HttpGuardError;

pub const MAX_WAN_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_LAN_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct HttpResponseBytes {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    pub tls_pqc_negotiated: bool,
}

impl HttpResponseBytes {
    #[must_use]
    pub fn is_success(&self) -> bool {
        self.status.is_success()
    }

    #[must_use]
    pub const fn with_tls_pqc_negotiated(mut self, negotiated: bool) -> Self {
        self.tls_pqc_negotiated = negotiated;
        self
    }
}

pub async fn read_bounded_response(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<HttpResponseBytes, HttpGuardError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(HttpGuardError::ResponseTooLarge { max_bytes });
    }

    let status = resp.status();
    let headers = resp.headers().clone();
    let mut body = Vec::new();

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| HttpGuardError::Transport(e.to_string()))?
    {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(HttpGuardError::ResponseTooLarge { max_bytes });
        }
        body.extend_from_slice(&chunk);
    }

    Ok(HttpResponseBytes {
        status,
        headers,
        body,
        tls_pqc_negotiated: false,
    })
}

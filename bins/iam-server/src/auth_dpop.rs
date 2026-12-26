use std::collections::HashMap;
use std::sync::Mutex;

use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, header};
use axum::middleware::Next;
use axum::response::Response;
use chrono::Utc;
use iam_pqc_sdk::verify_dpop_proof;
use kernel_observability::HttpApiError;
use kernel_types::{CorrelationId, KernelError};

use crate::state::IamAppState;

/// Hard anti-DoS ceiling (`32_768 B`) for combined `Authorization` + `DPoP` HTTP headers (`AD-11`).
pub const MAX_DPOP_COMBINED_HEADER_BYTES: usize = 32_768;
pub const DPOP_JTI_CACHE_MAX_ENTRIES: usize = 16_384;
pub const DPOP_JTI_TTL_SECS: i64 = 120;
pub const DPOP_MAX_SKEW_SECS: i64 = 60;

pub(crate) const INTERNAL_HTM_HEADER: &str = "x-salus-internal-htm";
pub(crate) const INTERNAL_PATH_HEADER: &str = "x-salus-internal-path";

/// Bounded single-use RFC 9449 §11.1 `jti` anti-replay cache (`16_384` entries, `120s` TTL).
pub struct DpopJtiReplayCache {
    entries: Mutex<HashMap<String, i64>>,
    max_entries: usize,
    ttl_secs: i64,
}

impl DpopJtiReplayCache {
    #[must_use]
    pub fn new(max_entries: usize, ttl_secs: i64) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            max_entries: max_entries.max(1),
            ttl_secs: ttl_secs.clamp(10, 600),
        }
    }

    pub fn check_and_record(&self, jkt: &str, jti: &str, now_ts: i64) -> Result<(), KernelError> {
        let key = format!("{jkt}:{jti}");
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| KernelError::Internal("DPoP replay cache lock poisoned".to_owned()))?;

        if let Some(&exp) = guard.get(&key)
            && exp > now_ts
        {
            return Err(KernelError::Unauthorized(
                "DPoP proof jti replay detected".to_owned(),
            ));
        }

        if guard.len() >= self.max_entries {
            guard.retain(|_, exp| *exp > now_ts);
        }
        if guard.len() >= self.max_entries {
            return Err(KernelError::RateLimited(
                "DPoP JTI replay cache capacity exhausted; Retry-After: 2".to_owned(),
            ));
        }

        guard.insert(key, now_ts.saturating_add(self.ttl_secs));
        Ok(())
    }
}

/// Unconditionally overwrites internal request `htm` & `path` headers from the actual HTTP request
/// line so `authenticate_request` cannot be tricked by client-supplied headers (`AD-11`).
pub async fn dpop_request_meta_middleware(mut req: Request, next: Next) -> Response {
    let method_str = req.method().as_str().to_owned();
    let path_str = req.uri().path().to_owned();
    let hdrs = req.headers_mut();
    hdrs.remove(INTERNAL_HTM_HEADER);
    hdrs.remove(INTERNAL_PATH_HEADER);
    if let Ok(mv) = HeaderValue::from_str(&method_str) {
        hdrs.insert(INTERNAL_HTM_HEADER, mv);
    }
    if let Ok(pv) = HeaderValue::from_str(&path_str) {
        hdrs.insert(INTERNAL_PATH_HEADER, pv);
    }
    next.run(req).await
}

fn extract_single_dpop_header(
    headers: &HeaderMap,
    cid: CorrelationId,
) -> Result<Option<&str>, HttpApiError> {
    let mut iter = headers.get_all("dpop").iter();
    let Some(first) = iter.next() else {
        return Ok(None);
    };
    if iter.next().is_some() {
        return Err(HttpApiError::new(
            KernelError::Unauthorized("multiple DPoP headers are forbidden".to_owned()),
            cid,
        ));
    }
    let raw = first
        .to_str()
        .ok()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            HttpApiError::new(
                KernelError::Unauthorized("malformed DPoP header".to_owned()),
                cid,
            )
        })?;

    let auth_bytes = headers
        .get(header::AUTHORIZATION)
        .map_or(0, |v| "Authorization: ".len() + v.as_bytes().len());
    let combined = auth_bytes + "DPoP: ".len() + raw.len();
    if combined >= MAX_DPOP_COMBINED_HEADER_BYTES {
        return Err(HttpApiError::new(
            KernelError::Unauthorized(format!(
                "DPOP_HEADER_BUDGET_EXCEEDED: {combined} B >= {MAX_DPOP_COMBINED_HEADER_BYTES} B"
            )),
            cid,
        ));
    }
    Ok(Some(raw))
}

/// Verifies an optional `DPoP` proof on `POST /t/{slug}/oauth2/{par,token}` (`AD-11`).
pub fn verify_optional_token_endpoint_dpop(
    state: &IamAppState,
    headers: &HeaderMap,
    method: &str,
    request_path: &str,
    cid: CorrelationId,
) -> Result<Option<String>, HttpApiError> {
    let Some(raw_proof) = extract_single_dpop_header(headers, cid)? else {
        return Ok(None);
    };
    let expected_htu = format!(
        "{}{request_path}",
        state.config.issuer_base_url.trim_end_matches('/')
    );
    let now = Utc::now();
    let verified = verify_dpop_proof(
        raw_proof,
        method,
        &expected_htu,
        None,
        None,
        now,
        DPOP_MAX_SKEW_SECS,
    )
    .map_err(|e| {
        HttpApiError::new(
            KernelError::Unauthorized(format!("invalid_dpop_proof: {e}")),
            cid,
        )
    })?;
    state
        .dpop_replay
        .check_and_record(&verified.jkt, &verified.jti, now.timestamp())
        .map_err(|e| HttpApiError::new(e, cid))?;
    Ok(Some(verified.jkt))
}

/// Extracts either `Authorization: Bearer <token>` or `Authorization: DPoP <token>` paired with
/// a verified `DPoP: <proof>` (`ath` + `htm` + `htu` + single-use `jti`).
pub fn extract_bearer_or_dpop_access_token(
    state: &IamAppState,
    headers: &HeaderMap,
    explicit_htm_and_path: Option<(&str, &str)>,
    cid: CorrelationId,
) -> Result<(String, Option<String>), HttpApiError> {
    let raw_auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            HttpApiError::new(
                KernelError::Unauthorized(
                    "missing Cookie, Bearer, or DPoP authorization".to_owned(),
                ),
                cid,
            )
        })?;

    if raw_auth.len() > 5 && raw_auth[..5].eq_ignore_ascii_case("dpop ") {
        let raw_token = raw_auth[5..].trim();
        if raw_token.is_empty() {
            return Err(HttpApiError::new(
                KernelError::Unauthorized("empty Authorization: DPoP token".to_owned()),
                cid,
            ));
        }
        let raw_proof = extract_single_dpop_header(headers, cid)?.ok_or_else(|| {
            HttpApiError::new(
                KernelError::Unauthorized(
                    "Authorization: DPoP requires DPoP proof header".to_owned(),
                ),
                cid,
            )
        })?;
        let (htm, path) = match explicit_htm_and_path {
            Some(pair) => pair,
            None => {
                let m = headers
                    .get(INTERNAL_HTM_HEADER)
                    .and_then(|v| v.to_str().ok());
                let p = headers
                    .get(INTERNAL_PATH_HEADER)
                    .and_then(|v| v.to_str().ok());
                m.zip(p).ok_or_else(|| {
                    HttpApiError::new(
                        KernelError::Unauthorized(
                            "missing request method/URI context for DPoP".to_owned(),
                        ),
                        cid,
                    )
                })?
            }
        };
        let expected_htu = format!(
            "{}{path}",
            state.config.issuer_base_url.trim_end_matches('/')
        );
        let now = Utc::now();
        let verified = verify_dpop_proof(
            raw_proof,
            htm,
            &expected_htu,
            Some(raw_token),
            None,
            now,
            DPOP_MAX_SKEW_SECS,
        )
        .map_err(|e| {
            HttpApiError::new(
                KernelError::Unauthorized(format!("invalid_dpop_proof: {e}")),
                cid,
            )
        })?;
        state
            .dpop_replay
            .check_and_record(&verified.jkt, &verified.jti, now.timestamp())
            .map_err(|e| HttpApiError::new(e, cid))?;
        return Ok((raw_token.to_owned(), Some(verified.jkt)));
    }

    if raw_auth.len() > 7 && raw_auth[..7].eq_ignore_ascii_case("bearer ") {
        let raw_token = raw_auth[7..].trim();
        if !raw_token.is_empty() {
            return Ok((raw_token.to_owned(), None));
        }
    }

    Err(HttpApiError::new(
        KernelError::Unauthorized("unsupported or malformed Authorization header".to_owned()),
        cid,
    ))
}

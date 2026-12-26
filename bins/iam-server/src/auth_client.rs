use axum::http::{HeaderMap, header};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use kernel_types::KernelError;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

/// Decodes an `application/x-www-form-urlencoded` component per RFC 6749 §2.3.1 & Appendix B.
#[must_use]
pub fn form_decode_component(raw: &str) -> String {
    let probe = format!("v={raw}");
    url::form_urlencoded::parse(probe.as_bytes())
        .next()
        .map_or_else(|| raw.to_owned(), |(_, val)| val.into_owned())
}

/// Parses RFC 6749 §2.3.1 `Authorization: Basic <base64(form_enc(client_id):form_enc(client_secret))>`.
/// Returns `Ok(None)` when `Authorization` is absent or uses `Bearer` / `DPoP` schemes.
pub fn parse_basic_client_auth(
    headers: &HeaderMap,
) -> Result<Option<(String, Zeroizing<String>)>, KernelError> {
    let Some(raw_hdr) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };

    if raw_hdr.len() >= 7 && raw_hdr[..7].eq_ignore_ascii_case("bearer ") {
        return Ok(None);
    }
    if raw_hdr.len() >= 5 && raw_hdr[..5].eq_ignore_ascii_case("dpop ") {
        return Ok(None);
    }
    if raw_hdr.len() < 6 || !raw_hdr[..6].eq_ignore_ascii_case("basic ") {
        return Err(KernelError::Unauthorized(
            "unsupported or malformed Authorization scheme".to_owned(),
        ));
    }

    let b64_part = raw_hdr[6..].trim();
    let decoded_bytes = Zeroizing::new(STANDARD.decode(b64_part).map_err(|_| {
        KernelError::Unauthorized("invalid Base64 in Authorization: Basic".to_owned())
    })?);
    let decoded_str = Zeroizing::new(String::from_utf8(decoded_bytes.to_vec()).map_err(|_| {
        KernelError::Unauthorized("invalid UTF-8 in Authorization: Basic".to_owned())
    })?);
    let Some((raw_id, raw_secret)) = decoded_str.split_once(':') else {
        return Err(KernelError::Unauthorized(
            "Authorization: Basic credentials missing ':' delimiter".to_owned(),
        ));
    };

    let client_id = form_decode_component(raw_id);
    let client_secret = Zeroizing::new(form_decode_component(raw_secret));
    if client_id.trim().is_empty() {
        return Err(KernelError::Unauthorized(
            "Authorization: Basic client_id must not be empty".to_owned(),
        ));
    }
    Ok(Some((client_id, client_secret)))
}

/// Merges RFC 6749 §2.3.1 `client_secret_basic` with `client_secret_post` body fields,
/// rejecting requests that supply BOTH `Basic` auth and a body `client_secret` or conflicting `client_id`.
pub fn merge_client_credentials(
    headers: &HeaderMap,
    body_client_id: &mut Option<String>,
    body_client_secret: &mut Option<String>,
) -> Result<bool, KernelError> {
    if body_client_id
        .as_deref()
        .is_some_and(|s| s.trim().is_empty())
    {
        *body_client_id = None;
    }
    if body_client_secret
        .as_deref()
        .is_some_and(|s| s.trim().is_empty())
    {
        *body_client_secret = None;
    }

    if let Some((basic_id, basic_secret)) = parse_basic_client_auth(headers)? {
        if body_client_secret.is_some() {
            return Err(KernelError::validation(
                "RFC 6749 §2.3: must not send client_secret in both Authorization: Basic and request body",
            ));
        }
        if body_client_id.as_deref().is_some_and(|bid| bid != basic_id) {
            return Err(KernelError::validation(
                "RFC 6749 §2.3: Authorization: Basic client_id conflicts with request body client_id",
            ));
        }
        *body_client_id = Some(basic_id);
        *body_client_secret = Some((*basic_secret).clone());
        return Ok(true);
    }

    Ok(body_client_id.is_some())
}

/// Parses an OAuth 2.1 endpoint payload accepting BOTH `application/x-www-form-urlencoded`
/// and `application/json` (`F-11`).
pub fn parse_oauth_form_or_json<T: DeserializeOwned>(
    headers: &HeaderMap,
    body: &[u8],
) -> Result<T, KernelError> {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    let looks_like_json = body
        .iter()
        .copied()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|b| b == b'{');

    if content_type.contains("application/x-www-form-urlencoded")
        || (!content_type.contains("application/json") && !looks_like_json)
    {
        parse_urlencoded_to_struct(body)
    } else {
        serde_json::from_slice(body)
            .map_err(|e| KernelError::validation(format!("invalid JSON request body: {e}")))
    }
}

fn parse_urlencoded_to_struct<T: DeserializeOwned>(body: &[u8]) -> Result<T, KernelError> {
    let mut map = serde_json::Map::new();
    for (k, v) in url::form_urlencoded::parse(body) {
        if k == "ttl_seconds"
            && let Ok(num) = v.parse::<i64>()
        {
            map.insert(k.into_owned(), serde_json::Value::Number(num.into()));
        } else {
            map.insert(k.into_owned(), serde_json::Value::String(v.into_owned()));
        }
    }
    serde_json::from_value(serde_json::Value::Object(map))
        .map_err(|e| KernelError::validation(format!("invalid form-urlencoded body: {e}")))
}

use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::state::IamAppState;
use crate::ui::docs_catalog_a::DocLang;
use crate::ui::docs_portal::render_developer_portal_html;
use crate::ui::{build_csp_html_response, generate_csp_nonce};

/// Canonical OpenAPI 3.1 contract embedded at compile time (`Zero-CDN`, air-gapped ready).
const OPENAPI_YAML: &str = include_str!("../../../../docs/contracts/openapi-v1.yaml");

#[derive(Debug, Default, Deserialize)]
pub struct DocsQueryDto {
    #[serde(default)]
    pub lang: Option<String>,
}

fn parse_q_millis(params: &str) -> u16 {
    for part in params.split(';') {
        if let Some(raw_q) = part.trim().strip_prefix("q=")
            && let Ok(val) = raw_q.trim().parse::<f32>()
            && val.is_finite()
        {
            let clamped = val.clamp(0.0, 1.0);
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            return (clamped * 1000.0).round() as u16;
        }
    }
    1000
}

#[must_use]
pub fn resolve_doc_lang(query_lang: Option<&str>, headers: &HeaderMap) -> DocLang {
    if let Some(raw) = query_lang {
        let norm = raw.trim().to_ascii_lowercase();
        if norm.starts_with("en") {
            return DocLang::En;
        }
        if norm.starts_with("pt") {
            return DocLang::Pt;
        }
    }

    let Some(accept) = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
    else {
        return DocLang::Pt;
    };

    let (mut best_pt, mut best_en) = (0u16, 0u16);
    for item in accept.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (tag, rest) = match trimmed.split_once(';') {
            Some((t, r)) => (t.trim().to_ascii_lowercase(), r),
            None => (trimmed.to_ascii_lowercase(), ""),
        };
        let q = if rest.is_empty() {
            1000
        } else {
            parse_q_millis(rest)
        };
        if tag.starts_with("pt") && q > best_pt {
            best_pt = q;
        } else if tag.starts_with("en") && q > best_en {
            best_en = q;
        }
    }

    if best_en > best_pt {
        DocLang::En
    } else {
        DocLang::Pt
    }
}

/// `GET /docs` — Zero-CDN, Strict-CSP (128-bit Nonce), WCAG 2.1 AA Interactive Developer Hub.
pub async fn get_api_docs_portal(
    State(state): State<Arc<IamAppState>>,
    headers: HeaderMap,
    Query(query): Query<DocsQueryDto>,
) -> Response {
    let lang = resolve_doc_lang(query.lang.as_deref(), &headers);
    let nonce = generate_csp_nonce();
    let base_url = state.config.issuer_base_url.trim_end_matches('/');
    let html = render_developer_portal_html(lang, &nonce, base_url);
    build_csp_html_response(StatusCode::OK, &nonce, html)
}

/// `GET /openapi.yaml` & `GET /api/v1/openapi.yaml` — Canonical OpenAPI 3.1 contract specification.
pub async fn get_openapi_yaml() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/yaml; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        OPENAPI_YAML,
    )
}

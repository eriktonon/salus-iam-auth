use crate::ui::docs_catalog_a::DocLang;
use crate::ui::escape_html;

struct StackSnippet {
    key: &'static str,
    tab_label: &'static str,
    caption_pt: &'static str,
    caption_en: &'static str,
    code_tpl: &'static str,
}

const STACK_SNIPPETS: &[StackSnippet] = &[
    StackSnippet {
        key: "ts",
        tab_label: "TypeScript / Node.js",
        caption_pt: "Next.js / Node.js: Login OIDC PKCE S256 zero-crypto + checagem Zanzibar com X-Authz-Zookie",
        caption_en: "Next.js / Node.js: Zero-crypto OIDC PKCE S256 sign-in + Zanzibar check with X-Authz-Zookie",
        code_tpl: r#"import * as client from "openid-client";

const ISSUER = new URL("{BASE}/t/acme");
const config = await client.discovery(ISSUER, process.env.SALUS_CLIENT_ID!, process.env.SALUS_CLIENT_SECRET!);

// 1. Redirect user to Salus Hosted Login (WCAG 2.1 AA: Password + TOTP + Passkey)
export async function buildLoginRedirectUrl(redirectUri: string) {
  const codeVerifier = client.randomPKCECodeVerifier();
  const codeChallenge = await client.calculatePKCECodeChallenge(codeVerifier);
  const url = client.buildAuthorizationUrl(config, {
    redirect_uri: redirectUri,
    scope: "openid profile email",
    code_challenge: codeChallenge,
    code_challenge_method: "S256",
  });
  return { url: url.href, codeVerifier };
}

// 2. Callback exchange + Zanzibar fine-grained check (< 2 ms)
export async function handleCallbackAndAuthorize(currentUrl: URL, codeVerifier: string, tenantId: string) {
  const tokens = await client.authorizationCodeGrant(config, currentUrl, { pkceCodeVerifier: codeVerifier });
  const claims = tokens.claims()!;
  const res = await fetch(`{BASE}/api/v1/tenants/${tenantId}/authz/check`, {
    method: "POST",
    headers: { Authorization: `Bearer ${tokens.access_token}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      subject: `user:${claims.sub}`,
      relation: "view",
      object: "invoice:inv-2027",
      consistency: { mode: "minimize_latency" },
    }),
  });
  return { claims, decision: await res.json() };
}"#,
    },
    StackSnippet {
        key: "py",
        tab_label: "Python / FastAPI",
        caption_pt: "FastAPI: Validação offline de JWT EdDSA via JWKS + guard de autorização Zanzibar ReBAC",
        caption_en: "FastAPI: Offline EdDSA JWT verification via JWKS + Zanzibar ReBAC authorization dependency",
        code_tpl: r#"import httpx, jwt
from fastapi import Depends, FastAPI, Header, HTTPException

SALUS_BASE = "{BASE}"
TENANT_SLUG, TENANT_ID = "acme", "0195c8a1-7c20-7000-8000-000000000002"
jwks_client = jwt.PyJWKClient(f"{SALUS_BASE}/t/{TENANT_SLUG}/.well-known/jwks.json")
app = FastAPI()

async def require_invoice_viewer(
    invoice_id: str,
    authorization: str = Header(...),
    x_authz_zookie: str | None = Header(default=None),
) -> dict:
    token = authorization.removeprefix("Bearer ").strip()
    signing_key = jwks_client.get_signing_key_from_jwt(token)
    claims = jwt.decode(
        token, signing_key.key, algorithms=["EdDSA"],
        issuer=f"{SALUS_BASE}/t/{TENANT_SLUG}", audience="cli_0195c8a2",
    )
    if claims.get("token_use") == "id":
        raise HTTPException(status_code=401, detail="OIDC id_token rejected on API route")
    consistency = (
        {"mode": "at_least_as_fresh", "zookie": x_authz_zookie}
        if x_authz_zookie else {"mode": "minimize_latency"}
    )
    async with httpx.AsyncClient() as http:
        chk = await http.post(
            f"{SALUS_BASE}/api/v1/tenants/{TENANT_ID}/authz/check",
            headers={"Authorization": f"Bearer {token}"},
            json={"subject": f"user:{claims['sub']}", "relation": "view", "object": f"invoice:{invoice_id}", "consistency": consistency},
        )
    if chk.status_code != 200 or not chk.json().get("allowed"):
        raise HTTPException(status_code=403, detail="Forbidden by Salus Zanzibar Engine")
    return claims"#,
    },
    StackSnippet {
        key: "go",
        tab_label: "Go (go-oidc + circl PQC)",
        caption_pt: "Go S2S Pós-Quântico: DPoP RFC 9449 com ML-DSA-65 (cloudflare/circl) e header < 8 KB",
        caption_en: "Go Post-Quantum S2S: RFC 9449 DPoP proof signed with ML-DSA-65 (cloudflare/circl) < 8 KB",
        code_tpl: r#"package salusclient

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/google/uuid"
)

func MintMlDsa65DpopProof(pub *mldsa65.PublicKey, priv *mldsa65.PrivateKey, htm, htu string) (string, error) {
	pubBytes, _ := pub.MarshalBinary()
	hdr, _ := json.Marshal(map[string]any{
		"typ": "dpop+jwt", "alg": "ML-DSA-65",
		"jwk": map[string]any{"kty": "AKP", "alg": "ML-DSA-65", "pub": base64.RawURLEncoding.EncodeToString(pubBytes)},
	})
	claims, _ := json.Marshal(map[string]any{
		"jti": uuid.NewString(), "htm": htm, "htu": htu, "iat": time.Now().Unix(),
	})
	b64 := base64.RawURLEncoding.EncodeToString
	signingInput := b64(hdr) + "." + b64(claims)
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(priv, []byte(signingInput), nil, false, sig); err != nil {
		return "", err
	}
	return signingInput + "." + b64(sig), nil
}

func ExchangePqcClientCredentials(clientID, clientSecret string) (*http.Response, error) {
	pub, priv, _ := mldsa65.GenerateKey(rand.Reader)
	tokenURL := "{BASE}/t/acme/oauth2/token"
	proof, err := MintMlDsa65DpopProof(pub, priv, "POST", tokenURL)
	if err != nil {
		return nil, err
	}
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {"orders:write"}}
	req, _ := http.NewRequest("POST", tokenURL, strings.NewReader(form.Encode()))
	req.SetBasicAuth(clientID, clientSecret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("DPoP", proof)
	return (&http.Client{Timeout: 5 * time.Second}).Do(req)
}"#,
    },
    StackSnippet {
        key: "rs",
        tab_label: "Rust / Axum (iam-pqc-sdk)",
        caption_pt: "Rust Nativo: Verificação zero-DB (< 0.25 ms) de JWS RFC 10073 + DPoP ML-DSA-65 via iam-pqc-sdk",
        caption_en: "Native Rust: Zero-DB (< 0.25 ms) offline verification of RFC 10073 JWS + ML-DSA-65 DPoP via iam-pqc-sdk",
        code_tpl: r#"use axum::http::{HeaderMap, StatusCode};
use chrono::Utc;
use iam_pqc_sdk::{TokenVerificationOptions, verify_dpop_proof, verify_pqc_access_token};
use kernel_pqc::{JwtClaims, PqcJwksDocument};

/// Verifies a sender-constrained Auth 2027 PQC access token + RFC 9449 ML-DSA-65 DPoP proof in < 0.25 ms.
pub fn authenticate_s2s_request(
    headers: &HeaderMap,
    method: &str,
    public_htu: &str, // e.g. "https://orders.acme.internal/api/v1/orders"
    cached_pqc_jwks: &PqcJwksDocument, // fetched from {BASE}/t/acme/.well-known/pqc-jwks.json
) -> Result<JwtClaims, StatusCode> {
    let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).ok_or(StatusCode::UNAUTHORIZED)?;
    let raw_token = auth.strip_prefix("DPoP ").ok_or(StatusCode::UNAUTHORIZED)?.trim();
    let raw_dpop = headers.get("dpop").and_then(|v| v.to_str().ok()).ok_or(StatusCode::UNAUTHORIZED)?;

    let now = Utc::now();
    let opts = TokenVerificationOptions::new("{BASE}/t/acme", "orders-service", now);
    let claims = verify_pqc_access_token(raw_token, cached_pqc_jwks, &opts)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    if claims.token_use.as_deref() == Some("id") {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let expected_jkt = claims.cnf.as_ref().map(|c| c.jkt.as_str()).ok_or(StatusCode::UNAUTHORIZED)?;
    verify_dpop_proof(raw_dpop, method, public_htu, Some(raw_token), Some(expected_jkt), now, 60)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    Ok(claims)
}"#,
    },
    StackSnippet {
        key: "cli",
        tab_label: "cURL & salus CLI",
        caption_pt: "Bootstrap declarativo, emissão de token DPoP ML-DSA-65 e benchmark NIST KAT com o binário salus",
        caption_en: "Declarative bootstrap, ML-DSA-65 DPoP token exchange, and offline verification via salus CLI",
        code_tpl: r#"# 1. Check Build-to-Manage liveness & NIST FIPS 203/204/205 KAT self-test
curl -sS "{BASE}/health" | jq .

# 2. Bootstrap tenant, apps, and Zanzibar schema declaratively
salus bootstrap apply \
  --url "{BASE}" \
  --setup-token "$SALUS_SETUP_TOKEN" \
  --file ./salus-bootstrap.json \
  --out-creds ./.salus-creds

# 3. Mint an ML-DSA-65 DPoP-bound access token (RFC 9449, < 8 KB headers)
salus token exchange \
  --issuer "{BASE}/t/acme" \
  --client-id "$SALUS_CLIENT_ID" \
  --client-secret "$SALUS_CLIENT_SECRET" \
  --scope "orders:write" \
  --dpop \
  --dpop-alg ML-DSA-65

# 4. Verify PQC JWS offline against cached pqc-jwks.json (< 0.25 ms)
curl -sS "{BASE}/t/acme/.well-known/pqc-jwks.json" -o pqc-jwks.json
salus verify token \
  --token "$PQC_ACCESS_TOKEN" \
  --jwks-file ./pqc-jwks.json \
  --issuer "{BASE}/t/acme" \
  --audience "orders-service""#,
    },
];

#[must_use]
pub fn render_quickstart_tabs_html(lang: DocLang, raw_base_url: &str) -> String {
    let tablist_label = lang.pick(
        "Exemplos de integração por linguagem",
        "Integration quickstart by language stack",
    );
    let copy_lbl = lang.pick("Copiar Código", "Copy Code");
    let copied_lbl = lang.pick("Copiado!", "Copied!");

    let mut tabs_html = String::with_capacity(1024);
    let mut panels_html = String::with_capacity(10_000);

    for (idx, item) in STACK_SNIPPETS.iter().enumerate() {
        let is_first = idx == 0;
        let sel = if is_first { "true" } else { "false" };
        let tab_idx = if is_first { "0" } else { "-1" };
        let hidden_attr = if is_first { "" } else { " hidden" };
        let key = item.key;
        let label = escape_html(item.tab_label);
        let caption = escape_html(lang.pick(item.caption_pt, item.caption_en));
        let code = escape_html(&item.code_tpl.replace("{BASE}", raw_base_url));

        tabs_html.push_str(&format!(
            r#"<button type="button" role="tab" id="tab-{key}" class="tab-btn" aria-selected="{sel}" aria-controls="panel-{key}" tabindex="{tab_idx}">{label}</button>"#
        ));

        panels_html.push_str(&format!(
            r#"<div role="tabpanel" id="panel-{key}" class="tabpanel" aria-labelledby="tab-{key}"{hidden_attr}>
  <div class="panel-head">
    <span class="panel-caption">{caption}</span>
    <button type="button" class="btn-copy" data-copy-id="snip-{key}" data-default-label="{copy_lbl}" data-copied-label="{copied_lbl}">{copy_lbl}</button>
  </div>
  <pre><code id="snip-{key}">{code}</code></pre>
</div>"#
        ));
    }

    format!(
        r#"<div class="tabs-box">
  <div role="tablist" aria-label="{tablist_label}" class="tablist">{tabs_html}</div>
  {panels_html}
</div>"#
    )
}

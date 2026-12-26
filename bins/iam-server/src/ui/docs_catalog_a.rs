use crate::ui::escape_html;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocLang {
    Pt,
    En,
}

impl DocLang {
    #[must_use]
    pub const fn html_lang(self) -> &'static str {
        match self {
            Self::Pt => "pt-BR",
            Self::En => "en",
        }
    }

    #[must_use]
    pub const fn pick<'a>(self, pt: &'a str, en: &'a str) -> &'a str {
        match self {
            Self::Pt => pt,
            Self::En => en,
        }
    }
}

pub struct EndpointSpec {
    pub id: &'static str,
    pub method: &'static str,
    pub path: &'static str,
    pub auth: &'static str,
    pub summary_pt: &'static str,
    pub summary_en: &'static str,
    pub req_json: &'static str,
    pub resp_json: &'static str,
    pub curl_tpl: &'static str,
}

fn method_css_class(method: &str) -> &'static str {
    match method {
        "GET" => "method-pill m-get",
        "POST" => "method-pill m-post",
        "PUT" => "method-pill m-put",
        "PATCH" => "method-pill m-patch",
        "DELETE" => "method-pill m-delete",
        _ => "method-pill m-grpc",
    }
}

#[must_use]
pub fn render_domain_section(
    lang: DocLang,
    sec_id: &str,
    title: (&str, &str),
    lead: (&str, &str),
    specs: &[EndpointSpec],
    raw_base_url: &str,
) -> String {
    let copy_lbl = lang.pick("Copiar cURL", "Copy cURL");
    let copied_lbl = lang.pick("Copiado!", "Copied!");
    let io_summary = lang.pick(
        "Schemas JSON (Request / Response) e comando cURL",
        "JSON Schemas (Request / Response) & cURL command",
    );
    let req_lbl = lang.pick("Exemplo de Request", "Request Example");
    let resp_lbl = lang.pick("Exemplo de Response", "Response Example");

    let mut cards = String::with_capacity(specs.len() * 900);
    for sp in specs {
        let summary = escape_html(lang.pick(sp.summary_pt, sp.summary_en));
        let path_esc = escape_html(sp.path);
        let auth_esc = escape_html(sp.auth);
        let req_esc = escape_html(sp.req_json);
        let resp_esc = escape_html(sp.resp_json);
        let curl_esc = escape_html(&sp.curl_tpl.replace("{BASE}", raw_base_url));
        let search_hay = escape_html(&format!(
            "{} {} {} {} {}",
            sp.method, sp.path, sp.auth, sp.summary_pt, sp.summary_en
        ));
        let m_cls = method_css_class(sp.method);
        let cid = sp.id;
        cards.push_str(&format!(
            r#"<article class="ep-card" data-method="{method}" data-search="{search_hay}">
  <div class="ep-top">
    <div class="ep-ident"><span class="{m_cls}">{method}</span><code class="ep-path">{path_esc}</code></div>
    <span class="auth-badge">{auth_esc}</span>
  </div>
  <p class="ep-summary">{summary}</p>
  <details class="ep-details">
    <summary>{io_summary}</summary>
    <div class="io-grid">
      <div><span class="io-label">{req_lbl}</span><pre><code>{req_esc}</code></pre></div>
      <div><span class="io-label">{resp_lbl}</span><pre><code>{resp_esc}</code></pre></div>
    </div>
    <div class="curl-bar">
      <span class="io-label">cURL / CLI</span>
      <button type="button" class="btn-copy" data-copy-id="curl-{cid}" data-default-label="{copy_lbl}" data-copied-label="{copied_lbl}">{copy_lbl}</button>
    </div>
    <pre><code id="curl-{cid}">{curl_esc}</code></pre>
  </details>
</article>"#,
            method = sp.method
        ));
    }

    format!(
        r#"<section id="{sec_id}" class="doc-section doc-domain" aria-labelledby="h-{sec_id}">
  <h2 id="h-{sec_id}">{h}</h2>
  <p class="lead">{p}</p>
  <div class="ep-list">{cards}</div>
</section>"#,
        h = escape_html(lang.pick(title.0, title.1)),
        p = escape_html(lang.pick(lead.0, lead.1)),
    )
}

const DOMAIN_TENANTS: &[EndpointSpec] = &[
    EndpointSpec {
        id: "bootstrap",
        method: "POST",
        path: "/api/v1/bootstrap",
        auth: "X-Bootstrap-Token (one-time)",
        summary_pt: "Inicializa o tenant master (root), chaves híbridas Ed25519 + ML-DSA-65 e o primeiro administrador.",
        summary_en: "Initializes the root master tenant, hybrid Ed25519 + ML-DSA-65 keyring, and initial root administrator.",
        req_json: "{\"org_name\":\"Salus Root\",\"tenant_slug\":\"root\",\"admin_email\":\"admin@salus.internal\",\"admin_password\":\"Root-PQC-2027-Strong!\",\"admin_display_name\":\"Root Admin\"}",
        resp_json: "{\"tenant_id\":\"0195c8a0-4b10-7000-8000-000000000001\",\"tenant_slug\":\"root\",\"active_key_id\":\"k-pqc-0195c8a0\"}",
        curl_tpl: "curl -sS -X POST \"{BASE}/api/v1/bootstrap\" -H \"Content-Type: application/json\" -H \"X-Bootstrap-Token: $SALUS_SETUP_TOKEN\" -d '{\"org_name\":\"Salus Root\",\"tenant_slug\":\"root\",\"admin_email\":\"admin@salus.internal\",\"admin_password\":\"Root-PQC-2027-Strong!\",\"admin_display_name\":\"Root Admin\"}'",
    },
    EndpointSpec {
        id: "tenants-create",
        method: "POST",
        path: "/api/v1/tenants",
        auth: "Root Admin (Cookie / PQC Bearer)",
        summary_pt: "Provisiona um realm multi-tenant isolado com keyring PQC dedicado e modo BotDefense (GET lista tenants).",
        summary_en: "Provisions an isolated multi-tenant realm with dedicated PQC signing keys and BotDefense mode (GET lists tenants).",
        req_json: "{\"slug\":\"acme\",\"display_name\":\"Acme Financial\",\"allow_self_registration\":false,\"bot_defense_mode\":\"sovereign_lan_offline\"}",
        resp_json: "{\"id\":\"0195c8a1-7c20-7000-8000-000000000002\",\"slug\":\"acme\",\"active_key_id\":\"k-pqc-acme-01\"}",
        curl_tpl: "curl -sS -X POST \"{BASE}/api/v1/tenants\" -H \"Authorization: Bearer $ADMIN_TOKEN\" -H \"Content-Type: application/json\" -d '{\"slug\":\"acme\",\"display_name\":\"Acme Financial\",\"bot_defense_mode\":\"sovereign_lan_offline\"}'",
    },
    EndpointSpec {
        id: "apps-create",
        method: "POST",
        path: "/api/v1/tenants/{tenant_id}/apps",
        auth: "iam:admin | iam:tenants:write",
        summary_pt: "Registra aplicação OIDC Web/SPA (PKCE S256) ou serviço S2S com exigência opcional de DPoP pós-quântico (GET lista apps).",
        summary_en: "Registers an OIDC Web/SPA client (PKCE S256) or S2S confidential workload with optional Post-Quantum DPoP (GET lists apps).",
        req_json: "{\"name\":\"Acme Web\",\"app_kind\":\"confidential_web\",\"redirect_uris\":[\"https://app.acme.internal/callback\"],\"allowed_grant_types\":[\"authorization_code\",\"refresh_token\"],\"allowed_scopes\":[\"openid\",\"profile\",\"email\"]}",
        resp_json: "{\"client_id\":\"cli_0195c8a2\",\"client_secret_once\":\"sec_9f8e7d...\",\"app_kind\":\"confidential_web\"}",
        curl_tpl: "curl -sS -X POST \"{BASE}/api/v1/tenants/$TENANT_ID/apps\" -H \"Authorization: Bearer $ADMIN_TOKEN\" -H \"Content-Type: application/json\" -d '{\"name\":\"Acme Web\",\"app_kind\":\"confidential_web\",\"redirect_uris\":[\"https://app.acme.internal/callback\"],\"allowed_grant_types\":[\"authorization_code\",\"refresh_token\"],\"allowed_scopes\":[\"openid\",\"profile\",\"email\"]}'",
    },
    EndpointSpec {
        id: "keys-rotate",
        method: "POST",
        path: "/api/v1/tenants/{tenant_id}/keys:rotate",
        auth: "iam:admin | iam:keys:rotate",
        summary_pt: "Rotaciona sem downtime o par híbrido Ed25519 + ML-DSA-65 do tenant preservando a janela de verificação no JWKS.",
        summary_en: "Performs zero-downtime rotation of the tenant Ed25519 + ML-DSA-65 keypair while preserving overlap verification in JWKS.",
        req_json: "{}",
        resp_json: "{\"new_active_key_id\":\"k-pqc-acme-02\",\"previous_key_id\":\"k-pqc-acme-01\"}",
        curl_tpl: "curl -sS -X POST \"{BASE}/api/v1/tenants/$TENANT_ID/keys:rotate\" -H \"Authorization: Bearer $ADMIN_TOKEN\" -H \"Content-Type: application/json\" -d '{}'",
    },
];

const DOMAIN_AUTHN_OIDC: &[EndpointSpec] = &[
    EndpointSpec {
        id: "oidc-discovery",
        method: "GET",
        path: "/t/{tenant_slug}/.well-known/openid-configuration",
        auth: "Public",
        summary_pt: "Metadados OpenID Connect 1.0 + OAuth 2.1 PAR, PKCE S256, algoritmos DPoP (ML-DSA-65, Ed25519) e URLs de JWKS.",
        summary_en: "OpenID Connect 1.0 Discovery document advertising PAR, PKCE S256, DPoP algorithms (ML-DSA-65, Ed25519), and JWKS URLs.",
        req_json: "// GET",
        resp_json: "{\"issuer\":\".../t/acme\",\"authorization_endpoint\":\".../t/acme/oauth2/authorize\",\"dpop_signing_alg_values_supported\":[\"EdDSA\",\"Ed25519\",\"ML-DSA-65\",\"MLDSA65-Ed25519-SHA512\"]}",
        curl_tpl: "curl -sS \"{BASE}/t/acme/.well-known/openid-configuration\"",
    },
    EndpointSpec {
        id: "oauth-authorize",
        method: "GET",
        path: "/t/{tenant_slug}/oauth2/authorize",
        auth: "Browser Redirect (PKCE S256 / PAR)",
        summary_pt: "Ponto de entrada OIDC para apps Web/SPA/Mobile; orquestra automaticamente Hosted Login (/login) e Consent (/consent) WCAG 2.1 AA.",
        summary_en: "OIDC browser entry point for Web/SPA/Mobile apps; orchestrates WCAG 2.1 AA Hosted Login (/login) and Scope Consent (/consent).",
        req_json: "?client_id=cli_0195...&request_uri=urn:ietf:params:oauth:request_uri:...",
        resp_json: "HTTP/1.1 302 Found -> Location: /t/acme/login?client_id=cli_0195...&request_uri=urn:ietf:params:oauth:request_uri:...",
        curl_tpl: "curl -i \"{BASE}/t/acme/oauth2/authorize?client_id=$CLIENT_ID&response_type=code&scope=openid%20profile%20email&redirect_uri=https%3A%2F%2Fapp.acme.internal%2Fcallback&code_challenge=$PKCE_CHALLENGE&code_challenge_method=S256\"",
    },
    EndpointSpec {
        id: "oidc-userinfo",
        method: "GET",
        path: "/t/{tenant_slug}/oauth2/userinfo",
        auth: "Bearer or DPoP Access Token",
        summary_pt: "Retorna claims OIDC verificados (sub, email, name, roles, groups) para o access_token do usuário autenticado.",
        summary_en: "Returns verified OIDC subject claims (sub, email, name, roles, groups) for an active Bearer or DPoP access token.",
        req_json: "// Authorization: Bearer <access_token>",
        resp_json: "{\"sub\":\"0195c8a5-1111-7000-8000-000000000099\",\"email\":\"ana@acme.internal\",\"email_verified\":true,\"roles\":[\"admin\"]}",
        curl_tpl: "curl -sS \"{BASE}/t/acme/oauth2/userinfo\" -H \"Authorization: Bearer $ACCESS_TOKEN\"",
    },
    EndpointSpec {
        id: "authn-headless",
        method: "POST",
        path: "/t/{tenant_slug}/authn/login",
        auth: "Public (+ BotDefense if enabled)",
        summary_pt: "Login first-party headless emitindo cookie opaco Phantom (~135 B, HttpOnly). Rotas irmãs: /authn/register, /authn/me e /authn/logout.",
        summary_en: "Headless first-party login issuing a 256-bit opaque Phantom session cookie (~135 B). Companion routes: /register, /me, /logout.",
        req_json: "{\"email\":\"ana@acme.internal\",\"password\":\"Strong-Argon2id-Pass!\",\"totp_code\":\"482910\"}",
        resp_json: "{\"principal_id\":\"0195c8a5-...\",\"session\":{\"expires_at\":\"2026-12-26T20:00:00Z\"}}",
        curl_tpl: "curl -i -X POST \"{BASE}/t/acme/authn/login\" -H \"Content-Type: application/json\" -d '{\"email\":\"ana@acme.internal\",\"password\":\"Strong-Argon2id-Pass!\"}'",
    },
    EndpointSpec {
        id: "passkeys-ceremony",
        method: "POST",
        path: "/t/{tenant_slug}/authn/passkeys/authenticate/begin",
        auth: "Public (Register requires Session)",
        summary_pt: "Inicia cerimônia WebAuthn FIDO2 / Passkey (EdDSA, ES256 e COSE -49 ML-DSA-65); finalize em .../authenticate/finish.",
        summary_en: "Starts a FIDO2 WebAuthn Passkey ceremony (EdDSA, ES256, and COSE -49 ML-DSA-65); complete via .../authenticate/finish.",
        req_json: "{}",
        resp_json: "{\"ceremony_id\":\"0195c8a9-...\",\"options\":{\"challenge\":\"b64u...\",\"rpId\":\"iam.salus.internal\"}}",
        curl_tpl: "curl -sS -X POST \"{BASE}/t/acme/authn/passkeys/authenticate/begin\" -H \"Content-Type: application/json\" -d '{}'",
    },
];

#[must_use]
pub fn render_catalog_part_a(lang: DocLang, raw_base_url: &str) -> String {
    let mut out = String::with_capacity(10_000);
    out.push_str(&render_domain_section(
        lang,
        "sec-tenants",
        ("2. Onboarding & Tenants", "2. Onboarding & Multi-Tenant Realms"),
        (
            "Inicialize o cluster uma única vez com /bootstrap, crie realms isolados e registre aplicações OIDC ou workloads S2S.",
            "Bootstrap the cluster once, provision isolated realms, and register OIDC applications or S2S workloads.",
        ),
        DOMAIN_TENANTS,
        raw_base_url,
    ));
    out.push_str(&render_domain_section(
        lang,
        "sec-authn",
        ("3. Login Web, Passkeys & OIDC", "3. Web Login, Passkeys & OpenID Connect"),
        (
            "Para login humano em Web/SPA/Mobile, redirecione para /oauth2/authorize: o Salus entrega Hosted Login WCAG 2.1 AA, TOTP e Passkeys.",
            "For human sign-in across Web, SPA, and Mobile, redirect to /oauth2/authorize: Salus handles WCAG 2.1 AA Hosted Login, TOTP, and Passkeys.",
        ),
        DOMAIN_AUTHN_OIDC,
        raw_base_url,
    ));
    out
}

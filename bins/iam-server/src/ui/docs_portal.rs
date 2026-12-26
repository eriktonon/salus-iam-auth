use crate::ui::docs_catalog_a::{DocLang, render_catalog_part_a};
use crate::ui::docs_catalog_b::render_catalog_part_b;
use crate::ui::docs_snippets::render_quickstart_tabs_html;
use crate::ui::docs_styles::{DOCS_PORTAL_CSS, DOCS_PORTAL_JS};
use crate::ui::escape_html;

fn render_hero_section(lang: DocLang) -> &'static str {
    match lang {
        DocLang::Pt => {
            r##"<section id="sec-overview" class="doc-section" aria-labelledby="h-overview">
  <h1 id="h-overview">Qual Fluxo Escolher em 30 Segundos?</h1>
  <p class="lead">O Salus IAM Auth (:8460 HTTPS TLS 1.3 X25519MLKEM768 + :8461 gRPC) separa login humano OIDC zero-crypto de S2S pós-quântico e autorização Zanzibar.</p>
  <div class="decision-grid">
    <article class="flow-card"><div>
      <span class="flow-step tabular">Fluxo 01 &middot; Login Humano</span><h3>Web App, SPA ou Mobile</h3>
      <p>Zero código criptográfico customizado: compatível com qualquer biblioteca OIDC 1.0 / OAuth 2.1.</p>
      <ol class="flow-steps-list"><li>Redirecione para <code>GET /t/{slug}/oauth2/authorize</code> (<code>PKCE S256</code>).</li><li>Salus exibe Hosted Login WCAG 2.1 AA (Senha + TOTP + Passkey FIDO2).</li><li>Receba <code>id_token</code> <code>EdDSA</code> + <code>/oauth2/userinfo</code>.</li></ol>
    </div><a href="#sec-authn" class="flow-jump">Ver endpoints OIDC &rarr;</a></article>
    <article class="flow-card flow-card-featured"><div>
      <span class="flow-step tabular">Fluxo 02 &middot; Auth 2027 PQC</span><h3>API Backend &amp; Microsserviços (S2S)</h3>
      <p>Tokens resistentes a computadores quânticos dentro do orçamento HTTP de 8 KB.</p>
      <ol class="flow-steps-list"><li>Chame <code>POST /t/{slug}/oauth2/token</code> com header <code>DPoP</code> (<code>ML-DSA-65</code> <code>AKP</code>).</li><li>Receba token <code>DPoP</code>-bound (<code>cnf.jkt</code>, &lt; 8 KB) ou <code>RFC 10073</code> <code>MLDSA65-Ed25519-SHA512</code>.</li><li>Verifique offline via <code>pqc-jwks.json</code> em <strong class="tabular">&lt; 0.25 ms</strong>!</li></ol>
    </div><a href="#sec-pqc-s2s" class="flow-jump">Ver S2S &amp; DPoP &rarr;</a></article>
    <article class="flow-card"><div>
      <span class="flow-step tabular">Fluxo 03 &middot; RBAC + ReBAC</span><h3>Autorização Fina Zanzibar</h3>
      <p>Unifique checagens O(1) de roles, grafos transitivos ReBAC e caveats ABAC tipados.</p>
      <ol class="flow-steps-list"><li>Grave relações em <code>POST /api/v1/tenants/{id}/authz/tuples:write</code>.</li><li>Consulte <code>POST /api/v1/tenants/{id}/authz/check</code> (REST <code>:8460</code> ou gRPC <code>:8461</code>).</li><li>Envie <code>X-Authz-Zookie</code> para decisão causal em <strong class="tabular">&lt; 2 ms</strong>.</li></ol>
    </div><a href="#sec-authz" class="flow-jump">Ver motor Zanzibar &rarr;</a></article>
  </div>
</section>"##
        }
        DocLang::En => {
            r##"<section id="sec-overview" class="doc-section" aria-labelledby="h-overview">
  <h1 id="h-overview">Which Flow Should You Choose in 30 Seconds?</h1>
  <p class="lead">Salus IAM Auth (:8460 HTTPS TLS 1.3 X25519MLKEM768 + :8461 gRPC) separates zero-crypto human OIDC login from Post-Quantum S2S and Zanzibar AuthZ.</p>
  <div class="decision-grid">
    <article class="flow-card"><div>
      <span class="flow-step tabular">Flow 01 &middot; Human Sign-In</span><h3>Web App, SPA, or Mobile</h3>
      <p>Zero custom cryptographic code required: drop-in compatible with any standard OIDC / OAuth 2.1 SDK.</p>
      <ol class="flow-steps-list"><li>Redirect browsers to <code>GET /t/{slug}/oauth2/authorize</code> (<code>PKCE S256</code>).</li><li>Salus serves WCAG 2.1 AA Hosted Login (Password + TOTP + FIDO2 Passkey).</li><li>Receive an <code>EdDSA</code> <code>id_token</code> + <code>/oauth2/userinfo</code>.</li></ol>
    </div><a href="#sec-authn" class="flow-jump">Explore OIDC endpoints &rarr;</a></article>
    <article class="flow-card flow-card-featured"><div>
      <span class="flow-step tabular">Flow 02 &middot; Auth 2027 PQC</span><h3>Backend APIs &amp; Microservices (S2S)</h3>
      <p>Quantum-resistant sender-constrained tokens engineered under the 8 KB HTTP header ceiling.</p>
      <ol class="flow-steps-list"><li>Call <code>POST /t/{slug}/oauth2/token</code> with an <code>ML-DSA-65</code> <code>AKP</code> <code>DPoP</code> header.</li><li>Receive a <code>DPoP</code>-bound token (<code>cnf.jkt</code>, &lt; 8 KB) or <code>RFC 10073</code> <code>MLDSA65-Ed25519-SHA512</code>.</li><li>Verify offline via <code>pqc-jwks.json</code> in <strong class="tabular">&lt; 0.25 ms</strong>!</li></ol>
    </div><a href="#sec-pqc-s2s" class="flow-jump">Explore S2S &amp; DPoP &rarr;</a></article>
    <article class="flow-card"><div>
      <span class="flow-step tabular">Flow 03 &middot; RBAC + ReBAC</span><h3>Fine-Grained Zanzibar AuthZ</h3>
      <p>Unify O(1) role checks, transitive relationship graphs, and typed ABAC caveats.</p>
      <ol class="flow-steps-list"><li>Write tuples via <code>POST /api/v1/tenants/{id}/authz/tuples:write</code>.</li><li>Query <code>POST /api/v1/tenants/{id}/authz/check</code> (REST <code>:8460</code> or gRPC <code>:8461</code>).</li><li>Pass <code>X-Authz-Zookie</code> for causal decisions in <strong class="tabular">&lt; 2 ms</strong>.</li></ol>
    </div><a href="#sec-authz" class="flow-jump">Explore Zanzibar AuthZ &rarr;</a></article>
  </div>
</section>"##
        }
    }
}

fn render_errors_section(lang: DocLang) -> &'static str {
    match lang {
        DocLang::Pt => {
            r##"<section id="sec-errors" class="doc-section" aria-labelledby="h-errors">
  <h2 id="h-errors">8. Tabela de Erros &amp; Troubleshooting Rápido</h2>
  <p class="lead">Respostas de erro retornam JSON estruturado com <code>X-Correlation-Id</code> para rastreamento determinístico.</p>
  <div class="table-wrap"><table>
    <caption>Códigos HTTP, causas comuns e ações imediatas de correção</caption>
    <thead><tr><th scope="col">HTTP</th><th scope="col">Cenário / Código</th><th scope="col">Como Resolver</th></tr></thead>
    <tbody class="tabular">
      <tr><td><code>400 / 422</code></td><td><code>validation_error</code></td><td>Use <code>code_challenge_method=S256</code>, JSON válido e formato <code>type:id</code> nas tuplas Zanzibar.</td></tr>
      <tr><td><code>401</code></td><td><code>unauthorized</code> / DPoP</td><td>Verifique <code>iss</code>, <code>aud</code>, skew &le; 60s e remova query/fragment do <code>htu</code> no DPoP (RFC 9449 &sect;4.3).</td></tr>
      <tr><td><code>403</code></td><td><code>forbidden</code> / Scope</td><td>Garanta o escopo exigido (<code>iam:admin</code>, <code>iam:authz:check</code>) ou <code>X-Bootstrap-Token</code> no <code>/bootstrap</code>.</td></tr>
      <tr><td><code>409</code></td><td><code>conflict</code></td><td><code>/api/v1/bootstrap</code> já foi executado ou <code>slug</code>/<code>email</code> já existe no tenant.</td></tr>
      <tr><td><code>429</code></td><td><code>rate_limited</code></td><td>Respeite <code>Retry-After</code> ou resolva <code>/api/v1/defense/challenge</code> &rarr; <code>/verify</code> enviando <code>X-Bot-Attestation</code>.</td></tr>
      <tr><td><code>503</code></td><td><code>service_unavailable</code></td><td>Consulte <code>GET /ready</code>: cheque PostgreSQL 16, Vault KEK ou self-test NIST KAT.</td></tr>
    </tbody>
  </table></div>
</section>"##
        }
        DocLang::En => {
            r##"<section id="sec-errors" class="doc-section" aria-labelledby="h-errors">
  <h2 id="h-errors">8. Error Reference &amp; Fast Troubleshooting</h2>
  <p class="lead">Error responses emit structured JSON paired with <code>X-Correlation-Id</code> for deterministic tracing.</p>
  <div class="table-wrap"><table>
    <caption>HTTP status codes, root causes, and immediate remediation</caption>
    <thead><tr><th scope="col">HTTP</th><th scope="col">Code / Trigger</th><th scope="col">Remediation</th></tr></thead>
    <tbody class="tabular">
      <tr><td><code>400 / 422</code></td><td><code>validation_error</code></td><td>Use <code>code_challenge_method=S256</code>, valid JSON fields, and canonical <code>type:id</code> Zanzibar tuples.</td></tr>
      <tr><td><code>401</code></td><td><code>unauthorized</code> / DPoP</td><td>Verify <code>iss</code>, <code>aud</code>, skew &le; 60s, and strip query/fragment from DPoP <code>htu</code> per RFC 9449 &sect;4.3.</td></tr>
      <tr><td><code>403</code></td><td><code>forbidden</code> / Scope</td><td>Ensure required scope (<code>iam:admin</code>, <code>iam:authz:check</code>) or <code>X-Bootstrap-Token</code> on <code>/bootstrap</code>.</td></tr>
      <tr><td><code>409</code></td><td><code>conflict</code></td><td><code>/api/v1/bootstrap</code> already completed or tenant <code>slug</code> / user <code>email</code> already exists.</td></tr>
      <tr><td><code>429</code></td><td><code>rate_limited</code></td><td>Honor <code>Retry-After</code> or complete <code>/api/v1/defense/challenge</code> &rarr; <code>/verify</code> with <code>X-Bot-Attestation</code>.</td></tr>
      <tr><td><code>503</code></td><td><code>service_unavailable</code></td><td>Inspect <code>GET /ready</code>: verify PostgreSQL 16 pool, Vault KEK, or NIST PQC KAT readiness.</td></tr>
    </tbody>
  </table></div>
</section>"##
        }
    }
}

fn render_sidebar_links(lang: DocLang) -> &'static str {
    match lang {
        DocLang::Pt => {
            r##"<li><a href="#sec-overview">0. Visão Geral &amp; Decisão em 30s</a></li>
        <li><a href="#sec-quickstart">1. Plugar em 5 Minutos (Node, Py, Go, Rust, CLI)</a></li>
        <li><a href="#sec-tenants">2. Onboarding &amp; Tenants (/bootstrap, /apps)</a></li>
        <li><a href="#sec-authn">3. Login Web, Passkeys &amp; OIDC (/oauth2/*)</a></li>
        <li><a href="#sec-pqc-s2s">4. S2S Pós-Quântico &amp; DPoP (RFC 9449/10073)</a></li>
        <li><a href="#sec-authz">5. Permissões Zanzibar &amp; Zookie (gRPC :8461)</a></li>
        <li><a href="#sec-directory">6. Diretório, Federação &amp; SCIM 2.0</a></li>
        <li><a href="#sec-security">7. Segurança, BotDefense, Probes &amp; WORM</a></li>
        <li><a href="#sec-errors">8. Tabela de Erros &amp; Troubleshooting</a></li>"##
        }
        DocLang::En => {
            r##"<li><a href="#sec-overview">0. Overview &amp; 30s Flow Decision</a></li>
        <li><a href="#sec-quickstart">1. 5-Minute Quickstart (Node, Py, Go, Rust, CLI)</a></li>
        <li><a href="#sec-tenants">2. Onboarding &amp; Tenants (/bootstrap, /apps)</a></li>
        <li><a href="#sec-authn">3. Web Login, Passkeys &amp; OIDC (/oauth2/*)</a></li>
        <li><a href="#sec-pqc-s2s">4. Post-Quantum S2S &amp; DPoP (RFC 9449/10073)</a></li>
        <li><a href="#sec-authz">5. Zanzibar AuthZ &amp; Zookie (gRPC :8461)</a></li>
        <li><a href="#sec-directory">6. Directory, Federation &amp; SCIM 2.0</a></li>
        <li><a href="#sec-security">7. Security, BotDefense, Probes &amp; WORM</a></li>
        <li><a href="#sec-errors">8. Error Reference &amp; Troubleshooting</a></li>"##
        }
    }
}

/// Assembles the complete Zero-CDN, Strict-CSP, WCAG 2.1 AA Developer Hub HTML (`GET /docs`).
#[must_use]
pub fn render_developer_portal_html(lang: DocLang, raw_nonce: &str, raw_base_url: &str) -> String {
    let nonce = escape_html(raw_nonce);
    let base_esc = escape_html(raw_base_url);
    let html_lang = lang.html_lang();
    let (pt_curr, en_curr) = match lang {
        DocLang::Pt => (r#" aria-current="page""#, ""),
        DocLang::En => ("", r#" aria-current="page""#),
    };
    let page_title = lang.pick(
        "Salus IAM Auth — Portal do Desenvolvedor & Explorador de API (OpenAPI 3.1)",
        "Salus IAM Auth — Interactive Developer Hub & API Explorer (OpenAPI 3.1)",
    );
    let skip_txt = lang.pick("Pular para o conteúdo principal", "Skip to main content");
    let nav_aria = lang.pick("Navegação da documentação", "API documentation navigation");
    let qs_title = lang.pick(
        "1. Plugar em 5 Minutos (Quickstart Poliglota)",
        "1. Plug In Within 5 Minutes (Polyglot Quickstart)",
    );
    let qs_lead = lang.pick(
        "Snippets prontos para produção com a URL desta instância. Escolha sua stack e copie em 1 clique.",
        "Production-ready integration code pre-filled with this instance's live URL. Pick your stack and copy.",
    );
    let search_lbl = lang.pick(
        "Filtrar endpoints por rota, método HTTP, RFC ou palavra-chave",
        "Filter endpoints by path, HTTP method, RFC, or keyword",
    );
    let status_tpl = lang.pick(
        "Exibindo {shown} de {total} endpoints",
        "Showing {shown} of {total} endpoints",
    );
    let status_init = lang.pick("Exibindo 26 de 26 endpoints", "Showing 26 of 26 endpoints");

    format!(
        r##"<!DOCTYPE html>
<html lang="{html_lang}">
<head>
  <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{page_title}</title>
  <style nonce="{nonce}">{DOCS_PORTAL_CSS}</style>
</head>
<body>
  <a href="#main-content" class="skip-link">{skip_txt}</a>
  <header role="banner" class="topbar">
    <div class="brand-group">
      <a href="/docs" class="brand-title">Salus IAM Auth &middot; Developer Hub</a>
      <span class="badge-pqc">NIST FIPS 203 / 204 / 205 &middot; Auth 2027</span>
    </div>
    <div class="topbar-actions">
      <code class="base-url-pill">{base_esc}</code>
      <a href="/openapi.yaml" class="btn-spec">OpenAPI 3.1 YAML</a>
      <div class="lang-switch" role="group" aria-label="Language">
        <a href="/docs?lang=pt" class="lang-link"{pt_curr}>PT-BR</a><a href="/docs?lang=en" class="lang-link"{en_curr}>EN</a>
      </div>
    </div>
  </header>
  <div class="docs-shell">
    <aside class="sidebar" aria-label="Sidebar">
      <div class="sidebar-meta">
        <p class="sidebar-label">Instance Base URL</p><code>{base_esc}</code>
        <p><a href="/openapi.yaml" class="flow-jump">Download /openapi.yaml &darr;</a></p>
        <div class="lang-switch"><a href="/docs?lang=pt" class="lang-link"{pt_curr}>PT-BR</a><a href="/docs?lang=en" class="lang-link"{en_curr}>EN</a></div>
      </div>
      <nav aria-label="{nav_aria}"><ul class="nav-list">{nav_html}</ul></nav>
    </aside>
    <main id="main-content" tabindex="-1">
      {hero}
      <section id="sec-quickstart" class="doc-section" aria-labelledby="h-quickstart">
        <h2 id="h-quickstart">{qs_title}</h2><p class="lead">{qs_lead}</p>{quickstart_tabs}
      </section>
      <div class="search-box" role="search">
        <div class="search-row">
          <div class="search-input-wrap">
            <label for="endpoint-search" class="sr-only">{search_lbl}</label>
            <input id="endpoint-search" type="search" class="search-input" placeholder="{search_lbl}" aria-label="{search_lbl}"><kbd aria-hidden="true">/</kbd>
          </div>
          <div class="filter-group" role="group" aria-label="HTTP Method Filter">
            <button type="button" class="filter-btn" data-filter-method="ALL" aria-pressed="true">ALL</button>
            <button type="button" class="filter-btn" data-filter-method="GET" aria-pressed="false">GET</button>
            <button type="button" class="filter-btn" data-filter-method="POST" aria-pressed="false">POST</button>
            <button type="button" class="filter-btn" data-filter-method="PUT" aria-pressed="false">PUT</button>
            <button type="button" class="filter-btn" data-filter-method="PATCH" aria-pressed="false">PATCH</button>
            <button type="button" class="filter-btn" data-filter-method="gRPC" aria-pressed="false">gRPC</button>
          </div>
        </div>
        <p id="search-status" role="status" aria-live="polite" class="search-status tabular" data-template="{status_tpl}">{status_init}</p>
      </div>
      {cat_a}{cat_b}{errors_sec}
    </main>
  </div>
  <footer role="contentinfo" class="footer-bar">Salus IAM Auth &middot; Zero-CDN Strict-CSP Developer Hub &middot; REST <code>:8460</code> &middot; gRPC <code>:8461</code> &middot; Metrics <code>:8462</code> &middot; <a href="/openapi.yaml" class="flow-jump">OpenAPI 3.1</a></footer>
  <div id="copy-live-status" role="status" aria-live="polite" class="sr-only"></div>
  <script nonce="{nonce}">{DOCS_PORTAL_JS}</script>
</body>
</html>"##,
        nav_html = render_sidebar_links(lang),
        hero = render_hero_section(lang),
        quickstart_tabs = render_quickstart_tabs_html(lang, raw_base_url),
        cat_a = render_catalog_part_a(lang, raw_base_url),
        cat_b = render_catalog_part_b(lang, raw_base_url),
        errors_sec = render_errors_section(lang),
    )
}

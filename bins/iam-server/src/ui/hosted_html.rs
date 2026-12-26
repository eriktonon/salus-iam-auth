use crate::ui::escape_html;
use crate::ui::hosted_styles::{HOSTED_PASSKEY_JS, HOSTED_UI_CSS};

pub struct HostedLoginView<'a> {
    pub nonce: &'a str,
    pub tenant_slug: &'a str,
    pub tenant_display_name: &'a str,
    pub app_name: &'a str,
    pub client_id: &'a str,
    pub request_uri: &'a str,
    pub csrf_token: &'a str,
    pub prefill_email: &'a str,
    pub error_message: Option<&'a str>,
}

pub struct HostedConsentView<'a> {
    pub nonce: &'a str,
    pub tenant_slug: &'a str,
    pub tenant_display_name: &'a str,
    pub app_name: &'a str,
    pub principal_email: &'a str,
    pub client_id: &'a str,
    pub request_uri: &'a str,
    pub csrf_token: &'a str,
    pub redirect_origin: &'a str,
    pub scopes: &'a [String],
}

/// Renders the Zero-CDN WCAG 2.1 AA Hosted Login SSR page (`AD-14`).
#[must_use]
pub fn render_hosted_login_html(v: &HostedLoginView<'_>) -> String {
    let nonce = escape_html(v.nonce);
    let slug = escape_html(v.tenant_slug);
    let tname = escape_html(v.tenant_display_name);
    let app_name = escape_html(v.app_name);
    let cid = escape_html(v.client_id);
    let ruri = escape_html(v.request_uri);
    let csrf = escape_html(v.csrf_token);
    let email = escape_html(v.prefill_email);

    let (alert_html, aria_invalid, aria_err_desc) = match v.error_message {
        Some(msg) => (
            format!(
                r##"<div id="auth-error" role="alert" aria-live="assertive" class="alert-error"><strong>Authentication Error:</strong> {}</div>"##,
                escape_html(msg)
            ),
            "true",
            r##" aria-describedby="auth-error""##,
        ),
        None => (String::new(), "false", ""),
    };

    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Sign in to {app_name} &mdash; {tname} | Salus IAM</title>
  <style nonce="{nonce}">{HOSTED_UI_CSS}</style>
</head>
<body>
  <a href="#main-content" class="skip-link">Skip to main content</a>
  <header role="banner">
    <span class="badge-pqc">NIST FIPS 203 / 204 Post-Quantum Protected</span>
  </header>
  <main id="main-content" tabindex="-1" aria-labelledby="login-heading">
    <h1 id="login-heading">Sign in to {app_name}</h1>
    <p class="subtitle">Realm: <strong>{tname}</strong> (<code>{slug}</code>)</p>
    {alert_html}
    <form method="post" action="/t/{slug}/login">
      <input type="hidden" name="client_id" value="{cid}">
      <input type="hidden" name="request_uri" value="{ruri}">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <div class="field">
        <label for="email">Email Address</label>
        <input id="email" name="email" type="email" value="{email}" autocomplete="username" required aria-required="true" aria-invalid="{aria_invalid}"{aria_err_desc}>
      </div>
      <div class="field">
        <label for="password">Password</label>
        <input id="password" name="password" type="password" autocomplete="current-password" required aria-required="true" aria-invalid="{aria_invalid}"{aria_err_desc}>
      </div>
      <div class="field">
        <label for="totp_code">Authenticator Code (TOTP MFA, optional)</label>
        <input id="totp_code" name="totp_code" type="text" inputmode="numeric" pattern="[0-9]{{6}}" maxlength="6" autocomplete="one-time-code" aria-describedby="totp-hint">
        <span id="totp-hint" class="hint">Enter your 6-digit code if multi-factor authentication is enabled on your account.</span>
      </div>
      <button type="submit" class="btn-primary">Sign in</button>
    </form>
    <hr class="divider">
    <section aria-label="Passwordless authentication">
      <button type="button" id="passkey-btn" class="btn-secondary" data-tenant-slug="{slug}" data-client-id="{cid}" data-request-uri="{ruri}">
        Sign in with Passkey (FIDO2 / PQC)
      </button>
      <div id="passkey-status" role="status" aria-live="polite" class="status-msg"></div>
    </section>
  </main>
  <footer role="contentinfo">
    Salus IAM Auth &middot; Sovereign Post-Quantum Identity Authority &middot; <a href="/docs" class="footer-link">API Docs</a>
  </footer>
  <script nonce="{nonce}">{HOSTED_PASSKEY_JS}</script>
</body>
</html>"##
    )
}

fn describe_scope(scope: &str) -> &'static str {
    match scope {
        "openid" => "Verify your unique authenticated subject identifier (OIDC Core)",
        "profile" => "Read your display name, username, and assigned realm roles/groups",
        "email" => "Read your primary email address and verification status",
        "offline_access" => "Maintain session continuity via rotated refresh tokens",
        _ => "Access application-specific permissions authorized for your role",
    }
}

/// Renders the Zero-CDN WCAG 2.1 AA Hosted OIDC Scope Consent SSR page (`AD-14`).
#[must_use]
pub fn render_hosted_consent_html(v: &HostedConsentView<'_>) -> String {
    let nonce = escape_html(v.nonce);
    let slug = escape_html(v.tenant_slug);
    let tname = escape_html(v.tenant_display_name);
    let app_name = escape_html(v.app_name);
    let email = escape_html(v.principal_email);
    let cid = escape_html(v.client_id);
    let ruri = escape_html(v.request_uri);
    let csrf = escape_html(v.csrf_token);
    let origin = escape_html(v.redirect_origin);

    let mut items_html = String::new();
    for sc in v.scopes {
        let esc_sc = escape_html(sc);
        let desc = escape_html(describe_scope(sc));
        items_html.push_str(&format!(
            "<li><strong><code>{esc_sc}</code></strong> &mdash; {desc}</li>"
        ));
    }

    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Authorize {app_name} &mdash; {tname} | Salus IAM</title>
  <style nonce="{nonce}">{HOSTED_UI_CSS}</style>
</head>
<body>
  <a href="#main-content" class="skip-link">Skip to main content</a>
  <header role="banner">
    <span class="badge-pqc">OIDC 1.0 Explicit Scope Consent</span>
  </header>
  <main id="main-content" tabindex="-1" aria-labelledby="consent-heading">
    <h1 id="consent-heading">Authorize {app_name}</h1>
    <p class="subtitle">Signed in as <strong>{email}</strong> in realm <strong>{tname}</strong>. Callback destination: <code>{origin}</code></p>
    <section aria-labelledby="scopes-heading">
      <h2 id="scopes-heading" class="subtitle">Requested permissions:</h2>
      <ul class="scope-list">{items_html}</ul>
    </section>
    <form method="post" action="/t/{slug}/consent">
      <input type="hidden" name="client_id" value="{cid}">
      <input type="hidden" name="request_uri" value="{ruri}">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <button type="submit" name="decision" value="approve" class="btn-primary">Authorize Access</button>
      <button type="submit" name="decision" value="deny" class="btn-secondary">Deny and Return</button>
    </form>
  </main>
  <footer role="contentinfo">
    Salus IAM Auth &middot; Sovereign Post-Quantum Identity Authority &middot; <a href="/docs" class="footer-link">API Docs</a>
  </footer>
</body>
</html>"##
    )
}

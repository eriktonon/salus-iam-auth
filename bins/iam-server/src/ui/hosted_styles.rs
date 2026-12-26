/// Zero-CDN Obsidian & Cobalt Shield CSS palette verified for WCAG 2.1 AA / AAA contrast:
/// - Background `#0A0E14` vs Primary Text `#F4F7FB` (`18.0:1` AAA)
/// - Surface `#111720` vs Secondary Text `#B8C4D6` (`8.7:1` AAA)
/// - Primary Button `#1D63DC` vs `#FFFFFF` (`5.43:1` AA)
/// - Keyboard focus indicator `#66A3FF` (`3px` solid + `2px` offset)
pub const HOSTED_UI_CSS: &str = r#"
*, *::before, *::after { box-sizing: border-box; }
html { font-size: 16px; background: #0A0E14; color: #F4F7FB; }
body {
  margin: 0;
  min-height: 100vh;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  line-height: 1.5;
  background: #0A0E14;
  color: #F4F7FB;
}
.skip-link {
  position: absolute;
  top: -3.5rem;
  left: 0.75rem;
  background: #1D63DC;
  color: #FFFFFF;
  padding: 0.5rem 1rem;
  border-radius: 0.375rem;
  font-weight: 600;
  text-decoration: none;
  z-index: 100;
}
.skip-link:focus, .skip-link:focus-visible { top: 0.75rem; outline: 3px solid #66A3FF; outline-offset: 2px; }
header, footer { padding: 1rem 1.5rem; text-align: center; color: #B8C4D6; font-size: 0.875rem; }
.footer-link { color: #8AB8FF; text-decoration: underline; }
main {
  width: 100%;
  max-width: 28rem;
  margin: 1rem auto;
  padding: 2rem;
  background: #111720;
  border: 1px solid #3E4E68;
  border-radius: 0.75rem;
}
main:focus { outline: none; }
.badge-pqc {
  display: inline-block;
  padding: 0.2rem 0.625rem;
  border-radius: 999px;
  background: #152238;
  border: 1px solid #3E639C;
  color: #D6E6FF;
  font-size: 0.75rem;
  font-weight: 600;
  letter-spacing: 0.02em;
}
h1 { margin: 0.75rem 0 0.25rem; font-size: 1.375rem; line-height: 1.3; color: #F4F7FB; }
.subtitle { margin: 0 0 1.25rem; color: #B8C4D6; font-size: 0.9375rem; }
.alert-error {
  margin-bottom: 1.25rem;
  padding: 0.75rem 1rem;
  background: #3A1219;
  border: 1px solid #FF6B7A;
  border-radius: 0.5rem;
  color: #FFD2D7;
  font-size: 0.9375rem;
}
.field { margin-bottom: 1rem; }
label { display: block; margin-bottom: 0.375rem; font-weight: 600; font-size: 0.9375rem; color: #F4F7FB; }
.hint { display: block; margin-top: 0.25rem; font-size: 0.8125rem; color: #B8C4D6; }
input[type="email"], input[type="password"], input[type="text"] {
  width: 100%;
  padding: 0.6875rem 0.875rem;
  background: #151C26;
  color: #F4F7FB;
  border: 1px solid #4A5D7A;
  border-radius: 0.5rem;
  font-size: 1rem;
}
input:focus-visible, button:focus-visible, a:focus-visible {
  outline: 3px solid #66A3FF;
  outline-offset: 2px;
}
.btn-primary, .btn-secondary {
  width: 100%;
  padding: 0.75rem 1rem;
  border-radius: 0.5rem;
  font-size: 1rem;
  font-weight: 600;
  cursor: pointer;
}
.btn-primary { background: #1D63DC; color: #FFFFFF; border: 1px solid #3B82F6; margin-top: 0.5rem; }
.btn-primary:hover { background: #1854BD; }
.btn-secondary { background: #151C26; color: #F4F7FB; border: 1px solid #4A5D7A; margin-top: 0.75rem; }
.btn-secondary:hover { background: #1D2736; }
.divider { margin: 1.25rem 0; border: 0; border-top: 1px solid #2A3649; }
.scope-list { margin: 0.75rem 0 1.25rem; padding-left: 1.25rem; color: #F4F7FB; }
.scope-list li { margin-bottom: 0.5rem; }
.status-msg { margin-top: 0.5rem; font-size: 0.875rem; color: #B8C4D6; min-height: 1.25rem; }
"#;

/// Zero-CDN progressive WebAuthn Passkey authentication script executed strictly via CSP nonce.
pub const HOSTED_PASSKEY_JS: &str = r#"
(function () {
  var btn = document.getElementById("passkey-btn");
  var statusEl = document.getElementById("passkey-status");
  if (!btn || !statusEl) return;
  if (!window.PublicKeyCredential || !navigator.credentials) {
    btn.disabled = true;
    statusEl.textContent = "WebAuthn Passkeys are not available in this browser context.";
    return;
  }
  function b64uToBytes(s) {
    var b64 = s.replace(/-/g, "+").replace(/_/g, "/");
    while (b64.length % 4 !== 0) b64 += "=";
    var bin = atob(b64), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function bytesToB64u(buf) {
    var arr = new Uint8Array(buf), s = "";
    for (var i = 0; i < arr.length; i++) s += String.fromCharCode(arr[i]);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  btn.addEventListener("click", async function () {
    var slug = btn.getAttribute("data-tenant-slug") || "";
    var cid = btn.getAttribute("data-client-id") || "";
    var ruri = btn.getAttribute("data-request-uri") || "";
    statusEl.textContent = "Waiting for hardware or platform Passkey...";
    try {
      var beginResp = await fetch("/t/" + encodeURIComponent(slug) + "/authn/passkeys/authenticate/begin", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: "{}"
      });
      if (!beginResp.ok) throw new Error("Failed starting Passkey ceremony");
      var beginJson = await beginResp.json();
      var cred = await navigator.credentials.get({
        publicKey: {
          challenge: b64uToBytes(beginJson.options.challenge),
          rpId: beginJson.options.rpId,
          userVerification: "preferred"
        }
      });
      var finResp = await fetch("/t/" + encodeURIComponent(slug) + "/authn/passkeys/authenticate/finish", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ceremony_id: beginJson.ceremony_id,
          credential: {
            credential_id_b64u: bytesToB64u(cred.rawId),
            client_data_json_b64u: bytesToB64u(cred.response.clientDataJSON),
            authenticator_data_b64u: bytesToB64u(cred.response.authenticatorData),
            signature_b64u: bytesToB64u(cred.response.signature)
          }
        })
      });
      if (!finResp.ok) throw new Error("Passkey verification rejected");
      window.location.assign(
        "/t/" + encodeURIComponent(slug) + "/oauth2/authorize?client_id=" +
        encodeURIComponent(cid) + "&request_uri=" + encodeURIComponent(ruri)
      );
    } catch (err) {
      statusEl.textContent = "Passkey sign-in was cancelled or rejected. You can sign in with email and password above.";
    }
  });
})();
"#;

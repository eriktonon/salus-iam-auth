/// Zero-CDN Sovereign Carbon Dark CSS for `GET /docs` (`AD-14` Strict CSP Nonce).
/// Contrast ratios verified against WCAG 2.1 AA / AAA:
/// - Canvas `#0A0E14` vs Primary Ink `#F4F7FB` (`18.0:1` AAA)
/// - Panel `#111722` vs Secondary Ink `#C1CEE0` (`9.6:1` AAA)
/// - Primary Action `#1D63DC` vs `#FFFFFF` (`5.43:1` AA) + Focus `#66A3FF` (`3px` solid)
pub const DOCS_PORTAL_CSS: &str = r#"
*, *::before, *::after { box-sizing: border-box; }
[hidden] { display: none !important; }
html { font-size: 16px; background: #0A0E14; color: #F4F7FB; scroll-behavior: smooth; }
body {
  margin: 0; min-height: 100vh; background: #0A0E14; color: #F4F7FB; line-height: 1.55;
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
}
code, pre, kbd, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
.tabular { font-variant-numeric: tabular-nums; }
.sr-only {
  position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
  overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0;
}
.skip-link {
  position: absolute; top: -4rem; left: 1rem; z-index: 200;
  background: #1D63DC; color: #FFFFFF; padding: 0.6rem 1.1rem;
  border-radius: 0.375rem; font-weight: 600; text-decoration: none;
}
.skip-link:focus, .skip-link:focus-visible { top: 0.75rem; }
a:focus-visible, button:focus-visible, input:focus-visible, summary:focus-visible, [tabindex]:focus-visible {
  outline: 3px solid #66A3FF; outline-offset: 2px;
}
.topbar {
  position: sticky; top: 0; z-index: 90; display: flex; flex-wrap: wrap;
  align-items: center; justify-content: space-between; gap: 0.75rem 1.25rem;
  padding: 0.85rem 1.5rem; background: #0D131D; border-bottom: 1px solid #263449;
}
.brand-group, .topbar-actions { display: flex; align-items: center; gap: 0.7rem; flex-wrap: wrap; }
.brand-title { font-weight: 700; font-size: 1.05rem; letter-spacing: -0.02em; color: #F4F7FB; text-decoration: none; }
.badge-pqc {
  display: inline-flex; align-items: center; padding: 0.18rem 0.6rem; border-radius: 999px;
  background: #13233A; border: 1px solid #3B649E; color: #D8E8FF; font-size: 0.75rem; font-weight: 600;
}
.base-url-pill {
  padding: 0.25rem 0.65rem; border-radius: 0.375rem; background: #111722;
  border: 1px solid #32435C; color: #D8E8FF; font-size: 0.8125rem;
}
.lang-switch { display: inline-flex; border: 1px solid #3B4E6B; border-radius: 0.375rem; overflow: hidden; }
.lang-link { padding: 0.28rem 0.65rem; font-size: 0.78rem; font-weight: 700; color: #C1CEE0; background: #111722; text-decoration: none; }
.lang-link[aria-current="page"] { background: #1D63DC; color: #FFFFFF; }
.btn-spec {
  display: inline-flex; align-items: center; padding: 0.32rem 0.75rem; border-radius: 0.375rem;
  background: #162234; border: 1px solid #45699E; color: #E6F0FF; font-size: 0.8125rem; font-weight: 600; text-decoration: none;
}
.btn-spec:hover { background: #1E2F47; }
.docs-shell { max-width: 90rem; margin: 0 auto; display: grid; grid-template-columns: 18.5rem minmax(0, 1fr); gap: 2rem; padding: 1.5rem; }
.sidebar {
  position: sticky; top: 4.5rem; align-self: start; max-height: calc(100vh - 5.5rem); overflow-y: auto;
  padding: 1.1rem; background: #111722; border: 1px solid #263449; border-radius: 0.625rem;
}
.sidebar-label { margin: 0 0 0.5rem; font-size: 0.75rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: #9FB2CC; }
.sidebar-meta { margin-bottom: 1rem; padding-bottom: 0.9rem; border-bottom: 1px solid #243246; font-size: 0.8125rem; color: #C1CEE0; word-break: break-all; }
.nav-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 0.25rem; }
.nav-list a { display: block; padding: 0.42rem 0.6rem; border-radius: 0.375rem; color: #D0DCF0; text-decoration: none; font-size: 0.85rem; line-height: 1.35; }
.nav-list a:hover { background: #192334; color: #FFFFFF; }
main { min-width: 0; }
main:focus { outline: none; }
.doc-section { margin-bottom: 2.75rem; scroll-margin-top: 5rem; }
h1 { margin: 0 0 0.5rem; font-size: 1.85rem; line-height: 1.2; letter-spacing: -0.025em; }
h2 { margin: 0 0 0.5rem; font-size: 1.35rem; line-height: 1.28; letter-spacing: -0.02em; }
h3 { margin: 0 0 0.35rem; font-size: 1.05rem; line-height: 1.35; }
.lead { margin: 0 0 1.25rem; max-width: 68ch; color: #C1CEE0; font-size: 0.975rem; }
.decision-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 1rem; margin-top: 1rem; }
.flow-card { display: flex; flex-direction: column; justify-content: space-between; padding: 1.15rem; background: #111722; border: 1px solid #2B3B54; border-radius: 0.625rem; }
.flow-card-featured { border-color: #3B82F6; background: #111A2B; }
.flow-step { font-size: 0.75rem; font-weight: 700; color: #8AB8FF; letter-spacing: 0.05em; text-transform: uppercase; }
.flow-card p { margin: 0.5rem 0 0.85rem; font-size: 0.88rem; color: #C1CEE0; }
.flow-steps-list { margin: 0 0 0.9rem; padding-left: 1.15rem; font-size: 0.84rem; color: #E2ECF9; }
.flow-steps-list li { margin-bottom: 0.35rem; }
.flow-jump { font-size: 0.84rem; font-weight: 600; color: #8AB8FF; text-decoration: none; }
.flow-jump:hover { text-decoration: underline; }
.tabs-box { background: #111722; border: 1px solid #28374E; border-radius: 0.625rem; overflow: hidden; }
.tablist { display: flex; flex-wrap: wrap; gap: 0.25rem; padding: 0.5rem 0.65rem; background: #0D131D; border-bottom: 1px solid #263449; }
.tab-btn { padding: 0.45rem 0.85rem; border-radius: 0.375rem; border: 1px solid transparent; background: transparent; color: #C1CEE0; font-size: 0.85rem; font-weight: 600; cursor: pointer; }
.tab-btn[aria-selected="true"] { background: #1D63DC; color: #FFFFFF; border-color: #4B91FF; }
.tabpanel { padding: 1rem 1.15rem; }
.panel-head { display: flex; align-items: center; justify-content: space-between; gap: 0.75rem; margin-bottom: 0.6rem; }
.panel-caption { font-size: 0.85rem; color: #C1CEE0; }
.btn-copy { padding: 0.32rem 0.75rem; border-radius: 0.375rem; border: 1px solid #41587A; background: #172234; color: #F4F7FB; font-size: 0.78rem; font-weight: 600; cursor: pointer; white-space: nowrap; }
.btn-copy:hover { background: #21314A; }
.btn-copy.is-copied { background: #0F3A2A; border-color: #34D399; color: #D1FAE5; }
pre { margin: 0; padding: 0.9rem 1rem; overflow-x: auto; background: #0A0E14; border: 1px solid #223044; border-radius: 0.5rem; color: #E6EEF8; font-size: 0.8125rem; line-height: 1.5; }
.search-box { position: sticky; top: 3.9rem; z-index: 80; margin-bottom: 1.75rem; padding: 0.95rem 1.1rem; background: #101723; border: 1px solid #2E405B; border-radius: 0.625rem; }
.search-row { display: flex; flex-wrap: wrap; align-items: center; gap: 0.75rem; }
.search-input-wrap { flex: 1 1 18rem; display: flex; align-items: center; gap: 0.5rem; }
.search-input { width: 100%; padding: 0.58rem 0.85rem; border-radius: 0.45rem; background: #0A0E14; border: 1px solid #455B7D; color: #F4F7FB; font-size: 0.9375rem; }
kbd { padding: 0.12rem 0.42rem; border-radius: 0.25rem; border: 1px solid #455B7D; background: #172131; color: #D0DCF0; font-size: 0.75rem; }
.filter-group { display: flex; flex-wrap: wrap; gap: 0.35rem; }
.filter-btn { padding: 0.32rem 0.62rem; border-radius: 0.375rem; border: 1px solid #364863; background: #151E2D; color: #C1CEE0; font-size: 0.75rem; font-weight: 700; cursor: pointer; }
.filter-btn[aria-pressed="true"] { background: #1D63DC; border-color: #66A3FF; color: #FFFFFF; }
.search-status { margin: 0.5rem 0 0; font-size: 0.8125rem; color: #9FB2CC; }
.ep-list { display: flex; flex-direction: column; gap: 0.9rem; }
.ep-card { padding: 1rem 1.15rem; background: #111722; border: 1px solid #26354B; border-radius: 0.625rem; }
.ep-top, .ep-ident { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.6rem; }
.method-pill { display: inline-block; min-width: 3.7rem; text-align: center; padding: 0.18rem 0.55rem; border-radius: 0.32rem; font-size: 0.75rem; font-weight: 800; letter-spacing: 0.03em; }
.m-get { background: #0E294B; border: 1px solid #3B82F6; color: #BFDBFE; }
.m-post { background: #0D2E22; border: 1px solid #10B981; color: #A7F3D0; }
.m-put, .m-patch { background: #33240B; border: 1px solid #F59E0B; color: #FDE68A; }
.m-delete { background: #3A1219; border: 1px solid #F87171; color: #FECACA; }
.m-grpc { background: #1B2559; border: 1px solid #818CF8; color: #E0E7FF; }
.ep-path { font-size: 0.92rem; font-weight: 600; color: #F4F7FB; word-break: break-all; }
.auth-badge { padding: 0.16rem 0.55rem; border-radius: 0.32rem; background: #172131; border: 1px solid #384B68; color: #C9D7EB; font-size: 0.75rem; font-weight: 600; }
.ep-summary { margin: 0.55rem 0 0.7rem; font-size: 0.9rem; color: #C8D5E8; }
.ep-details summary { cursor: pointer; font-size: 0.82rem; font-weight: 600; color: #8AB8FF; margin-bottom: 0.55rem; }
.io-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 0.75rem; margin-bottom: 0.75rem; }
.io-label { display: block; margin-bottom: 0.3rem; font-size: 0.75rem; font-weight: 700; color: #9FB2CC; text-transform: uppercase; }
.curl-bar { display: flex; align-items: center; justify-content: space-between; gap: 0.5rem; margin-bottom: 0.3rem; }
.table-wrap { overflow-x: auto; border: 1px solid #26354B; border-radius: 0.625rem; background: #111722; }
table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
caption { padding: 0.8rem 1rem; text-align: left; font-weight: 700; color: #F4F7FB; border-bottom: 1px solid #26354B; }
th, td { padding: 0.7rem 0.9rem; text-align: left; border-bottom: 1px solid #1E2B3E; vertical-align: top; }
th { background: #0D131D; color: #D0DCF0; font-weight: 700; }
.footer-bar { margin-top: 2rem; padding: 1.25rem 1.5rem; text-align: center; border-top: 1px solid #223044; color: #9FB2CC; font-size: 0.84rem; }
@media (max-width: 980px) {
  .docs-shell { grid-template-columns: 1fr; }
  .sidebar { position: static; max-height: none; }
  .decision-grid, .io-grid { grid-template-columns: 1fr; }
}
@media (prefers-reduced-motion: reduce) { html { scroll-behavior: auto; } }
"#;

/// Zero-CDN CSP-nonced progressive interactivity: WAI-ARIA tabs, live filter, and 1-click Copy.
pub const DOCS_PORTAL_JS: &str = r#"
(function () {
  var tabs = Array.prototype.slice.call(document.querySelectorAll('[role="tab"]'));
  function activateTab(nextTab, moveFocus) {
    tabs.forEach(function (t) {
      var active = t === nextTab;
      t.setAttribute("aria-selected", active ? "true" : "false");
      t.setAttribute("tabindex", active ? "0" : "-1");
      var panelId = t.getAttribute("aria-controls");
      var panel = panelId ? document.getElementById(panelId) : null;
      if (panel) panel.hidden = !active;
    });
    if (moveFocus) nextTab.focus();
  }
  tabs.forEach(function (tab, idx) {
    tab.addEventListener("click", function () { activateTab(tab, false); });
    tab.addEventListener("keydown", function (e) {
      var targetIdx = -1;
      if (e.key === "ArrowRight") targetIdx = (idx + 1) % tabs.length;
      else if (e.key === "ArrowLeft") targetIdx = (idx - 1 + tabs.length) % tabs.length;
      else if (e.key === "Home") targetIdx = 0;
      else if (e.key === "End") targetIdx = tabs.length - 1;
      if (targetIdx >= 0) { e.preventDefault(); activateTab(tabs[targetIdx], true); }
    });
  });

  var searchInput = document.getElementById("endpoint-search");
  var statusEl = document.getElementById("search-status");
  var filterBtns = Array.prototype.slice.call(document.querySelectorAll(".filter-btn"));
  var cards = Array.prototype.slice.call(document.querySelectorAll(".ep-card"));
  var domains = Array.prototype.slice.call(document.querySelectorAll(".doc-domain"));
  var activeMethod = "ALL";

  function applyFilter() {
    var q = searchInput ? searchInput.value.trim().toLowerCase() : "";
    var shown = 0;
    cards.forEach(function (card) {
      var m = card.getAttribute("data-method") || "";
      var hay = (card.getAttribute("data-search") || "").toLowerCase();
      var ok = (activeMethod === "ALL" || m === activeMethod) && (!q || hay.indexOf(q) !== -1);
      card.hidden = !ok;
      if (ok) shown += 1;
    });
    domains.forEach(function (sec) {
      sec.hidden = sec.querySelector(".ep-card:not([hidden])") === null;
    });
    if (statusEl) {
      var tpl = statusEl.getAttribute("data-template") || "{shown} / {total}";
      statusEl.textContent = tpl.replace("{shown}", String(shown)).replace("{total}", String(cards.length));
    }
  }
  if (searchInput) {
    searchInput.addEventListener("input", applyFilter);
    document.addEventListener("keydown", function (e) {
      if (e.key === "/" && document.activeElement !== searchInput) {
        var tag = document.activeElement ? document.activeElement.tagName : "";
        if (tag !== "INPUT" && tag !== "TEXTAREA") { e.preventDefault(); searchInput.focus(); }
      }
    });
  }
  filterBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      activeMethod = btn.getAttribute("data-filter-method") || "ALL";
      filterBtns.forEach(function (b) { b.setAttribute("aria-pressed", b === btn ? "true" : "false"); });
      applyFilter();
    });
  });
  applyFilter();

  var liveCopy = document.getElementById("copy-live-status");
  document.addEventListener("click", function (e) {
    var btn = e.target && e.target.closest ? e.target.closest(".btn-copy") : null;
    if (!btn) return;
    var targetId = btn.getAttribute("data-copy-id");
    var codeEl = targetId ? document.getElementById(targetId) : null;
    if (!codeEl || !navigator.clipboard) return;
    var defLabel = btn.getAttribute("data-default-label") || "Copy";
    var okLabel = btn.getAttribute("data-copied-label") || "Copied!";
    navigator.clipboard.writeText(codeEl.textContent || "").then(function () {
      btn.textContent = okLabel;
      btn.classList.add("is-copied");
      if (liveCopy) liveCopy.textContent = okLabel;
      setTimeout(function () { btn.textContent = defLabel; btn.classList.remove("is-copied"); }, 1800);
    });
  });
})();
"#;

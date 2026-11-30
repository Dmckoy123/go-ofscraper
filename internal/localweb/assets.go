package localweb

const indexHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Local diagnostics</title></head>
<body><main><h1>Local OnlyFans diagnostics</h1>
<p>This interface runs on your computer. The account check contacts OnlyFans over the internet.</p>
<p>Use a test account that is authorized to access the creator content. This is an account connectivity check, not a scraper or a paywall security test.</p>
<p id="status">Checking local configuration…</p><button id="check" type="button">Check account connection</button>
<pre id="result"></pre><p>The existing scraping and DRM code is not wired into this interface.</p>
</main><script src="/app.js"></script></body></html>`

const appJS = `"use strict";
const status = document.getElementById("status"), result = document.getElementById("result"), button = document.getElementById("check");
fetch("/api/status").then(r => r.json()).then(s => {
  status.textContent = "Auth file: " + (s.auth_loaded ? "loaded" : "not loaded") + "; signing rules: " + (s.rules_loaded ? "loaded" : "not loaded");
  if (s.auth_id_matches === true) status.textContent += "; account ID matches auth_id cookie";
  else if (s.auth_id_matches === false) status.textContent += "; account ID does NOT match auth_id cookie";
  else if (s.auth_loaded) status.textContent += "; auth_id cookie not available to compare";
  button.disabled = !s.auth_loaded;
}).catch(() => { status.textContent = "Could not check local configuration."; button.disabled = true; });
button.addEventListener("click", async () => {
  button.disabled = true; result.textContent = "Contacting OnlyFans…";
  try {
    const response = await fetch("/api/check", {method: "POST", headers: {"X-Local-Request": "1"}});
    const body = await response.json();
    result.textContent = response.ok ? JSON.stringify(body, null, 2) : (body.error || "Request failed.");
  } catch (_) { result.textContent = "Local request failed."; }
  button.disabled = false;
});`

package localweb

const indexHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Local diagnostics</title></head>
<body><main><h1>Local OnlyFans diagnostics</h1>
<p>This interface runs on your computer. The account check contacts OnlyFans over the internet.</p>
<p>Use a test account that is authorized to access the creator content. This is an account connectivity check, not a scraper or a paywall security test.</p>
<p id="status">Checking local configuration…</p><button id="check" type="button">Check account connection</button>
<pre id="result"></pre>
<section><h2>Compare a Firefox signature locally</h2>
<p>This offline comparison does not contact OnlyFans. Use the URL, time, and sign from one successful Firefox API request. Keep these values private; paste them only into this local page, never in chat.</p>
<p><label>Firefox request URL <input id="compare-url" type="password" autocomplete="off" spellcheck="false"></label></p>
<p><label>Request header time <input id="compare-time" type="text" inputmode="numeric" autocomplete="off" spellcheck="false"></label></p>
<p><label>Request header sign <input id="compare-sign" type="password" autocomplete="off" spellcheck="false"></label></p>
<button id="compare" type="button">Compare locally</button><p id="compare-result"></p></section>
<p>The existing scraping and DRM code is not wired into this interface.</p>
</main><script src="/app.js"></script></body></html>`

const appJS = `"use strict";
const status = document.getElementById("status"), result = document.getElementById("result"), button = document.getElementById("check");
fetch("/api/status").then(r => r.json()).then(s => {
  status.textContent = "Auth file: " + (s.auth_loaded ? "loaded" : "not loaded") + "; signing rules: " + (s.rules_loaded ? "loaded" : "not loaded");
  if (s.auth_id_matches === true) status.textContent += "; account ID matches auth_id cookie";
  else if (s.auth_id_matches === false) status.textContent += "; account ID does NOT match auth_id cookie";
  else if (s.auth_loaded) status.textContent += "; auth_id cookie not available to compare";
  if (s.auth_loaded) status.textContent += "; x-hash: " + (s.x_hash_loaded ? "loaded" : "not loaded") + "; x-of-rev: " + (s.x_of_rev_loaded ? "loaded" : "not loaded");
  button.disabled = !s.auth_loaded;
  document.getElementById("compare").disabled = !s.auth_loaded || !s.rules_loaded;
}).catch(() => { status.textContent = "Could not check local configuration."; button.disabled = true; document.getElementById("compare").disabled = true; });
button.addEventListener("click", async () => {
  button.disabled = true; result.textContent = "Contacting OnlyFans…";
  try {
    const response = await fetch("/api/check", {method: "POST", headers: {"X-Local-Request": "1"}});
    const body = await response.json();
    result.textContent = response.ok ? JSON.stringify(body, null, 2) : (body.error || "Request failed.");
  } catch (_) { result.textContent = "Local request failed."; }
  button.disabled = false;
});
const compareButton = document.getElementById("compare"), compareResult = document.getElementById("compare-result");
compareButton.addEventListener("click", async () => {
  const url = document.getElementById("compare-url"), time = document.getElementById("compare-time"), sign = document.getElementById("compare-sign");
  const values = {url: url.value, time: time.value, sign: sign.value};
  url.value = ""; time.value = ""; sign.value = "";
  compareButton.disabled = true; compareResult.textContent = "Comparing locally…";
  try {
    const response = await fetch("/api/compare-signature", {method: "POST", headers: {"Content-Type": "application/json", "X-Local-Request": "1"}, body: JSON.stringify(values)});
    const body = await response.json();
    const details = {
      match: "Signature matches locally.",
      guest_match: "The signature matches a guest request, not the configured account ID. Choose a request made after signing in.",
      format_differs: "Signature does not match: prefix or suffix differs from the local rules.",
      hash_differs: "Signature does not match: the hash part differs. The request inputs, account ID, rules, or signer may differ.",
      checksum_differs: "Signature does not match: the hash matches but the checksum differs from the local rules.",
      unrecognized_format: "Signature does not match: the signature format is not recognized."
    };
    compareResult.textContent = response.ok ? (details[body.detail] || "Signature comparison completed.") : (body.error || "Comparison failed.");
  } catch (_) { compareResult.textContent = "Local comparison failed."; }
  compareButton.disabled = false;
});`

package localweb

const indexHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Local diagnostics</title></head>
<body><main><h1>Local OnlyFans diagnostics</h1>
<p>This interface runs on your computer. The account check contacts OnlyFans over the internet.</p>
<p>Use a test account that is authorized to access the creator content. This is an experimental diagnostic, not a complete scraper or comprehensive security test.</p>
<p id="status">Checking local configuration…</p><button id="check" type="button">Check account connection</button>
<pre id="result"></pre>
<section><h2>Test conversation</h2>
<p>Enter the numeric ID of the other account. Only open conversations you are authorized to test. Photo/video URLs are sent to your browser and may grant access; keep them private. Media loads directly from the CDN.</p>
<p><label>Other account ID <input id="chat-id" type="text" inputmode="numeric" autocomplete="off"></label> <button id="chat-load" type="button">Load messages</button></p>
<p><label><input id="unpaid-test" type="checkbox"> Test up to five locked full/source URLs without account credentials</label> (requests one byte from the CDN; only for content you own or are authorized to test).</p>
<p id="chat-status"></p><div id="chat-messages"></div><button id="chat-next" type="button" hidden>Load older messages</button></section>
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
const chatId = document.getElementById("chat-id"), chatLoad = document.getElementById("chat-load"), chatNext = document.getElementById("chat-next"), chatMessages = document.getElementById("chat-messages"), chatStatus = document.getElementById("chat-status");
let nextId = "", currentChat = "";
async function loadChat(older) {
  const id = chatId.value.trim();
  if (!/^[1-9][0-9]{0,19}$/.test(id)) { chatStatus.textContent = "Enter the other account's numeric ID."; return; }
  if (!older || id !== currentChat) { chatMessages.replaceChildren(); nextId = ""; }
  currentChat = id; chatLoad.disabled = true; chatNext.hidden = true; chatStatus.textContent = "Loading messages…";
  try {
    const response = await fetch(document.getElementById("unpaid-test").checked ? "/api/chat-unpaid-test" : "/api/chat", {method: "POST", headers: {"Content-Type": "application/json", "X-Local-Request": "1"}, body: JSON.stringify({chat_id: id, before_id: older ? nextId : ""})});
    const body = await response.json();
    if (!response.ok) throw new Error(body.error || "Chat request failed.");
    for (const msg of body.messages) {
      const article = document.createElement("article");
      const heading = document.createElement("h3"); heading.textContent = "Message " + msg.id + (msg.created_at ? " · " + msg.created_at : ""); article.append(heading);
      if (msg.text) { const text = document.createElement("p"); text.textContent = msg.text; article.append(text); }
      for (const media of msg.media) {
        if (media.state !== "available") { const p = document.createElement("p"); p.textContent = media.type + ": " + media.state + (media.unpaid_test ? " — " + media.unpaid_test : "") + (media.drm_metadata ? " — " + media.drm_metadata : ""); article.append(p); continue; }
        const element = document.createElement(media.type === "photo" ? "img" : "video");
        element.src = media.url; element.referrerPolicy = "no-referrer"; element.loading = "lazy"; element.width = 480;
        if (media.type === "photo") element.alt = "Photo in message"; else { element.controls = true; element.preload = "metadata"; }
        element.addEventListener("error", () => { const note = document.createElement("p"); note.textContent = "Media could not be displayed (the link may require additional authorization)."; element.replaceWith(note); });
        article.append(element);
      }
      chatMessages.append(article);
    }
    nextId = body.next_id || ""; chatNext.hidden = !(body.has_more && nextId); chatStatus.textContent = body.messages.length ? "Messages loaded." : "No messages in this page.";
  } catch (err) { chatStatus.textContent = err.message || "Chat request failed."; }
  chatLoad.disabled = false;
}
chatLoad.addEventListener("click", () => loadChat(false));
chatNext.addEventListener("click", () => loadChat(true));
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

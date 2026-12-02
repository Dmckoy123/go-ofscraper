# Local browser diagnostics

This is a small **account diagnostic and experimental test-conversation viewer**,
not a complete scraper or a comprehensive paywall security test. It runs a Go HTTP server on
`127.0.0.1` on your computer. When you click the account check or load a
conversation, the server makes an HTTPS request to OnlyFans. Displayable media
load directly from the CDN in the browser. OnlyFans is remote, so internet access is
still required. Use only accounts and content you are authorized to test and
check the platform's terms before automating requests.

## Run

Install Go 1.25.6 or newer, build from this repository, then run:

```sh
go build -o bin/gofscraper ./cmd/gofscraper
./bin/gofscraper serve
```

Open the address printed by the program (normally `http://127.0.0.1:8080/`).
Stop it with Ctrl+C. `--port 0` chooses a free port. The server deliberately
cannot bind to a public interface; it is not intended for remote access,
shared machines, browser-based cloud previews, or deployment on the internet.
A separate opt-in HTTPS API for Expo is documented in [Expo Snack diagnostics](EXPO_SNACK.md).
Other programs running as your user can still access localhost.

By default, the server looks for an auth file at the platform's Go user config
directory, under `gofscraper/auth.json`. Supply another path with
`--auth-file /path/to/auth.json`. The file is read locally at startup; the
browser never receives its contents. Restart after changing it. If no file is
found, the page starts but the account check is disabled. Keep the file private
and never upload it or share it in a bug report. See the existing README for
the auth JSON fields. `auth_cookie` accepts either just the `sess` value or
the entire Cookie request-header value from the same Firefox session, without
the `Cookie:` label. A full header sends additional session and tracking
cookies to OnlyFans, so treat it as sensitive. Use a separate test account,
not your creator session.

Optional `auth_x_hash` and `auth_x_of_rev` fields may contain the respective
Firefox request-header values from the same logged-in session. When present,
they are sent only to the exact OnlyFans HTTPS origin by the diagnostic's
session client. They are not shown on the page; status reports only whether
they were loaded. Treat `x-hash` as sensitive and never share it. These fields
are an unverified compatibility option and may become stale.

The diagnostic includes a snapshot of signing-rule **data**, so there is no
need to create a rules file. The snapshot is from the third-party
[mikigoalie/onlyfans-rulegen repository](https://github.com/mikigoalie/onlyfans-rulegen/blob/1efdbdfd702a03adeeee85189a826fdd9f428c0d/dynamic-rules.json),
commit `1efdbdfd702a03adeeee85189a826fdd9f428c0d`, revision
`202611271546-053fafb120`. It is not an official OnlyFans source, has not been
verified against a live account, and can become stale at any time. The JSON is
embedded at build time; the server does not download updates or execute the
third-party generator. The generator's license is in `internal/localweb/RULES-LICENSE.txt`.

To replace the snapshot with an already available **local** JSON file, pass
`--rules-file /path/to/rules.json` and restart. The file must contain
`static_param`, `format`, `checksum_constant`, and nonempty
`checksum_indexes`. Both `{}:{:x}`-style and `%s:%d`/`%s:%x`-style templates
are accepted. A rules `app_token` is used only when the auth file has none.
The supported `remove_headers` values are `user_id` and `user-id`. For the
account check, those removal directives are currently ignored and the
configured user ID is sent: this is an unverified compatibility attempt based
on an observed browser request. Other OnlyFans endpoints may differ.
Even with valid rules, authentication or OnlyFans changes can still cause
rejection. A response error is not evidence of a secure or insecure paywall.

On a failed account check, the diagnostic reports the HTTP status and a fixed
category (for example, JSON error, HTML error, security challenge indication,
a refresh-page message, or certain recognized service error codes). It never displays or logs the upstream error body,
headers, arbitrary messages, or account credentials. These categories do not
prove the cause; do not share raw browser requests, responses, or cookies.
When an unambiguous `auth_id` cookie is present, status also reports whether
it matches `auth_user_id`, without displaying either value. This is only a
consistency check, not proof that either is correct.

## Offline signature comparison

The local browser page can compare this program's signer against a successful
Firefox OnlyFans API request. In Firefox Network, select one successful request
from the same test account. Paste its exact Request URL and its `time` and
`sign` request-header values into the local page and click **Compare locally**.
Use all three values from the same request. Only the URL, time and signature
are submitted to the local server; no Cookie or other request headers are
needed. The comparison makes no OnlyFans or other outbound request. The server
returns only match/no-match and a fixed category (such as a differing hash or
checksum); it does not return signature parts. It also checks whether the
recorded request matches a guest ID of zero. The page clears the input fields
after sending.

Use the loopback page on a trusted computer: browser extensions and other local
processes may be able to access sensitive inputs. These fields may include
sensitive request information; never post them in chat or a bug report. A match
means the local algorithm reproduced that particular recorded signature, not
that the account check or current session will necessarily work. A mismatch
could be stale rules, a different account, an incorrectly copied URL/time/sign,
or a signing implementation error. This comparison is not exposed by Expo API.

## Security boundaries and limitations

- Outbound API requests are limited to the fixed current-user endpoint and the selected numeric chat endpoint.
  The offline signature comparison accepts an OnlyFans API URL solely as
  signing input and never fetches it. There is no general-purpose proxy, remote
  shell, or auth-file upload in the browser interface.
- The browser server verifies the Host header and requires a same-origin POST
  for the account check. It does not authenticate other local programs.
- The shared HTTP session automatically adds OnlyFans credentials **only** to
  `https://onlyfans.com` on port 443; authenticated redirects are not followed.
  Other domains, including media hosts and custom `OF_BASE_URL` overrides, do
  not receive the session automatically. This might break existing workflows
  that expected credentials on CDN or custom hosts; do not work around it by
  forwarding session secrets to third-party hosts.
- This change does not audit or disable every other network client in the
  repository. Existing optional DRM services, dynamic-rule providers, script
  hooks, and Discord logging remain in the code and have their own trust and
  privacy implications if separately invoked or configured.
- Existing scraper CLI commands and much of the DRM pipeline are placeholders.
  They are not wired into this diagnostic; no paywall bypass, media download,
  or protected-content test is promised. The existing DRM code is unchanged.
- The interface reports a small subset of your account profile in the browser.
  Avoid screenshots or sharing the result. Source builds and all dependencies
  still require separate trust review.

## Test conversation (experimental)

Enter the **other account's numeric ID** on the local page and select Load
messages. The backend requests one page of messages from that conversation;
Load older messages requests another page. No messages are sent or modified.
Only photos/videos explicitly marked viewable and accompanied by a recognized
`files.full` or `files.source` URL on `https://cdn2.onlyfans.com` are shown.
Locked, unknown, DRM-protected, or unsupported media are labeled rather than
bypassed. Playback is not guaranteed: signed URLs, cookies, formats, CDN hosts,
or the current API response may differ. This is untested against a live chat.

Chat text, IDs, and signed media URLs are returned to the local browser and
held in memory, not intentionally stored or logged. Treat them as private.
Images/videos load **directly from the CDN in the browser**, not through the Go
server; the browser (including extensions) and CDN can see the URL, and its
session, referrer, and network policy may affect playback. Do not paste session
values or signed URLs into bug reports. Only test content the account can access.

### Unpaid locked-media check

Use the unpaid test account's auth file. In the local page, check **Test up to
five locked full/source URLs without account credentials**, then load the
conversation containing content you own. The server examines only the fields
`files.full.url` and `files.source.url` on items whose `canView` is false. If
one is present on the exact allowed CDN host, it makes an unauthenticated range
request for the first byte (up to five per page); the server reads at most one
byte and discards it. The probe does not follow redirects, send the account's
cookies, log URLs, or save media. If inspection proxying is enabled, the proxy
can see and store the URL or response and may change the request. The CDN may
still see the URL and your IP address.

For each locked item, the result displays whether a non-null `files.drm` field
was present, and for each HTTP response it shows the numeric status. Missing
metadata does not prove DRM is absent; presence does not establish that DRM is
active or identify its scheme. The status alone does not prove why access was
denied. The Go diagnostic does not display or log raw media-probe headers or bodies; an
inspection proxy may capture them.

A media-type response with a byte is evidence that *some* media bytes were
returned without account credentials, not proof that it is the original, full
file or that the whole file is downloadable. A denial applies only to that URL
and request. Missing URLs, unsupported hosts, HTTP redirects, and other errors
are inconclusive; this does not exercise DRM manifests, license systems,
previews, alternate APIs, or other client techniques. The upstream schema may
change. Do not share signed URLs, cookies, or raw responses when reporting a
result. This test does not purchase or unlock content.

### Inspect the backend with a local proxy

The Go session does not read `HTTP_PROXY` or `HTTPS_PROXY`. To opt in to an
inspection proxy such as ZAP, run it on loopback and start the local server:

```sh
./bin/gofscraper serve --inspect-proxy http://127.0.0.1:8090
```

Only an HTTP proxy on `127.0.0.1` with an explicit port is accepted. The Go
server's account and chat API requests go through it; if it is unavailable,
requests fail rather than falling back to a direct connection. The separate
one-byte unpaid-media probe also uses this proxy when enabled. ZAP can modify
that probe and could add credentials or buffer more data than requested, so a
proxied result is not independent proof of credential-free access; test with
proxying off for a clean comparison. The browser's CDN image/video requests and
local browser-to-Go requests do not use this setting. Firefox would need its
own proxy configuration to inspect its traffic, including loopback requests.

The proxy can read and alter session credentials, signed URLs, messages, and
responses, and may store them. Use only a trusted local ZAP installation, keep
its listener private, and do not share its session or reports. Avoid active
scanning of third-party infrastructure without authorization. HTTPS interception
requires the ZAP CA to be trusted by **the Ubuntu system trust store used by Go**;
trusting it only in Firefox may not be enough. Never disable TLS verification;
remove the inspection CA from the system trust store when no longer needed.

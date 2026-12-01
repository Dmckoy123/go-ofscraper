# Expo Snack diagnostic

The file [`expo-snack/App.js`](../expo-snack/App.js) is a single-file Expo app
for Expo Go (iOS/Android) and Snack's web preview. Copy its contents into
Snack's `App.js`. Add `expo-video` in Snack's dependencies for video display;
React and React Native are supplied by Snack.

**Scope:** This provides account connectivity and an experimental chat viewer,
not a complete port. The existing scraper commands and much of the DRM pipeline
are placeholders, and are not available from the Snack. It cannot demonstrate that a paywall is
secure. This change does not rewrite or complete those features.

Snack cannot execute Go. The Go backend must run separately on your computer;
OnlyFans remains an internet service. Neither the Snack source nor the backend
accepts your OnlyFans session from the interface: the backend reads it from a
local auth file at startup. Use a test account and content you are authorized
to access; consider the platform's rules before testing.

## 1. Prepare your local backend

Build the Go program as described in [Local diagnostics](LOCAL_DIAGNOSTICS.md)
and place your test account's credentials in the local auth file. If you have
current signing rules, supply the `--rules-file` option described there.
Signing and current API behavior have not been verified against OnlyFans.

Choose the computer's private IPv4 address on the same trusted network as your
phone, for example `192.168.1.10`. `127.0.0.1` works only for a browser on the
computer itself, not a phone. Do not forward this port on your router or expose
it to the public internet. Anyone with the access token can trigger the account
check, read conversations, and see media URLs and the profile response.

Obtain a TLS certificate whose subject alternative name matches the **exact
address or DNS name** used by the app, and whose issuer is trusted by each
client. For browser-only local testing, `mkcert` can create a locally trusted
IP certificate; for example, after installing mkcert and its local CA:

```sh
mkcert -cert-file local-cert.pem -key-file local-key.pem 192.168.1.10
```

Substitute your own address. A phone will not automatically trust the computer's
local CA. Installing a local CA on your phone requires following your OS vendor's
instructions, and **Expo Go on Android may not trust user-installed CAs**, even
when its browser does. For broader compatibility, use a DNS name with a
normally trusted certificate and local/split DNS resolving it to the computer's
private address, or use an appropriately configured custom development build.
Never share the CA's private key or the server's TLS private key. Do not disable
certificate verification or use plain HTTP.

Run the opt-in Expo API with the certificate and key:

```sh
./bin/gofscraper serve \
  --expo-address 192.168.1.10:8443 \
  --tls-cert local-cert.pem --tls-key local-key.pem
```

Replace the address and file paths. To use a DNS name instead of the IP in the
app, add `--expo-host your-name.example` and use a certificate valid for that
name. The server still binds only the specified private/loopback IPv4 address.
The server prints its HTTPS URL and a random access token, which changes every
time the process starts. Keep the token private, enter it only into code and an
endpoint you trust, and stop the server when finished. By default this mode
supports native clients only.

## 2. Allow the Snack web origin (web preview only)

Find the **exact origin of the running preview document**, not the Snack editor
URL (for example using the preview frame's developer tools and
`window.location.origin`). Add it when starting the server:

```sh
./bin/gofscraper serve --expo-address 192.168.1.10:8443 \
  --tls-cert local-cert.pem --tls-key local-key.pem \
  --expo-origin https://your-exact-preview-origin.example
```

Only one explicit HTTPS origin is allowed; no wildcard or path is accepted.
Restart if Snack changes the preview origin. The browser may still block requests
to a private network because of local-network access permissions, sandboxing,
or its security policy. An opaque `null` origin is not supported. The server
supports the private-network CORS preflight where applicable, but that does not
bypass browser restrictions. The browser must also trust the TLS certificate.

## 3. Connect the Snack

1. Paste `expo-snack/App.js` into a **private** Snack you control, and open the
   preview or Expo Go on the same network. Review the code before entering a
   token: Snack-hosted JavaScript and anyone able to edit the Snack can see it.
2. Enter the exact HTTPS URL and token printed in the terminal. Do not put
   either credentials or the token in source code, a shared Snack, screenshots,
   or logs. The app keeps the token in component memory only.
3. Connect, then use the account check. Disconnect clears the token from the
   app's state. Restarting the server also invalidates the token.

The server requires the token on API requests, enforces the selected Host and
web Origin, and exposes only status and the fixed current-user check; it is not
an arbitrary proxy. These measures are not a guarantee against compromised
clients, machines, local networks, or a malicious Snack. A failed check may be
a TLS, browser, authentication, or signing issue, not evidence about paywall
security.

## Experimental test conversation

The Snack has a conversation view for the other account's numeric ID. Add
`expo-video` to the Snack dependencies to display video; photos use React
Native Image. The backend must be restarted with Expo HTTPS mode. Authorized
clients receive message text and sensitive media URLs; media load directly from
`cdn2.onlyfans.com` on the client. Browser CORS, TLS, session requirements,
video codecs, DRM, and CDN URL expiry may prevent playback. This feature has
only been tested with fake data, not in Expo Go, Snack, or a live conversation.

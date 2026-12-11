# Changelog

## 2.0.4
* **New: the server relay — transfers work even when the two devices can't reach each other directly** (mobile data, routers that keep devices apart, strict NATs, browsers that hide local addresses). If no direct connection comes up within 10 seconds (or a device offers no network addresses at all), the sender switches to sending the same end-to-end encrypted frames through the QSend signaling server, over its WebSocket or the HTTPS fallback (a sender on one and a receiver on the other works too). The server only ever sees ciphertext; the link secret or the security symbols still protect the key exchange. The connection badge then says "Connected · via QSend server". It runs on the Cloudflare Workers free plan: no card, no charges — if a daily free limit were ever reached, the relay would stop until midnight UTC. Both devices need QSend 2.0.4.
* **Fix: "Could not reach the QSend server" after a single failed request.** Starting a session now retries up to three times (after 0.8, 2 and 4 s) when the server can't be reached or answers with a temporary error, on both the WebSocket and the HTTPS transport. A receiver whose join went through but whose answer got lost gets the same session back on the retry (a random join id identifies it) instead of "Another device has already connected".
* The signaling server answers internal errors (for example a Durable Object restarting during a deploy) with a JSON "please retry" that carries CORS headers, instead of an error page the browser could only report as a network failure.
* **Relay (TURN):** `/health` now reports `"relay": true` only if TURN credentials can actually be generated, and shows `relayError` otherwise. The worker gives browsers one STUN and three relay addresses (UDP and TCP on 3478, TLS on 443) instead of Cloudflare's full list, and stops waiting for the TURN API after 4 s. `?ice=relay` on the sending page forces a transfer through the relay, to check it from a given network. The connection badge keeps showing "via relay" / "local network" / "direct" once encryption starts.
* Tests: transfers through the server relay (WebSocket, HTTPS, mixed, typed code, receiver-side trigger, a connection drop mid-transfer — which must end as "connection lost", never as a false security alarm), also against the real Worker in `wrangler dev` and between real Safari and Chromium in CI; a server that is briefly unreachable at the start; a lost join answer (both transports); and a relay-only transfer through a real TURN server (coturn). Redeploy the worker.

## 2.0.3
* Over the HTTPS fallback, a device whose session was ended by the other side now says so ("The other device stopped the session") instead of "expired", and the browser no longer logs a 404 for it. Redeploy the worker.
* Tests: recognise Firefox's wording of a refused WebSocket.

## 2.0.2
* **Fix: Chrome, Edge and Brave could not reach the signaling server on some computers** ("Could not reach the QSend server", while Firefox worked). Two changes:
  * The page no longer contacts the signaling server before opening its WebSocket; the relay settings now arrive with the server's first reply.
  * If a WebSocket still cannot be opened — antivirus web shields, proxies and some network setups break WebSockets — the app switches to plain HTTPS requests to the same server (long polling) and remembers that on the device. The other device can stay on its WebSocket; the server bridges both.
* Messages that arrive while a device's connection is down are kept for it and delivered when it comes back.
* The signaling server must be redeployed (`npx wrangler deploy` in `server/`) for the HTTPS fallback.

## 2.0.1
* The connection log now records ICE gathering progress and, when a connection attempt times out, a one-line summary of where it got stuck (local and remote candidates, candidate-pair states, ICE server errors). Tap **Copy log** on both devices when reporting a connection problem.
* CI: real Safari (via safaridriver) ⇄ Chromium transfers; failure details are published as annotations.

## 2.0.0 — rebuilt

QSend 1.x worked between some browser pairs and failed between others (Safari on iPhone as sender, Edge "connected but nothing transfers", Safari "WebSocket error"). 2.0 is a rewrite of the app, the service worker and the signaling server. These were the causes, and what replaced them.

### Problems found in 1.x

**Why transfers failed between browsers**
1. **The service worker served `app.js` "cache first" from a cache whose name (`qsend-v1`) never changed.** Every browser kept running whichever `app.js` it had downloaded first, so each device ran a different QSend version. Versions used different message formats (`offer`/`answer` in one, `description` in another), so mixed pairs could never connect — and some devices still ran a build whose signaling URL was the placeholder `wss://YOUR-RAILWAY-APP.up.railway.app` (Safari's "WebSocket error"). Code fixes pushed to GitHub never reached those browsers.
2. **The signaling server ended the whole session whenever one socket closed.** Phones close WebSockets when the screen locks or the user switches apps, so the other side immediately got `peer-disconnected` / `session-expired` — even mid-transfer or just before the save prompt.
3. **One global Durable Object handled every session**, and expired sessions were only cleaned up when someone tried to join them.
4. **No working relay.** The bundled `openrelay.metered.ca` TURN credentials no longer work, so devices that couldn't reach each other directly had no fallback.

**Security**
5. **The key exchange was not authenticated.** The README said ECDH over the data channel prevented interception, but an unauthenticated key exchange can be intercepted by anyone who controls signaling. The file name, size and type were also sent outside the encryption layer.
6. **Third-party code and fonts** were loaded from cdnjs and Google Fonts (one wrong SRI hash had already blocked the QR library).

**Other issues**
7. The deploy workflow was in `.github/.workflows/` (with a leading dot), so GitHub never ran it.
8. `fly.toml` in the repository root started `node index.js`, which lives in `server/`.
9. `wrangler.toml` declared the Durable Object with `new_classes`; new deployments on the free plan need `new_sqlite_classes`.
10. The Android share target never worked: two `fetch` handlers both answered the same request.
11. The QR code was drawn cyan on dark blue — many phone cameras (including the iPhone camera) don't read inverted codes.
12. The sender read the entire file into memory before sending (large files crashed phones), and only one file could be sent at a time.
13. A `frame-ancestors` CSP in a `<meta>` tag (ignored by browsers) and a deprecated Apple meta tag caused console warnings.

### What 2.0 does instead
* **Service worker is network-first**, and every file reference carries the version (`app.js?v=2.0.0`). Browsers stuck on the 1.x worker are upgraded automatically on their next visit (tested). The app also checks `version.json` and reloads when idle if a newer version is live. The version is shown in the footer.
* **New signaling server** (`server/cloudflare_worker.js`): one Durable Object per room with the WebSocket Hibernation API, resume tokens so phones can reconnect after the screen locks, keep-alives answered without waking the object, rooms that wait 15 minutes for a receiver and survive 3 minutes without connections, origin allow-list, and clear "please reload" errors for outdated clients. `/ice` hands out short-lived Cloudflare TURN credentials when configured.
* **WebRTC connection that recovers**: the sender always makes the offer (no role collisions), every attempt has an id so late messages are ignored, candidates are queued correctly, up to 3 attempts, and ICE restarts when the network changes mid-transfer.
* **Authenticated end-to-end encryption**: ECDH P-256 with a commitment, HKDF-SHA-256 keyed with the 128-bit secret in the link (`#k=…`, never sent to a server), AES-256-GCM frames with counter nonces and key confirmation. Typed codes use 4 comparison symbols confirmed on both devices. File metadata is encrypted too.
* **Streaming transfer** with flow control: 1 MiB reads, 16–64 KiB frames, acknowledgements, size verification, multiple files per batch, more batches over the same connection.
* **Phones**: screen wake lock, reconnect when the page becomes visible again, iPhone "Save" / "Share → Save to Photos", warnings for very large files on iOS.
* **No third-party requests**: fonts and the QR generator are vendored; strict CSP; QR codes are dark on white with a quiet zone.
* **Tests**: Playwright end-to-end tests where two browsers transfer real files (SHA-256 verified) through the Node server, the new worker and the 1.x worker, plus the 1.x → 2.0 service-worker upgrade. CI runs them on every push.

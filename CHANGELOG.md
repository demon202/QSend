# Changelog

## 2.2.0
**Faster transfers.** Found with flame graphs and packet traces of real transfers between two browsers on a simulated network. Time for one transfer:

| Network | Files | 2.1.0 | 2.2.0 |
|---|---|---|---|
| Same Wi-Fi (80 Mbit/s) | 10 MB | 10 s | 1.2 s |
| | 60 MB | 16 s | 6.8 s |
| | 200 MB | 30 s | 23 s |
| Same Wi-Fi, 0.5 % packet loss | 60 MB | 22 s | 7.3 s |
| Fast home network (400 Mbit/s) | 200 MB | 11 s | 7 s |
| Between two homes (40 Mbit/s upload, 60 ms) | 10 MB | 35 s | 2.9 s |
| | 60 MB | 48 s | 14 s |
| Long distance (50 Mbit/s upload, 180 ms) | 60 MB | 231 s | 15 s |
| Line that loses packets (50 Mbit/s, 80 ms, 0.3 %) | 60 MB | 187 s | 27 s |
| Slow line (5 Mbit/s upload) | 8 MB | 14.5 s | 15 s |

* **Why it was slow.** Browsers send into a WebRTC connection until the router's queue overflows, lose hundreds of packets at once, and then repair them one per round trip. On the same Wi-Fi every transfer stood almost still for 8 to 9 seconds right after it started, on long distances for minutes. Chrome and Firefox both do this.
* **Paced sending.** QSend now limits what is on the way itself. It measures round trips and delivery speed for every frame and keeps the slowest link busy with a queue of about 40 ms, so in normal conditions nothing is lost. It adapts to slow lines, bursty Wi-Fi, small router buffers, a route that changes in the middle and others using the same line.
* **Several connections for big batches** (from 8 MB on, direct connections only): when one loses packets and slows down, the others carry on, and what is stuck in one is sent again over the others. They are set up through the encrypted channel, carry frames of that same channel and are closed when the batch is done. If they can't be opened, the first connection carries everything, as before.
* **Encryption side by side.** Frames now carry their number (authenticated, never used twice), so they are encrypted and decrypted in parallel, files are read ahead, and the receiver puts everything back in order and ignores repeats.
* **Less work per megabyte.** The progress display was repainted 60 times a second and took a quarter of the CPU of a fast transfer; now 4 times a second. The connection log only touches the page while it is open.
* Stopping a transfer reaches the other device at once instead of after the data on the way.
* A list of thousands of files no longer has to fit into one message.
* Both devices need 2.2.0 for this. With an older QSend on the other device everything works as it did there.

**Fix: small files missing from the Downloads folder.** Chrome silently ignores a page that starts more than 10 downloads within a second: of 30 small files sent at once, only 10 were saved, although QSend said they all were. They are now saved in groups, and the page says when it is done.

**Page load and disk writes**
* The first visit downloaded everything twice (once for the page, once for the offline copy): 190 → 129 KB.
* Later visits wait for one request instead of two rounds: ready in about 300 instead of 410 ms on a phone connection. A new release is still picked up with a single visit.
* The service worker wrote every file to disk again on every visit, about 400 KB. Now it only writes what changed.
* The QR code library is loaded when files are picked, not on every visit. Nothing on the page moves any more when the fonts arrive.

**Server** (redeploy the worker: `npx wrangler deploy` in `server/`; the page also works with the 2.1.0 worker)
* Fewer writes to Durable Object storage, which are limited to 100,000 rows a day on the free plan: a waiting old device wrote 2 rows every 5 seconds, now about 2 per minute; a session over the HTTPS fallback 26 instead of 45.

**Checks**
* New scenarios: several connections and their clean-up, connections that break in the middle, a device with an older QSend (direct and through the relay), long file lists and many downloads, and a leak check (12 transfers in the same two tabs must not leave connections, buffers or page elements behind). 60 MB transfers with real Safari in both directions.
* `PARALLEL=2 npm test` runs the scenarios in two groups side by side. CI uses it, stops the checks of a superseded push, and runs the informational WebKit job only with what that build can do.

## 2.1.0
**QSend Classic: old devices.** The PSP (stock browser and Tilefinch), the PS Vita, old iPhones and old Android phones can't run QSend's encrypted app — no Web Crypto, no WebRTC, JavaScript that is too old, and the stock PSP and Vita browsers can't even open HTTPS sites. They now use QSend Classic: plain HTML pages served by the QSend server (`/` and `/c/…`), no JavaScript needed, over http:// as well as https://.
* **Automatic detection.** `compat.js`, written in old-style JavaScript so every browser can run it, checks what the browser can do (Web Crypto, modern JavaScript, a PSP/Vita user agent or a PSP-sized screen) before the app starts, and the app checks that Web Crypto can really do ECDH, HKDF and AES-GCM. Browsers that fall short, and browsers where the app doesn't start, are sent to Classic — with the code from the share link, so the sender is asked right away. It uses https:// when the old device can reach the server that way, plain http:// otherwise.
* **Receive on an old device:** type the code. The sending device shows *"An old device (PSP) wants these files…"* with **Allow** / **Deny** and a clear warning; after **Allow** it uploads the files to the session once (4 MiB pieces, resumed after a reconnect), and the old device gets download links (with Content-Length and Range support, so download managers can resume; on a PSP they land in PICTURE / MUSIC / VIDEO / PSP/COMMON by type). The sender sees which files were downloaded.
* **Send from an old device:** an upload form (up to 100 MB per upload — Cloudflare's free-plan request limit). The old device shows a code and the devices that ask for its files, with **Allow** / **Deny** buttons; a modern device enters the code in the normal app and gets **Save** links.
* Old device to old device works too.
* **Not end-to-end encrypted.** Classic files are stored in the session's Durable Object (1 MiB rows) until the session ends: when either device ends it, after 30 minutes without activity, or after 3 hours. The page, the sender's prompt and the security bar say so. A session serves either one encrypted receiver or Classic devices, never both; encrypted transfers are unchanged.
* Safety: download links carry a random ticket; downloads are served as attachments with `nosniff` and a sandbox CSP (old iPhones get pictures, videos and PDFs inline, since Safari before iOS 13 can't save downloads); file names are cleaned for FAT file systems; at most 8 devices may ask per session; code lookups are rate-limited.
* Notices for a device whose server connection is down now wait for it, and a receiver that leaves an old device's session doesn't end it for the others.
* Tests: an app sender with a PSP-like receiver without JavaScript, a PSP sender with an app receiver, two old devices, automatic switching (no Web Crypto, no HKDF, a PSP user agent, an app that doesn't start), a declined device, messages that arrive during a reconnect, Range requests and inline pictures. They run against the Node server and `wrangler dev`.
* Redeploy the worker (`npx wrangler deploy` in `server/`; it now also bundles `server/classic.mjs`) and reload QSend on your devices.

## 2.0.5
Why a transfer sometimes failed the first time and worked after **Start over** (seen from Brave on a PC to Safari on iPhone):
1. **A race at the switch to the server relay.** When the direct connection was slow to come up, the receiver could open it at the very moment the sender gave up on it and switched to the relay. The receiver then saw "its" connection close, treated that as fatal and ended the session — which also took the relay down.
2. **The relay was switched off after a reconnect.** If the sender's server connection had been re-established when the receiver joined (a laptop or browser tab waking up, a network blip), the sender didn't know the receiver's QSend version and assumed it couldn't use the relay. On networks without a direct path the transfer could then only fail.
3. **A receiver that had used the relay ignored new connection attempts**, so a later reconnect from the sender went unanswered.
4. **Nothing recovered by itself.** Any drop, stall or key exchange that didn't finish (a phone locking its screen, Safari suspending a background tab, a network change, a direct path that opens but carries nothing) ended the session; only Start over helped.
5. **Leftover relay data.** After a reconnect, frames still buffered from the previous relay connection could be fed into the new one, which then failed its key exchange and needed several more attempts.
6. **A working direct connection was thrown away.** With privacy settings that hide a device's own addresses (Brave's "Default public interface only", the same Chrome policy, WebRTC options in privacy extensions) on a network where STUN is blocked, the sender gathered no addresses of its own and switched to the server relay at once — even though the other device had already reached it directly.

What 2.0.5 does:
* **Automatic recovery with resume.** When a connection is lost, stalls for 20 s or doesn't complete its key exchange within 15 s, both devices reconnect by themselves (over the server relay when the direct path was the problem; up to 5 times in a row) and the transfer continues from the last byte the receiver has, file by file. The page says "Reconnecting…" meanwhile. Each reconnection runs a fresh ECDH key exchange authenticated with a 128-bit key derived from the first one, so it needs neither the link secret nor a second symbol comparison, and an outsider who knows the code can't take over the session.
* Fixes for 1–3, 5 and 6: a device without addresses of its own now waits 3 s to be reached by the other device before using the relay; the receiver no longer ends the session when a superseded connection closes; the relay is allowed when the other device's version is not yet known (and the receiver's answer now carries its version); a receiver accepts new connection attempts after a relay; relay data that doesn't belong to the current connection is dropped, and the server refuses to re-open a relay connection that was replaced.
* **Browsers with WebRTC switched off** (iPhone Lockdown Mode, Firefox's `media.peerconnection.enabled = false`, privacy extensions) can now send and receive: the transfer goes through the server relay from the start instead of showing an error.
* Closing or leaving the page (pagehide) ends the session cleanly, so the other device knows at once instead of waiting.
* A QSend tab left open for days now picks up a new version: when it becomes visible again or after **Start over**, it checks `version.json` (at most every 5 minutes) and reloads if nothing would be lost (no session, no picked or received files).
* A shorter key-exchange timeout (15 s instead of 20 s); acknowledgements also go out every 2 s, so slow connections aren't mistaken for stalled ones.
* CI: the GitHub runner crashed on emoji in failure annotations (Firefox job); annotations are ASCII now. The "direct connection expected" check is skipped for WebKit, whose headless build on CI has no usable network for WebRTC.
* Tests: a sender that gathers no addresses of its own (must stay direct) and one that can't send UDP at all (must reach the relay within seconds); every recovery path (a direct connection cut in the middle of 160 MB, the sender's or the receiver's server connection dropping during a relayed transfer over WebSocket, HTTPS and both mixed, a stalled connection, a first connection whose key exchange never completes, a typed-code session), senders and receivers without WebRTC, and a Safari receiver losing its connection mid-transfer in the Safari job.
* Redeploy the worker (`npx wrangler deploy` in `server/`) and reload QSend on both devices — both need 2.0.5 for automatic recovery. With an older QSend on the other device, everything works as in 2.0.4.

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

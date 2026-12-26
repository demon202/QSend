# QSend

**Private peer-to-peer file transfer in the browser.** Pick files on one device, scan a QR code (or type a 6-digit code) on the other, and the files go straight from one browser to the other — end-to-end encrypted, never uploaded anywhere, no accounts, no size limit.

**Live:** https://demon202.github.io/QSend/

Works between any two of: Chrome, Edge, Brave, Firefox, Opera, Samsung Internet and Safari — on Windows, macOS, Linux, Android, iPhone and iPad. Old devices that can't run it — a PSP, a PS Vita, old iPhones and Android phones — use **QSend Classic** ([below](#old-devices-qsend-classic)).

---

## Using it

**Send**
1. Open QSend and choose one or more files (or drag them in).
2. Tap **Get share code**. A QR code, a link and a 6-digit code appear.
3. On the other device, scan the QR code with the camera (or open the link). That's it — the transfer starts by itself.

**Receive with the code instead of the link**
Open QSend on the receiving device and type the 6-digit code. Both screens then show **four symbols** (for example 🍒 🎸 🎂 🦄). If they are the same on both screens, tap **Symbols match** on both devices and the transfer starts. If they differ, tap **Start over** — something is interfering with the connection.

**Saving received files**
* Desktop and Android: files go to your Downloads folder automatically (many small ones in groups — keep the page open until it says they are there). The browser may ask once whether QSend may download several files: allow it.
* iPhone / iPad: tap **Save** (Downloads in the Files app) or **Share → Save to Photos / Save to Files**.

**Tips**
* Keep QSend open and the screen on on both devices until the transfer finishes (QSend asks the browser to keep the screen awake). If a connection drops anyway — a phone locks, the network changes — both devices reconnect by themselves and the transfer continues where it stopped; there is no need to tap **Start over**.
* After a transfer you can add more files and send them over the same connection.
* Very large files (more than ~1.5 GB) can fail on iPhone/iPad because Safari limits how much memory a page may use.

## Old devices (QSend Classic)

Browsers that can't run the encrypted app — the PSP and PS Vita browsers (Tilefinch included), iPhones before iOS 11, Android phones before about Android 7, browsers with JavaScript turned off — use **QSend Classic**: plain pages on the QSend server that need no JavaScript.

* **Automatic.** When such a browser opens QSend (or a share link / QR code), it is sent to Classic by itself, with the code.
* **Stock PSP and PS Vita browsers** can't open the HTTPS site at all. Type **qsend-signal.qsend-test.workers.dev** in their address bar instead (QSend shows this address on the sending device, under the code).
* **Receive on the old device:** type the code shown on the other device. The sending device asks *"An old device wants these files"* — tap **Allow** — then the files appear as links. On a PSP, downloads go to PICTURE, MUSIC and VIDEO by type, everything else to PSP/COMMON; Tilefinch's download manager can pause and resume. Old iPhones (before iOS 13) can't save downloads, so pictures, videos and PDFs open in Safari instead (then *Save Image* / *Open in…*).
* **Send from the old device:** choose up to four files (100 MB in total) and press **Send**. The old device shows a code; enter it in QSend on the other device (or in Classic on another old device), then press **Allow** on the old device. The stock PSP browser can pick files from PSP/COMMON, PICTURE, DCIM and PSP/PHOTO.
* **Not end-to-end encrypted.** Classic files go through the QSend server and are stored there (Cloudflare, Durable Object storage) until the session ends: when either device ends it, or 30 minutes after the last activity (3 hours at most). The device that has the files must allow every device that asks. Over plain http:// (stock PSP browser) the files aren't encrypted on the way either. Use it only for files you'd be fine sending that way.
* Encrypted transfers between modern devices are not affected: a session serves either one encrypted receiver or Classic devices, never both.

## How it works

```
   Sender browser                                         Receiver browser
  ┌──────────────┐  WebRTC data channel (DTLS)           ┌──────────────┐
  │   QSend      │ ═══ AES-256-GCM encrypted frames ═══▶ │   QSend      │
  └──────┬───────┘          direct whenever possible      └──────┬───────┘
         │                                                      │
         └──── WebSocket ──▶  signaling server  ◀── WebSocket ──┘
                     (Cloudflare Worker + Durable Objects)
          introduces the devices; if they can't connect directly,
          carries the same encrypted frames (never sees file contents)
```

1. **Signaling** — the sender opens a WebSocket to the signaling server and gets a room with a 6-digit code. The receiver joins the room with the code. The server only relays the WebRTC connection setup (SDP offer/answer and ICE candidates) between the two. Each room is its own Durable Object; phones that drop the socket when the screen turns off reconnect with a resume token. Where a WebSocket cannot be opened (some antivirus web shields, proxies and network setups break them), the app automatically uses plain HTTPS requests to the same server instead — both devices still end up in the same room.
2. **Peer-to-peer connection** — the browsers open a WebRTC data channel directly to each other (on the same Wi-Fi this stays inside your network). If no direct path comes up within 10 seconds (strict NATs, mobile data, routers that keep devices apart, corporate networks), the sender switches to the **server relay**: the same encrypted frames travel through the signaling server instead, over its WebSocket or HTTPS. This is slower than a direct connection but works on practically any network, and costs nothing on Cloudflare's free plan. (An optional TURN relay can be configured as well, see below.)
3. **Key exchange** — over the data channel the devices run an ECDH P-256 key exchange with a commitment, derive keys with HKDF-SHA-256 and confirm them before any file data is sent.
4. **Transfer** — files are read in 1 MiB blocks and sent as 16–64 KiB AES-256-GCM frames with counter nonces. Each frame carries its number, which is part of what is authenticated: a modified frame fails to decrypt, a repeated one is ignored, and the receiver handles them in order. The sender paces itself: it measures round trips and delivery speed and keeps only about 40 ms worth of data queued on the slowest link, because a browser left alone floods the router, loses hundreds of packets at once and then crawls. Batches from 8 MB on use several WebRTC connections side by side, so that one that loses packets doesn't hold up the rest. Memory use stays bounded; the receiver confirms each file, and its size is verified before the file is offered for saving. (With QSend 2.1 or older on the other device, frames are sent one after the other over one connection.)
5. **Recovery** — if a connection breaks, stalls (no progress for 20 s) or never completes its key exchange, the devices reconnect on their own, over the server relay when the direct path was the problem, at most 5 times in a row. The new connection runs a fresh key exchange authenticated with a key derived from the first one (so the link secret or the symbols are not needed again and an outsider can't take over), and the transfer resumes from the last byte the receiver has. Browsers with WebRTC switched off (iPhone Lockdown Mode, privacy settings or extensions) use the server relay from the start; browsers that hide their own network addresses wait 3 s to be reached directly by the other device before using it.

## Security

| | |
|---|---|
| **File contents, names, sizes** | Encrypted end to end (AES-256-GCM). The signaling server (also when it relays a transfer) and any TURN relay only ever see encrypted traffic. |
| **Who you are connected to — link / QR** | The link contains a 128-bit secret after `#`, which browsers never send to any server. It is mixed into the key derivation, so a device that doesn't have the link cannot decrypt anything, and a tampered connection fails instead of leaking data. QSend removes the secret from the address bar after opening it. |
| **Who you are connected to — typed code** | The two devices show 4 symbols derived from the key exchange (24 bits, protected by a commitment so an attacker can't search for a match). Both people confirm they match before anything is sent. |
| **What the signaling server can see** | The 6-digit code, both devices' IP addresses and network candidates, timing, and the QSend version — and when it relays a transfer, how much encrypted data passes and when (so roughly how big the files are). Not file names, not contents, not keys. |
| **QSend Classic (old devices)** | Not end-to-end encrypted: the server stores the files until the session ends, and over plain http:// anyone on the network path can read them. Every device that asks has to be allowed on the device that has the files; download links contain a random 144-bit ticket. |
| **What QSend does not protect against** | A compromised device or browser; someone who gets hold of the link while it is valid (treat it like a password for 15 minutes); skipping the symbol comparison when using a typed code; and — as with any website — whoever controls the hosting of the page itself (GitHub Pages / this repository). |

No cookies, no analytics, no third-party scripts or fonts: everything is served from this repository. The page sets a strict Content-Security-Policy.

## Troubleshooting

* **"The other device is running an old, cached copy of QSend."** Reload QSend on that device (on a phone close the tab and open the link again). The version is shown at the bottom of the page — both devices should show the same one.
* **"Could not reach the QSend server".** Check the internet connection. QSend tries a WebSocket first and then plain HTTPS, and retries a few times; if it still fails, a firewall, proxy or content blocker is blocking `qsend-signal.qsend-test.workers.dev` — allow it.
* **"Connected · via QSend server" and slower than usual.** The two devices couldn't reach each other directly, so the transfer goes through the server relay (still end-to-end encrypted). Putting both devices on the same Wi-Fi without a VPN usually gives a direct connection again. In Brave, check that *Settings → Privacy and security → WebRTC IP handling policy* is *Default* — other settings hide the addresses a direct connection needs.
* **"The two devices could not reach each other directly".** Only shown when the server relay isn't available — usually because the other device runs an older, cached QSend. Reload QSend on both devices (the version is at the bottom of the page).
* **Testing the relays.** `https://qsend-signal.qsend-test.workers.dev/health` shows `"serverRelay": true`, and `"relay"` for the optional TURN relay. Opening the sending page as `https://demon202.github.io/QSend/?ice=relay` rules out direct connections: with TURN configured the badge says *Connected · via relay*, without it the server relay takes over (*Connected · via QSend server*).
* **"Reconnecting…".** The connection broke (a phone locked its screen or switched networks, the direct path stopped working). Keep both pages open: QSend reconnects by itself and continues the transfer from where it stopped. Only if that fails 5 times in a row does it show an error.
* **WebRTC is turned off** (iPhone Lockdown Mode, Firefox's `media.peerconnection.enabled`, privacy extensions). Transfers then always go through the server relay, which is slower. For direct transfers on iPhone, exclude the site: *Settings → Privacy & Security → Lockdown Mode → Configure Web Browsing*.
* **The old device keeps "Waiting for the sending device to allow this one…".** Look at QSend on the other device and tap **Allow**. If no question appears there, reload QSend on it — it needs version 2.1.0 or newer.
* **A PSP can't open the site.** The stock PSP browser can't do modern HTTPS: type `qsend-signal.qsend-test.workers.dev` (plain http) in its address bar.
* **Something else.** Open **Connection log** at the bottom of the page, tap **Copy log** on both devices and include it when you report the problem.

## Running your own copy

### 1. Front end (GitHub Pages)
The site is plain static files in the repository root — no build step. *Settings → Pages → Build and deployment → Deploy from a branch → `main` / `(root)`.*

### 2. Signaling server (Cloudflare Worker)
```bash
cd server
npm install
npx wrangler login        # once
npx wrangler deploy
```
The free Workers plan is enough. If your worker URL is different from `wss://qsend-signal.qsend-test.workers.dev`, change `PROD_SIGNAL_URL` in `app.js` **and** the `connect-src` entries in the Content-Security-Policy in `index.html`, and set `ALLOWED_ORIGINS` in `server/wrangler.toml` to the address of your site.

### 3. TURN relay (optional)
Not needed: when devices can't connect directly, the server relay above takes over. A TURN relay is an alternative that keeps transfers on WebRTC. Cloudflare's TURN service needs Cloudflare Realtime to be activated with a card on file; it includes 1,000 GB per month free ($0.05/GB after that).
1. Cloudflare dashboard → **Realtime** → **TURN Server** → **Create**. Copy the key ID and the API token (the token is shown only once).
2. Store them as secrets of the worker (they never go into git; on Windows PowerShell type `npx.cmd` instead of `npx`):
   ```bash
   cd server
   npx wrangler secret put TURN_KEY_ID
   npx wrangler secret put TURN_KEY_API_TOKEN
   ```
3. `https://<your-worker>/health` now reports `"relay": true` (it actually requests credentials, so a wrong token shows up there as `relayError`), and the app's connection log says "TURN relay available". Each session gets its own credentials, valid for 4 hours; the API token stays on the server. Browsers still connect directly whenever they can — the relay is only used when that fails.

### Releasing a new version
Bump the version in `version.json`, `app.js` (`VERSION`), `sw.js` (`VERSION` and the `?v=` entries) and the `?v=` query strings in `index.html`. `node tests/check.js` verifies they agree (CI runs it on every push). Open pages notice the new `version.json` and reload when idle.

## Development

```bash
cd server && npm install && npm start      # app + signaling on http://localhost:8080
```
Open http://localhost:8080 in two different browsers (or one normal and one private window). To test the Cloudflare Worker locally, run `npm run worker:dev` in `server/` and open `http://localhost:8080/?signal=ws://localhost:8787`.

### Tests
```bash
cd tests && npm install && npx playwright install chromium
npm test                                   # two browsers transfer real files, SHA-256 checked
PARALLEL=2 npm test                        # the same in two groups side by side
SIGNAL=ws://localhost:8787 npm test        # same, against `wrangler dev`
```
Scenarios: link transfer (empty, Unicode-named, 5 MB and 40 MB files), typed code with symbol confirmation, a second batch over the same connection, big batches over several connections, connections that break in the middle, a device with an older QSend, many small files, a leak check over 12 transfers in the same tabs, server reconnect while waiting, "Start over" on one side, the HTTPS fallback (forced, mixed and automatic), a server that is briefly unreachable at the start, a lost answer to the receiver's join, transfers through the server relay (WebSocket, HTTPS, mixed, typed code, receiver-side trigger), browsers without WebRTC (sender or receiver), a sender that hides its addresses or may not use UDP, automatic recovery (a direct connection cut in the middle of 160 MB, either device losing its server connection during a relayed transfer, a stalled connection, a first connection whose key exchange never completes, a typed-code session that must not ask for the symbols again), a relay-only transfer through a real TURN server (needs coturn: `apt-get install coturn`), QSend Classic (an app sender and a PSP-like receiver without JavaScript, a PSP sender and an app receiver, two old devices, automatic switching for browsers without Web Crypto, without HKDF, with a PSP user agent and with an app that fails to start, a declined device, messages that arrive while a device reconnects, Range requests, inline pictures for old iPhones), old-client rejection, and the upgrade from QSend 1.x's service worker. `npm run test:safari` (macOS) does the same between the real Safari and Chromium, including 60 MB in both directions, the server relay and a Safari that loses its connection mid-transfer.

### Project layout
```
index.html, app.js, sw.js, manifest.json, version.json   the web app (served by GitHub Pages)
compat.js                old-style JavaScript that sends browsers too old for app.js to QSend Classic
assets/                  styles, icons, vendored QR code generator (MIT) and fonts (OFL)
server/cloudflare_worker.js   signaling server for Cloudflare Workers (production)
server/classic.mjs            QSend Classic pages for old devices (used by both servers)
server/index.js               same protocol in Node.js — local development, tests, or self-hosting behind HTTPS
server/wrangler.toml          worker configuration
tests/                   end-to-end tests (Playwright) and static checks
```

See [CHANGELOG.md](CHANGELOG.md) for what changed in each version and why.

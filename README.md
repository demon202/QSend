# QSend

**Private peer-to-peer file transfer in the browser.** Pick files on one device, scan a QR code (or type a 6-digit code) on the other, and the files go straight from one browser to the other — end-to-end encrypted, never uploaded anywhere, no accounts, no size limit.

**Live:** https://demon202.github.io/QSend/

Works between any two of: Chrome, Edge, Brave, Firefox, Opera, Samsung Internet and Safari — on Windows, macOS, Linux, Android, iPhone and iPad.

---

## Using it

**Send**
1. Open QSend and choose one or more files (or drag them in).
2. Tap **Get share code**. A QR code, a link and a 6-digit code appear.
3. On the other device, scan the QR code with the camera (or open the link). That's it — the transfer starts by itself.

**Receive with the code instead of the link**
Open QSend on the receiving device and type the 6-digit code. Both screens then show **four symbols** (for example 🍒 🎸 🎂 🦄). If they are the same on both screens, tap **Symbols match** on both devices and the transfer starts. If they differ, tap **Start over** — something is interfering with the connection.

**Saving received files**
* Desktop and Android: files go to your Downloads folder automatically.
* iPhone / iPad: tap **Save** (Downloads in the Files app) or **Share → Save to Photos / Save to Files**.

**Tips**
* Keep QSend open and the screen on on both devices until the transfer finishes (QSend asks the browser to keep the screen awake).
* After a transfer you can add more files and send them over the same connection.
* Very large files (more than ~1.5 GB) can fail on iPhone/iPad because Safari limits how much memory a page may use.

## How it works

```
   Sender browser                                         Receiver browser
  ┌──────────────┐  WebRTC data channel (DTLS)           ┌──────────────┐
  │   QSend      │ ═══ AES-256-GCM encrypted frames ═══▶ │   QSend      │
  └──────┬───────┘   direct, or via TURN relay if needed └──────┬───────┘
         │                                                      │
         └──── WebSocket ──▶  signaling server  ◀── WebSocket ──┘
                     (Cloudflare Worker + Durable Objects)
                introduces the devices; never sees file data
```

1. **Signaling** — the sender opens a WebSocket to the signaling server and gets a room with a 6-digit code. The receiver joins the room with the code. The server only relays the WebRTC connection setup (SDP offer/answer and ICE candidates) between the two. Each room is its own Durable Object; phones that drop the socket when the screen turns off reconnect with a resume token. Where a WebSocket cannot be opened (some antivirus web shields, proxies and network setups break them), the app automatically uses plain HTTPS requests to the same server instead — both devices still end up in the same room.
2. **Peer-to-peer connection** — the browsers open a WebRTC data channel directly to each other (on the same Wi-Fi this stays inside your network). If a direct path is impossible (strict NAT, mobile data, corporate networks) and a TURN relay is configured, traffic is relayed — still end-to-end encrypted.
3. **Key exchange** — over the data channel the devices run an ECDH P-256 key exchange with a commitment, derive keys with HKDF-SHA-256 and confirm them before any file data is sent.
4. **Transfer** — files are read in 1 MiB blocks and sent as 16–64 KiB AES-256-GCM frames with counter nonces (a reordered, replayed or modified frame fails to decrypt). Flow control keeps memory use bounded; the receiver acknowledges progress and confirms each file, and its size is verified before the file is offered for saving.

## Security

| | |
|---|---|
| **File contents, names, sizes** | Encrypted end to end (AES-256-GCM). The signaling server and any TURN relay only ever see encrypted traffic. |
| **Who you are connected to — link / QR** | The link contains a 128-bit secret after `#`, which browsers never send to any server. It is mixed into the key derivation, so a device that doesn't have the link cannot decrypt anything, and a tampered connection fails instead of leaking data. QSend removes the secret from the address bar after opening it. |
| **Who you are connected to — typed code** | The two devices show 4 symbols derived from the key exchange (24 bits, protected by a commitment so an attacker can't search for a match). Both people confirm they match before anything is sent. |
| **What the signaling server can see** | The 6-digit code, both devices' IP addresses and network candidates, timing, and the QSend version. Not file names, not sizes, not contents, not keys. |
| **What QSend does not protect against** | A compromised device or browser; someone who gets hold of the link while it is valid (treat it like a password for 15 minutes); skipping the symbol comparison when using a typed code; and — as with any website — whoever controls the hosting of the page itself (GitHub Pages / this repository). |

No cookies, no analytics, no third-party scripts or fonts: everything is served from this repository. The page sets a strict Content-Security-Policy.

## Troubleshooting

* **"The other device is running an old, cached copy of QSend."** Reload QSend on that device (on a phone close the tab and open the link again). The version is shown at the bottom of the page — both devices should show the same one.
* **"Could not reach the QSend server".** Check the internet connection. QSend tries a WebSocket first and then plain HTTPS; if both fail, a firewall, proxy or content blocker is blocking `qsend-signal.qsend-test.workers.dev` — allow it.
* **Stuck on "Connecting…" / "could not reach each other directly".** Some networks block peer-to-peer connections (guest or office Wi-Fi, some mobile networks, VPNs). Put both devices on the same Wi-Fi and turn VPNs off — or configure the TURN relay (below), which makes connections work on practically every network.
* **"WebRTC is turned off" on iPhone.** Lockdown Mode disables WebRTC. Exclude the site: *Settings → Privacy & Security → Lockdown Mode → Configure Web Browsing*.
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

### 3. TURN relay (recommended)
Without TURN, two devices that cannot reach each other directly cannot connect. Cloudflare's TURN service includes 1,000 GB per month free ($0.05/GB after that).
1. Cloudflare dashboard → **Realtime** → **TURN Server** → **Create**. Copy the *Turn Token ID* and the *API Token*.
2. Store them as secrets of the worker (they never go into git):
   ```bash
   cd server
   npx wrangler secret put TURN_KEY_ID
   npx wrangler secret put TURN_KEY_API_TOKEN
   ```
3. `https://<your-worker>/health` now reports `"relay": true`, and the app's connection log says "TURN relay available". The worker hands out short-lived credentials from `/ice`; the API token stays on the server.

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
SIGNAL=ws://localhost:8787 npm test        # same, against `wrangler dev`
```
Scenarios: link transfer (empty, Unicode-named, 5 MB and 40 MB files), typed code with symbol confirmation, a second batch over the same connection, server reconnect while waiting, "Start over" on one side, old-client rejection, and the upgrade from QSend 1.x's service worker.

### Project layout
```
index.html, app.js, sw.js, manifest.json, version.json   the web app (served by GitHub Pages)
assets/                  styles, icons, vendored QR code generator (MIT) and fonts (OFL)
server/cloudflare_worker.js   signaling server for Cloudflare Workers (production)
server/index.js               same protocol in Node.js — local development, tests, or self-hosting behind HTTPS
server/wrangler.toml          worker configuration
tests/                   end-to-end tests (Playwright) and static checks
```

See [CHANGELOG.md](CHANGELOG.md) for what changed in 2.0 and why.

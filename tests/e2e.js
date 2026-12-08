/*
 * QSend end-to-end tests: two isolated Chromium profiles transfer real files
 * through the real app, and every received file is checked with SHA-256.
 *
 *   cd tests && npm install && npx playwright install chromium
 *   npm test                                   # starts ../server/index.js itself
 *   BASE=http://localhost:8080/ npm test       # use a server that is already running
 *   SIGNAL=ws://localhost:8787 npm test        # page from BASE, signaling via `wrangler dev`
 *   ONLY=link,manual npm test                  # run some scenarios
 *   SENDER=webkit RECEIVER=chromium npm test   # cross-browser (chromium | firefox | webkit)
 *
 * Scenarios: link, manual, more, resume, bye, http, mixed, fallback, legacy, iphone, sw, stale
 *   TRANSPORT=http npm test                    # run everything over the HTTPS fallback
 */
'use strict';

const playwright = require('playwright');
const { spawn } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const PORT = Number(process.env.PORT || 8090);
const BASE = process.env.BASE || `http://localhost:${PORT}/`;
const SIGNAL = process.env.SIGNAL || '';
const ONLY = (process.env.ONLY || '').split(',').map((s) => s.trim()).filter(Boolean);
const VERBOSE = !!process.env.VERBOSE;
const OLD_SITE = process.env.OLD_SITE || ''; // folder with the 1.x site, for the "sw" scenario
const SENDER = process.env.SENDER || 'chromium';
const RECEIVER = process.env.RECEIVER || 'chromium';
const browsers = {}; // name → launched browser
const TIMEOUT = 120000;
const APP_VERSION = JSON.parse(fs.readFileSync(path.join(ROOT, 'version.json'), 'utf8')).version;

const TRANSPORT = process.env.TRANSPORT || ''; // force "http" or "ws" for every page

function pageFor(opts) {
  const o = opts || {};
  const params = new URLSearchParams();
  if (SIGNAL && !o.base) params.set('signal', SIGNAL);
  if (o.transport) params.set('transport', o.transport);
  const q = params.toString();
  return (o.base || BASE) + (q ? '?' + q : '');
}
const pageUrl = pageFor({ transport: TRANSPORT });
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'qsend-e2e-'));
let failures = 0;

function log(...a) { console.log(...a); }

/** GitHub Actions annotation (readable through the public API, unlike job logs). */
function annotate(level, title, message) {
  if (process.env.GITHUB_ACTIONS !== 'true') return;
  const esc = (t) => String(t).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
  console.log(`::${level} title=${esc(title).replace(/[:,]/g, ' ')}::${esc(message).slice(0, 60000)}`);
}

let activePeers = []; // peers of the running scenario, for diagnostics when it fails
/** page.evaluate with a time limit (it waits forever while a navigation is pending). */
function ev(page, fn, ms) {
  return Promise.race([page.evaluate(fn).catch(() => null), new Promise((r) => setTimeout(() => r(null), ms || 2000))]);
}
function sha(buf) { return crypto.createHash('sha256').update(buf).digest('hex'); }

function makeFile(name, size) {
  const p = path.join(tmp, 'src', name);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  const buf = size ? crypto.randomBytes(size) : Buffer.alloc(0);
  fs.writeFileSync(p, buf);
  return { name, path: p, size, hash: sha(buf) };
}

async function waitHealth(url, ms) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    try {
      const ok = await new Promise((resolve) => {
        http.get(url, (res) => { res.resume(); resolve(res.statusCode === 200); }).on('error', () => resolve(false));
      });
      if (ok) return;
    } catch (e) { /* retry */ }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error('server did not start: ' + url);
}

async function peer(role, name, contextOptions) {
  const browser = browsers[role === 'sender' ? SENDER : role === 'receiver' ? RECEIVER : role];
  const ctx = await browser.newContext(Object.assign({ acceptDownloads: true }, contextOptions || {}));
  const page = await ctx.newPage();
  const p = { ctx, page, name: name + ' (' + browser.browserType().name() + ')', errors: [], downloads: [] };
  page.on('console', (m) => {
    const t = m.text();
    if (VERBOSE) log(`  [${name}] ${t}`);
    if (m.type() === 'error' && !/favicon/.test(t)) p.errors.push(t);
    if (/Content Security Policy|Refused to/.test(t)) p.errors.push('CSP: ' + t);
  });
  page.on('pageerror', (e) => p.errors.push('pageerror: ' + e.message));
  page.on('download', (d) => p.downloads.push(d));
  activePeers.push(p);
  return p;
}

// File objects instead of paths: Playwright drops paths with emoji in them.
const payload = (files) => files.map((f) => ({ name: f.name, mimeType: 'application/octet-stream', buffer: fs.readFileSync(f.path) }));

const state = (p) => p.page.evaluate(() => window.__qsend.state());
const waitPhase = (p, phases, timeout) => p.page.waitForFunction(
  (ph) => ph.indexOf(window.__qsend.state().phase) !== -1, phases, { timeout: timeout || TIMEOUT },
);

async function startSender(s, files, url) {
  await s.page.goto(url || pageUrl);
  await s.page.setInputFiles('#file-input', payload(files));
  await s.page.click('#create-btn');
  await waitPhase(s, ['waiting'], 20000);
  return s.page.evaluate(() => window.__qsend.debug.shareUrl());
}

async function checkDownloads(r, files, label) {
  const end = Date.now() + TIMEOUT;
  while (r.downloads.length < files.length && Date.now() < end) await new Promise((res) => setTimeout(res, 100));
  if (r.downloads.length < files.length) throw new Error(`${label}: only ${r.downloads.length}/${files.length} downloads`);
  const got = {};
  for (const d of r.downloads.splice(0, r.downloads.length)) {
    const dest = path.join(tmp, 'dl', label, d.suggestedFilename());
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    await d.saveAs(dest);
    got[d.suggestedFilename()] = sha(fs.readFileSync(dest));
  }
  for (const f of files) {
    if (got[f.name] !== f.hash) throw new Error(`${label}: "${f.name}" hash mismatch (${got[f.name] ? 'corrupted' : 'missing'}); received: ${JSON.stringify(Object.keys(got))}`);
  }
}

function assertClean(peers) {
  for (const p of peers) {
    // The 1.x worker has no /ice endpoint, so the browser reports a CORS error before the app falls back to STUN.
    if (process.env.OLD_WORKER) p.errors = p.errors.filter((e) => !/\/ice' from origin|net::ERR_FAILED/.test(e));
    if (p.errors.length) throw new Error(`${p.name} logged errors:\n    ` + p.errors.join('\n    '));
  }
}

// ── Scenarios ─────────────────────────────────────────────────────

const scenarios = {
  // Receiver opens the link (secret in the fragment): fully automatic.
  async link() {
    const files = [
      makeFile('empty.txt', 0),
      makeFile('résumé 📄 (final).txt', 1234),
      makeFile('photo.jpg', 5 * 1024 * 1024 + 7),
      makeFile('video.mp4', 40 * 1024 * 1024 + 123),
    ];
    const s = await peer('sender', 'sender');
    const r = await peer('receiver', 'receiver');
    const link = await startSender(s, files);
    if (!/#r=\d{6}&k=[\w-]{22}$/.test(link)) throw new Error('unexpected share link ' + link);
    const t0 = Date.now();
    await r.page.goto(link);
    await waitPhase(s, ['linked']);
    await waitPhase(r, ['received']);
    const ms = Date.now() - t0;
    await checkDownloads(r, files, 'link');
    const st = await state(r);
    if (!st.keyed) throw new Error('link session was not keyed');
    const url = r.page.url();
    if (url.indexOf('#') !== -1) throw new Error('secret left in the address bar: ' + url);
    assertClean([s, r]);
    log(`    46 MB in ${ms} ms, ${st.chunk / 1024} KiB frames`);
    await s.ctx.close();
    await r.ctx.close();
  },

  // Code typed by hand: both sides compare the symbols and confirm.
  async manual() {
    const files = [makeFile('notes.md', 4321), makeFile('archive.zip', 3 * 1024 * 1024)];
    const s = await peer('sender', 'sender');
    const r = await peer('receiver', 'receiver');
    await startSender(s, files);
    const { code } = await state(s);
    await r.page.goto(pageUrl);
    await r.page.fill('#code-input', code);
    await r.page.click('#join-btn');
    await waitPhase(s, ['confirm']);
    await waitPhase(r, ['confirm']);
    const sasS = await s.page.textContent('#send-verify .sas');
    const sasR = await r.page.textContent('#recv-verify .sas');
    if (!sasS || sasS !== sasR) throw new Error(`security symbols differ: ${sasS} / ${sasR}`);
    // Receiver confirms first, sender second (the other order is covered by "more").
    await r.page.click('#accept-btn');
    await new Promise((res) => setTimeout(res, 300));
    if ((await state(s)).phase !== 'confirm') throw new Error('sender started before its own confirmation');
    await s.page.click('#start-btn');
    await waitPhase(s, ['linked']);
    await waitPhase(r, ['received']);
    await checkDownloads(r, files, 'manual');
    if ((await state(r)).keyed) throw new Error('manual session claims to be keyed');
    assertClean([s, r]);
    log(`    symbols ${sasS}`);
    await s.ctx.close();
    await r.ctx.close();
  },

  // Manual code, sender confirms first, then a second batch over the same connection.
  async more() {
    const first = [makeFile('a.bin', 700 * 1024)];
    const second = [makeFile('b.bin', 2 * 1024 * 1024 + 1), makeFile('c.txt', 10)];
    const s = await peer('sender', 'sender');
    const r = await peer('receiver', 'receiver');
    await startSender(s, first);
    const { code } = await state(s);
    await r.page.goto(pageUrl);
    await r.page.fill('#code-input', code);
    await r.page.press('#code-input', 'Enter');
    await waitPhase(s, ['confirm']);
    await waitPhase(r, ['confirm']);
    await s.page.click('#start-btn');
    await new Promise((res) => setTimeout(res, 300));
    if ((await state(r)).phase !== 'confirm') throw new Error('receiver got files before confirming');
    await r.page.click('#accept-btn');
    await waitPhase(s, ['linked']);
    await waitPhase(r, ['received']);
    await checkDownloads(r, first, 'more-1');
    await s.page.setInputFiles('#file-input', payload(second));
    await s.page.click('#send-more-btn');
    await s.page.waitForFunction(() => document.querySelectorAll('#send-batches .batch').length === 2 && window.__qsend.state().phase === 'linked', null, { timeout: TIMEOUT });
    await r.page.waitForFunction(() => window.__qsend.state().received === 3, null, { timeout: TIMEOUT });
    await checkDownloads(r, second, 'more-2');
    assertClean([s, r]);
    await s.ctx.close();
    await r.ctx.close();
  },

  // The sender's connection to the server drops while waiting (phone backgrounded).
  async resume() {
    const files = [makeFile('resume.bin', 1024 * 1024)];
    const s = await peer('sender', 'sender');
    const r = await peer('receiver', 'receiver');
    const link = await startSender(s, files);
    await s.page.evaluate(() => window.__qsend.debug.dropSignal());
    await s.page.waitForFunction(() => window.__qsend.log().some((l) => /session resumed/.test(l)), null, { timeout: 20000 });
    await r.page.goto(link);
    await waitPhase(s, ['linked']);
    await waitPhase(r, ['received']);
    await checkDownloads(r, files, 'resume');
    s.errors = s.errors.filter((e) => !/WebSocket|4999/.test(e));
    assertClean([s, r]);
    await s.ctx.close();
    await r.ctx.close();
  },

  // "Start over" on one side ends the session on the other.
  async bye() {
    const files = [makeFile('bye.txt', 100)];
    const s = await peer('sender', 'sender');
    const r = await peer('receiver', 'receiver');
    const link = await startSender(s, files);
    await r.page.goto(link);
    await waitPhase(r, ['received']);
    await s.page.click('#reset-btn');
    await waitPhase(r, ['ended'], 10000);
    if ((await state(s)).phase !== 'idle') throw new Error('sender did not reset');
    await s.ctx.close();
    await r.ctx.close();
  },

  // Both devices on the HTTPS fallback (long polling), link and typed code.
  async http() {
    const files = [makeFile('over-https.bin', 3 * 1024 * 1024 + 5), makeFile('notes.txt', 999)];
    const s = await peer('sender', 'sender');
    const r = await peer('receiver', 'receiver');
    const link = await startSender(s, files, pageFor({ transport: 'http' }));
    await r.page.goto(link);
    await waitPhase(s, ['linked']);
    await waitPhase(r, ['received']);
    await checkDownloads(r, files, 'http');
    for (const p of [s, r]) {
      if ((await p.page.evaluate(() => window.__qsend.debug.transport())) !== 'http') throw new Error(p.name + ' did not use HTTPS');
    }
    assertClean([s, r]);
    await s.ctx.close();
    await r.ctx.close();
  },

  // Sender on HTTPS, receiver on WebSocket — the server bridges the two.
  async mixed() {
    const files = [makeFile('mixed.bin', 1024 * 1024 + 3)];
    const s = await peer('sender', 'sender');
    const r = await peer('receiver', 'receiver');
    await startSender(s, files, pageFor({ transport: 'http' }));
    const { code } = await state(s);
    await r.page.goto(pageFor({ transport: 'ws' }));
    await r.page.fill('#code-input', code);
    await r.page.click('#join-btn');
    await waitPhase(s, ['confirm']);
    await waitPhase(r, ['confirm']);
    await r.page.click('#accept-btn');
    await s.page.click('#start-btn');
    await waitPhase(s, ['linked']);
    await waitPhase(r, ['received']);
    await checkDownloads(r, files, 'mixed');
    if ((await r.page.evaluate(() => window.__qsend.debug.transport())) !== 'ws') throw new Error('receiver did not use the WebSocket');
    assertClean([s, r]);
    await s.ctx.close();
    await r.ctx.close();
  },

  // A network/browser that breaks WebSockets: the app must notice and switch
  // to HTTPS by itself, and remember that for the next session.
  async fallback() {
    const port = PORT + 5;
    const server = spawn(process.execPath, [path.join(ROOT, 'server', 'index.js')], {
      env: Object.assign({}, process.env, { PORT: String(port), NO_WEBSOCKET: '1' }),
      stdio: VERBOSE ? 'inherit' : 'ignore',
    });
    try {
      await waitHealth(`http://localhost:${port}/health`, 10000);
      const base = `http://localhost:${port}/`;
      const files = [makeFile('fallback.bin', 2 * 1024 * 1024 + 9)];
      const s = await peer('sender', 'sender');
      const r = await peer('receiver', 'receiver');
      const link = await startSender(s, files, base);
      await r.page.goto(link);
      await waitPhase(s, ['linked']);
      await waitPhase(r, ['received']);
      await checkDownloads(r, files, 'fallback');
      const logs = await s.page.evaluate(() => window.__qsend.log());
      if (!logs.some((l) => /continuing over HTTPS/.test(l))) throw new Error('sender did not report the fallback');
      // Second session on the same device goes straight to HTTPS.
      await s.page.click('#reset-btn');
      await s.page.setInputFiles('#file-input', payload([makeFile('again.txt', 10)]));
      await s.page.click('#create-btn');
      await waitPhase(s, ['waiting'], 20000);
      const logs2 = await s.page.evaluate(() => window.__qsend.log());
      if (!logs2.some((l) => /WebSockets failed on this device before/.test(l))) throw new Error('fallback was not remembered');
      s.errors = s.errors.filter((e) => !/WebSocket/.test(e));
      r.errors = r.errors.filter((e) => !/WebSocket/.test(e));
      assertClean([s, r]);
      await s.ctx.close();
      await r.ctx.close();
    } finally {
      server.kill();
    }
  },

  // Receiver is an iPhone (Safari engine, iOS code paths: no automatic
  // download — the user taps "Save" for each file).
  async iphone() {
    if (!browsers.webkit) { log('    skipped (WebKit not installed)'); return; }
    const files = [makeFile('IMG_0001.HEIC', 3 * 1024 * 1024 + 11), makeFile('Voice memo 🎙.m4a', 777777)];
    const s = await peer('sender', 'sender');
    const r = await peer('webkit', 'iphone', playwright.devices['iPhone 13']);
    const link = await startSender(s, files);
    await r.page.goto(link);
    await waitPhase(s, ['linked']);
    await waitPhase(r, ['received']);
    if (r.downloads.length) throw new Error('iPhone receiver downloaded without a tap');
    const buttons = await r.page.$$('#recv-batches .file-actions button:first-child');
    if (buttons.length !== files.length) throw new Error('expected ' + files.length + ' Save buttons, found ' + buttons.length);
    for (const b of buttons) await b.click();
    await checkDownloads(r, files, 'iphone');
    assertClean([s, r]);
    await s.ctx.close();
    await r.ctx.close();
  },

  // A pre-v2 client (no ?v=2) is told to reload instead of failing silently.
  async legacy() {
    const WebSocket = require('ws');
    const target = SIGNAL || BASE.replace(/^http/, 'ws');
    const msg = await new Promise((resolve, reject) => {
      const ws = new WebSocket(target, { headers: { Origin: 'http://localhost:' + PORT } });
      ws.on('open', () => ws.send(JSON.stringify({ type: 'create' })));
      ws.on('message', (d) => { resolve(JSON.parse(String(d))); ws.close(); });
      ws.on('error', reject);
      setTimeout(() => reject(new Error('no answer')), 5000);
    });
    if (msg.type === 'created') {
      log('    (server is the 1.x worker: it accepts old clients — expected for the currently deployed worker)');
      return;
    }
    if (msg.type !== 'error' || msg.code !== 'outdated') throw new Error('unexpected reply ' + JSON.stringify(msg));
  },

  // Browsers that ran QSend 1.x keep its cache-first service worker. Visiting
  // the new site must replace it and end up on the new version by itself.
  async sw() {
    const browser = browsers.chromium;
    if (!OLD_SITE) { log('    skipped (set OLD_SITE to a folder with the 1.x files)'); return; }
    let root = OLD_SITE;
    let staleIndex = 0; // how many more times to serve the 1.x index.html (as if from the HTTP cache)
    const port = PORT + 7;
    const server = http.createServer((req, res) => {
      const u = new URL(req.url, 'http://x');
      let rel = decodeURIComponent(u.pathname).replace(/^\/+/, '') || 'index.html';
      if (rel.endsWith('/')) rel += 'index.html';
      let base = root;
      if (rel === 'index.html' && staleIndex > 0) { staleIndex--; base = OLD_SITE; }
      const file = path.join(base, rel);
      if (!file.startsWith(base) || !fs.existsSync(file) || !fs.statSync(file).isFile()) { res.writeHead(404); res.end(); return; }
      const type = { '.html': 'text/html', '.js': 'text/javascript', '.json': 'application/json', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png', '.woff2': 'font/woff2' }[path.extname(file)] || 'application/octet-stream';
      res.writeHead(200, { 'Content-Type': type, 'Cache-Control': 'max-age=600' }); // like GitHub Pages
      fs.createReadStream(file).pipe(res);
    });
    await new Promise((r) => server.listen(port, r));
    const ctx = await browser.newContext();
    const page = await ctx.newPage();
    const url = `http://localhost:${port}/`;
    await page.goto(url);
    await page.waitForFunction(async () => {
      const reg = await navigator.serviceWorker.getRegistration();
      return !!(reg && reg.active) && (await caches.keys()).indexOf('qsend-v1') !== -1;
    }, null, { timeout: 15000 });
    await page.reload(); // now controlled by the 1.x worker
    const oldVersion = await ev(page, () => (window.__qsend ? window.__qsend.version : 'v1'));
    if (oldVersion !== 'v1') throw new Error('test setup: expected the 1.x app, got ' + oldVersion);

    // "Deploy" 2.x. The next visit still gets the old index.html (worst case: it
    // was in the browser's HTTP cache), so the 1.x app starts once more.
    root = ROOT;
    staleIndex = 1;
    await page.reload().catch(() => {});
    let version = null;
    const end = Date.now() + 20000;
    while (Date.now() < end) {
      version = await ev(page, () => (window.__qsend ? window.__qsend.version : null));
      if (version === APP_VERSION) break;
      await new Promise((r) => setTimeout(r, 300));
    }
    await new Promise((r) => setTimeout(r, 3000)); // let the new worker settle, then look again
    version = await ev(page, () => (window.__qsend ? window.__qsend.version : null));
    const cacheNames = (await ev(page, () => caches.keys())) || ['(evaluate failed)'];
    const controller = await ev(page, () => (navigator.serviceWorker.controller ? navigator.serviceWorker.controller.scriptURL : null));
    log('    controller after upgrade: ' + controller);
    await ctx.close();
    server.close();
    if (server.closeAllConnections) server.closeAllConnections();
    if (version !== APP_VERSION) throw new Error('old service worker still serving the old app (version ' + version + ')');
    if (cacheNames.indexOf('qsend-v1') !== -1 || cacheNames.indexOf('qsend-shell-' + APP_VERSION) === -1) throw new Error('unexpected caches: ' + cacheNames.join(', '));
    log('    upgraded after a single visit; caches now: ' + cacheNames.join(', '));
  },

  // A 1.x index.html from the HTTP cache together with the new app.js
  // (no service worker involved): the app must notice and load a fresh page.
  async stale() {
    const browser = browsers.chromium;
    if (!OLD_SITE) { log('    skipped (set OLD_SITE to a folder with the 1.x files)'); return; }
    let staleIndex = 1;
    const port = PORT + 8;
    const server = http.createServer((req, res) => {
      const u = new URL(req.url, 'http://x');
      let rel = decodeURIComponent(u.pathname).replace(/^\/+/, '') || 'index.html';
      if (rel.endsWith('/')) rel += 'index.html';
      let base = ROOT;
      if (rel === 'index.html' && staleIndex > 0) { staleIndex--; base = OLD_SITE; }
      const file = path.join(base, rel);
      if (!fs.existsSync(file) || !fs.statSync(file).isFile()) { res.writeHead(404); res.end(); return; }
      const type = { '.html': 'text/html', '.js': 'text/javascript', '.json': 'application/json', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png', '.woff2': 'font/woff2' }[path.extname(file)] || 'application/octet-stream';
      res.writeHead(200, { 'Content-Type': type, 'Cache-Control': 'no-cache' });
      fs.createReadStream(file).pipe(res);
    });
    await new Promise((r) => server.listen(port, r));
    const ctx = await browser.newContext();
    const page = await ctx.newPage();
    await page.goto(`http://localhost:${port}/#r=123456&k=AAAAAAAAAAAAAAAAAAAAAA`, { waitUntil: 'commit' });
    let version = null;
    const end = Date.now() + 15000;
    while (Date.now() < end && version !== APP_VERSION) {
      await new Promise((r) => setTimeout(r, 300));
      version = await ev(page, () => (window.__qsend && document.getElementById('app-version') ? window.__qsend.version : null));
    }
    await new Promise((r) => setTimeout(r, 500));
    const url = page.url();
    await ctx.close();
    server.close();
    if (server.closeAllConnections) server.closeAllConnections();
    if (version !== APP_VERSION) throw new Error('stale page was not replaced');
    if (/fresh=|#/.test(url)) throw new Error('URL not cleaned up: ' + url);
    log('    recovered to ' + url);
  },
};

// ── Runner ────────────────────────────────────────────────────────

(async () => {
  let server = null;
  if (!process.env.BASE) {
    server = spawn(process.execPath, [path.join(ROOT, 'server', 'index.js')], {
      env: Object.assign({}, process.env, { PORT: String(PORT), RESUME_GRACE_MS: '60000' }),
      stdio: VERBOSE ? 'inherit' : 'ignore',
    });
    await waitHealth(`http://localhost:${PORT}/health`, 10000);
  }
  // Without a UTF-8 locale browsers on Linux save "résumé.txt" as "download".
  const env = Object.assign({}, process.env, { LANG: 'C.UTF-8', LC_ALL: 'C.UTF-8' });
  const launch = {
    // Test machines often cannot resolve the mDNS (.local) host candidates
    // that browsers use to hide local IPs; real devices on a LAN can.
    chromium: () => playwright.chromium.launch({ args: ['--disable-features=WebRtcHideLocalIpsWithMdns'], env }),
    firefox: () => playwright.firefox.launch({ env, firefoxUserPrefs: { 'media.peerconnection.ice.obfuscate_host_addresses': false } }),
    webkit: () => playwright.webkit.launch({ env }),
  };
  const wanted = new Set(['chromium', SENDER, RECEIVER]);
  if (!ONLY.length || ONLY.indexOf('iphone') !== -1) wanted.add('webkit');
  for (const name of wanted) {
    try {
      browsers[name] = await launch[name]();
    } catch (e) {
      if (name === SENDER || name === RECEIVER || name === 'chromium') throw e;
      log(`  (${name} is not installed — scenarios that need it are skipped)`);
    }
  }
  const names = ONLY.length ? ONLY : Object.keys(scenarios);
  const ver = (n) => n + ' ' + browsers[n].version();
  log(`QSend e2e · ${ver(SENDER)} → ${ver(RECEIVER)} · page ${pageUrl}${SIGNAL ? ' · signaling ' + SIGNAL : ''}`);

  // What each browser build supports (Playwright's WebKit is not Safari).
  const caps = {};
  for (const [bn, b] of Object.entries(browsers)) {
    const ctx = await b.newContext();
    const pg = await ctx.newPage();
    await pg.goto(pageUrl);
    caps[bn] = await pg.evaluate(() => ({
      rtc: typeof RTCPeerConnection,
      dataChannel: typeof RTCPeerConnection === 'function' && typeof RTCPeerConnection.prototype.createDataChannel,
      secure: window.isSecureContext,
      subtle: !!(window.crypto && crypto.subtle),
      ua: navigator.userAgent,
      banner: document.getElementById('banner').hidden ? null : document.getElementById('banner-text').textContent,
    }));
    await ctx.close();
  }
  log('  capabilities ' + JSON.stringify(caps));
  annotate('notice', 'Browser capabilities', JSON.stringify(caps, null, 1));
  const missing = [SENDER, RECEIVER].filter((bn) => caps[bn].rtc !== 'function');
  if (missing.length) {
    const msg = `${missing.join(' and ')} in this test environment has no WebRTC (RTCPeerConnection is ${caps[missing[0]].rtc}), so transfers cannot be tested with it here. This is a limitation of the test browser build, not of QSend.`;
    log('  ! ' + msg);
    annotate('warning', 'WebRTC unavailable in test browser', msg);
  }

  for (const name of names) {
    const t = Date.now();
    activePeers = [];
    if (missing.length && ['link', 'manual', 'more', 'resume', 'bye', 'http', 'mixed', 'fallback', 'iphone'].indexOf(name) !== -1) {
      log(`  - ${name} skipped (no WebRTC in ${missing.join(', ')})`);
      continue;
    }
    try {
      await scenarios[name]();
      log(`  ✓ ${name} (${Date.now() - t} ms)`);
    } catch (e) {
      failures++;
      log(`  ✗ ${name}: ${e.message}`);
      let details = `${SENDER} → ${RECEIVER}: ${e.message}`;
      for (const p of activePeers) {
        const lines = await ev(p.page, () => (window.__qsend ? window.__qsend.log().slice(-40) : ['(app not loaded)']), 3000);
        const st = await ev(p.page, () => (window.__qsend ? window.__qsend.state() : null), 3000);
        details += `\n\n── ${p.name} · state ${JSON.stringify(st)}\n` + (lines || ['(page not responding)']).join('\n');
        if (p.errors.length) details += '\nconsole errors:\n' + p.errors.slice(-10).join('\n');
      }
      log(details.split('\n').map((l) => '      ' + l).join('\n'));
      annotate('error', `${name} failed (${SENDER} to ${RECEIVER})`, details);
    }
    for (const p of activePeers) await p.ctx.close().catch(() => {});
  }
  for (const b of Object.values(browsers)) await b.close();
  if (server) server.kill();
  fs.rmSync(tmp, { recursive: true, force: true });
  log(failures ? `${failures} scenario(s) failed` : 'all scenarios passed');
  process.exit(failures ? 1 : 0);
})();

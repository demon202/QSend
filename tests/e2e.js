/*
 * QSend end-to-end tests: two isolated Chromium profiles transfer real files
 * through the real app, and every received file is checked with SHA-256.
 *
 *   cd tests && npm install && npx playwright install chromium
 *   npm test                                   # starts ../server/index.js itself
 *   BASE=http://localhost:8080/ npm test       # use a server that is already running
 *   SIGNAL=ws://localhost:8787 npm test        # page from BASE, signaling via `wrangler dev`
 *   ONLY=link,manual npm test                  # run some scenarios
 *   PARALLEL=2 npm test                        # in two groups side by side (each on its own ports)
 *   SENDER=webkit RECEIVER=chromium npm test   # cross-browser (chromium | firefox | webkit)
 *
 * Scenarios: link, manual, more, resume, bye, http, mixed, fallback, flaky, lostjoin,
 *            lanes, lanebreak, older, manyfiles, leak,
 *            relay, srelay, srelayhttp, srelaymixed, srelayrecv,
 *            healdirect, healsend, healrecv, healmixed, healstall, healfirst, healmanual,
 *            nortc, nortcrecv, noaddr,
 *            classicrecv, classicsend, classicold, classicauto, classichkdf, classicpsp, classicnoapp,
 *            classicdeny, classicresume,
 *            legacy, iphone, sw, stale
 *   TRANSPORT=http npm test                    # run everything over the HTTPS fallback
 *   ("relay" needs coturn's turnserver on the PATH, e.g. apt-get install coturn)
 */
'use strict';

const playwright = require('playwright');
const { spawn, spawnSync } = require('child_process');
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
const SHARD = (process.env.SHARD || '').split('/').map(Number); // "2/3": every third scenario, from the second on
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
  // ASCII only: the Linux runner crashes on emoji (security symbols, file names) in these commands.
  const ascii = (t) => Array.from(String(t)).map((c) => (c.codePointAt(0) < 128 ? c : '\\u{' + c.codePointAt(0).toString(16) + '}')).join('');
  const esc = (t) => ascii(t).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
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

/** Starts ../server/index.js on its own port with extra environment variables. */
async function extraServer(port, vars) {
  const server = spawn(process.execPath, [path.join(ROOT, 'server', 'index.js')], {
    env: Object.assign({}, process.env, { PORT: String(port) }, vars),
    stdio: VERBOSE ? 'inherit' : 'ignore',
  });
  await waitHealth(`http://localhost:${port}/health`, 10000);
  return server;
}

/** The share link with query parameters set (the #fragment is kept). */
function withQuery(link, query) {
  const u = new URL(link);
  for (const [k, v] of new URLSearchParams(query)) u.searchParams.set(k, v);
  return u.toString();
}

const logOf = (p) => p.page.evaluate(() => window.__qsend.log());
// Failed requests the fault-injection servers cause on purpose.
const injectedFault = (e) => /Failed to load resource|ERR_|status of 503|WebSocket|ws:\/\/|was interrupted|NetworkError|establish a connection/i.test(e);

/**
 * The devices must have connected directly (WebRTC), not through the server
 * relay — otherwise a broken direct path would go unnoticed. Playwright's
 * WebKit build often can't do WebRTC in CI, so there it is only reported.
 */
async function expectDirect(peers) {
  for (const p of peers) {
    const st = await state(p);
    if (st.p2p && !st.relay) continue;
    if (peers.some((x) => /webkit/.test(x.name))) {
      log('    note: ' + p.name + ' connected through the server relay, not directly (WebKit in this test setup)');
      continue;
    }
    throw new Error(p.name + ' did not connect directly: ' + JSON.stringify(st));
  }
}

// What iPhone Lockdown Mode, Firefox's media.peerconnection.enabled=false or a privacy extension do.
const NO_WEBRTC = `(() => { for (const k of ['RTCPeerConnection', 'webkitRTCPeerConnection', 'RTCDataChannel']) { try { delete window[k]; } catch (e) {} try { Object.defineProperty(window, k, { value: undefined, configurable: true }); } catch (e) {} } })();`;

// ── QSend Classic (old devices) ─────────────────────────────────
// Classic pages live on the signaling server: the Node server, or `wrangler dev` with SIGNAL.
const CLASSIC = SIGNAL ? SIGNAL.replace(/^ws/, 'http').replace(/\/$/, '') : BASE.replace(/\/$/, '');
const PSP_UA = 'Mozilla/4.0 (PSP (PlayStation Portable); 2.00)';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** An old device: no JavaScript at all, like the stock PSP browser. */
async function oldDevice(name, ua) {
  const browser = browsers[SENDER];
  const ctx = await browser.newContext({ javaScriptEnabled: false, userAgent: ua || PSP_UA, acceptDownloads: true });
  const page = await ctx.newPage();
  const p = { ctx, page, name: name + ' (no JavaScript)', errors: [], downloads: [] };
  page.on('download', (d) => p.downloads.push(d));
  activePeers.push(p);
  return p;
}

/** Waits until fn() is truthy (pages without JavaScript reload themselves every few seconds). */
async function until(fn, what, ms) {
  const end = Date.now() + (ms || 60000);
  for (;;) {
    try {
      const v = await fn();
      if (v) return v;
    } catch (e) { /* the page is reloading */ }
    if (Date.now() > end) throw new Error('timed out waiting for ' + what);
    await sleep(300);
  }
}

const pageText = (p) => p.page.evaluate(() => document.body ? document.body.innerText : '').catch(() => '');

/** Clicks every download link on an old device's page. */
async function downloadAll(p, selector, count) {
  const links = await until(async () => {
    const hrefs = await p.page.$$eval(selector, (as) => as.map((a) => a.getAttribute('href')));
    return hrefs.length >= count ? hrefs : null;
  }, count + ' download links', TIMEOUT);
  for (let k = 0; k < links.length; k++) {
    await p.page.click(selector + ' >> nth=' + k);
    await until(() => p.downloads.length >= k + 1, 'download ' + (k + 1), 30000);
  }
  return links;
}

/** The old device that sent files presses "Allow" (its page stops reloading while a request waits). */
async function oldAllows(p, label) {
  await until(async () => {
    if (await p.page.$('input[type=submit][value=Allow]')) return true;
    await p.page.reload();
    return false;
  }, 'an Allow button on the ' + label, 60000);
  await Promise.all([p.page.waitForNavigation(), p.page.click('input[type=submit][value=Allow] >> nth=0')]);
}

/** The modern sender answers the "an old device wants these files" banner. */
async function modernAnswers(s, allow) {
  await s.page.waitForSelector('#banner[data-classic] button', { timeout: 60000 });
  const text = await s.page.textContent('#banner-text');
  if (!/not end-to-end encrypted/.test(text)) throw new Error('the sender was not warned: ' + text);
  await s.page.click('#banner[data-classic] button' + (allow ? '.primary' : ':not(.primary)'));
  return text;
}

const waitBytes = (p, n) => p.page.waitForFunction((x) => window.__qsend.state().bytes >= x, n, { timeout: TIMEOUT });

/**
 * A transfer that was broken on purpose must still finish normally, with every
 * byte intact, no error shown, and the log saying that it reconnected.
 */
async function expectHealed(s, r, files, label) {
  await waitPhase(s, ['linked', 'error', 'ended'], 120000);
  await waitPhase(r, ['received', 'error', 'ended'], 120000);
  for (const p of [s, r]) {
    const st = await state(p);
    const banner = (await p.page.textContent('#banner-text').catch(() => '')) || '';
    if (['linked', 'received'].indexOf(st.phase) === -1 || banner.trim()) throw new Error(p.name + ' did not recover: ' + st.phase + ' ' + banner.trim());
  }
  await checkDownloads(r, files, label);
  const lines = (await logOf(s)).concat(await logOf(r));
  if (!lines.some((l) => /\[recover\] connection lost/.test(l))) throw new Error(label + ': nothing was reconnected');
  return lines;
}

/** Both devices must report the server relay (over the given transport) and the badge must say so. */
async function expectServerRelay(p, over) {
  const st = await state(p);
  if (!st.relay || st.p2p) throw new Error(p.name + ' is not using the server relay: ' + JSON.stringify(st));
  const lines = await logOf(p);
  if (!lines.some((l) => l.indexOf('relaying through the QSend server over ' + over) !== -1)) {
    throw new Error(p.name + ' did not relay over ' + over + ': ' + (lines.find((l) => /relaying through/.test(l)) || '(no relay line)'));
  }
  const badge = (await p.page.textContent('#conn-label')) || '';
  if (badge.indexOf('via QSend server') === -1) throw new Error(p.name + ' badge says "' + badge + '"');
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

async function startSender(s, files, url, byPath) {
  await s.page.goto(url || pageUrl);
  await s.page.setInputFiles('#file-input', byPath ? files.map((f) => f.path) : payload(files)); // over 50 MB: by path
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
    await expectDirect([s, r]);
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
    await expectDirect([s, r]);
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
    await expectDirect([s, r]);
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
      // The refused WebSocket is expected here (Chrome and Firefox word it differently).
      const wsRefused = (e) => /WebSocket|establish a connection to the server at ws/.test(e);
      s.errors = s.errors.filter((e) => !wsRefused(e));
      r.errors = r.errors.filter((e) => !wsRefused(e));
      assertClean([s, r]);
      await s.ctx.close();
      await r.ctx.close();
    } finally {
      server.kill();
    }
  },

  // The server cannot be reached for a moment when a session starts (this is
  // what showed "Could not reach the QSend server" in Brave): both devices
  // must retry by themselves instead of giving up.
  async flaky() {
    const port = PORT + 10;
    const server = await extraServer(port, { FLAKY_WS: '1', FLAKY_HTTP: '2' });
    try {
      const base = `http://localhost:${port}/`;
      const files = [makeFile('flaky.bin', 1024 * 1024 + 1)];
      const s = await peer('sender', 'sender');
      const r = await peer('receiver', 'receiver');
      // Sender over WebSocket: its first connection dies right after opening.
      const link = await startSender(s, files, pageFor({ base, transport: 'ws' }));
      // Receiver over HTTPS: its first join gets a network error, the second a 503.
      await r.page.goto(withQuery(link, 'transport=http'));
      await waitPhase(s, ['linked']);
      await waitPhase(r, ['received']);
      await checkDownloads(r, files, 'flaky');
      const retries = async (p) => (await logOf(p)).filter((l) => /trying again/.test(l)).length;
      if ((await retries(s)) !== 1) throw new Error('sender retried ' + (await retries(s)) + ' times, expected 1');
      if ((await retries(r)) !== 2) throw new Error('receiver retried ' + (await retries(r)) + ' times, expected 2');
      s.errors = s.errors.filter((e) => !injectedFault(e));
      r.errors = r.errors.filter((e) => !injectedFault(e));
      assertClean([s, r]);
      await s.ctx.close();
      await r.ctx.close();
    } finally {
      server.kill();
    }
  },

  // The answer to the receiver's join is lost after the server paired it. The
  // retry must get the same session back, not "another device has connected".
  async lostjoin() {
    const port = PORT + 11;
    const server = await extraServer(port, { LOSE_JOIN_REPLY: '2' });
    try {
      const base = `http://localhost:${port}/`;
      for (const transport of ['http', 'ws']) {
        const files = [makeFile('lost-' + transport + '.bin', 512 * 1024 + 3)];
        const s = await peer('sender', 'sender');
        const r = await peer('receiver', 'receiver');
        const link = await startSender(s, files, pageFor({ base, transport: 'ws' }));
        await r.page.goto(withQuery(link, 'transport=' + transport));
        await waitPhase(s, ['linked']);
        await waitPhase(r, ['received']);
        await checkDownloads(r, files, 'lostjoin-' + transport);
        if (!(await logOf(r)).some((l) => /trying again/.test(l))) throw new Error(transport + ': the lost join was not retried');
        s.errors = s.errors.filter((e) => !injectedFault(e));
        r.errors = r.errors.filter((e) => !injectedFault(e));
        assertClean([s, r]);
        await s.ctx.close();
        await r.ctx.close();
      }
    } finally {
      server.kill();
    }
  },

  // Devices that cannot reach each other directly connect through the TURN
  // relay. ?ice=relay forbids direct paths, so only the relay can work.
  async relay() {
    if (spawnSync('sh', ['-c', 'command -v turnserver']).status !== 0) { log('    skipped (coturn is not installed)'); return; }
    const ip = Object.values(os.networkInterfaces()).flat().find((a) => a && a.family === 'IPv4' && !a.internal);
    const host = ip ? ip.address : '127.0.0.1';
    const turnPort = 3478 + 13;
    const turn = spawn('turnserver', ['-n', '--listening-ip', host, '--relay-ip', host, '--listening-port', String(turnPort),
      '--min-port', '49200', '--max-port', '49400', '--lt-cred-mech', '--user', 'qsend:relay-test', '--realm', 'qsend.test',
      '--fingerprint', '--no-tls', '--no-dtls', '--no-cli', '--allow-loopback-peers', '--log-file', 'stdout', '--simple-log'],
    { stdio: VERBOSE ? 'inherit' : 'ignore' });
    const port = PORT + 12;
    let server = null;
    try {
      server = await extraServer(port, {
        ICE_SERVERS_JSON: JSON.stringify([{ urls: [`turn:${host}:${turnPort}?transport=udp`], username: 'qsend', credential: 'relay-test' }]),
      });
      const base = `http://localhost:${port}/`;
      const files = [makeFile('relayed.bin', 3 * 1024 * 1024 + 17)];
      const s = await peer('sender', 'sender');
      const r = await peer('receiver', 'receiver');
      const link = await startSender(s, files, base + '?ice=relay');
      await r.page.goto(withQuery(link, 'ice=relay'));
      await waitPhase(s, ['linked']);
      await waitPhase(r, ['received']);
      await checkDownloads(r, files, 'relay');
      for (const p of [s, r]) {
        const route = (await logOf(p)).find((l) => /\[p2p\] route:/.test(l)) || '(no route logged)';
        if (!/relay/.test(route)) throw new Error(p.name + ' did not go through the relay: ' + route);
      }
      const badge = await r.page.textContent('#conn-label').catch(() => '');
      log('    ' + (await logOf(s)).find((l) => /\[p2p\] route:/.test(l)).replace(/^.*route: /, 'route: ') + (badge ? ' · "' + badge.trim() + '"' : ''));
      assertClean([s, r]);
      await s.ctx.close();
      await r.ctx.close();
    } finally {
      if (server) server.kill();
      turn.kill();
    }
  },

  // These networks allow no direct connection (here: the sender offers no
  // network addresses at all). The encrypted transfer goes through the
  // server instead — WebSocket on both sides — then a second batch.
  async srelay() {
    const files = [makeFile('empty-relay.bin', 0), makeFile('relay notes ✓.txt', 4321), makeFile('relay-big.bin', 24 * 1024 * 1024 + 5)];
    const more = [makeFile('relay-more.bin', 3 * 1024 * 1024 + 1)];
    const s = await peer('sender', 'sender');
    const r = await peer('receiver', 'receiver');
    const link = await startSender(s, files, withQuery(pageFor({ transport: 'ws' }), 'ice=relay'));
    const t0 = Date.now();
    await r.page.goto(link);
    await waitPhase(s, ['linked']);
    await waitPhase(r, ['received']);
    const ms = Date.now() - t0;
    await checkDownloads(r, files, 'srelay');
    for (const p of [s, r]) await expectServerRelay(p, 'its WebSocket');
    await s.page.setInputFiles('#file-input', payload(more));
    await s.page.click('#send-more-btn');
    await r.page.waitForFunction(() => window.__qsend.state().received === 4, null, { timeout: TIMEOUT });
    await checkDownloads(r, more, 'srelay-more');
    assertClean([s, r]);
    log(`    24 MB through the server in ${ms} ms`);
    await s.ctx.close();
    await r.ctx.close();
  },

  // The same over the HTTPS fallback on both sides.
  async srelayhttp() {
    const files = [makeFile('https-relay.bin', 9 * 1024 * 1024 + 3), makeFile('tiny.txt', 77)];
    const s = await peer('sender', 'sender');
    const r = await peer('receiver', 'receiver');
    const link = await startSender(s, files, withQuery(pageFor({ transport: 'http' }), 'ice=relay'));
    await r.page.goto(link);
    await waitPhase(s, ['linked']);
    await waitPhase(r, ['received']);
    await checkDownloads(r, files, 'srelayhttp');
    for (const p of [s, r]) await expectServerRelay(p, 'HTTPS');
    assertClean([s, r]);
    await s.ctx.close();
    await r.ctx.close();
  },

  // Like Brave (HTTPS fallback) sending to Safari on iPhone (WebSocket), with a
  // typed code: the symbols are compared and confirmed over the relay.
  async srelaymixed() {
    const files = [makeFile('IMG_relay.HEIC', 4 * 1024 * 1024 + 9), makeFile('memo.txt', 1500)];
    const s = await peer('sender', 'sender');
    const r = await peer('receiver', 'receiver');
    await startSender(s, files, withQuery(pageFor({ transport: 'http' }), 'ice=relay'));
    const { code } = await state(s);
    await r.page.goto(pageFor({ transport: 'ws' }));
    await r.page.fill('#code-input', code);
    await r.page.click('#join-btn');
    await waitPhase(s, ['confirm']);
    await waitPhase(r, ['confirm']);
    const sasS = await s.page.textContent('#send-verify .sas');
    const sasR = await r.page.textContent('#recv-verify .sas');
    if (!sasS || sasS !== sasR) throw new Error(`security symbols differ: ${sasS} / ${sasR}`);
    await r.page.click('#accept-btn');
    await s.page.click('#start-btn');
    await waitPhase(s, ['linked']);
    await waitPhase(r, ['received']);
    await checkDownloads(r, files, 'srelaymixed');
    await expectServerRelay(s, 'HTTPS');
    await expectServerRelay(r, 'its WebSocket');
    assertClean([s, r]);
    await s.ctx.close();
    await r.ctx.close();
  },

  // Here it is the receiver that cannot connect directly: it tells the
  // sender, which switches to the relay.
  async srelayrecv() {
    const files = [makeFile('receiver-blocked.bin', 2 * 1024 * 1024 + 33)];
    const s = await peer('sender', 'sender');
    const r = await peer('receiver', 'receiver');
    const link = await startSender(s, files, pageFor({ transport: 'ws' }));
    await r.page.goto(withQuery(link, 'ice=relay'));
    await waitPhase(s, ['linked']);
    await waitPhase(r, ['received']);
    await checkDownloads(r, files, 'srelayrecv');
    for (const p of [s, r]) await expectServerRelay(p, 'its WebSocket');
    assertClean([s, r]);
    await s.ctx.close();
    await r.ctx.close();
  },

  // A browser with WebRTC switched off sends through the server relay right away.
  async nortc() {
    const files = [makeFile('no-webrtc-send.bin', 6 * 1024 * 1024 + 2)];
    const s = await peer('sender', 'sender');
    await s.ctx.addInitScript(NO_WEBRTC);
    const r = await peer('receiver', 'receiver');
    const link = await startSender(s, files, pageFor({ transport: 'ws' }));
    const t0 = Date.now();
    await r.page.goto(link);
    await waitPhase(s, ['linked']);
    await waitPhase(r, ['received']);
    await checkDownloads(r, files, 'nortc');
    for (const p of [s, r]) await expectServerRelay(p, 'its WebSocket');
    if (Date.now() - t0 > 8000) throw new Error('took ' + (Date.now() - t0) + ' ms: it should not wait for a direct connection');
    assertClean([s, r]);
    await s.ctx.close();
    await r.ctx.close();
  },

  // …and so does a receiver without WebRTC (it tells the sender at once).
  async nortcrecv() {
    const files = [makeFile('no-webrtc-recv.bin', 6 * 1024 * 1024 + 4)];
    const s = await peer('sender', 'sender');
    const r = await peer('receiver', 'receiver');
    await r.ctx.addInitScript(NO_WEBRTC);
    const link = await startSender(s, files, pageFor({ transport: 'http' }));
    const t0 = Date.now();
    await r.page.goto(link);
    await waitPhase(s, ['linked']);
    await waitPhase(r, ['received']);
    await checkDownloads(r, files, 'nortcrecv');
    await expectServerRelay(s, 'HTTPS');
    await expectServerRelay(r, 'HTTPS');
    if (Date.now() - t0 > 8000) throw new Error('took ' + (Date.now() - t0) + ' ms: it should not wait for a direct connection');
    assertClean([s, r]);
    await s.ctx.close();
    await r.ctx.close();
  },

  // Privacy settings that hide a device's addresses (Brave's "public interface only", Chrome
  // policies, WebRTC options of privacy extensions) while STUN is unreachable: the sender gathers
  // no candidates of its own, yet the receiver can still reach it, so the connection must stay
  // direct. A browser that may not send UDP at all has to reach the server relay within seconds.
  async noaddr() {
    if (SENDER !== 'chromium') { log('    skipped (needs Chromium as the sender)'); return; }
    const port = PORT + 13;
    const server = await extraServer(port, { ICE_SERVERS_JSON: '[]' });
    const launched = [];
    try {
      for (const [policy, viaServer] of [['default_public_interface_only', false], ['disable_non_proxied_udp', true]]) {
        const key = 'chromium-' + policy;
        browsers[key] = await playwright.chromium.launch({ args: ['--force-webrtc-ip-handling-policy=' + policy], env: Object.assign({}, process.env, { LANG: 'C.UTF-8', LC_ALL: 'C.UTF-8' }) });
        launched.push(key);
        const files = [makeFile('noaddr-' + policy + '.bin', 3 * 1024 * 1024 + 5)];
        const s = await peer(key, 'sender');
        const r = await peer('receiver', 'receiver');
        const link = await startSender(s, files, `http://localhost:${port}/`);
        const t0 = Date.now();
        await r.page.goto(link);
        await waitPhase(s, ['linked']);
        await waitPhase(r, ['received']);
        const took = Date.now() - t0;
        await checkDownloads(r, files, 'noaddr ' + policy);
        const logs = await s.page.evaluate(() => window.__qsend.log());
        const noAddr = logs.some((l) => /offered no network addresses of its own/.test(l));
        const st = await state(s);
        log(`    ${policy}: ${st.relay ? 'server relay' : 'direct'} in ${took} ms${noAddr ? '' : ' (note: the sender still offered addresses)'}`);
        if (viaServer) {
          if (!st.relay) throw new Error(policy + ': expected the server relay');
          if (noAddr && took > 9000) throw new Error(policy + ': took ' + took + ' ms to reach the server relay');
        } else if (noAddr && (st.relay || !st.p2p)) {
          throw new Error(policy + ': gave up a direct connection that the receiver could make: ' + JSON.stringify(st));
        }
        assertClean([s, r]);
        await s.ctx.close();
        await r.ctx.close();
      }
    } finally {
      for (const key of launched) { await browsers[key].close().catch(() => {}); delete browsers[key]; }
      server.kill();
    }
  },

  // ── QSend Classic: old devices without JavaScript ──

  // A modern sender, a PSP-like receiver: the sender allows it, uploads, the PSP downloads.
  async classicrecv() {
    const files = [makeFile('psp photo.jpg', 3 * 1024 * 1024 + 17), makeFile('résumé 📄.txt', 1234), makeFile('empty.bin', 0)];
    const s = await peer('sender', 'sender');
    await startSender(s, files);
    const code = (await state(s)).code;
    const hint = await s.page.textContent('.classic-hint');
    if (hint.indexOf('/c') === -1) throw new Error('no Classic address in the share box: ' + hint);
    const o = await oldDevice('PSP');
    await o.page.goto(CLASSIC + '/c');
    await o.page.fill('input[name=code]', code.slice(0, 3) + ' ' + code.slice(3));
    await Promise.all([o.page.waitForNavigation(), o.page.click('input[type=submit][value=Receive]')]);
    if (!/Waiting for the sending device/.test(await pageText(o))) throw new Error('the PSP is not waiting: ' + (await pageText(o)).slice(0, 300));
    const asked = await modernAnswers(s, true);
    if (!/PSP/.test(asked)) throw new Error('the sender was not told which device asks: ' + asked);
    await waitPhase(s, ['classic']);
    const links = await downloadAll(o, 'a[href*="/c/d/"]', files.length);
    await checkDownloads(o, files, 'classicrecv');
    // Resuming a download: a Range request gets exactly those bytes.
    const part = await o.ctx.request.get(new URL(links[0], CLASSIC).toString(), { headers: { Range: 'bytes=1048570-1048600' } });
    const want = fs.readFileSync(files[0].path).subarray(1048570, 1048601);
    if (part.status() !== 206 || !Buffer.from(await part.body()).equals(want)) throw new Error('Range request: ' + part.status());
    await s.page.waitForFunction(() => document.querySelectorAll('#send-batches .file-row[data-state="done"]').length >= 3, null, { timeout: 30000 });
    if (!/downloaded everything/.test(await s.page.textContent('#status'))) throw new Error('the sender does not know the PSP is done');
    assertClean([s]);
  },

  // A PSP sends files (a form without JavaScript); a modern receiver enters the code and saves them.
  async classicsend() {
    const files = [makeFile('PSP0001.JPG', 2 * 1024 * 1024 + 5), makeFile('save data ✓.bin', 700 * 1024 + 3)];
    const o = await oldDevice('PSP');
    await o.page.goto(CLASSIC + '/c');
    const inputs = await o.page.$$('input[type=file]');
    await inputs[0].setInputFiles(payload([files[0]]));
    await inputs[2].setInputFiles(payload([files[1]])); // an empty field in between is skipped
    await Promise.all([o.page.waitForNavigation(), o.page.click('input[type=submit][value=Send]')]);
    const code = ((await o.page.textContent('.code')) || '').replace(/\D/g, '');
    if (!/^\d{6}$/.test(code)) throw new Error('no code on the PSP: ' + (await pageText(o)).slice(0, 300));
    const r = await peer('receiver', 'receiver');
    await r.page.goto(pageUrl);
    await r.page.fill('#code-input', code);
    await r.page.click('#join-btn');
    await waitPhase(r, ['classic']);
    if (!/not end-to-end encrypted/.test(await r.page.textContent('#banner-text'))) throw new Error('the receiver was not warned');
    await oldAllows(o, 'PSP');
    await downloadAll(r, 'a.classic-save', files.length);
    await checkDownloads(r, files, 'classicsend');
    assertClean([r]);
  },

  // Both devices are old: a PSP sends, an old Android phone receives.
  async classicold() {
    const files = [makeFile('memory stick.zip', 1536 * 1024 + 1)];
    const a = await oldDevice('PSP');
    await a.page.goto(CLASSIC + '/c');
    await (await a.page.$$('input[type=file]'))[0].setInputFiles(payload(files));
    await Promise.all([a.page.waitForNavigation(), a.page.click('input[type=submit][value=Send]')]);
    const code = ((await a.page.textContent('.code')) || '').replace(/\D/g, '');
    const b = await oldDevice('old phone', 'Mozilla/5.0 (Linux; U; Android 4.4.2; en-us; GT-I9505) AppleWebKit/534.30 (KHTML, like Gecko) Version/4.0 Mobile Safari/534.30');
    await b.page.goto(CLASSIC + '/c/r?code=' + code);
    await oldAllows(a, 'PSP');
    await downloadAll(b, 'a[href*="/c/d/"]', 1);
    await checkDownloads(b, files, 'classicold');
    await until(async () => {
      await a.page.reload();
      return /downloaded 1\/1/.test(await pageText(a));
    }, 'the PSP to see the download', 30000);
  },

  // A browser without Web Crypto opens the share link: it switches to Classic by itself.
  async classicauto() {
    const files = [makeFile('to an old iphone.zip', 1024 * 1024 + 9), makeFile('holiday.jpg', 200 * 1024 + 1)];
    const s = await peer('sender', 'sender');
    const link = await startSender(s, files);
    const r = await peer('receiver', 'old iPhone', { userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 10_3_4 like Mac OS X) AppleWebKit/603.3.8 (KHTML, like Gecko) Version/10.0 Mobile/14G61 Safari/602.1' });
    await r.ctx.addInitScript('Object.defineProperty(window.crypto, "subtle", { get: function () { return undefined; } });');
    await r.page.goto(link);
    await r.page.waitForURL(/\/c\/t\/\d{6}\//, { timeout: 30000 });
    const asked = await modernAnswers(s, true);
    if (!/iPhone \(iOS 10\.3\)/.test(asked)) throw new Error('device not named: ' + asked);
    const hrefs = await until(async () => {
      const h = await r.page.$$eval('a[href*="/c/d/"]', (as) => as.map((a) => a.href));
      return h.length >= 2 ? h : null;
    }, 'two download links', TIMEOUT);
    await r.page.click('a[href*="/c/d/"] >> nth=0');
    await checkDownloads(r, [files[0]], 'classicauto');
    // Safari before iOS 13 can't save downloads: pictures are shown instead (then "Save Image").
    const pic = await r.ctx.request.get(hrefs[1]);
    const cd = pic.headers()['content-disposition'] || '';
    if (!/^inline/.test(cd) || pic.headers()['content-type'] !== 'image/jpeg') throw new Error('picture for an old iPhone: ' + cd);
    if (sha(Buffer.from(await pic.body())) !== files[1].hash) throw new Error('picture corrupted');
    if ((await state(s)).phase !== 'classic') throw new Error('the sender is not in Classic mode');
    assertClean([s, r]);
  },

  // Web Crypto is there but can't do everything (HKDF): the app itself switches to Classic.
  async classichkdf() {
    const files = [makeFile('hkdf less.bin', 300 * 1024 + 1)];
    const s = await peer('sender', 'sender');
    const link = await startSender(s, files);
    const r = await peer('receiver', 'receiver without HKDF');
    await r.ctx.addInitScript(`(() => {
      const orig = SubtleCrypto.prototype.importKey;
      SubtleCrypto.prototype.importKey = function (format, data, alg) {
        if (alg === 'HKDF' || (alg && alg.name === 'HKDF')) return Promise.reject(new DOMException('HKDF is not supported', 'NotSupportedError'));
        return orig.apply(this, arguments);
      };
    })();`);
    await r.page.goto(link);
    await r.page.waitForURL(/\/c\/t\/\d{6}\//, { timeout: 30000 });
    await modernAnswers(s, true);
    await downloadAll(r, 'a[href*="/c/d/"]', 1);
    await checkDownloads(r, files, 'classichkdf');
    assertClean([s]);
  },

  // A PSP browser that runs JavaScript (like Tilefinch) is sent to Classic even with Web Crypto.
  async classicpsp() {
    const files = [makeFile('for tilefinch.mp3', 640 * 1024 + 7)];
    const s = await peer('sender', 'sender');
    const link = await startSender(s, files);
    const r = await peer('receiver', 'PSP with JavaScript', { userAgent: 'Mozilla/5.0 (PlayStation Portable; Tilefinch) AppleWebKit/537.36 (KHTML, like Gecko)' });
    await r.page.goto(link);
    await r.page.waitForURL(/\/c\/t\/\d{6}\//, { timeout: 30000 });
    const asked = await modernAnswers(s, true);
    if (!/PSP \(Tilefinch\)/.test(asked)) throw new Error('device not named: ' + asked);
    await downloadAll(r, 'a[href*="/c/d/"]', 1);
    await checkDownloads(r, files, 'classicpsp');
    assertClean([s, r]);
  },

  // The app itself doesn't start in this browser (here: it never loads): Classic after the page has loaded.
  async classicnoapp() {
    const files = [makeFile('no app here.txt', 4321)];
    const s = await peer('sender', 'sender');
    const link = await startSender(s, files);
    const r = await peer('receiver', 'browser that cannot run app.js');
    await r.page.route(/\/app\.js/, (route) => route.abort());
    await r.page.goto(link);
    await r.page.waitForURL(/\/c\/t\/\d{6}\//, { timeout: 30000 });
    await modernAnswers(s, true);
    await downloadAll(r, 'a[href*="/c/d/"]', 1);
    await checkDownloads(r, files, 'classicnoapp');
    r.errors = r.errors.filter((e) => !/ERR_FAILED|Failed to load resource/.test(e)); // the blocked app.js
    assertClean([s, r]);
  },

  // The sender says no: the old device is told, and nothing is uploaded.
  async classicdeny() {
    const files = [makeFile('not for you.txt', 999)];
    const s = await peer('sender', 'sender');
    await startSender(s, files);
    const code = (await state(s)).code;
    const o = await oldDevice('PSP');
    await o.page.goto(CLASSIC + '/c/r?code=' + code);
    await modernAnswers(s, false);
    await until(async () => /declined/.test(await pageText(o)), 'the PSP to be told', 30000);
    const st = await state(s);
    if (st.phase !== 'waiting' || st.queued !== 1) throw new Error('the sender should still be waiting with its file: ' + JSON.stringify(st));
    // A wrong code is explained, not an error page.
    await o.page.goto(CLASSIC + '/c/r?code=000000');
    if (!/no session with the code/.test(await pageText(o))) throw new Error('wrong code: ' + (await pageText(o)).slice(0, 200));
    assertClean([s]);
  },

  // Messages for a device whose server connection is down wait for it: the PSP asks while the
  // sender reconnects, and the modern receiver is allowed while it reconnects.
  async classicresume() {
    const files = [makeFile('while away.bin', 512 * 1024 + 3)];
    const s = await peer('sender', 'sender');
    await startSender(s, files);
    const code = (await state(s)).code;
    const o = await oldDevice('PSP');
    await s.page.evaluate(() => window.__qsend.debug.dropSignal());
    await o.page.goto(CLASSIC + '/c/r?code=' + code);
    await modernAnswers(s, true);
    await downloadAll(o, 'a[href*="/c/d/"]', 1);
    await checkDownloads(o, files, 'classicresume (to the PSP)');

    const back = [makeFile('from the psp.jpg', 256 * 1024 + 1)];
    const a = await oldDevice('PSP 2');
    await a.page.goto(CLASSIC + '/c');
    await (await a.page.$$('input[type=file]'))[0].setInputFiles(payload(back));
    await Promise.all([a.page.waitForNavigation(), a.page.click('input[type=submit][value=Send]')]);
    const code2 = ((await a.page.textContent('.code')) || '').replace(/\D/g, '');
    const r = await peer('receiver', 'receiver');
    await r.page.goto(pageUrl);
    await r.page.fill('#code-input', code2);
    await r.page.click('#join-btn');
    await waitPhase(r, ['classic']);
    await r.page.evaluate(() => window.__qsend.debug.dropSignal());
    await oldAllows(a, 'PSP');
    await downloadAll(r, 'a.classic-save', 1);
    await checkDownloads(r, back, 'classicresume (from the PSP)');
    // The receiver leaving doesn't end the PSP's session.
    await r.page.click('#reset-btn');
    await sleep(500);
    await a.page.reload();
    if (!/Allowed/.test(await pageText(a))) throw new Error('the PSP session ended when the receiver left: ' + (await pageText(a)).slice(0, 200));
    assertClean([s, r]);
  },

  // A big batch goes over several connections, which are closed again when it is done.
  async lanes() {
    const first = [makeFile('big.bin', 60 * 1024 * 1024 + 11), makeFile('small.txt', 99)];
    const second = [makeFile('again.bin', 24 * 1024 * 1024 + 3)];
    const s = await peer('sender', 'sender');
    const r = await peer('receiver', 'receiver');
    const link = await startSender(s, first, null, true);
    await r.page.goto(link);
    const several = () => s.page.waitForFunction(() => window.__qsend.state().lanes >= 2 || window.__qsend.state().relay, null, { timeout: 30000 });
    await several();
    await waitPhase(s, ['linked']);
    await waitPhase(r, ['received']);
    await checkDownloads(r, first, 'lanes-1');
    await expectDirect([s, r]);
    for (const p of [s, r]) {
      const st = await state(p);
      if (st.level !== 1) throw new Error(p.name + ' does not use numbered frames: ' + JSON.stringify(st));
      await p.page.waitForFunction(() => window.__qsend.state().lanes === 0, null, { timeout: 5000 }).catch(() => { throw new Error(p.name + ' left extra connections open'); });
    }
    await s.page.setInputFiles('#file-input', second.map((f) => f.path));
    await s.page.click('#send-more-btn');
    await several();
    await r.page.waitForFunction(() => window.__qsend.state().received === 3, null, { timeout: TIMEOUT });
    await checkDownloads(r, second, 'lanes-2');
    const speed = (await logOf(s)).filter((l) => /connections \d/.test(l)).map((l) => l.replace(/^.*\[transfer\] /, ''));
    log('    ' + speed.join('\n    '));
    assertClean([s, r]);
    await s.ctx.close();
    await r.ctx.close();
  },

  // Extra connections break in the middle: the others take over at once, without a reconnect.
  async lanebreak() {
    const files = [makeFile('lane-break.bin', 160 * 1024 * 1024 + 5)];
    const s = await peer('sender', 'sender');
    const r = await peer('receiver', 'receiver');
    const link = await startSender(s, files, null, true);
    await r.page.goto(link);
    await waitBytes(r, 8 << 20);
    let broken = 0;
    for (const p of [s, r, s]) {
      if (await p.page.evaluate(() => window.__qsend.debug.killLane())) broken++;
      await sleep(100);
    }
    await waitPhase(s, ['linked', 'error', 'ended']);
    await waitPhase(r, ['received', 'error', 'ended']);
    await checkDownloads(r, files, 'lanebreak');
    const lines = (await logOf(s)).concat(await logOf(r));
    if (lines.some((l) => /\[recover\]/.test(l))) throw new Error('the whole connection was replaced');
    if (!broken && !(await state(s)).relay) throw new Error('there was no extra connection to break');
    assertClean([s, r]);
    log(`    broke ${broken} connections on the way`);
    await s.ctx.close();
    await r.ctx.close();
  },

  // One device still runs an older QSend: everything goes the way it did there.
  async older() {
    for (const [who, relay] of [['receiver', false], ['sender', false], ['receiver', true]]) {
      const files = [makeFile('older.bin', 12 * 1024 * 1024 + 1), makeFile('older-empty.txt', 0)];
      const s = await peer('sender', 'sender');
      const r = await peer('receiver', 'receiver');
      const base = relay ? withQuery(pageUrl, 'ice=relay') : pageUrl;
      const link = await startSender(s, files, who === 'sender' ? withQuery(base, 'level=0') : base);
      const u = new URL(link);
      u.searchParams.delete('level');
      await r.page.goto(who === 'receiver' ? withQuery(u.toString(), 'level=0') : u.toString());
      await waitPhase(s, ['linked']);
      await waitPhase(r, ['received']);
      await checkDownloads(r, files, 'older-' + who + (relay ? '-relay' : ''));
      if ((await state(s)).level !== 0 || (await state(r)).level !== 0) throw new Error('expected the older way of sending');
      if (relay && !(await state(s)).relay) throw new Error('expected the server relay');
      assertClean([s, r].filter((p) => !(relay && /firefox/.test(p.name)))); // (Firefox reports the blocked direct path as an error)
      await s.ctx.close();
      await r.ctx.close();
    }
  },

  // Many small files: a list too long for one message, and more downloads than Chrome lets a page start at once.
  async manyfiles() {
    const files = [];
    for (let i = 0; i < 25; i++) files.push(makeFile(String(i).padStart(3, '0') + '-' + 'long name '.repeat(16) + '.txt', (i * 137) % 3000));
    const s = await peer('sender', 'sender');
    const r = await peer('receiver', 'receiver');
    const link = await startSender(s, files, withQuery(pageUrl, 'long=2000'), true);
    const t = Date.now();
    await r.page.goto(link);
    await waitPhase(s, ['linked']);
    await waitPhase(r, ['received']);
    const ms = Date.now() - t;
    await checkDownloads(r, files, 'manyfiles');
    if (ms > 15000) throw new Error('25 small files took ' + ms + ' ms');
    assertClean([s, r]);
    await s.ctx.close();
    await r.ctx.close();
  },

  // Many transfers in the same two tabs: nothing may pile up (connections, buffers, page elements).
  async leak() {
    if (SENDER !== 'chromium' || RECEIVER !== 'chromium') { log('    skipped (needs Chromium on both sides)'); return; }
    const file = makeFile('leak.bin', 10 * 1024 * 1024);
    const s = await peer('sender', 'sender');
    const r = await peer('receiver', 'receiver');
    for (const p of [s, r]) {
      await p.page.goto(pageUrl);
      p.cdp = await p.ctx.newCDPSession(p.page);
      await p.cdp.send('Performance.enable');
    }
    const alive = async (p, cls) => {
      const proto = (await p.cdp.send('Runtime.evaluate', { expression: cls + '.prototype' })).result.objectId;
      const { objects } = await p.cdp.send('Runtime.queryObjects', { prototypeObjectId: proto });
      return (await p.cdp.send('Runtime.callFunctionOn', { objectId: objects.objectId, functionDeclaration: 'function () { return this.length; }', returnByValue: true })).result.value;
    };
    const measure = async (p) => {
      for (let i = 0; i < 3; i++) {
        await p.cdp.send('HeapProfiler.collectGarbage');
        await sleep(100);
      }
      const m = Object.fromEntries((await p.cdp.send('Performance.getMetrics')).metrics.map((x) => [x.name, x.value]));
      return { elements: m.Nodes, listeners: m.JSEventListeners, channels: await alive(p, 'RTCDataChannel'), buffers: await alive(p, 'ArrayBuffer'), sockets: await alive(p, 'WebSocket'), connections: await alive(p, 'RTCPeerConnection'), heap: m.JSHeapUsedSize };
    };
    const cycle = async () => {
      await s.page.setInputFiles('#file-input', file.path);
      await s.page.click('#create-btn');
      await waitPhase(s, ['waiting'], 20000);
      const hash = new URL(await s.page.evaluate(() => window.__qsend.debug.shareUrl())).hash;
      await r.page.evaluate((h) => { location.hash = h; }, hash);
      await waitPhase(r, ['received']);
      await waitPhase(s, ['linked']);
      await s.page.click('#reset-btn');
      await waitPhase(r, ['ended', 'idle']);
      if ((await state(r)).phase !== 'idle') await r.page.click('#reset-btn');
      await waitPhase(s, ['idle']);
      await waitPhase(r, ['idle']);
    };
    for (let i = 0; i < 3; i++) await cycle();
    const before = [await measure(s), await measure(r)];
    for (let i = 0; i < 9; i++) await cycle();
    const after = [await measure(s), await measure(r)];
    [s, r].forEach((p, i) => {
      const [a, b] = [before[i], after[i]];
      const grown = [];
      for (const k of ['elements', 'listeners']) if (b[k] > a[k] + 20) grown.push(`${k} ${a[k]} → ${b[k]}`);
      for (const k of ['channels', 'buffers', 'sockets']) if (b[k] > a[k] + 3) grown.push(`${k} ${a[k]} → ${b[k]}`);
      if (b.connections > a.connections + 12) grown.push(`connections ${a.connections} → ${b.connections}`); // Chrome keeps a few closed ones for a while
      if (b.heap > a.heap + 3e6) grown.push(`memory ${(a.heap / 1e6).toFixed(1)} → ${(b.heap / 1e6).toFixed(1)} MB`);
      if (grown.length) throw new Error(p.name + ' keeps things after 9 more transfers: ' + grown.join(', '));
    });
    log(`    after 12 transfers: ${after.map((m) => `${m.connections} connections, ${m.channels} channels, ${m.buffers} buffers, ${(m.heap / 1e6).toFixed(1)} MB`).join(' | ')}`);
    assertClean([s, r]);
    await s.ctx.close();
    await r.ctx.close();
  },

  // ── Self-healing: each of these breaks a running transfer on purpose ──

  // The direct connection breaks in the middle of a file: QSend reconnects
  // through the server relay by itself and continues from the same byte.
  async healdirect() {
    const files = [makeFile('heal-direct.bin', 160 * 1024 * 1024 + 7)];
    const s = await peer('sender', 'sender');
    const r = await peer('receiver', 'receiver');
    const link = await startSender(s, files, pageFor({ transport: 'ws' }), true);
    await r.page.goto(link);
    await waitBytes(r, 8 << 20);
    const at = (await state(r)).bytes;
    await s.page.evaluate(() => window.__qsend.debug.killDirect());
    const lines = await expectHealed(s, r, files, 'healdirect');
    if (!lines.some((l) => /continuing at file 1\/1 from/.test(l))) throw new Error('the transfer restarted instead of continuing');
    for (const p of [s, r]) await expectServerRelay(p, 'its WebSocket');
    assertClean([s, r]);
    log(`    broke after ${(at / 1048576).toFixed(1)} MB, continued through the server relay`);
    await s.ctx.close();
    await r.ctx.close();
  },

  // The sender's server connection drops during a relayed transfer.
  async healsend() {
    const files = [makeFile('heal-send.bin', 90 * 1024 * 1024 + 3)];
    const s = await peer('sender', 'sender');
    const r = await peer('receiver', 'receiver');
    const link = await startSender(s, files, withQuery(pageFor({ transport: 'ws' }), 'ice=relay'), true);
    await r.page.goto(link);
    await waitBytes(r, 4 << 20);
    await s.page.evaluate(() => window.__qsend.debug.dropSignal());
    await expectHealed(s, r, files, 'healsend');
    assertClean([s, r]);
    await s.ctx.close();
    await r.ctx.close();
  },

  // The receiver's server connection drops during a relayed transfer (an iPhone
  // locking or switching networks): the sender waits for it and continues.
  async healrecv() {
    const files = [makeFile('heal-recv.bin', 90 * 1024 * 1024 + 5)];
    const s = await peer('sender', 'sender');
    const r = await peer('receiver', 'receiver');
    const link = await startSender(s, files, withQuery(pageFor({ transport: 'ws' }), 'ice=relay'), true);
    await r.page.goto(link);
    await waitBytes(r, 4 << 20);
    await r.page.evaluate(() => window.__qsend.debug.dropSignal());
    await expectHealed(s, r, files, 'healrecv');
    assertClean([s, r]);
    await s.ctx.close();
    await r.ctx.close();
  },

  // Brave-like sender on the HTTPS fallback, iPhone-like receiver on a WebSocket
  // whose connection drops mid-transfer.
  async healmixed() {
    const files = [makeFile('heal-mixed.bin', 60 * 1024 * 1024 + 1)];
    const s = await peer('sender', 'sender');
    const r = await peer('receiver', 'receiver');
    const link = await startSender(s, files, withQuery(pageFor({ transport: 'http' }), 'ice=relay'), true);
    await r.page.goto(withQuery(link, 'transport=ws'));
    await waitBytes(r, 4 << 20);
    await r.page.evaluate(() => window.__qsend.debug.dropSignal());
    await expectHealed(s, r, files, 'healmixed');
    assertClean([s, r]);
    await s.ctx.close();
    await r.ctx.close();
  },

  // Data stops arriving although the connection stays "open" (a dead network
  // path): the sender notices that nothing moves and reconnects.
  async healstall() {
    const files = [makeFile('heal-stall.bin', 160 * 1024 * 1024 + 9)];
    const s = await peer('sender', 'sender');
    const r = await peer('receiver', 'receiver');
    const link = await startSender(s, files, withQuery(pageFor({ transport: 'ws' }), 'stall=3000'), true);
    await r.page.goto(link);
    await waitBytes(r, 8 << 20);
    await r.page.evaluate(() => window.__qsend.debug.blackhole());
    const lines = await expectHealed(s, r, files, 'healstall');
    if (!lines.some((l) => /no progress for/.test(l))) throw new Error('the stall was not what triggered the reconnect');
    assertClean([s, r]);
    await s.ctx.close();
    await r.ctx.close();
  },

  // The receiver's first connection silently carries nothing (it opens, but
  // nothing gets through): the key exchange times out and QSend reconnects.
  async healfirst() {
    const files = [makeFile('heal-first.txt', 300 * 1024 + 3)];
    const s = await peer('sender', 'sender');
    const r = await peer('receiver', 'receiver');
    const link = await startSender(s, files, withQuery(pageFor({ transport: 'ws' }), 'hs=3000'));
    await r.page.goto(withQuery(link, 'blackhole=1'));
    const lines = await expectHealed(s, r, files, 'healfirst');
    if (!lines.some((l) => /key exchange|handshake/i.test(l))) throw new Error('the handshake timeout was not what triggered the reconnect');
    assertClean([s, r]);
    await s.ctx.close();
    await r.ctx.close();
  },

  // Typed code, symbols compared and confirmed, then the connection breaks: it
  // reconnects without asking anyone to compare symbols again.
  async healmanual() {
    const files = [makeFile('heal-manual.bin', 120 * 1024 * 1024 + 11)];
    const s = await peer('sender', 'sender');
    const r = await peer('receiver', 'receiver');
    await startSender(s, files, pageFor({ transport: 'ws' }), true);
    const { code } = await state(s);
    await r.page.goto(pageFor({ transport: 'ws' }));
    await r.page.fill('#code-input', code);
    await r.page.click('#join-btn');
    await waitPhase(s, ['confirm']);
    await waitPhase(r, ['confirm']);
    await r.page.click('#accept-btn');
    await s.page.click('#start-btn');
    await waitBytes(r, 8 << 20);
    await s.page.evaluate(() => window.__qsend.debug.killDirect());
    const lines = await expectHealed(s, r, files, 'healmanual');
    for (const p of [s, r]) {
      if (!(await logOf(p)).some((l) => /verified by the earlier connection/.test(l))) throw new Error(p.name + ' did not reuse the verified key after reconnecting');
    }
    if (lines.filter((l) => /security symbols/.test(l)).length > 2) throw new Error('symbols were shown again after reconnecting');
    assertClean([s, r]);
    await s.ctx.close();
    await r.ctx.close();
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

/** PARALLEL=n: n copies of this script, each with a part of the scenarios. */
async function parallel(n) {
  const t = Date.now();
  const codes = await Promise.all(Array.from({ length: n }, (_, k) => new Promise((resolve) => {
    const child = spawn(process.execPath, [__filename], {
      env: Object.assign({}, process.env, { PARALLEL: '', SHARD: `${k + 1}/${n}`, PORT: String(PORT + 100 * k) }),
      stdio: ['ignore', 'pipe', 'inherit'],
    });
    let rest = '';
    child.stdout.on('data', (d) => { // whole lines only, so the groups don't mix within one
      const lines = (rest + d).split('\n');
      rest = lines.pop();
      if (lines.length) process.stdout.write(lines.join('\n') + '\n');
    });
    child.on('close', (code) => {
      if (rest) log(rest);
      resolve(code);
    });
  })));
  log(`${n} groups in ${Math.round((Date.now() - t) / 1000)} s: ${codes.every((c) => c === 0) ? 'all passed' : 'FAILED'}`);
  process.exit(codes.every((c) => c === 0) ? 0 : 1);
}

(async () => {
  if (Number(process.env.PARALLEL) > 1 && !process.env.BASE) return parallel(Number(process.env.PARALLEL));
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
  let names = ONLY.length ? ONLY : Object.keys(scenarios);
  if (SHARD[1]) names = names.filter((_, i) => i % SHARD[1] === SHARD[0] - 1);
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
    if (missing.length && ['link', 'manual', 'more', 'resume', 'bye', 'http', 'mixed', 'fallback', 'flaky', 'lostjoin', 'relay', 'srelay', 'srelayhttp', 'srelaymixed', 'srelayrecv', 'lanes', 'lanebreak', 'older', 'manyfiles', 'leak', 'healdirect', 'healsend', 'healrecv', 'healmixed', 'healstall', 'healfirst', 'healmanual', 'nortc', 'nortcrecv', 'noaddr', 'iphone'].indexOf(name) !== -1) {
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

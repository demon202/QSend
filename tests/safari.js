/*
 * Real Safari ⇄ Chromium transfers (macOS only).
 *
 *   sudo safaridriver --enable           # once per machine
 *   cd tests && npm install && npx playwright install chromium
 *   npm run test:safari
 *
 * Safari is driven through Apple's safaridriver (WebDriver), Chromium through
 * Playwright. Files are generated inside the sending page and checked with
 * SHA-256 inside the receiving page, so no download dialogs are involved.
 */
'use strict';

const { Builder } = require('selenium-webdriver');
const playwright = require('playwright');
const { spawn } = require('child_process');
const http = require('http');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const PORT = Number(process.env.PORT || 8091);
const BASE = `http://localhost:${PORT}/`;
const TIMEOUT = 120000;
let failures = 0;

function log(...a) { console.log(...a); }
function annotate(level, title, message) {
  if (process.env.GITHUB_ACTIONS !== 'true') return;
  // ASCII only: the Linux runner crashes on emoji (security symbols, file names) in these commands.
  const ascii = (t) => Array.from(String(t)).map((c) => (c.codePointAt(0) < 128 ? c : '\\u{' + c.codePointAt(0).toString(16) + '}')).join('');
  const esc = (t) => ascii(t).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
  console.log(`::${level} title=${esc(title).replace(/[:,]/g, ' ')}::${esc(message).slice(0, 60000)}`);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ── Functions that run inside the page (must be self-contained) ───

const inPage = {
  booted: () => !!(window.__qsend && document.getElementById('app-version')),
  caps: () => ({ rtc: typeof RTCPeerConnection, secure: window.isSecureContext, subtle: !!(window.crypto && crypto.subtle), ua: navigator.userAgent }),
  state: () => window.__qsend.state(),
  log: () => window.__qsend.log().slice(-40),
  shareUrl: () => window.__qsend.debug.shareUrl(),
  click: (id) => { document.getElementById(id).click(); return true; },
  sas: (id) => { const el = document.querySelector('#' + id + ' .sas'); return el ? el.textContent : null; },
  setHash: (hash) => { location.hash = hash; return true; },
  typeCode: (code) => {
    const input = document.getElementById('code-input');
    input.value = code;
    input.dispatchEvent(new Event('input', { bubbles: true }));
    document.getElementById('join-btn').click();
    return true;
  },
  // Keep received files in memory instead of downloading them.
  capture: () => {
    window.__captured = [];
    const create = URL.createObjectURL;
    URL.createObjectURL = function (b) { window.__captured.push(b); return create.call(URL, b); };
    const click = HTMLAnchorElement.prototype.click;
    HTMLAnchorElement.prototype.click = function () {
      if (this.download && /^blob:/.test(this.href)) return undefined;
      return click.call(this);
    };
    return true;
  },
  pick: async (specs) => {
    const hex = (buf) => Array.from(new Uint8Array(buf)).map((x) => x.toString(16).padStart(2, '0')).join('');
    const files = [];
    const expected = {};
    for (const s of specs) {
      const b = new Uint8Array(s.size);
      for (let o = 0; o < s.size; o += 65536) crypto.getRandomValues(b.subarray(o, Math.min(s.size, o + 65536)));
      expected[s.name] = hex(await crypto.subtle.digest('SHA-256', b));
      files.push(new File([b], s.name, { type: s.type || 'application/octet-stream' }));
    }
    const dt = new DataTransfer();
    files.forEach((f) => dt.items.add(f));
    const input = document.getElementById('file-input');
    try {
      input.files = dt.files;
      input.dispatchEvent(new Event('change', { bubbles: true }));
    } catch (e) { /* fall back to a drop event below */ }
    if (!window.__qsend.state().queued) {
      document.dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
    }
    return { expected, queued: window.__qsend.state().queued };
  },
  bytes: () => window.__qsend.state().bytes,
  dropSignal: () => { window.__qsend.debug.dropSignal(); return true; },
  hashes: async () => {
    const hex = (buf) => Array.from(new Uint8Array(buf)).map((x) => x.toString(16).padStart(2, '0')).join('');
    const out = {};
    for (const f of window.__captured || []) out[f.name || '(unnamed)'] = hex(await crypto.subtle.digest('SHA-256', await f.arrayBuffer()));
    return out;
  },
};

// ── Uniform wrappers: the same calls work for Safari and Chromium ──

function safariPeer(driver) {
  return {
    name: 'Safari',
    async open(url) { await driver.get(url); await this.until(inPage.booted, 'app boot', 20000); },
    async run(fn, arg) {
      const res = await driver.executeAsyncScript(
        'var done = arguments[arguments.length - 1];' +
        'Promise.resolve((' + fn.toString() + ')(arguments[0])).then(function (r) { done({ ok: true, r: r }); }, function (e) { done({ ok: false, e: String((e && e.stack) || e) }); });',
        arg === undefined ? null : arg,
      );
      if (!res || !res.ok) throw new Error('script failed in Safari: ' + (res && res.e));
      return res.r;
    },
    async until(fn, what, ms) { return until(this, fn, what, ms); },
  };
}

/** Harness self-test without a Mac (SAFARI_FAKE=1): Chromium driven through the same script path as safaridriver. */
function simulatedSafariDriver(page) {
  return {
    get: (url) => page.goto(url),
    executeAsyncScript: (src, arg) => page.evaluate(({ src, arg }) => new Promise((resolve) => new Function(src)(arg, resolve)), { src, arg }),
    manage: () => ({ setTimeouts: async () => {} }),
    quit: async () => {},
  };
}

function chromiumPeer(page) {
  return {
    name: 'Chromium',
    async open(url) { await page.goto(url); await this.until(inPage.booted, 'app boot', 20000); },
    async run(fn, arg) { return page.evaluate(fn, arg === undefined ? null : arg); },
    async until(fn, what, ms) { return until(this, fn, what, ms); },
  };
}

async function until(peer, fn, what, ms) {
  const end = Date.now() + (ms || TIMEOUT);
  let last;
  while (Date.now() < end) {
    try { last = await peer.run(fn); if (last) return last; } catch (e) { last = e.message; }
    await sleep(300);
  }
  throw new Error(`${peer.name}: timed out waiting for ${what} (last: ${JSON.stringify(last)})`);
}

const phaseIs = (phases) => new Function('return ' + JSON.stringify(phases) + '.indexOf(window.__qsend.state().phase) !== -1');

const SPECS = [
  { name: 'photo-from-safari.jpg', size: 5 * 1024 * 1024 + 77, type: 'image/jpeg' },
  { name: 'résumé 📄.txt', size: 4321, type: 'text/plain' },
  { name: 'empty.bin', size: 0 },
];

async function linkTransfer(sender, receiver, senderQuery) {
  await sender.open(BASE + (senderQuery ? '?' + senderQuery : ''));
  const picked = await sender.run(inPage.pick, SPECS);
  if (picked.queued !== SPECS.length) throw new Error(`${sender.name}: picked ${picked.queued}/${SPECS.length} files`);
  await sender.run(inPage.click, 'create-btn');
  const url = await sender.until(inPage.shareUrl, 'share link', 20000);
  await receiver.open(BASE);
  await receiver.run(inPage.capture);
  await receiver.run(inPage.setHash, url.slice(url.indexOf('#')));
  await sender.until(phaseIs(['linked']), 'sender to finish');
  await receiver.until(phaseIs(['received']), 'receiver to finish');
  return compare(picked.expected, await receiver.run(inPage.hashes));
}

/** Big enough for several connections side by side; must arrive intact, without a reconnect. */
async function bigTransfer(sender, receiver) {
  const specs = [{ name: 'big-with-safari.bin', size: 60 * 1024 * 1024 + 21 }];
  await sender.open(BASE);
  const picked = await sender.run(inPage.pick, specs);
  await sender.run(inPage.click, 'create-btn');
  const url = await sender.until(inPage.shareUrl, 'share link', 20000);
  await receiver.open(BASE);
  await receiver.run(inPage.capture);
  await receiver.run(inPage.setHash, url.slice(url.indexOf('#')));
  await sender.until(phaseIs(['linked']), 'sender to finish', 120000);
  await receiver.until(phaseIs(['received']), 'receiver to finish', 120000);
  compare(picked.expected, await receiver.run(inPage.hashes));
  const lines = await sender.run(inPage.log);
  const bad = lines.concat(await receiver.run(inPage.log)).filter((l) => /\[recover\]/.test(l));
  if (bad.length) throw new Error('the connection broke on the way: ' + bad[0]);
  const info = (lines.find((l) => /\[transfer\].*\/s\)/.test(l)) || '').replace(/^.*\[transfer\] /, '');
  annotate('notice', `60 MB ${sender.name} to ${receiver.name}`, info);
  return info;
}

/** No direct path from the sender (?ice=relay without a TURN server): the data must go through the server. */
async function serverRelayTransfer(sender, receiver, senderQuery) {
  await linkTransfer(sender, receiver, senderQuery);
  for (const p of [sender, receiver]) {
    const st = await p.run(inPage.state);
    if (!st.relay || st.p2p) throw new Error(p.name + ' did not use the server relay: ' + JSON.stringify(st));
  }
  return 'via the server relay';
}

/**
 * Like Brave on a PC (HTTPS fallback, no direct path) sending to an iPhone whose
 * server connection drops in the middle of the transfer: it must heal by itself.
 */
async function healingTransfer(sender, receiver) {
  const specs = [{ name: 'healed-on-safari.bin', size: 48 * 1024 * 1024 + 13 }];
  await sender.open(BASE + '?ice=relay&transport=http');
  const picked = await sender.run(inPage.pick, specs);
  await sender.run(inPage.click, 'create-btn');
  const url = await sender.until(inPage.shareUrl, 'share link', 20000);
  await receiver.open(BASE);
  await receiver.run(inPage.capture);
  await receiver.run(inPage.setHash, url.slice(url.indexOf('#')));
  await receiver.until(new Function('return window.__qsend.state().bytes >= 4 * 1024 * 1024'), 'the first megabytes');
  await receiver.run(inPage.dropSignal);
  await sender.until(phaseIs(['linked']), 'sender to finish after reconnecting', 120000);
  await receiver.until(phaseIs(['received']), 'receiver to finish after reconnecting', 120000);
  compare(picked.expected, await receiver.run(inPage.hashes));
  const lines = await receiver.run(inPage.log);
  if (!lines.some((l) => /\[recover\] connection lost/.test(l))) throw new Error('nothing was reconnected');
  return 'healed after the receiver lost its server connection';
}

async function manualTransfer(sender, receiver) {
  await sender.open(BASE);
  const picked = await sender.run(inPage.pick, SPECS.slice(0, 2));
  await sender.run(inPage.click, 'create-btn');
  await sender.until(phaseIs(['waiting']), 'session', 20000);
  const { code } = await sender.run(inPage.state);
  await receiver.open(BASE);
  await receiver.run(inPage.capture);
  await receiver.run(inPage.typeCode, code);
  await sender.until(phaseIs(['confirm']), 'sender symbols');
  await receiver.until(phaseIs(['confirm']), 'receiver symbols');
  const a = await sender.run(inPage.sas, 'send-verify');
  const b = await receiver.run(inPage.sas, 'recv-verify');
  if (!a || a !== b) throw new Error(`security symbols differ: ${a} / ${b}`);
  await receiver.run(inPage.click, 'accept-btn');
  await sender.run(inPage.click, 'start-btn');
  await sender.until(phaseIs(['linked']), 'sender to finish');
  await receiver.until(phaseIs(['received']), 'receiver to finish');
  compare(picked.expected, await receiver.run(inPage.hashes));
  return a;
}

function compare(expected, got) {
  for (const name of Object.keys(expected)) {
    if (got[name] !== expected[name]) throw new Error(`"${name}" ${got[name] ? 'arrived corrupted' : 'did not arrive'}; received ${JSON.stringify(Object.keys(got))}`);
  }
  return Object.keys(expected).length;
}

(async () => {
  const server = spawn(process.execPath, [path.join(ROOT, 'server', 'index.js')], {
    env: Object.assign({}, process.env, { PORT: String(PORT) }),
    stdio: process.env.VERBOSE ? 'inherit' : 'ignore',
  });
  for (let i = 0; i < 50; i++) {
    const ok = await new Promise((r) => http.get(BASE + 'health', (res) => { res.resume(); r(res.statusCode === 200); }).on('error', () => r(false)));
    if (ok) break;
    await sleep(200);
  }

  const chromium = await playwright.chromium.launch({ args: ['--disable-features=WebRtcHideLocalIpsWithMdns'] });
  let driver;
  if (process.env.SAFARI_FAKE) {
    const fakeCtx = await chromium.newContext({ bypassCSP: true });
    driver = simulatedSafariDriver(await fakeCtx.newPage());
  } else {
    driver = await new Builder().forBrowser('safari').build();
  }
  await driver.manage().setTimeouts({ script: TIMEOUT });
  const safari = safariPeer(driver);

  await safari.open(BASE);
  const caps = await safari.run(inPage.caps);
  log('Safari: ' + JSON.stringify(caps));
  annotate('notice', 'Safari capabilities', JSON.stringify(caps));

  const scenarios = [
    ['Chromium → Safari (link)', (c) => linkTransfer(c, safari)],
    ['Safari → Chromium (link)', (c) => linkTransfer(safari, c)],
    ['Chromium → Safari (typed code + symbols)', (c) => manualTransfer(c, safari)],
    ['Chromium → Safari (60 MB)', (c) => bigTransfer(c, safari)],
    ['Safari → Chromium (60 MB)', (c) => bigTransfer(safari, c)],
    // Like Brave on a PC (HTTPS fallback, no direct path) sending to an iPhone.
    ['Chromium over HTTPS → Safari, no direct path', (c) => serverRelayTransfer(c, safari, 'ice=relay&transport=http')],
    ['Safari → Chromium, no direct path', (c) => serverRelayTransfer(safari, c, 'ice=relay')],
    ['Chromium over HTTPS → Safari, Safari drops its connection mid-transfer', (c) => healingTransfer(c, safari)],
  ];
  for (const [title, fn] of scenarios) {
    const ctx = await chromium.newContext();
    const page = await ctx.newPage();
    const chrome = chromiumPeer(page);
    const t = Date.now();
    try {
      const info = await fn(chrome);
      log(`  ✓ ${title} (${Date.now() - t} ms) ${typeof info === 'string' ? info : ''}`);
    } catch (e) {
      failures++;
      let details = e.message;
      for (const p of [safari, chrome]) {
        let lines;
        try { lines = await p.run(inPage.log); } catch (err) { lines = ['(log unavailable: ' + err.message + ')']; }
        details += `\n\n── ${p.name}\n` + lines.join('\n');
      }
      log(`  ✗ ${title}: ${details}`);
      annotate('error', title + ' failed', details);
    }
    await ctx.close();
  }

  await driver.quit();
  await chromium.close();
  server.kill();
  log(failures ? `${failures} Safari scenario(s) failed` : 'all Safari scenarios passed');
  process.exit(failures ? 1 : 0);
})().catch((e) => {
  log('fatal: ' + (e && e.stack || e));
  annotate('error', 'Safari test harness crashed', String(e && e.stack || e));
  process.exit(1);
});

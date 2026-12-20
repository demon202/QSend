/*
 * Static checks (run in CI): JavaScript syntax, JSON validity, and that every
 * place carrying the release version agrees — a mismatch is what lets browsers
 * mix old and new files.
 */
'use strict';

const { execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const read = (f) => fs.readFileSync(path.join(root, f), 'utf8');
let failed = 0;
const fail = (msg) => { failed++; console.error('✗ ' + msg); };
const ok = (msg) => console.log('✓ ' + msg);

for (const f of ['app.js', 'compat.js', 'sw.js', 'server/cloudflare_worker.js', 'server/classic.mjs', 'server/index.js', 'tests/e2e.js', 'tests/check.js']) {
  try {
    const flags = f.endsWith('cloudflare_worker.js') ? ['--input-type=module', '--check'] : ['--check', path.join(root, f)];
    if (f.endsWith('cloudflare_worker.js')) execFileSync(process.execPath, flags, { input: read(f), stdio: ['pipe', 'pipe', 'pipe'] });
    else execFileSync(process.execPath, flags, { stdio: 'pipe' });
    ok('syntax ' + f);
  } catch (e) {
    fail('syntax ' + f + '\n' + (e.stderr ? e.stderr.toString() : e.message));
  }
}

for (const f of ['manifest.json', 'version.json', 'server/package.json', 'tests/package.json']) {
  try { JSON.parse(read(f)); ok('json ' + f); } catch (e) { fail('json ' + f + ': ' + e.message); }
}

const version = JSON.parse(read('version.json')).version;
const checks = [
  ['app.js', /const VERSION = '([^']+)'/],
  ['sw.js', /const VERSION = '([^']+)'/],
  ['index.html', /app\.js\?v=([\w.-]+)/],
  ['index.html', /compat\.js\?v=([\w.-]+)/],
  ['sw.js', /'compat\.js\?v=([\w.-]+)'/],
  ['index.html', /styles\.css\?v=([\w.-]+)/],
  ['index.html', /id="app-version">([\w.-]+)</],
  ['sw.js', /'app\.js\?v=([\w.-]+)'/],
  ['sw.js', /'assets\/styles\.css\?v=([\w.-]+)'/],
];
for (const [file, re] of checks) {
  const m = re.exec(read(file));
  if (!m) fail(`${file}: version marker ${re} not found`);
  else if (m[1] !== version) fail(`${file}: ${m[1]} ≠ version.json ${version}`);
}
if (!failed) ok('version ' + version + ' is consistent everywhere');

// compat.js must run in browsers that can't run app.js (PSP, old phones): old-style JavaScript only.
{
  const code = read('compat.js').replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '');
  const modern = [/=>/, /\bconst\b/, /\blet\b/, /`/, /\bclass\b/, /\.\.\./, /\basync\b/, /\bawait\b/, /\?\./, /\?\?/];
  const found = modern.filter((re) => re.test(code));
  if (found.length) fail('compat.js uses modern syntax old browsers can\'t parse: ' + found.join(' '));
  else ok('compat.js is plain old JavaScript');
}

const html = read('index.html');
const signal = /PROD_SIGNAL_URL = '(wss:\/\/[^']+)'/.exec(read('app.js'));
if (!signal) fail('app.js: PROD_SIGNAL_URL not found');
else {
  const host = signal[1].replace(/^wss:\/\//, '').replace(/\/.*$/, '');
  if (html.indexOf('wss://' + host) === -1 || html.indexOf('https://' + host) === -1) {
    fail(`index.html: the Content-Security-Policy connect-src must allow wss://${host} and https://${host}`);
  } else ok('CSP allows the signaling server ' + host);
}

process.exit(failed ? 1 : 0);

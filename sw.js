/*
 * QSend service worker
 *
 *  • Network first: every page load asks GitHub Pages for the current files,
 *    so a new release is picked up immediately. The cache is only a fallback
 *    for when the device is offline. (QSend 1.x served app.js "cache first"
 *    from a cache whose name never changed, so browsers kept running whatever
 *    version they saw first — the main reason transfers between different
 *    browsers failed.)
 *  • Removes the caches of older versions and reloads pages they served.
 *  • Receives files from the OS share sheet (Android "Share → QSend").
 */
'use strict';

const VERSION = '2.1.0';
const SHELL_CACHE = 'qsend-shell-' + VERSION;
const SHARE_CACHE = 'qsend-share';
const SHELL = [
  './',
  'app.js?v=2.1.0',
  'compat.js?v=2.1.0',
  'assets/styles.css?v=2.1.0',
  'assets/qrcode.js?v=1.4.4',
  'manifest.json',
  'assets/icons/icon.svg',
];

self.addEventListener('install', (event) => {
  self.skipWaiting();
  event.waitUntil(
    caches.open(SHELL_CACHE).then((cache) => Promise.all(SHELL.map((path) =>
      fetch(new Request(path, { cache: 'reload' }))
        .then((res) => (res.ok ? cache.put(path, res) : null))
        .catch(() => null),
    ))),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    const stale = keys.filter((k) => k !== SHELL_CACHE && k !== SHARE_CACHE);
    const fromV1 = stale.some((k) => /^qsend-v\d/.test(k) || k === 'qsend-share-tmp');
    await Promise.all(stale.map((k) => caches.delete(k)));
    await self.clients.claim();
    if (fromV1) reloadPagesSoon();
  })());
});

// Pages that the 1.x worker served are running outdated code: reload them once.
// This must not be part of activate's waitUntil(): a navigation waits for the
// worker to finish activating, so awaiting it there would deadlock.
function reloadPagesSoon() {
  setTimeout(() => {
    self.clients.matchAll({ type: 'window' }).then((pages) => {
      pages.forEach((page) => {
        if (page.navigate) page.navigate(page.url).catch(() => {});
      });
    }).catch(() => {});
  }, 50);
}

self.addEventListener('fetch', (event) => {
  const req = event.request;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return; // signaling server, TURN credentials, etc.

  if (req.method === 'POST' && (url.pathname.endsWith('/share-target') || url.search.indexOf('share-target') !== -1)) {
    event.respondWith(receiveShare(req));
    return;
  }
  if (req.method !== 'GET') return;
  event.respondWith(networkFirst(req));
});

async function networkFirst(req) {
  const url = new URL(req.url);
  // Versioned files (?v=…) may come from the HTTP cache; everything else is revalidated.
  const init = { cache: url.searchParams.has('v') ? 'default' : 'no-cache', credentials: 'same-origin' };
  try {
    let res;
    if (req.mode === 'navigate') {
      res = await fetch(url.href, init);
      // Safari refuses redirected responses for navigations: let the browser follow it.
      if (res.redirected) return Response.redirect(res.url, 302);
    } else {
      res = await fetch(req, init);
    }
    if (res.ok && res.type === 'basic' && !url.searchParams.has('t')) {
      const key = req.mode === 'navigate' ? './' : req;
      const copy = res.clone();
      caches.open(SHELL_CACHE).then((cache) => cache.put(key, copy)).catch(() => {});
    }
    return res;
  } catch (err) {
    const cached = await caches.match(req.mode === 'navigate' ? './' : req, { cacheName: SHELL_CACHE });
    if (cached) return cached;
    if (req.mode === 'navigate') {
      return new Response('<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>QSend — offline</title><body style="background:#060c18;color:#c8dced;font:16px system-ui;padding:2rem">QSend needs an internet connection to connect two devices. Check your connection and reload.</body>', {
        status: 503,
        headers: { 'Content-Type': 'text/html; charset=utf-8' },
      });
    }
    throw err;
  }
}

async function receiveShare(req) {
  const scope = self.registration.scope;
  try {
    const form = await req.formData();
    const files = form.getAll('files').filter((f) => f && typeof f === 'object' && typeof f.size === 'number');
    const cache = await caches.open(SHARE_CACHE);
    for (const key of await cache.keys()) await cache.delete(key);
    let i = 0;
    for (const file of files) {
      await cache.put(new Request(scope + 'shared/' + (i++)), new Response(file, {
        headers: {
          'Content-Type': file.type || 'application/octet-stream',
          'x-name': encodeURIComponent(file.name || 'shared-file'),
          'x-modified': String(file.lastModified || Date.now()),
        },
      }));
    }
  } catch (e) {
    // fall through: open the app anyway
  }
  return Response.redirect(scope + '?shared=1', 303);
}

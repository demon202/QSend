/*
 * QSend service worker
 *
 *  • The page itself is always asked for on the network first, so a new
 *    release is picked up immediately; the cache is only a fallback for when
 *    the device is offline. (QSend 1.x served app.js "cache first" from a
 *    cache whose name never changed, so browsers kept running whatever
 *    version they saw first — the main reason transfers between different
 *    browsers failed.)
 *  • Files with a version in their address (app.js?v=…) belong to exactly the
 *    page that names them, so they come from the cache right away. They are
 *    still compared in the background, in case somebody changes a file
 *    without giving it a new version: the next visit then has it.
 *  • Nothing is written to disk again unless it changed.
 *  • Removes the caches of older versions and reloads pages they served.
 *  • Receives files from the OS share sheet (Android "Share → QSend").
 */
'use strict';

const VERSION = '2.2.0';
const SHELL_CACHE = 'qsend-shell-' + VERSION;
const SHARE_CACHE = 'qsend-share';
const FONT_CACHE = 'qsend-fonts'; // the fonts stay the same from release to release
const SHELL = [
  './',
  'app.js?v=2.2.0',
  'compat.js?v=2.2.0',
  'assets/styles.css?v=2.2.0',
  'manifest.json',
  'assets/icons/icon.svg',
];

const isVersioned = (url) => new URL(url, self.location.href).searchParams.has('v');
const isFont = (url) => new URL(url, self.location.href).pathname.indexOf('/assets/fonts/') !== -1;

self.addEventListener('install', (event) => {
  self.skipWaiting();
  event.waitUntil(
    caches.open(SHELL_CACHE).then((cache) => Promise.all(SHELL.map((path) =>
      // The page has just loaded the versioned files: take them from the browser's cache, not the network.
      fetch(new Request(path, { cache: isVersioned(path) ? 'default' : 'no-cache' }))
        .then((res) => (res.ok ? cache.put(path, res) : null))
        .catch(() => null),
    ))),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    const stale = keys.filter((k) => k !== SHELL_CACHE && k !== SHARE_CACHE && k !== FONT_CACHE);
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
  event.respondWith(req.mode !== 'navigate' && (isVersioned(req.url) || isFont(req.url)) ? cacheFirst(event) : networkFirst(event));
});

const cacheFor = (url) => (isFont(url) ? FONT_CACHE : SHELL_CACHE);

async function cacheFirst(event) {
  const req = event.request;
  const hit = await caches.match(req, { cacheName: cacheFor(req.url) }).catch(() => null);
  if (!hit) return networkFirst(event);
  if (isVersioned(req.url)) {
    event.waitUntil(fetch(req.url, { cache: 'default', credentials: 'same-origin' }).then((res) => keep(req, res)).catch(() => {}));
  }
  return hit;
}

async function networkFirst(event) {
  const req = event.request;
  const url = new URL(req.url);
  // Versioned files and fonts may come from the browser's own cache; everything else is revalidated.
  const init = { cache: isVersioned(url) || isFont(url) ? 'default' : 'no-cache', credentials: 'same-origin' };
  try {
    let res;
    if (req.mode === 'navigate') {
      res = await fetch(url.href, init);
      // Safari refuses redirected responses for navigations: let the browser follow it.
      if (res.redirected) return Response.redirect(res.url, 302);
    } else {
      res = await fetch(req, init);
    }
    if (!url.searchParams.has('t')) event.waitUntil(keep(req.mode === 'navigate' ? './' : req, res.clone()).catch(() => {}));
    return res;
  } catch (err) {
    const cached = await caches.match(req.mode === 'navigate' ? './' : req, { cacheName: cacheFor(req.url) });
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

/** Store a response for later — unless the same one is stored already (that would only wear the disk). */
async function keep(key, res) {
  const unchanged = (old) => ['etag', 'last-modified'].some((h) => old.headers.get(h) && old.headers.get(h) === res.headers.get(h));
  if (!res.ok || res.type !== 'basic') return;
  const cache = await caches.open(cacheFor(key.url || key));
  const old = await cache.match(key);
  if (old && unchanged(old)) {
    if (res.body && res.body.cancel) await res.body.cancel();
    return;
  }
  await cache.put(key, res);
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

/**
 * QSend local / self-hosted server (Node.js)
 *
 *   • Serves the app (the repository root) for local development.
 *   • Implements the same signaling protocol as cloudflare_worker.js,
 *     so everything can be tested without Cloudflare.
 *
 *   cd server && npm install && npm start      →  http://localhost:8080
 *
 * For production use the Cloudflare Worker, or run this behind HTTPS
 * (browsers only allow WebCrypto/WebRTC on secure origins) and point
 * PROD_SIGNAL_URL in app.js at it.
 *
 * Environment variables
 *   PORT               default 8080
 *   ALLOWED_ORIGINS    comma separated, "*" (default) allows any page
 *   ICE_SERVERS_JSON   JSON array of RTCIceServer objects returned by /ice
 *   CACHE_MAX_AGE      seconds of Cache-Control for static files (default 0)
 */
'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = Number(process.env.PORT || 8080);
const ROOT = path.resolve(__dirname, '..');
const PROTO = 2;
const WAIT_TTL_MS = 15 * 60 * 1000;
const SESSION_TTL_MS = 3 * 60 * 60 * 1000;
const RESUME_GRACE_MS = Number(process.env.RESUME_GRACE_MS || 3 * 60 * 1000);
const MAX_MESSAGE_CHARS = 64 * 1024;
const CACHE_MAX_AGE = Number(process.env.CACHE_MAX_AGE || 0);
const ALLOWED_ORIGINS = String(process.env.ALLOWED_ORIGINS || '*').split(',').map((s) => s.trim()).filter(Boolean);
const ICE_SERVERS = process.env.ICE_SERVERS_JSON
  ? JSON.parse(process.env.ICE_SERVERS_JSON)
  : [{ urls: ['stun:stun.cloudflare.com:3478', 'stun:stun.l.google.com:19302'] }];

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
  '.md': 'text/plain; charset=utf-8',
};

/** code → { code, createdAt, expiresAt, senderToken, receiverToken, idleSince, sockets:Set, timer } */
const rooms = new Map();

// ── HTTP: static files, /health, /ice ─────────────────────────────
const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const origin = req.headers.origin;
  const cors = origin && originAllowed(origin) ? { 'Access-Control-Allow-Origin': origin, Vary: 'Origin' } : {};

  if (req.method === 'OPTIONS') {
    res.writeHead(204, { ...cors, 'Access-Control-Allow-Methods': 'GET', 'Access-Control-Max-Age': '86400' });
    return res.end();
  }
  if (url.pathname === '/health') return sendJson(res, { ok: true, proto: PROTO, rooms: rooms.size }, cors);
  if (url.pathname === '/ice') {
    const relay = ICE_SERVERS.some((s) => [].concat(s.urls).some((u) => /^turns?:/.test(u)));
    return sendJson(res, { iceServers: ICE_SERVERS, relay }, cors);
  }
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405);
    return res.end();
  }
  serveStatic(decodeURIComponent(url.pathname), req, res);
});

function serveStatic(pathname, req, res) {
  let rel = pathname.replace(/^\/+/, '');
  if (rel === '' || rel.endsWith('/')) rel += 'index.html';
  const file = path.resolve(ROOT, rel);
  const parts = path.relative(ROOT, file).split(path.sep);
  const forbidden = file !== ROOT && !file.startsWith(ROOT + path.sep);
  if (forbidden || parts.some((p) => p.startsWith('.') || p === 'node_modules')) {
    res.writeHead(404);
    return res.end('Not found');
  }
  fs.stat(file, (err, st) => {
    if (err || !st.isFile()) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      return res.end('Not found');
    }
    res.writeHead(200, {
      'Content-Type': MIME[path.extname(file).toLowerCase()] || 'application/octet-stream',
      'Content-Length': st.size,
      'Cache-Control': CACHE_MAX_AGE ? `max-age=${CACHE_MAX_AGE}` : 'no-cache',
      'Last-Modified': st.mtime.toUTCString(),
    });
    if (req.method === 'HEAD') return res.end();
    fs.createReadStream(file).pipe(res);
  });
}

// ── WebSocket signaling ───────────────────────────────────────────
const wss = new WebSocketServer({ server, maxPayload: MAX_MESSAGE_CHARS * 4 });

wss.on('connection', (ws, req) => {
  const url = new URL(req.url, 'http://localhost');
  const origin = req.headers.origin;
  ws.isAlive = true;
  ws.on('pong', () => { ws.isAlive = true; });
  ws.on('error', () => {});

  if (origin && !originAllowed(origin)) return reject(ws, 'Origin not allowed.', 'origin');

  const role = url.searchParams.get('role');
  const version = Number(url.searchParams.get('v') || 0);
  const code = url.searchParams.get('code');
  const token = url.searchParams.get('token') || '';

  if (version !== PROTO || (role !== 'send' && role !== 'recv')) {
    return reject(ws, 'QSend has been updated. Please reload this page (on a phone: close the tab and open it again) and try once more.', 'outdated');
  }
  if (code !== null && !/^\d{6}$/.test(code)) return reject(ws, 'That code is not valid.', 'bad-code');
  if (role === 'recv' && !code) return reject(ws, 'Missing code.', 'bad-code');
  if (role === 'send' && code && !token) return reject(ws, 'Missing session token.', 'bad-request');

  // New session
  if (role === 'send' && !code) {
    let newCode;
    do { newCode = String(crypto.randomInt(100000, 1000000)); } while (rooms.has(newCode));
    const now = Date.now();
    const room = {
      code: newCode,
      createdAt: now,
      expiresAt: now + WAIT_TTL_MS,
      senderToken: randomToken(),
      receiverToken: null,
      idleSince: null,
      sockets: new Set(),
      timer: null,
    };
    rooms.set(newCode, room);
    schedule(room);
    return attach(ws, room, 'sender', room.senderToken);
  }

  const room = rooms.get(code);
  if (!room || Date.now() >= room.expiresAt) {
    if (room) destroy(room, 'expired');
    return reject(ws, 'This code has expired, or the sender closed QSend. Ask for a new code.', 'not-found');
  }
  const r = role === 'send' ? 'sender' : 'receiver';

  // Resume after a dropped connection
  if (token) {
    const expected = r === 'sender' ? room.senderToken : room.receiverToken;
    if (!expected || !safeEqual(token, expected)) {
      return reject(ws, 'This session can no longer be resumed. Start a new one.', 'bad-token');
    }
    room.idleSince = null;
    schedule(room);
    for (const s of room.sockets) {
      if (s.role === r && s.token === token) {
        s.replaced = true;
        try { s.close(4001, 'replaced'); } catch (e) { /* ignore */ }
      }
    }
    attach(ws, room, r, token);
    send(ws, { type: 'resumed', code: room.code, paired: !!room.receiverToken, peer: online(room, other(r)) > 0 });
    if (r === 'receiver') sendTo(room, 'sender', { type: 'peer-joined', resumed: true });
    else sendTo(room, 'receiver', { type: 'peer-resumed' });
    return undefined;
  }

  if (r !== 'receiver') return reject(ws, 'Bad request.', 'bad-request');
  if (room.receiverToken) {
    return reject(ws, 'Another device has already connected with this code. Ask the sender for a new one.', 'busy');
  }
  return attach(ws, room, 'receiver', null);
});

function attach(ws, room, role, token) {
  ws.room = room;
  ws.role = role;
  ws.token = token;
  room.sockets.add(ws);
  ws.on('message', (data, isBinary) => onMessage(ws, data, isBinary));
  ws.on('close', () => onClose(ws));
}

function onMessage(ws, data, isBinary) {
  if (isBinary) return;
  const text = data.toString('utf8');
  if (text === 'ping') {
    try { ws.send('pong'); } catch (e) { /* ignore */ }
    return;
  }
  if (text.length > MAX_MESSAGE_CHARS) return send(ws, { type: 'error', message: 'Message too large.' });
  let msg;
  try { msg = JSON.parse(text); } catch (e) { return; }
  if (!msg || typeof msg.type !== 'string') return;

  const room = ws.room;
  if (!rooms.has(room.code) || Date.now() >= room.expiresAt) {
    send(ws, { type: 'session-expired', reason: 'expired' });
    try { ws.close(4002, 'expired'); } catch (e) { /* ignore */ }
    if (rooms.has(room.code)) destroy(room, 'expired');
    return;
  }

  switch (msg.type) {
    case 'create':
      if (ws.role !== 'sender') return send(ws, { type: 'error', message: 'Bad request.' });
      return send(ws, { type: 'created', code: room.code, token: room.senderToken, proto: PROTO, expiresAt: room.expiresAt });

    case 'join':
      if (ws.role !== 'receiver') return send(ws, { type: 'error', message: 'Bad request.' });
      if (String(msg.code) !== room.code) return send(ws, { type: 'error', message: 'Wrong code.', code: 'bad-code' });
      if (room.receiverToken && ws.token !== room.receiverToken) {
        send(ws, { type: 'error', message: 'Another device has already connected with this code. Ask the sender for a new one.', code: 'busy' });
        try { ws.close(4003, 'busy'); } catch (e) { /* ignore */ }
        return undefined;
      }
      if (!room.receiverToken) {
        room.receiverToken = randomToken();
        room.pairedAt = Date.now();
        room.expiresAt = Date.now() + SESSION_TTL_MS;
        ws.token = room.receiverToken;
        schedule(room);
      }
      send(ws, { type: 'joined', token: room.receiverToken, proto: PROTO, peer: online(room, 'sender') > 0 });
      sendTo(room, 'sender', { type: 'peer-joined', app: typeof msg.app === 'string' ? msg.app.slice(0, 24) : null });
      return undefined;

    case 'offer':
    case 'answer':
    case 'ice':
      if (msg.type === 'offer' && ws.role !== 'sender') return undefined;
      if (msg.type === 'answer' && ws.role !== 'receiver') return undefined;
      if (ws.role === 'receiver' && (!room.receiverToken || ws.token !== room.receiverToken)) return undefined;
      sendTo(room, other(ws.role), msg);
      return undefined;

    case 'done':
      destroy(room, 'closed');
      return undefined;

    default:
      return send(ws, { type: 'error', message: 'Unknown message type.' });
  }
}

function onClose(ws) {
  const room = ws.room;
  if (!room) return;
  room.sockets.delete(ws);
  if (ws.replaced || !rooms.has(room.code)) return;
  if (ws.role === 'receiver' && (!room.receiverToken || ws.token !== room.receiverToken)) return;
  const sameDevice = [...room.sockets].some((s) => s.role === ws.role && s.token === ws.token);
  if (sameDevice) return;
  sendTo(room, other(ws.role), { type: 'peer-disconnected' });
  if (room.sockets.size === 0) {
    room.idleSince = Date.now();
    schedule(room);
  }
}

function schedule(room) {
  clearTimeout(room.timer);
  let at = room.expiresAt;
  if (room.idleSince) at = Math.min(at, room.idleSince + RESUME_GRACE_MS);
  room.timer = setTimeout(() => {
    const now = Date.now();
    if (now >= room.expiresAt || (room.idleSince && now >= room.idleSince + RESUME_GRACE_MS)) destroy(room, 'expired');
    else schedule(room);
  }, Math.max(0, Math.min(at - Date.now(), 2 ** 31 - 1)));
}

function destroy(room, reason) {
  clearTimeout(room.timer);
  rooms.delete(room.code);
  for (const s of room.sockets) {
    send(s, { type: 'session-expired', reason });
    try { s.close(4002, reason); } catch (e) { /* ignore */ }
  }
  room.sockets.clear();
}

function online(room, role) {
  let n = 0;
  for (const s of room.sockets) {
    if (s.role !== role || s.readyState !== 1) continue;
    if (role === 'receiver' && s.token !== room.receiverToken) continue;
    n++;
  }
  return n;
}

function sendTo(room, role, obj) {
  for (const s of room.sockets) {
    if (s.role !== role) continue;
    if (role === 'receiver' && (!room.receiverToken || s.token !== room.receiverToken)) continue;
    send(s, obj);
  }
}

function send(ws, obj) {
  if (ws.readyState !== 1) return;
  try { ws.send(JSON.stringify(obj)); } catch (e) { /* ignore */ }
}

function reject(ws, message, code) {
  send(ws, { type: 'error', message, code });
  try { ws.close(4000, code); } catch (e) { /* ignore */ }
}

function other(role) {
  return role === 'sender' ? 'receiver' : 'sender';
}

function randomToken() {
  return crypto.randomBytes(18).toString('base64url');
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function originAllowed(origin) {
  if (!origin || ALLOWED_ORIGINS.includes('*')) return true;
  return ALLOWED_ORIGINS.some((pattern) => {
    if (pattern.endsWith(':*')) {
      const prefix = pattern.slice(0, -1);
      return origin.startsWith(prefix) && /^\d{1,5}$/.test(origin.slice(prefix.length));
    }
    return origin === pattern;
  });
}

function sendJson(res, obj, headers) {
  res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers });
  res.end(JSON.stringify(obj));
}

// Drop dead TCP connections (protocol-level ping, separate from the app's "ping" text).
const heartbeat = setInterval(() => {
  for (const ws of wss.clients) {
    if (ws.isAlive === false) { ws.terminate(); continue; }
    ws.isAlive = false;
    try { ws.ping(); } catch (e) { /* ignore */ }
  }
}, 30000);

server.listen(PORT, () => {
  console.log(`QSend running at http://localhost:${PORT}  (signaling protocol v${PROTO})`);
});

function shutdown() {
  clearInterval(heartbeat);
  for (const room of rooms.values()) destroy(room, 'server-restart');
  wss.close();
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 1000).unref();
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);

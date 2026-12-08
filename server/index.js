/**
 * QSend local / self-hosted server (Node.js)
 *
 *   • Serves the app (the repository root) for local development.
 *   • Implements the same signaling protocol as cloudflare_worker.js —
 *     WebSocket and the HTTPS long-polling fallback — so everything can be
 *     tested without Cloudflare.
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
 *   ICE_SERVERS_JSON   JSON array of RTCIceServer objects handed to clients
 *   CACHE_MAX_AGE      seconds of Cache-Control for static files (default 0)
 *   NO_WEBSOCKET=1     refuse WebSocket upgrades (tests the HTTPS fallback)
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
const MAX_HTTP_BODY = 256 * 1024;
const POLL_WAIT_MS = Number(process.env.POLL_WAIT_MS || 20 * 1000);
const HTTP_PRESENCE_MS = 45 * 1000;
const MAILBOX_LIMIT = 200;
const SIGNALING_TYPES = ['offer', 'answer', 'ice'];
const CACHE_MAX_AGE = Number(process.env.CACHE_MAX_AGE || 0);
const NO_WEBSOCKET = process.env.NO_WEBSOCKET === '1';
const ALLOWED_ORIGINS = String(process.env.ALLOWED_ORIGINS || '*').split(',').map((s) => s.trim()).filter(Boolean);
const ICE = {
  iceServers: process.env.ICE_SERVERS_JSON
    ? JSON.parse(process.env.ICE_SERVERS_JSON)
    : [{ urls: ['stun:stun.cloudflare.com:3478', 'stun:stun.l.google.com:19302'] }],
};
ICE.relay = ICE.iceServers.some((s) => [].concat(s.urls).some((u) => /^turns?:/.test(u)));

const MSG = {
  outdated: 'QSend has been updated. Please reload this page (on a phone: close the tab and open it again) and try once more.',
  ended: 'This code has expired, or the sender closed QSend. Ask for a new code.',
  busy: 'Another device has already connected with this code. Ask the sender for a new one.',
  badToken: 'This session can no longer be resumed. Start a new one.',
};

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

/**
 * code → { code, createdAt, expiresAt, senderToken, receiverToken, idleSince,
 *          sockets:Set, timer, mail:{sender,receiver}, waiters:{…}, seen:{…} }
 */
const rooms = new Map();

// ── HTTP: static files, /health, /ice, /h/* ───────────────────────
const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const origin = req.headers.origin;
  const cors = origin && originAllowed(origin) ? { 'Access-Control-Allow-Origin': origin, Vary: 'Origin' } : {};

  if (req.method === 'OPTIONS') {
    res.writeHead(204, { ...cors, 'Access-Control-Allow-Methods': 'GET, POST', 'Access-Control-Allow-Headers': 'Content-Type', 'Access-Control-Max-Age': '86400' });
    return res.end();
  }
  if (url.pathname === '/health') return sendJson(res, 200, { ok: true, proto: PROTO, rooms: rooms.size, transports: NO_WEBSOCKET ? ['http'] : ['websocket', 'http'] }, cors);
  if (url.pathname === '/ice') return sendJson(res, 200, ICE, cors);
  if (url.pathname.startsWith('/h/')) {
    if (origin && !originAllowed(origin)) return sendJson(res, 403, { error: 'This page is not allowed to use this server.', code: 'origin' }, cors);
    if (req.method !== 'POST') return sendJson(res, 405, { error: 'Use POST.', code: 'bad-request' }, cors);
    return readBody(req, (err, text) => {
      if (err) return sendJson(res, 413, { error: 'Request too large.', code: 'bad-request' }, cors);
      let body;
      try { body = JSON.parse(text || '{}'); } catch (e) { body = null; }
      if (!body || typeof body !== 'object') return sendJson(res, 400, { error: 'Bad request.', code: 'bad-request' }, cors);
      handleHttp(url.pathname.slice(3), body, req, res, cors).catch(() => sendJson(res, 500, { error: 'Server error.' }, cors));
      return undefined;
    });
  }
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405);
    return res.end();
  }
  return serveStatic(decodeURIComponent(url.pathname), req, res);
});

function readBody(req, cb) {
  let text = '';
  let failed = false;
  req.setEncoding('utf8');
  req.on('data', (chunk) => {
    text += chunk;
    if (text.length > MAX_HTTP_BODY && !failed) {
      failed = true;
      cb(new Error('too large'));
      req.destroy();
    }
  });
  req.on('end', () => { if (!failed) cb(null, text); });
}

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
    return fs.createReadStream(file).pipe(res);
  });
}

// ── Room helpers (shared by both transports) ──────────────────────
function newRoom() {
  let code;
  do { code = String(crypto.randomInt(100000, 1000000)); } while (rooms.has(code));
  const now = Date.now();
  const room = {
    code,
    createdAt: now,
    expiresAt: now + WAIT_TTL_MS,
    senderToken: randomToken(),
    receiverToken: null,
    idleSince: null,
    sockets: new Set(),
    timer: null,
    mail: { sender: { seq: 0, items: [] }, receiver: { seq: 0, items: [] } },
    waiters: { sender: [], receiver: [] },
    seen: { sender: 0, receiver: 0 },
  };
  rooms.set(code, room);
  schedule(room);
  return room;
}

function liveRoom(code) {
  const room = rooms.get(code);
  if (room && Date.now() >= room.expiresAt) {
    destroy(room, 'expired');
    return null;
  }
  return room || null;
}

function pair(room) {
  room.receiverToken = randomToken();
  room.pairedAt = Date.now();
  room.expiresAt = Date.now() + SESSION_TTL_MS;
  schedule(room);
}

function authorized(room, role, token) {
  const expected = role === 'sender' ? room.senderToken : room.receiverToken;
  return !!expected && typeof token === 'string' && safeEqual(token, expected);
}

/** Messages for a side go over its WebSocket if it has one, otherwise into its mailbox. */
function deliver(room, role, msg) {
  if (sendTo(room, role, msg) > 0) return;
  const box = room.mail[role];
  box.seq++;
  box.items.push({ seq: box.seq, msg });
  if (box.items.length > MAILBOX_LIMIT) box.items.splice(0, box.items.length - MAILBOX_LIMIT);
  const waiting = room.waiters[role];
  room.waiters[role] = [];
  waiting.forEach((wake) => wake());
}

function relay(room, fromRole, msg) {
  if (!msg || typeof msg !== 'object' || SIGNALING_TYPES.indexOf(msg.type) === -1) return;
  if (msg.type === 'offer' && fromRole !== 'sender') return;
  if (msg.type === 'answer' && fromRole !== 'receiver') return;
  if (fromRole === 'receiver' && !room.receiverToken) return;
  deliver(room, other(fromRole), msg);
}

// ── HTTP long polling ─────────────────────────────────────────────
async function handleHttp(op, body, req, res, cors) {
  const reply = (status, obj) => sendJson(res, status, obj, cors);
  if (['create', 'join', 'send', 'poll', 'leave'].indexOf(op) === -1) return reply(404, { error: 'Not found.', code: 'bad-request' });
  if ((op === 'create' || op === 'join') && Number(body.v) !== PROTO) return reply(400, { error: MSG.outdated, code: 'outdated' });
  const now = Date.now();

  if (op === 'create') {
    const room = newRoom();
    room.seen.sender = now;
    return reply(200, { code: room.code, token: room.senderToken, proto: PROTO, expiresAt: room.expiresAt, ice: ICE });
  }

  const code = String(body.code || '');
  if (!/^\d{6}$/.test(code)) return reply(400, { error: 'That code is not valid.', code: 'bad-code' });
  let room = liveRoom(code);
  if (!room) return reply(404, { error: MSG.ended, code: 'not-found' });

  if (op === 'join') {
    const resuming = !!room.receiverToken;
    if (resuming && !authorized(room, 'receiver', body.token)) return reply(409, { error: MSG.busy, code: 'busy' });
    if (!resuming) pair(room);
    room.seen.receiver = now;
    deliver(room, 'sender', resuming
      ? { type: 'peer-joined', resumed: true }
      : { type: 'peer-joined', app: typeof body.app === 'string' ? body.app.slice(0, 24) : null });
    return reply(200, { token: room.receiverToken, proto: PROTO, peer: online(room, 'sender') > 0, ice: ICE });
  }

  const role = body.role === 'send' ? 'sender' : body.role === 'recv' ? 'receiver' : null;
  if (!role || !authorized(room, role, body.token)) return reply(403, { error: MSG.badToken, code: 'bad-token' });
  const away = now - room.seen[role] > HTTP_PRESENCE_MS;
  room.seen[role] = now;
  if (room.idleSince) {
    room.idleSince = null;
    schedule(room);
  }

  if (op === 'send') {
    const msgs = Array.isArray(body.msgs) ? body.msgs.slice(0, 50) : [];
    for (const msg of msgs) {
      if (msg && msg.type === 'done') {
        destroy(room, 'closed');
        return reply(200, { ok: true });
      }
      relay(room, role, msg);
    }
    return reply(200, { ok: true });
  }

  if (op === 'leave') {
    destroy(room, 'closed');
    return reply(200, { ok: true });
  }

  // poll
  if (away) {
    if (role === 'receiver' && room.receiverToken) deliver(room, 'sender', { type: 'peer-joined', resumed: true });
    else if (role === 'sender' && room.receiverToken) deliver(room, 'receiver', { type: 'peer-resumed' });
  }
  const after = Number(body.after) || 0;
  const box = room.mail[role];
  box.items = box.items.filter((i) => i.seq > after);
  if (!box.items.length && body.wait !== 0) {
    await new Promise((resolve) => {
      const timer = setTimeout(resolve, POLL_WAIT_MS);
      room.waiters[role].push(() => { clearTimeout(timer); resolve(); });
      res.on('close', () => { clearTimeout(timer); resolve(); }); // client went away
    });
    room.seen[role] = Date.now();
    room = liveRoom(code);
    if (!room) return reply(404, { error: MSG.ended, code: 'not-found' });
  }
  return reply(200, { msgs: room.mail[role].items, peer: online(room, other(role)) > 0 });
}

// ── WebSocket signaling ───────────────────────────────────────────
const wss = new WebSocketServer({ noServer: true, maxPayload: MAX_MESSAGE_CHARS * 4 });

server.on('upgrade', (req, socket, head) => {
  if (NO_WEBSOCKET) {
    socket.destroy(); // behave like a network that breaks WebSockets
    return;
  }
  wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req));
});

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

  if (version !== PROTO || (role !== 'send' && role !== 'recv')) return reject(ws, MSG.outdated, 'outdated');
  if (code !== null && !/^\d{6}$/.test(code)) return reject(ws, 'That code is not valid.', 'bad-code');
  if (role === 'recv' && !code) return reject(ws, 'Missing code.', 'bad-code');
  if (role === 'send' && code && !token) return reject(ws, 'Missing session token.', 'bad-request');

  // New session
  if (role === 'send' && !code) {
    const room = newRoom();
    return attach(ws, room, 'sender', room.senderToken);
  }

  const room = liveRoom(code);
  if (!room) return reject(ws, MSG.ended, 'not-found');
  const r = role === 'send' ? 'sender' : 'receiver';

  // Resume after a dropped connection
  if (token) {
    if (!authorized(room, r, token)) return reject(ws, MSG.badToken, 'bad-token');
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
    // Hand over what arrived while it was away (signaling only; presence news is stale by now).
    const box = room.mail[r];
    for (const item of box.items) if (item.msg && SIGNALING_TYPES.indexOf(item.msg.type) !== -1) send(ws, item.msg);
    box.items = [];
    if (r === 'receiver') deliver(room, 'sender', { type: 'peer-joined', resumed: true });
    else if (room.receiverToken) deliver(room, 'receiver', { type: 'peer-resumed' });
    return undefined;
  }

  if (r !== 'receiver') return reject(ws, 'Bad request.', 'bad-request');
  if (room.receiverToken) return reject(ws, MSG.busy, 'busy');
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
      return send(ws, { type: 'created', code: room.code, token: room.senderToken, proto: PROTO, expiresAt: room.expiresAt, ice: ICE });

    case 'join':
      if (ws.role !== 'receiver') return send(ws, { type: 'error', message: 'Bad request.' });
      if (String(msg.code) !== room.code) return send(ws, { type: 'error', message: 'Wrong code.', code: 'bad-code' });
      if (room.receiverToken && ws.token !== room.receiverToken) {
        send(ws, { type: 'error', message: MSG.busy, code: 'busy' });
        try { ws.close(4003, 'busy'); } catch (e) { /* ignore */ }
        return undefined;
      }
      if (!room.receiverToken) {
        pair(room);
        ws.token = room.receiverToken;
      }
      send(ws, { type: 'joined', token: room.receiverToken, proto: PROTO, peer: online(room, 'sender') > 0, ice: ICE });
      deliver(room, 'sender', { type: 'peer-joined', app: typeof msg.app === 'string' ? msg.app.slice(0, 24) : null });
      return undefined;

    case 'offer':
    case 'answer':
    case 'ice':
      if (ws.role === 'receiver' && (!room.receiverToken || ws.token !== room.receiverToken)) return undefined;
      relay(room, ws.role, msg);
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
  deliver(room, other(ws.role), { type: 'peer-disconnected' });
  if (room.sockets.size === 0 && online(room, 'sender') + online(room, 'receiver') === 0) {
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
  for (const role of ['sender', 'receiver']) {
    const waiting = room.waiters[role];
    room.waiters[role] = [];
    waiting.forEach((wake) => wake());
  }
}

function online(room, role) {
  let n = 0;
  for (const s of room.sockets) {
    if (s.role !== role || s.readyState !== 1) continue;
    if (role === 'receiver' && s.token !== room.receiverToken) continue;
    n++;
  }
  if (Date.now() - room.seen[role] < HTTP_PRESENCE_MS && (role === 'sender' || room.receiverToken)) n++;
  return n;
}

/** Sends to the side's open WebSockets; returns how many got it. */
function sendTo(room, role, obj) {
  let n = 0;
  for (const s of room.sockets) {
    if (s.role !== role || s.readyState !== 1) continue;
    if (role === 'receiver' && (!room.receiverToken || s.token !== room.receiverToken)) continue;
    send(s, obj);
    n++;
  }
  return n;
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

function sendJson(res, status, obj, headers) {
  if (res.headersSent || res.writableEnded) return;
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers });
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
  console.log(`QSend running at http://localhost:${PORT}  (signaling protocol v${PROTO}${NO_WEBSOCKET ? ', WebSockets disabled' : ''})`);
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

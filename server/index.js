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
 * QSend Classic (classic.mjs, shared with the worker) is served at /c for old
 * devices; its files are kept in memory until the session ends.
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
 *
 * Fault injection for the end-to-end tests
 *   FLAKY_WS=n         drop the first n new WebSocket sessions right after they open
 *   FLAKY_HTTP=n       fail the first n create/join requests (network error, then 503)
 *   LOSE_JOIN_REPLY=n  pair the first n receivers, but lose the answer to their join
 *   LOG_RELAY=1        log where every batch of relayed records goes
 */
'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Readable } = require('stream');
const { WebSocketServer } = require('ws');

let classic = null; // classic.mjs (an ES module), loaded before the server starts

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
const RELAY_NOTICES = ['relay-open', 'relay-broken'];
const CLASSIC_NOTICES = ['classic-join', 'classic-allowed', 'classic-got', 'classic-error', 'classic-ready', 'classic-denied'];
const RELAY_MAX_UPLOAD = 4 * 1024 * 1024;   // largest relay upload or WebSocket message
const RELAY_MAX_POLL = 4 * 1024 * 1024;     // most relay bytes one poll returns
const RELAY_MAX_QUEUED = 32 * 1024 * 1024;  // relay bytes waiting for one side (memory is 128 MB)
const REC_HDR = 9;
const CACHE_MAX_AGE = Number(process.env.CACHE_MAX_AGE || 0);
const NO_WEBSOCKET = process.env.NO_WEBSOCKET === '1';
const faults = {
  ws: Number(process.env.FLAKY_WS || 0),
  http: Number(process.env.FLAKY_HTTP || 0),
  httpSeen: 0,
  joinReply: Number(process.env.LOSE_JOIN_REPLY || 0),
};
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
  retry: 'The QSend server is busy for a moment. Please try again.',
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
/** code → { reason, at }: rooms that ended recently, so the other device learns why. */
const ended = new Map();

function endedInfo(code) {
  const e = ended.get(code);
  if (e && Date.now() - e.at < 10 * 60 * 1000) return e;
  ended.delete(code);
  return null;
}

// ── HTTP: static files, /health, /ice, /h/* ───────────────────────
const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const origin = req.headers.origin;
  const cors = origin && originAllowed(origin) ? { 'Access-Control-Allow-Origin': origin, Vary: 'Origin' } : {};

  if (req.method === 'OPTIONS') {
    res.writeHead(204, { ...cors, 'Access-Control-Allow-Methods': 'GET, POST', 'Access-Control-Allow-Headers': 'Content-Type', 'Access-Control-Max-Age': '86400' });
    return res.end();
  }
  if (url.pathname === '/c' || url.pathname.startsWith('/c/')) {
    handleClassic(req, res, url).catch((e) => {
      if (process.env.LOG_HTTP) console.log('[classic] failed:', e && e.stack);
      if (!res.headersSent) sendWeb(res, classic.classicProblem(MSG.retry, 503, classicView(req)), req.method).catch(() => {});
      else res.destroy();
    });
    return undefined;
  }
  if (url.pathname === '/health') return sendJson(res, 200, { ok: true, proto: PROTO, relay: ICE.relay, serverRelay: true, rooms: rooms.size, transports: NO_WEBSOCKET ? ['http'] : ['websocket', 'http'] }, cors);
  if (url.pathname === '/ice') return sendJson(res, 200, ICE, cors);
  if (url.pathname.startsWith('/h/')) {
    if (origin && !originAllowed(origin)) return sendJson(res, 403, { error: 'This page is not allowed to use this server.', code: 'origin' }, cors);
    if (req.method !== 'POST') return sendJson(res, 405, { error: 'Use POST.', code: 'bad-request' }, cors);
    if (url.pathname === '/h/rsend') {
      return readRaw(req, RELAY_MAX_UPLOAD + 65536, (err, buf) => {
        if (err) return sendJson(res, 413, { error: 'Request too large.', code: 'bad-request' }, cors);
        return relayUpload(url.searchParams.get('code') || '', buf, res, cors);
      });
    }
    if (url.pathname === '/h/cput') {
      return readRaw(req, classic.CLASSIC.PIECE + 65536, (err, buf) => {
        if (err) return sendJson(res, 413, { error: 'Request too large.', code: 'bad-request' }, cors);
        const code = url.searchParams.get('code') || '';
        if (!/^\d{6}$/.test(code)) return sendJson(res, 400, { error: 'That code is not valid.', code: 'bad-code' }, cors);
        const request = new Request('http://localhost/h/cput', { method: 'POST', body: buf });
        classic.classicPiece(request, classicCtx(code))
          .then((response) => sendWeb(res, response, 'POST', cors))
          .catch(() => sendJson(res, 503, { error: MSG.retry, code: 'retry' }, cors));
        return undefined;
      });
    }
    return readBody(req, (err, text) => {
      if (err) return sendJson(res, 413, { error: 'Request too large.', code: 'bad-request' }, cors);
      let body;
      try { body = JSON.parse(text || '{}'); } catch (e) { body = null; }
      if (!body || typeof body !== 'object') return sendJson(res, 400, { error: 'Bad request.', code: 'bad-request' }, cors);
      handleHttp(url.pathname.slice(3), body, req, res, cors).catch(() => sendJson(res, 503, { error: MSG.retry, code: 'retry' }, cors));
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

function readRaw(req, limit, cb) {
  const chunks = [];
  let size = 0;
  let failed = false;
  req.on('data', (chunk) => {
    size += chunk.length;
    if (size > limit && !failed) {
      failed = true;
      cb(new Error('too large'));
      req.destroy();
      return;
    }
    chunks.push(chunk);
  });
  req.on('end', () => { if (!failed) cb(null, Buffer.concat(chunks, size)); });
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
function freeCode() {
  let code;
  do { code = String(crypto.randomInt(100000, 1000000)); } while (rooms.has(code));
  return code;
}

function newRoom(wanted) {
  const code = wanted && !rooms.has(wanted) ? wanted : freeCode();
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
    relay: null,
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

function pair(room, jid) {
  room.receiverToken = randomToken();
  room.receiverJid = validJid(jid);
  room.pairedAt = Date.now();
  room.expiresAt = Date.now() + SESSION_TTL_MS;
  schedule(room);
}

function authorized(room, role, token) {
  const expected = role === 'sender' ? room.senderToken : room.receiverToken;
  return !!expected && typeof token === 'string' && safeEqual(token, expected);
}

/** The device that paired is joining again because it never got the answer. */
function sameJoiner(room, jid) {
  const j = validJid(jid);
  return !!(j && room.receiverJid && safeEqual(j, room.receiverJid));
}

function validJid(jid) {
  return typeof jid === 'string' && /^[A-Za-z0-9_-]{16,64}$/.test(jid) ? jid : null;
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

function forwardSignal(room, fromRole, msg) {
  if (!msg || typeof msg !== 'object' || SIGNALING_TYPES.indexOf(msg.type) === -1) return;
  if (msg.type === 'offer' && fromRole !== 'sender') return;
  if (msg.type === 'answer' && fromRole !== 'receiver') return;
  if (fromRole === 'receiver' && !room.receiverToken) return;
  deliver(room, other(fromRole), msg);
}

// ── HTTP long polling ─────────────────────────────────────────────
async function handleHttp(op, body, req, res, cors) {
  const t0 = Date.now();
  const reply = (status, obj) => {
    if (process.env.LOG_HTTP) console.log(`[http] ${op} code=${body.code || (obj && obj.code) || '-'} role=${body.role || '-'} → ${status} ${status >= 400 ? (obj && obj.code) : ''} (${Date.now() - t0} ms)`);
    return sendJson(res, status, obj, cors);
  };
  if (['create', 'join', 'send', 'poll', 'leave', 'rpoll'].indexOf(op) === -1) return reply(404, { error: 'Not found.', code: 'bad-request' });
  if ((op === 'create' || op === 'join') && Number(body.v) !== PROTO) return reply(400, { error: MSG.outdated, code: 'outdated' });
  if ((op === 'create' || op === 'join') && faults.http > 0) {
    faults.http--;
    if (faults.httpSeen++ % 2 === 0) {
      if (process.env.LOG_HTTP) console.log(`[http] ${op} → dropped (FLAKY_HTTP)`);
      req.socket.destroy(); // the page sees a network error
      return undefined;
    }
    return reply(503, { error: MSG.retry, code: 'retry' });
  }
  const now = Date.now();

  if (op === 'create') {
    const room = newRoom();
    room.seen.sender = now;
    return reply(200, { code: room.code, token: room.senderToken, proto: PROTO, expiresAt: room.expiresAt, serverRelay: true, ice: ICE });
  }

  const code = String(body.code || '');
  if (!/^\d{6}$/.test(code)) return reply(400, { error: 'That code is not valid.', code: 'bad-code' });
  let room = liveRoom(code);
  // A session that ended answers normally (not 404), so browsers don't log an error for it.
  const gone = () => {
    const e = endedInfo(code);
    return reply(200, { gone: true, reason: e ? e.reason : 'expired', error: MSG.ended });
  };
  if (!room) return op === 'join' ? reply(404, { error: MSG.ended, code: 'not-found' }) : gone();

  if (op === 'join') {
    const resuming = !!room.receiverToken;
    if (resuming && !authorized(room, 'receiver', body.token) && !sameJoiner(room, body.jid)) return reply(409, { error: MSG.busy, code: 'busy' });
    if (classic.classicBlocksJoin(room)) return reply(409, { error: MSG.busy, code: 'busy' });
    if (!resuming) pair(room, body.jid);
    room.seen.receiver = now;
    if (classic.isClassicSenderRoom(room)) {
      const info = await classic.classicAppJoin(room, classicCtx(code), req.headers['user-agent']);
      return reply(200, { token: room.receiverToken, proto: PROTO, peer: false, serverRelay: false, classic: info, ice: { iceServers: [] } });
    }
    if (!resuming && faults.joinReply > 0) {
      faults.joinReply--;
      if (process.env.LOG_HTTP) console.log('[http] join → paired, answer dropped (LOSE_JOIN_REPLY)');
      deliver(room, 'sender', { type: 'peer-joined', app: typeof body.app === 'string' ? body.app.slice(0, 24) : null });
      req.socket.destroy();
      return undefined;
    }
    deliver(room, 'sender', resuming
      ? { type: 'peer-joined', resumed: true }
      : { type: 'peer-joined', app: typeof body.app === 'string' ? body.app.slice(0, 24) : null });
    return reply(200, { token: room.receiverToken, proto: PROTO, peer: online(room, 'sender') > 0, serverRelay: true, ice: ICE });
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
        if (role === 'receiver' && classic.isClassicSenderRoom(room)) return reply(200, { ok: true });
        destroy(room, 'closed');
        return reply(200, { ok: true });
      }
      if (msg && msg.type === 'relay-open') {
        if (role === 'sender') openRelay(room, msg.rid);
        continue;
      }
      if (msg && (msg.type === 'classic-allow' || msg.type === 'classic-deny')) {
        await classic.classicMessage(role, msg, classicCtx(code), room);
        continue;
      }
      forwardSignal(room, role, msg);
    }
    return reply(200, { ok: true });
  }

  if (op === 'leave') {
    if (role !== 'receiver' || !classic.isClassicSenderRoom(room)) destroy(room, 'closed');
    return reply(200, { ok: true });
  }

  if (op === 'rpoll') {
    // The sender may start polling before its "relay-open" message or first upload arrives.
    const relay = room.relay && room.relay.rid === body.rid ? room.relay : role === 'sender' ? openRelay(room, body.rid) : null;
    if (!relay) return reply(200, { broken: true, rid: body.rid, reason: 'no relay' });
    dropConfirmed(relay, role, Number(body.after) || 0);
    if (!relay.q[role].length && body.wait !== 0) {
      await new Promise((resolve) => {
        const timer = setTimeout(resolve, POLL_WAIT_MS);
        relay.waiters[role].push(() => { clearTimeout(timer); resolve(); });
        res.on('close', () => { clearTimeout(timer); resolve(); });
      });
      room.seen[role] = Date.now();
      room = liveRoom(code);
      if (!room) return gone();
      if (room.relay !== relay) return reply(200, { broken: true, rid: body.rid, reason: 'relay replaced' });
    }
    const parts = [];
    let size = 0;
    for (const r of relay.q[role]) {
      if (parts.length && size + r.length > RELAY_MAX_POLL) break;
      parts.push(r);
      size += r.length;
    }
    if (res.headersSent || res.writableEnded) return undefined;
    res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-store', ...cors });
    res.end(Buffer.concat(parts, size));
    return undefined;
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
    if (!room) return gone();
  }
  return reply(200, { msgs: room.mail[role].items, peer: online(room, other(role)) > 0 });
}

// ── WebSocket signaling ───────────────────────────────────────────
const wss = new WebSocketServer({ noServer: true, maxPayload: RELAY_MAX_UPLOAD + 65536 });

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
  const jid = url.searchParams.get('jid') || '';

  if (version !== PROTO || (role !== 'send' && role !== 'recv')) return reject(ws, MSG.outdated, 'outdated');
  if (code !== null && !/^\d{6}$/.test(code)) return reject(ws, 'That code is not valid.', 'bad-code');
  if (role === 'recv' && !code) return reject(ws, 'Missing code.', 'bad-code');
  if (role === 'send' && code && !token) return reject(ws, 'Missing session token.', 'bad-request');

  if (!token && faults.ws > 0) {
    faults.ws--;
    setTimeout(() => ws.terminate(), 50); // opened, then gone before the session started
    return undefined;
  }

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
    for (const item of box.items) {
      if (item.msg && (SIGNALING_TYPES.indexOf(item.msg.type) !== -1 || RELAY_NOTICES.indexOf(item.msg.type) !== -1 || CLASSIC_NOTICES.indexOf(item.msg.type) !== -1)) send(ws, item.msg);
    }
    box.items = [];
    if (room.relay && room.relay.q[r].length) { // relay data it missed while reconnecting
      const parts = room.relay.q[r];
      room.relay.q[r] = [];
      room.relay.qBytes[r] = 0;
      try { ws.send(Buffer.concat(parts)); } catch (e) { /* ignore */ }
    }
    if (r === 'receiver') deliver(room, 'sender', { type: 'peer-joined', resumed: true });
    else if (room.receiverToken) deliver(room, 'receiver', { type: 'peer-resumed' });
    return undefined;
  }

  if (r !== 'receiver') return reject(ws, 'Bad request.', 'bad-request');
  if (room.receiverToken && !sameJoiner(room, jid)) return reject(ws, MSG.busy, 'busy');
  if (classic.classicBlocksJoin(room)) return reject(ws, MSG.busy, 'busy');
  ws.ua = String(req.headers['user-agent'] || '').slice(0, 300);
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
  if (isBinary) return relayFromSocket(ws, data);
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
      return send(ws, { type: 'created', code: room.code, token: room.senderToken, proto: PROTO, expiresAt: room.expiresAt, serverRelay: true, ice: ICE });

    case 'join': {
      if (ws.role !== 'receiver') return send(ws, { type: 'error', message: 'Bad request.' });
      if (String(msg.code) !== room.code) return send(ws, { type: 'error', message: 'Wrong code.', code: 'bad-code' });
      const rejoin = !!room.receiverToken && ws.token !== room.receiverToken && sameJoiner(room, msg.jid);
      if ((room.receiverToken && ws.token !== room.receiverToken && !rejoin) || classic.classicBlocksJoin(room)) {
        send(ws, { type: 'error', message: MSG.busy, code: 'busy' });
        try { ws.close(4003, 'busy'); } catch (e) { /* ignore */ }
        return undefined;
      }
      const pairing = !room.receiverToken;
      if (pairing) pair(room, msg.jid);
      if (ws.token !== room.receiverToken) {
        ws.token = room.receiverToken;
        if (rejoin) {
          // The connection that paired is dead or dying: this one replaces it.
          for (const s of room.sockets) {
            if (s !== ws && s.role === 'receiver' && s.token === room.receiverToken) {
              s.replaced = true;
              try { s.close(4001, 'replaced'); } catch (e) { /* ignore */ }
            }
          }
        }
      }
      if (pairing && faults.joinReply > 0) {
        faults.joinReply--;
        deliver(room, 'sender', { type: 'peer-joined', app: typeof msg.app === 'string' ? msg.app.slice(0, 24) : null });
        setTimeout(() => ws.terminate(), 20); // paired, but the answer never arrives
        return undefined;
      }
      if (classic.isClassicSenderRoom(room)) {
        // The files come from an old device (QSend Classic): it has to allow this one.
        classic.classicAppJoin(room, classicCtx(room.code), ws.ua).then((info) => {
          send(ws, { type: 'joined', token: room.receiverToken, proto: PROTO, peer: false, serverRelay: false, classic: info, ice: { iceServers: [] } });
        }).catch(() => {});
        return undefined;
      }
      send(ws, { type: 'joined', token: room.receiverToken, proto: PROTO, peer: online(room, 'sender') > 0, serverRelay: true, ice: ICE });
      deliver(room, 'sender', rejoin
        ? { type: 'peer-joined', resumed: true }
        : { type: 'peer-joined', app: typeof msg.app === 'string' ? msg.app.slice(0, 24) : null });
      return undefined;
    }

    case 'offer':
    case 'answer':
    case 'ice':
      if (ws.role === 'receiver' && (!room.receiverToken || ws.token !== room.receiverToken)) return undefined;
      forwardSignal(room, ws.role, msg);
      return undefined;

    case 'done':
      // A receiver leaving an old device's Classic session doesn't end it for the others.
      if (ws.role === 'receiver' && classic.isClassicSenderRoom(room)) return undefined;
      destroy(room, 'closed');
      return undefined;

    case 'relay-open':
      if (ws.role === 'sender') openRelay(room, msg.rid);
      return undefined;

    case 'classic-allow':
    case 'classic-deny':
      classic.classicMessage(ws.role, msg, classicCtx(room.code), room).catch(() => {});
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
  if (classic.isClassicSenderRoom(room)) return; // an old device's files stay until the Classic session ends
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
  ended.set(room.code, { reason, at: Date.now() });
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
  wakeRelay(room);
  room.relay = null;
}

// ── QSend Classic (classic.mjs) ───────────────────────────────────

function classicView(req) {
  const secure = req.headers['x-forwarded-proto'] === 'https' || !!req.socket.encrypted;
  return { base: (secure ? 'https://' : 'http://') + (req.headers.host || 'localhost:' + PORT), insecure: !secure };
}

/** What classic.mjs needs from a room (files are kept in memory, in room.chunks). */
function classicCtx(code) {
  return {
    now: () => Date.now(),
    getRoom: async () => rooms.get(code) || null,
    putRoom: async () => {},
    newRoom: (wanted) => newRoom(wanted),
    alive: (room) => !!room && rooms.get(room.code) === room,
    armAlarm: async (room) => schedule(room),
    destroy: async (reason) => {
      const room = rooms.get(code);
      if (room) destroy(room, reason);
    },
    deliver: async (role, msg, room) => deliver(room, role, msg),
    authorized: (room, role, token) => authorized(room, role, token),
    store: {
      get: async (key) => {
        const room = rooms.get(code);
        return room && room.chunks ? room.chunks.get(key) : undefined;
      },
      put: async (key, value) => {
        const room = rooms.get(code);
        if (!room) return;
        if (!room.chunks) room.chunks = new Map();
        room.chunks.set(key, value);
      },
    },
  };
}

function webRequest(req, url, view, withBody) {
  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers)) {
    if (typeof v === 'string') headers.set(k, v);
    else if (Array.isArray(v)) headers.set(k, v.join(', '));
  }
  headers.set('X-QSend-Base', view.base);
  headers.set('X-QSend-Home', view.base.replace(/^https?:\/\//, '') + '/c');
  headers.set('X-QSend-Secure', view.insecure ? '0' : '1');
  const init = { method: withBody ? 'POST' : req.method, headers };
  if (withBody) {
    init.body = Readable.toWeb(req);
    init.duplex = 'half';
  }
  return new Request('http://localhost' + url.pathname + url.search, init);
}

/** Writes a fetch-style Response to a Node response, streaming its body. */
async function sendWeb(res, response, method, extraHeaders) {
  const headers = Object.assign({}, extraHeaders || {});
  response.headers.forEach((v, k) => { headers[k] = v; });
  if (res.headersSent) return;
  res.writeHead(response.status, headers);
  if (!response.body || method === 'HEAD') {
    if (response.body) response.body.cancel().catch(() => {});
    res.end();
    return;
  }
  const reader = response.body.getReader();
  let gone = false;
  res.on('close', () => {
    gone = true;
    reader.cancel().catch(() => {});
  });
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done || gone) break;
      if (!res.write(Buffer.from(value.buffer, value.byteOffset, value.byteLength))) {
        await new Promise((resolve) => {
          const go = () => { res.off('drain', go); res.off('close', go); resolve(); };
          res.on('drain', go);
          res.on('close', go);
        });
      }
    }
    res.end();
  } catch (e) {
    res.destroy();
  }
}

async function handleClassic(req, res, url) {
  const view = classicView(req);
  const route = classic.classicPath(url.pathname);
  if (!route) return sendWeb(res, classic.classicProblem('Page not found.', 404, view), req.method);
  if (route.page === 'home') return sendWeb(res, classic.classicHome(view), req.method);
  const post = req.method === 'POST';
  if (route.page === 'join') {
    const code = classic.typedCode(url.searchParams.get('code'));
    if (!code) return sendWeb(res, classic.classicProblem('Please type the 6-digit code shown on the other device.', 400, view), req.method);
    if (rooms.has(code)) liveRoom(code); // drops it if it has expired
    return sendWeb(res, await classic.classicInRoom(webRequest(req, url, view, false), '/c/r', new URLSearchParams({ code }), classicCtx(code)), req.method);
  }
  if (route.page === 'send') {
    if (!post) {
      res.writeHead(302, { Location: view.base + '/c' });
      return res.end();
    }
    const code = freeCode();
    const reserved = await classic.classicInRoom(webRequest(req, url, view, false), '/reserve', new URLSearchParams({ code }), classicCtx(code));
    const { ticket } = await reserved.json();
    const limit = Number(process.env.CLASSIC_MAX_POST || 100 * 1000 * 1000);
    if (Number(req.headers['content-length'] || 0) > limit) {
      classicCtx(code).destroy('failed');
      return sendWeb(res, classic.classicProblem('That is more than ' + classic.CLASSIC.POST_LIMIT_TEXT + ' in one go. Send fewer or smaller files at a time.', 413, view), req.method);
    }
    return sendWeb(res, await classic.classicInRoom(webRequest(req, url, view, true), '/upload', new URLSearchParams({ code, ticket }), classicCtx(code)), req.method);
  }
  if (rooms.has(route.code)) liveRoom(route.code);
  return sendWeb(res, await classic.classicInRoom(webRequest(req, url, view, post), url.pathname, url.searchParams, classicCtx(route.code)), req.method);
}

// ── Server relay (see cloudflare_worker.js for the protocol) ──────
function openRelay(room, rid) {
  if (typeof rid !== 'string' || !/^[A-Za-z0-9_-]{8,32}$/.test(rid)) return null;
  if (room.relay && room.relay.rid === rid) return room.relay;
  // A late request of a relay that was already replaced must not bring it back.
  if (room.oldRids && room.oldRids.indexOf(rid) !== -1) return null;
  if (room.relay) room.oldRids = (room.oldRids || []).concat(room.relay.rid).slice(-16);
  wakeRelay(room);
  room.relay = {
    rid,
    inSeq: { sender: 0, receiver: 0 },
    q: { sender: [], receiver: [] },
    qBytes: { sender: 0, receiver: 0 },
    waiters: { sender: [], receiver: [] },
  };
  deliver(room, 'receiver', { type: 'relay-open', rid });
  return room.relay;
}

function breakRelay(room, reason) {
  const rid = room.relay && room.relay.rid;
  if (rid) room.oldRids = (room.oldRids || []).concat(rid).slice(-16);
  if (process.env.LOG_HTTP) console.log('[relay] stopped: ' + reason);
  wakeRelay(room);
  room.relay = null;
  for (const role of ['sender', 'receiver']) deliver(room, role, { type: 'relay-broken', rid, reason });
}

function wakeRelay(room, role) {
  if (!room.relay) return;
  for (const r of role ? [role] : ['sender', 'receiver']) {
    const waiting = room.relay.waiters[r];
    room.relay.waiters[r] = [];
    waiting.forEach((wake) => wake());
  }
}

function relaySockets(room, role) {
  return [...room.sockets].filter((s) => s.role === role && s.readyState === 1 && (role === 'sender' || s.token === room.receiverToken));
}

/** Records from one side: skip repeats, pass the rest on. Returns 'ok' or why the relay must stop. */
function relayIn(room, role, buf) {
  const relay = room.relay;
  const fresh = [];
  let count = 0;
  let off = 0;
  while (off < buf.length) {
    if (buf.length - off < REC_HDR) return 'unreadable data';
    const seq = buf.readUInt32BE(off);
    const len = buf.readUInt32BE(off + 5);
    if (len > buf.length - off - REC_HDR) return 'unreadable data';
    const rec = buf.subarray(off, off + REC_HDR + len);
    off += REC_HDR + len;
    count++;
    if (seq <= relay.inSeq[role]) continue;
    if (seq !== relay.inSeq[role] + 1) return 'data missing';
    relay.inSeq[role] = seq;
    fresh.push(rec);
  }
  if (!fresh.length) return 'ok';
  const to = other(role);
  const sockets = relaySockets(room, to);
  if (process.env.LOG_RELAY) console.log(`[relay] ${role} → ${to}: records ${fresh[0].readUInt32BE(0)}..${fresh[fresh.length - 1].readUInt32BE(0)} rid=${relay.rid} → ${sockets.length ? 'socket' : 'queue'} (sockets in room: ${[...room.sockets].map((x) => x.role + ':' + x.readyState + ':' + (x.token === room.receiverToken ? 'tok' : x.token ? 'other' : 'none')).join(',')})`);
  if (sockets.length) {
    const parts = relay.q[to].concat(fresh);
    relay.q[to] = [];
    relay.qBytes[to] = 0;
    const data = parts.length === count && fresh.length === count ? buf : Buffer.concat(parts);
    for (const s of sockets) {
      try { s.send(data); } catch (e) { /* ignore */ }
    }
    return 'ok';
  }
  for (const rec of fresh) {
    const copy = Buffer.from(rec);
    relay.q[to].push(copy);
    relay.qBytes[to] += copy.length;
  }
  if (relay.qBytes[to] > RELAY_MAX_QUEUED) return 'too much data waiting';
  wakeRelay(room, to);
  return 'ok';
}

function dropConfirmed(relay, role, after) {
  const q = relay.q[role];
  let n = 0;
  while (n < q.length && q[n].readUInt32BE(0) <= after) {
    relay.qBytes[role] -= q[n].length;
    n++;
  }
  if (n) q.splice(0, n);
}

function relayFromSocket(ws, data) {
  const room = ws.room;
  if (!room || !rooms.has(room.code)) return undefined;
  if (ws.role === 'receiver' && (!room.receiverToken || ws.token !== room.receiverToken)) return undefined;
  if (!room.relay) return send(ws, { type: 'relay-broken', reason: 'no relay' });
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
  const result = buf.length > RELAY_MAX_UPLOAD ? 'message too large' : relayIn(room, ws.role, buf);
  if (result !== 'ok') breakRelay(room, result);
  return undefined;
}

function relayUpload(code, buf, res, cors) {
  const reply = (status, obj) => sendJson(res, status, obj, cors);
  if (!/^\d{6}$/.test(code)) return reply(400, { error: 'That code is not valid.', code: 'bad-code' });
  const headLen = buf.length >= 4 ? buf.readUInt32BE(0) : -1;
  if (headLen < 2 || headLen > 4096 || 4 + headLen > buf.length) return reply(400, { error: 'Bad request.', code: 'bad-request' });
  let head;
  try { head = JSON.parse(buf.subarray(4, 4 + headLen).toString('utf8')); } catch (e) { head = null; }
  if (!head || typeof head !== 'object') return reply(400, { error: 'Bad request.', code: 'bad-request' });
  const room = liveRoom(code);
  if (!room) {
    const e = endedInfo(code);
    return reply(200, { gone: true, reason: e ? e.reason : 'expired', error: MSG.ended });
  }
  const role = head.role === 'send' ? 'sender' : head.role === 'recv' ? 'receiver' : null;
  if (!role || !authorized(room, role, head.token)) return reply(403, { error: MSG.badToken, code: 'bad-token' });
  room.seen[role] = Date.now();
  if (!room.relay || room.relay.rid !== head.rid) {
    // The sender's first upload may arrive before its "relay-open" message.
    if (role !== 'sender' || !openRelay(room, head.rid)) return reply(200, { broken: true, rid: head.rid, reason: 'no relay' });
  }
  const result = relayIn(room, role, buf.subarray(4 + headLen));
  if (result !== 'ok') {
    breakRelay(room, result);
    return reply(200, { broken: true, rid: head.rid, reason: result });
  }
  return reply(200, { ok: true, stored: room.relay.inSeq[role] });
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

import('./classic.mjs').then((mod) => {
  classic = mod;
  classic.useRandom((n) => new Uint8Array(crypto.randomBytes(n)));
  server.listen(PORT, () => {
    console.log(`QSend running at http://localhost:${PORT}  (signaling protocol v${PROTO}${NO_WEBSOCKET ? ', WebSockets disabled' : ''})`);
  });
}).catch((e) => {
  console.error('could not load classic.mjs:', e);
  process.exit(1);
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

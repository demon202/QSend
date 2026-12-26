/**
 * QSend signaling server — Cloudflare Worker + Durable Objects (protocol v2)
 *
 * What it does: introduces two browsers to each other. It relays the WebRTC
 * "offer", "answer" and "ice" messages between a sender and a receiver that
 * share a 6-digit code. File data and encryption keys never pass through here
 * (and even the WebRTC handshake it relays is authenticated end-to-end by the
 * app, so a tampered relay is detected).
 *
 * Two transports, same rooms:
 *   • WebSocket (preferred).
 *   • Plain HTTPS requests ("/h/…", long polling) for browsers whose WebSocket
 *     cannot get through — e.g. an antivirus web shield or proxy that breaks
 *     WebSockets, or Chromium-based browsers that fail to open a WebSocket to
 *     the server on some setups. A sender on one transport can talk to a
 *     receiver on the other.
 *
 * Design
 *   • One Durable Object per room (idFromName("room:<code>")).
 *   • WebSocket Hibernation API; everything that must survive hibernation is
 *     in storage (room record, mailboxes) or in each socket's attachment.
 *   • Each side has a mailbox: messages for a side whose WebSocket is not
 *     connected are kept there, for HTTP polling or a later WebSocket resume.
 *   • Each side gets a secret token to resume after its connection drops.
 *   • "ping" → "pong" keep-alives are answered without waking the object.
 *   • ICE servers (STUN, plus short-lived Cloudflare TURN credentials when the
 *     TURN_KEY_ID / TURN_KEY_API_TOKEN secrets are set) are sent with the
 *     created/joined replies, so the page needs no other request to this host.
 *
 * WebSocket protocol (JSON text frames)
 *   connect   wss://HOST/?v=2&role=send                  → new room
 *             wss://HOST/?v=2&role=recv&code=NNNNNN&jid=J → join room
 *             …&code=NNNNNN&token=T                      → resume after a drop
 *   client →  {type:"create"} | {type:"join",code,jid} | {type:"offer"|"answer"|"ice",…} | {type:"done"} | "ping"
 *   server →  {type:"created",code,token,ice} | {type:"joined",token,peer,ice} | {type:"resumed",peer}
 *             {type:"peer-joined"} | {type:"peer-disconnected"} | {type:"session-expired"}
 *             {type:"error",message,code} | relayed offer/answer/ice | "pong"
 *
 * HTTP protocol (POST, JSON body sent as text/plain so no CORS preflight is needed)
 *   /h/create {v}                          → {code,token,expiresAt,ice}
 *   /h/join   {v,code[,token][,jid]}       → {token,peer,ice}
 *   /h/send   {code,role,token,msgs:[…]}   → {ok}
 *   /h/poll   {code,role,token,after,wait} → {msgs:[{seq,msg}],peer}   (waits up to 20 s unless wait:0)
 *   /h/leave  {code,role,token}            → {ok}                      (ends the session)
 *   errors    {error,code} with HTTP 4xx; send/poll/leave on a session that has
 *             ended answer {gone:true,reason} with HTTP 200; a passing server
 *             problem answers {error,code:"retry"} (503) and the page retries
 *
 * jid: a random id the receiver sends with its join. If the answer to a join
 * gets lost and the page joins again, the same jid gets the same session back
 * instead of "another device has already connected".
 *
 * Server relay — when the two devices cannot reach each other directly, the
 * app's end-to-end encrypted frames go through the room instead:
 *   sender →  {type:"relay-open",rid}            (the receiver is told the same)
 *   records   [u32 seq][u8 kind][u32 length][payload], numbered 1, 2, 3… per direction
 *   WebSocket binary messages of records, forwarded to the other side as they come
 *   /h/rsend?code=N  body [u32 n][{role,token,rid}][records]  → {stored}   (repeats ignored)
 *   /h/rpoll  {code,role,token,rid,after,wait}  → binary records with seq > after
 *   problems  {type:"relay-broken",rid,reason} to both sides
 * Data for a side that polls over HTTPS waits in memory until that side
 * confirms it (the next poll's "after"); nothing is written to storage.
 *
 * QSend Classic (classic.mjs) — plain HTML pages at "/" and "/c/…" for old
 * devices that can't run the app (PSP, PS Vita, old phones), over http:// as
 * well as https://. Those transfers are not end-to-end encrypted: the files
 * are stored in the room until the session ends.
 */

import {
  CLASSIC, classicPath, classicHome, classicProblem, classicInRoom, classicMessage, classicPiece,
  classicAppJoin, classicBlocksJoin, isClassicSenderRoom, typedCode,
} from './classic.mjs';

const PROTO = 2;
const WAIT_TTL_MS = 15 * 60 * 1000;         // a new room waits this long for a receiver
const SESSION_TTL_MS = 3 * 60 * 60 * 1000;  // hard limit once paired
const RESUME_GRACE_MS = 3 * 60 * 1000;      // an empty room survives this long, so devices can come back
const MAX_MESSAGE_CHARS = 64 * 1024;        // SDP + ICE messages are a few KB at most
const MAX_HTTP_BODY = 256 * 1024;
const POLL_WAIT_MS = 20 * 1000;             // how long an HTTP poll waits for news
const HTTP_PRESENCE_MS = 45 * 1000;         // an HTTP client counts as online this long after a poll
const MAILBOX_LIMIT = 200;
const SIGNALING_TYPES = ['offer', 'answer', 'ice'];
const RELAY_NOTICES = ['relay-open', 'relay-broken'];
const CLASSIC_NOTICES = ['classic-join', 'classic-allowed', 'classic-got', 'classic-error', 'classic-ready', 'classic-denied'];
const RELAY_MAX_UPLOAD = 4 * 1024 * 1024;   // largest relay upload or WebSocket message
const RELAY_MAX_POLL = 4 * 1024 * 1024;     // most relay bytes one poll returns
const RELAY_MAX_QUEUED = 32 * 1024 * 1024;  // relay bytes waiting for one side (memory is 128 MB)
const REC_HDR = 9;

const MSG = {
  outdated: 'QSend has been updated. Please reload this page (on a phone: close the tab and open it again) and try once more.',
  ended: 'This code has expired, or the sender closed QSend. Ask for a new code.',
  busy: 'Another device has already connected with this code. Ask the sender for a new one.',
  badToken: 'This session can no longer be resumed. Start a new one.',
  retry: 'The QSend server is busy for a moment. Please try again.',
};

// ── Worker entry point ────────────────────────────────────────────
export default {
  async fetch(request, env) {
    try {
      return await handle(request, env);
    } catch (err) {
      // Answer with CORS headers, so the page sees a server error it can retry
      // instead of an opaque "failed to fetch".
      console.log('request failed:', err && err.message);
      return json({ error: MSG.retry, code: 'retry' }, 503, corsHeaders(request.headers.get('Origin'), env));
    }
  },
};

async function handle(request, env) {
  const url = new URL(request.url);
  const origin = request.headers.get('Origin');
  const cors = corsHeaders(origin, env);

  if (request.method === 'OPTIONS') {
    return new Response(null, {
      status: 204,
      headers: { ...cors, 'Access-Control-Allow-Methods': 'GET, POST', 'Access-Control-Allow-Headers': 'Content-Type', 'Access-Control-Max-Age': '86400' },
    });
  }

  if (url.pathname === '/health') {
    // "relay": true only when TURN credentials can actually be generated right now.
    const turn = hasTurn(env) ? await getIceServers(env) : null;
    const status = { ok: true, proto: PROTO, relay: !!(turn && turn.relay), serverRelay: true, transports: ['websocket', 'http'] };
    if (turn && !turn.relay) status.relayError = turn.error || 'unknown error';
    return json(status, 200, cors);
  }

  if (url.pathname === '/ice') {
    if (!originAllowed(origin, env)) return json({ error: 'origin not allowed' }, 403);
    return json(await clientIce(env), 200, cors);
  }

  if (url.pathname.startsWith('/h/')) {
    if (!originAllowed(origin, env)) return json({ error: 'This page is not allowed to use this server.', code: 'origin' }, 403, cors);
    if (request.method !== 'POST') return json({ error: 'Use POST.', code: 'bad-request' }, 405, cors);
    return routeHttp(request, url, env, cors);
  }

  if ((request.headers.get('Upgrade') || '').toLowerCase() === 'websocket') {
    if (!originAllowed(origin, env)) return new Response('Origin not allowed', { status: 403 });
    return routeSocket(request, url, env);
  }

  const classic = classicPath(url.pathname);
  if (classic) return routeClassic(request, url, classic, env);

  return new Response('QSend signaling server (protocol v2)\n', {
    status: 404,
    headers: { 'Content-Type': 'text/plain; charset=utf-8' },
  });
}

// ── QSend Classic pages (old devices) ─────────────────────────────

// Best effort (per Worker instance): slows down anyone guessing codes.
const attempts = new Map();
function tooMany(request, kind, max) {
  const ip = request.headers.get('CF-Connecting-IP') || 'local';
  const now = Date.now();
  const key = kind + ':' + ip;
  const a = attempts.get(key);
  if (!a || now > a.until) {
    if (attempts.size > 5000) attempts.clear();
    attempts.set(key, { n: 1, until: now + 60000 });
    return false;
  }
  a.n++;
  return a.n > max;
}

async function routeClassic(request, url, route, env) {
  const secure = url.protocol === 'https:';
  const view = { base: url.origin, insecure: !secure };
  if (route.page === 'home') return classicHome(view);
  const forward = (code, path, body) => {
    const headers = new Headers();
    for (const h of ['User-Agent', 'Content-Type', 'Range']) {
      const v = request.headers.get(h);
      if (v) headers.set(h, v);
    }
    headers.set('X-QSend-Base', url.origin);
    headers.set('X-QSend-Home', url.host); // the home page is at "/" here
    headers.set('X-QSend-Secure', secure ? '1' : '0');
    const method = body === undefined ? request.method : 'POST';
    // redirect: 'manual' — the room's 302s go back to the browser (following them here would resend the upload).
    return roomStub(env, code).fetch(new Request('https://room.internal/classic' + path, { method, headers, body: method === 'POST' ? body : null, redirect: 'manual' }));
  };
  try {
    if (route.page === 'join') {
      if (tooMany(request, 'join', 30)) return classicProblem('Too many attempts. Wait a minute, then try again.', 429, view);
      const code = typedCode(url.searchParams.get('code'));
      if (!code) return classicProblem('Please type the 6-digit code shown on the other device.', 400, view);
      return await forward(code, '/c/r?code=' + code, null);
    }
    if (route.page === 'send') {
      if (request.method !== 'POST') return Response.redirect(url.origin + '/c', 302);
      if (tooMany(request, 'send', 10)) return classicProblem('Too many uploads. Wait a minute, then try again.', 429, view);
      for (let attempt = 0; attempt < 12; attempt++) {
        const code = randomCode();
        const res = await forward(code, '/reserve?code=' + code, null);
        if (res.status === 409) continue;
        if (!res.ok) break;
        const { ticket } = await res.json();
        return await forward(code, '/upload?code=' + code + '&ticket=' + encodeURIComponent(ticket), request.body);
      }
      return classicProblem(MSG.retry, 503, view);
    }
    return await forward(route.code, url.pathname + url.search, request.method === 'POST' ? request.body : undefined);
  } catch (err) {
    console.log('classic request failed:', err && err.message);
    return classicProblem(MSG.retry, 503, view);
  }
}

function roomStub(env, code) {
  return env.SESSIONS.get(env.SESSIONS.idFromName('room:' + code));
}

async function routeSocket(request, url, env) {
  const role = url.searchParams.get('role');
  const version = Number(url.searchParams.get('v') || 0);
  const code = url.searchParams.get('code');
  const token = url.searchParams.get('token') || '';
  const jid = url.searchParams.get('jid') || '';

  // Browsers still running a pre-v2 copy of the app connect without ?v=2.
  // Tell them to reload instead of failing in a confusing way.
  if (version !== PROTO || (role !== 'send' && role !== 'recv')) return rejectSocket(MSG.outdated, 'outdated');
  if (code !== null && !/^\d{6}$/.test(code)) return rejectSocket('That code is not valid.', 'bad-code');
  if (role === 'recv' && !code) return rejectSocket('Missing code.', 'bad-code');
  if (role === 'send' && code && !token) return rejectSocket('Missing session token.', 'bad-request');

  const forward = (roomCode, creating) => {
    const target = new URL('https://room.internal/connect');
    target.searchParams.set('role', role);
    target.searchParams.set('code', roomCode);
    if (token) target.searchParams.set('token', token);
    if (jid) target.searchParams.set('jid', jid);
    const headers = new Headers(request.headers);
    if (creating) headers.set('X-QSend-Create', '1');
    return roomStub(env, roomCode).fetch(new Request(target.toString(), { headers }));
  };

  try {
    if (role === 'send' && !code) {
      // New session: pick random codes until we find a free room.
      for (let attempt = 0; attempt < 12; attempt++) {
        const res = await forward(randomCode(), true);
        if (res.status !== 409) return res;
      }
      return rejectSocket(MSG.retry, 'retry');
    }
    return await forward(code, false);
  } catch (err) {
    // Durable Objects can briefly fail (e.g. while a new version deploys).
    console.log('room unavailable:', err && err.message);
    return rejectSocket(MSG.retry, 'retry');
  }
}

async function routeHttp(request, url, env, cors) {
  const op = url.pathname.slice(3);
  if (['create', 'join', 'send', 'poll', 'leave', 'rsend', 'rpoll', 'cput'].indexOf(op) === -1) return json({ error: 'Not found.', code: 'bad-request' }, 404, cors);
  if (op === 'rsend' || op === 'cput') {
    // Relay data, or a file for old devices: binary body, room code in the address, streamed to the room as is.
    const code = url.searchParams.get('code') || '';
    if (!/^\d{6}$/.test(code)) return json({ error: 'That code is not valid.', code: 'bad-code' }, 400, cors);
    const limit = op === 'cput' ? CLASSIC.PIECE + 65536 : RELAY_MAX_UPLOAD + 65536;
    if (Number(request.headers.get('Content-Length') || 0) > limit) return json({ error: 'Request too large.', code: 'bad-request' }, 413, cors);
    try {
      return withCors(await roomStub(env, code).fetch(new Request('https://room.internal/h/' + op + '?code=' + code, { method: 'POST', body: request.body })), cors);
    } catch (err) {
      console.log('room unavailable:', err && err.message);
      return json({ error: MSG.retry, code: 'retry' }, 503, cors);
    }
  }
  const text = await request.text();
  if (text.length > MAX_HTTP_BODY) return json({ error: 'Request too large.', code: 'bad-request' }, 413, cors);
  let body;
  try { body = JSON.parse(text || '{}'); } catch (e) { body = null; }
  if (!body || typeof body !== 'object') return json({ error: 'Bad request.', code: 'bad-request' }, 400, cors);
  if ((op === 'create' || op === 'join') && Number(body.v) !== PROTO) return json({ error: MSG.outdated, code: 'outdated' }, 400, cors);

  const call = (code, creating) => roomStub(env, code).fetch(new Request('https://room.internal/h/' + op + '?code=' + code, {
    method: 'POST',
    headers: Object.assign(creating ? { 'X-QSend-Create': '1' } : {}, { 'X-QSend-UA': (request.headers.get('User-Agent') || '').slice(0, 300) }),
    body: text,
  }));

  try {
    if (op === 'create') {
      for (let attempt = 0; attempt < 12; attempt++) {
        const res = await call(randomCode(), true);
        if (res.status !== 409) return withCors(res, cors);
      }
      return json({ error: MSG.retry, code: 'retry' }, 503, cors);
    }
    const code = String(body.code || '');
    if (!/^\d{6}$/.test(code)) return json({ error: 'That code is not valid.', code: 'bad-code' }, 400, cors);
    return withCors(await call(code, false), cors);
  } catch (err) {
    console.log('room unavailable:', err && err.message);
    return json({ error: MSG.retry, code: 'retry' }, 503, cors);
  }
}

// ── Durable Object: one instance per room ─────────────────────────
// The class name and binding (SESSIONS / SessionStore) are kept from v1 so the
// existing deployment needs no new migration.
export class SessionStore {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.room = undefined; // undefined = not loaded yet, null = no room
    this.mail = {};        // role → { seq, items: [{ seq, msg }] }, cached from storage
    this.waiters = { sender: [], receiver: [] };
    this.seen = { sender: 0, receiver: 0 }; // last HTTP request per role
    this.endedReason = null;                // why the room ended (kept in memory only)
    this.relay = null;                      // server relay state (memory only, see relayState)
    this.alarmAt = null;                    // when the alarm is set for, once known
    try {
      ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
    } catch (e) { /* older runtimes: pings just wake the object */ }
  }

  async getRoom() {
    if (this.room === undefined) this.room = (await this.ctx.storage.get('room')) || null;
    return this.room;
  }

  async putRoom(room) {
    this.room = room;
    await this.ctx.storage.put('room', room);
  }

  async getMail(role) {
    if (!this.mail[role]) this.mail[role] = (await this.ctx.storage.get('mail:' + role)) || { seq: 0, items: [] };
    return this.mail[role];
  }

  async putMail(role, box) {
    this.mail[role] = box;
    await this.ctx.storage.put('mail:' + role, box);
  }

  newRoom(code, now) {
    return {
      code,
      createdAt: now,
      expiresAt: now + WAIT_TTL_MS,
      senderToken: randomToken(),
      receiverToken: null,
      idleSince: null,
    };
  }

  async pair(room, jid) {
    room.receiverToken = randomToken();
    room.receiverJid = validJid(jid);
    room.pairedAt = Date.now();
    room.expiresAt = Date.now() + SESSION_TTL_MS;
    await this.putRoom(room);
    await this.armAlarm(room);
  }

  /** Messages for a side go over its WebSocket if it has one, otherwise into its mailbox. */
  async deliver(role, msg, room) {
    if (this.sendTo(role, msg, room) > 0) return;
    const box = await this.getMail(role);
    box.seq++;
    box.items.push({ seq: box.seq, msg });
    if (box.items.length > MAILBOX_LIMIT) box.items.splice(0, box.items.length - MAILBOX_LIMIT);
    await this.putMail(role, box);
    const waiting = this.waiters[role];
    this.waiters[role] = [];
    waiting.forEach((wake) => wake());
  }

  /** offer/answer/ice from one side to the other. */
  async forwardSignal(fromRole, msg, room) {
    if (!msg || typeof msg !== 'object' || SIGNALING_TYPES.indexOf(msg.type) === -1) return;
    if (msg.type === 'offer' && fromRole !== 'sender') return;
    if (msg.type === 'answer' && fromRole !== 'receiver') return;
    if (fromRole === 'receiver' && !room.receiverToken) return;
    await this.deliver(other(fromRole), msg, room);
  }

  authorized(room, role, token) {
    const expected = role === 'sender' ? room.senderToken : room.receiverToken;
    return !!expected && typeof token === 'string' && safeEqual(token, expected);
  }

  /** The device that paired is joining again because it never got the answer. */
  sameJoiner(room, jid) {
    const j = validJid(jid);
    return !!(j && room.receiverJid && safeEqual(j, room.receiverJid));
  }

  // ── WebSocket connections ───────────────────────────────────────

  /** What classic.mjs needs from this room. */
  classicCtx() {
    return {
      now: () => Date.now(),
      getRoom: () => this.getRoom(),
      putRoom: (room) => this.putRoom(room),
      newRoom: (code, now) => this.newRoom(code, now),
      alive: (room) => !!room && this.room === room,
      armAlarm: (room) => this.armAlarm(room),
      destroy: (reason) => this.destroy(reason),
      deliver: (role, msg, room) => this.deliver(role, msg, room),
      authorized: (room, role, token) => this.authorized(room, role, token),
      store: {
        get: (key) => this.ctx.storage.get(key),
        put: (key, value) => this.ctx.storage.put(key, value),
        sync: typeof this.ctx.storage.sync === 'function' ? () => this.ctx.storage.sync() : null,
      },
    };
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/classic/')) return classicInRoom(request, url.pathname.slice(8), url.searchParams, this.classicCtx());
    if (url.pathname.startsWith('/h/')) return this.http(url.pathname.slice(3), url, request);

    const role = url.searchParams.get('role') === 'send' ? 'sender' : 'receiver';
    const code = url.searchParams.get('code');
    const token = url.searchParams.get('token');
    const jid = url.searchParams.get('jid');
    const creating = request.headers.get('X-QSend-Create') === '1';
    const now = Date.now();

    let room = await this.getRoom();
    if (room && now >= room.expiresAt) {
      await this.destroy('expired');
      room = null;
    }

    // 1) Sender creates a brand-new room.
    if (creating) {
      if (room) return new Response('busy', { status: 409 });
      room = this.newRoom(code, now);
      await this.putRoom(room);
      await this.armAlarm(room);
      return this.acceptSocket('sender', { token: room.senderToken });
    }

    if (!room) return rejectSocket(MSG.ended, 'not-found');

    // 2) A device that dropped its connection comes back.
    if (token) {
      if (!this.authorized(room, role, token)) return rejectSocket(MSG.badToken, 'bad-token');
      if (room.idleSince) {
        room.idleSince = null;
        await this.putRoom(room);
        await this.armAlarm(room);
      }
      // Hand over what arrived while it was away (signaling only; presence news is stale by now).
      const box = await this.getMail(role);
      const pending = box.items.filter((i) => i.msg && (SIGNALING_TYPES.indexOf(i.msg.type) !== -1 || RELAY_NOTICES.indexOf(i.msg.type) !== -1 || CLASSIC_NOTICES.indexOf(i.msg.type) !== -1)).map((i) => i.msg);
      if (box.items.length) await this.putMail(role, { seq: box.seq, items: [] });
      const response = this.acceptSocket(role, { token }, [{
        type: 'resumed',
        code: room.code,
        paired: !!room.receiverToken,
        peer: this.online(other(role), room) > 0,
      }].concat(pending), true, this.takeRelayQueue(role, room));
      if (role === 'receiver') await this.deliver('sender', { type: 'peer-joined', resumed: true }, room);
      else if (room.receiverToken) await this.deliver('receiver', { type: 'peer-resumed' }, room);
      return response;
    }

    // 3) A receiver joins with the code. It becomes "the" receiver when it sends {type:"join"}.
    if (role !== 'receiver') return rejectSocket('Bad request.', 'bad-request');
    if (room.receiverToken && !this.sameJoiner(room, jid)) return rejectSocket(MSG.busy, 'busy');
    if (classicBlocksJoin(room)) return rejectSocket(MSG.busy, 'busy');
    return this.acceptSocket('receiver', { token: null, ua: (request.headers.get('User-Agent') || '').slice(0, 300) });
  }

  acceptSocket(role, attachment, firstMessages, replaceExisting, firstBinary) {
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    this.ctx.acceptWebSocket(server, [role]);
    server.serializeAttachment({ role, ...attachment });
    if (replaceExisting) {
      // A resume replaces the dead socket of the same device.
      for (const ws of this.ctx.getWebSockets(role)) {
        if (ws === server) continue;
        const a = attachmentOf(ws);
        if (role === 'receiver' && a.token !== attachment.token) continue;
        try { ws.close(4001, 'replaced'); } catch (e) { /* already gone */ }
      }
    }
    for (const m of firstMessages || []) server.send(JSON.stringify(m));
    if (firstBinary) server.send(firstBinary);
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws, message) {
    if (typeof message !== 'string') return this.relayFromSocket(ws, message);
    if (message.length > MAX_MESSAGE_CHARS) return send(ws, { type: 'error', message: 'Message too large.' });
    let msg;
    try { msg = JSON.parse(message); } catch (e) { return; }
    if (!msg || typeof msg.type !== 'string') return;

    const att = attachmentOf(ws);
    const room = await this.getRoom();
    if (!room || Date.now() >= room.expiresAt) {
      send(ws, { type: 'session-expired', reason: 'expired' });
      try { ws.close(4002, 'expired'); } catch (e) { /* ignore */ }
      if (room) await this.destroy('expired');
      return;
    }

    switch (msg.type) {
      case 'create':
        if (att.role !== 'sender') return send(ws, { type: 'error', message: 'Bad request.' });
        return send(ws, { type: 'created', code: room.code, token: room.senderToken, proto: PROTO, expiresAt: room.expiresAt, serverRelay: true, ice: await clientIce(this.env) });

      case 'join': {
        if (att.role !== 'receiver') return send(ws, { type: 'error', message: 'Bad request.' });
        if (String(msg.code) !== room.code) return send(ws, { type: 'error', message: 'Wrong code.', code: 'bad-code' });
        const rejoin = !!room.receiverToken && att.token !== room.receiverToken && this.sameJoiner(room, msg.jid);
        if ((room.receiverToken && att.token !== room.receiverToken && !rejoin) || classicBlocksJoin(room)) {
          send(ws, { type: 'error', message: MSG.busy, code: 'busy' });
          try { ws.close(4003, 'busy'); } catch (e) { /* ignore */ }
          return;
        }
        if (!room.receiverToken) await this.pair(room, msg.jid);
        if (att.token !== room.receiverToken) {
          ws.serializeAttachment({ ...att, token: room.receiverToken });
          if (rejoin) {
            // The connection that paired is dead or dying: this one replaces it.
            for (const old of this.ctx.getWebSockets('receiver')) {
              if (old !== ws && attachmentOf(old).token === room.receiverToken) {
                try { old.close(4001, 'replaced'); } catch (e) { /* already gone */ }
              }
            }
          }
        }
        if (isClassicSenderRoom(room)) {
          // The files come from an old device (QSend Classic): it has to allow this one.
          const classic = await classicAppJoin(room, this.classicCtx(), att.ua);
          send(ws, { type: 'joined', token: room.receiverToken, proto: PROTO, peer: false, serverRelay: false, classic, ice: { iceServers: [] } });
          return;
        }
        send(ws, { type: 'joined', token: room.receiverToken, proto: PROTO, peer: this.online('sender', room) > 0, serverRelay: true, ice: await clientIce(this.env) });
        await this.deliver('sender', rejoin
          ? { type: 'peer-joined', resumed: true }
          : { type: 'peer-joined', app: typeof msg.app === 'string' ? msg.app.slice(0, 24) : null }, room);
        return;
      }

      case 'offer':
      case 'answer':
      case 'ice':
        if (att.role === 'receiver' && (!room.receiverToken || att.token !== room.receiverToken)) return;
        await this.forwardSignal(att.role, msg, room);
        return;

      case 'done':
        // A receiver leaving an old device's Classic session doesn't end it for the others.
        if (att.role === 'receiver' && isClassicSenderRoom(room)) return;
        await this.destroy('closed');
        return;

      case 'relay-open':
        if (att.role === 'sender') await this.openRelay(room, msg.rid);
        return;

      case 'classic-allow':
      case 'classic-deny':
        await classicMessage(att.role, msg, this.classicCtx(), room);
        return;

      default:
        send(ws, { type: 'error', message: 'Unknown message type.' });
    }
  }

  async webSocketClose(ws, code) {
    // Complete the closing handshake (needed on compatibility dates before 2026-04-07).
    try { ws.close(code >= 1000 && code < 5000 && ![1004, 1005, 1006, 1015].includes(code) ? code : 1000, 'bye'); } catch (e) { /* ignore */ }
    await this.socketGone(ws);
  }

  async webSocketError(ws) {
    await this.socketGone(ws);
  }

  async socketGone(ws) {
    const room = await this.getRoom();
    if (!room) return;
    const att = attachmentOf(ws);
    const role = att.role;
    if (!role) return;
    // Sockets that never became "the" receiver leave silently.
    if (role === 'receiver' && (!room.receiverToken || att.token !== room.receiverToken)) return;

    const sameDeviceStillHere = this.ctx.getWebSockets(role).some((s) => {
      if (s === ws || !isOpen(s)) return false;
      return role === 'sender' || attachmentOf(s).token === room.receiverToken;
    });
    if (sameDeviceStillHere) return; // it was replaced by a resumed connection
    if (isClassicSenderRoom(room)) return; // an old device's files stay until the Classic session ends

    await this.deliver(other(role), { type: 'peer-disconnected' }, room);

    const anyoneLeft = this.ctx.getWebSockets().some((s) => s !== ws && isOpen(s)) || this.online('sender', room) + this.online('receiver', room) > 0;
    if (!anyoneLeft) {
      room.idleSince = Date.now();
      await this.putRoom(room);
      await this.armAlarm(room);
    }
  }

  // ── HTTP long polling ───────────────────────────────────────────

  async http(op, url, request) {
    if (op === 'rsend') return this.relayUpload(request);
    if (op === 'cput') return classicPiece(request, this.classicCtx());
    let body = {};
    try { body = (await request.json()) || {}; } catch (e) { body = {}; }
    const now = Date.now();
    let room = await this.getRoom();
    if (room && now >= room.expiresAt) {
      await this.destroy('expired');
      room = null;
    }

    if (op === 'create') {
      if (room) return json({ error: 'busy' }, 409);
      room = this.newRoom(url.searchParams.get('code'), now);
      await this.putRoom(room);
      await this.armAlarm(room);
      this.seen.sender = now;
      return json({ code: room.code, token: room.senderToken, proto: PROTO, expiresAt: room.expiresAt, serverRelay: true, ice: await clientIce(this.env) });
    }

    // A session that ended answers normally (not 404), so browsers don't log an error for it.
    const gone = () => json({ gone: true, reason: this.endedReason || 'expired', error: MSG.ended });
    if (!room) return op === 'join' ? json({ error: MSG.ended, code: 'not-found' }, 404) : gone();

    if (op === 'join') {
      const resuming = !!room.receiverToken;
      if (resuming && !this.authorized(room, 'receiver', body.token) && !this.sameJoiner(room, body.jid)) return json({ error: MSG.busy, code: 'busy' }, 409);
      if (classicBlocksJoin(room)) return json({ error: MSG.busy, code: 'busy' }, 409);
      if (!resuming) await this.pair(room, body.jid);
      this.seen.receiver = now;
      if (isClassicSenderRoom(room)) {
        const classic = await classicAppJoin(room, this.classicCtx(), request.headers.get('X-QSend-UA') || '');
        return json({ token: room.receiverToken, proto: PROTO, peer: false, serverRelay: false, classic, ice: { iceServers: [] } });
      }
      await this.deliver('sender', resuming
        ? { type: 'peer-joined', resumed: true }
        : { type: 'peer-joined', app: typeof body.app === 'string' ? body.app.slice(0, 24) : null }, room);
      return json({ token: room.receiverToken, proto: PROTO, peer: this.online('sender', room) > 0, serverRelay: true, ice: await clientIce(this.env) });
    }

    const role = body.role === 'send' ? 'sender' : body.role === 'recv' ? 'receiver' : null;
    if (!role || !this.authorized(room, role, body.token)) return json({ error: MSG.badToken, code: 'bad-token' }, 403);
    const away = now - this.seen[role] > HTTP_PRESENCE_MS;
    this.seen[role] = now;
    if (room.idleSince) {
      room.idleSince = null;
      await this.putRoom(room);
      await this.armAlarm(room);
    }

    if (op === 'send') {
      const msgs = Array.isArray(body.msgs) ? body.msgs.slice(0, 50) : [];
      for (const msg of msgs) {
        if (msg && msg.type === 'done') {
          if (role === 'receiver' && isClassicSenderRoom(room)) return json({ ok: true });
          await this.destroy('closed');
          return json({ ok: true });
        }
        if (msg && msg.type === 'relay-open') {
          if (role === 'sender') await this.openRelay(room, msg.rid);
          continue;
        }
        if (msg && (msg.type === 'classic-allow' || msg.type === 'classic-deny')) {
          await classicMessage(role, msg, this.classicCtx(), room);
          continue;
        }
        await this.forwardSignal(role, msg, room);
      }
      return json({ ok: true });
    }

    if (op === 'leave') {
      if (role !== 'receiver' || !isClassicSenderRoom(room)) await this.destroy('closed');
      return json({ ok: true });
    }

    if (op === 'poll') {
      if (away) {
        // This device was gone for a while (e.g. a phone in the background): tell the other side.
        if (role === 'receiver' && room.receiverToken) await this.deliver('sender', { type: 'peer-joined', resumed: true }, room);
        else if (role === 'sender' && room.receiverToken) await this.deliver('receiver', { type: 'peer-resumed' }, room);
      }
      const after = Number(body.after) || 0;
      let box = await this.getMail(role);
      if (box.items.some((i) => i.seq <= after)) {
        // In memory only: if the stored copy is ever read again, confirmed messages are skipped by number.
        box = { seq: box.seq, items: box.items.filter((i) => i.seq > after) };
        this.mail[role] = box;
      }
      if (!box.items.length && body.wait !== 0) {
        await new Promise((resolve) => {
          const timer = setTimeout(resolve, POLL_WAIT_MS);
          this.waiters[role].push(() => { clearTimeout(timer); resolve(); });
        });
        this.seen[role] = Date.now();
        room = await this.getRoom();
        if (!room) return gone();
        box = await this.getMail(role);
      }
      return json({ msgs: box.items, peer: this.online(other(role), room) > 0 });
    }

    if (op === 'rpoll') {
      let relay = this.relayState(room);
      if (!relay || relay.rid !== body.rid) {
        // The sender may start polling before its "relay-open" message or first upload arrives.
        relay = role === 'sender' ? await this.openRelay(room, body.rid) : null;
        if (!relay) return json({ broken: true, rid: body.rid, reason: 'no relay' });
      }
      const after = Number(body.after) || 0;
      this.dropConfirmed(relay, role, after);
      if (!relay.q[role].length && body.wait !== 0) {
        await new Promise((resolve) => {
          const timer = setTimeout(resolve, POLL_WAIT_MS);
          relay.waiters[role].push(() => { clearTimeout(timer); resolve(); });
        });
        this.seen[role] = Date.now();
        room = await this.getRoom();
        if (!room) return gone();
        if (this.relay !== relay) return json({ broken: true, rid: body.rid, reason: 'relay replaced' });
        relay = this.relay;
      }
      const parts = [];
      let size = 0;
      for (const r of relay.q[role]) {
        if (parts.length && size + r.length > RELAY_MAX_POLL) break;
        parts.push(r);
        size += r.length;
      }
      return new Response(joinBytes(parts, size), { headers: { 'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-store' } });
    }

    return json({ error: 'Unknown request.', code: 'bad-request' }, 400);
  }

  // ── Server relay ────────────────────────────────────────────────

  /** The room's relay, rebuilt (with unknown sequence numbers) if this object was evicted meanwhile. */
  relayState(room) {
    if (!room || !room.relayRid) return null;
    if (!this.relay || this.relay.rid !== room.relayRid) this.relay = newRelay(room.relayRid, null);
    return this.relay;
  }

  async openRelay(room, rid) {
    if (!validRid(rid)) return null;
    if (room.relayRid === rid) return this.relayState(room);
    // A late request of a relay that was already replaced must not bring it back.
    if (Array.isArray(room.oldRids) && room.oldRids.indexOf(rid) !== -1) return null;
    this.wakeRelay();
    if (room.relayRid) room.oldRids = (room.oldRids || []).concat(room.relayRid).slice(-16);
    room.relayRid = rid;
    await this.putRoom(room);
    this.relay = newRelay(rid, 0);
    await this.deliver('receiver', { type: 'relay-open', rid }, room);
    return this.relay;
  }

  async breakRelay(room, reason) {
    const rid = this.relay ? this.relay.rid : room && room.relayRid;
    console.log('relay stopped:', reason);
    this.wakeRelay();
    this.relay = null;
    if (room && room.relayRid) {
      room.oldRids = (room.oldRids || []).concat(room.relayRid).slice(-16);
      room.relayRid = null;
      await this.putRoom(room);
    }
    if (room) for (const role of ['sender', 'receiver']) await this.deliver(role, { type: 'relay-broken', rid, reason }, room);
  }

  wakeRelay(role) {
    if (!this.relay) return;
    for (const r of role ? [role] : ['sender', 'receiver']) {
      const waiting = this.relay.waiters[r];
      this.relay.waiters[r] = [];
      waiting.forEach((wake) => wake());
    }
  }

  relaySockets(role, room) {
    return this.ctx.getWebSockets(role).filter((s) => isOpen(s) && (role === 'sender' || (room.receiverToken && attachmentOf(s).token === room.receiverToken)));
  }

  /**
   * Records from one side: repeats (a retried upload) are skipped, the rest go
   * to the other side's WebSocket, or wait for its next poll. Returns 'ok' or
   * why the relay can't continue.
   */
  relayIn(role, bytes, relay, room) {
    let recs;
    try { recs = splitRecords(bytes); } catch (e) { return 'unreadable data'; }
    const fresh = [];
    for (const r of recs) {
      const last = relay.inSeq[role];
      if (last !== null && r.seq <= last) continue;
      if (last !== null && r.seq !== last + 1) return 'data missing';
      relay.inSeq[role] = r.seq;
      fresh.push(r.bytes);
    }
    if (!fresh.length) return 'ok';
    const to = other(role);
    const sockets = this.relaySockets(to, room);
    if (sockets.length) {
      const queued = relay.q[to];
      const parts = queued.concat(fresh);
      relay.q[to] = [];
      relay.qBytes[to] = 0;
      const data = !queued.length && fresh.length === recs.length ? bytes : joinBytes(parts, parts.reduce((a, p) => a + p.length, 0));
      for (const s of sockets) {
        try { s.send(data); } catch (e) { /* closing */ }
      }
      return 'ok';
    }
    for (const r of fresh) {
      const copy = r.slice();
      relay.q[to].push(copy);
      relay.qBytes[to] += copy.length;
    }
    if (relay.qBytes[to] > RELAY_MAX_QUEUED) return 'too much data waiting';
    this.wakeRelay(to);
    return 'ok';
  }

  /** Records a WebSocket client missed while it was reconnecting (sent right after it is back). */
  takeRelayQueue(role, room) {
    const relay = this.relayState(room);
    if (!relay || !relay.q[role].length) return null;
    const parts = relay.q[role];
    relay.q[role] = [];
    relay.qBytes[role] = 0;
    return joinBytes(parts, parts.reduce((a, p) => a + p.length, 0));
  }

  dropConfirmed(relay, role, after) {
    const q = relay.q[role];
    let n = 0;
    while (n < q.length && recSeq(q[n]) <= after) {
      relay.qBytes[role] -= q[n].length;
      n++;
    }
    if (n) q.splice(0, n);
  }

  async relayFromSocket(ws, message) {
    const att = attachmentOf(ws);
    const room = await this.getRoom();
    if (!room || Date.now() >= room.expiresAt) {
      send(ws, { type: 'session-expired', reason: 'expired' });
      try { ws.close(4002, 'expired'); } catch (e) { /* ignore */ }
      if (room) await this.destroy('expired');
      return;
    }
    if (!att.role || (att.role === 'receiver' && (!room.receiverToken || att.token !== room.receiverToken))) return;
    const relay = this.relayState(room);
    if (!relay) {
      send(ws, { type: 'relay-broken', reason: 'no relay' });
      return;
    }
    const bytes = new Uint8Array(message);
    const result = bytes.length > RELAY_MAX_UPLOAD ? 'message too large' : this.relayIn(att.role, bytes, relay, room);
    if (result !== 'ok') await this.breakRelay(room, result);
  }

  async relayUpload(request) {
    const buf = new Uint8Array(await request.arrayBuffer());
    if (buf.length > RELAY_MAX_UPLOAD + 65536) return json({ error: 'Request too large.', code: 'bad-request' }, 413);
    const headLen = buf.length >= 4 ? new DataView(buf.buffer, buf.byteOffset, buf.byteLength).getUint32(0) : -1;
    if (headLen < 2 || headLen > 4096 || 4 + headLen > buf.length) return json({ error: 'Bad request.', code: 'bad-request' }, 400);
    let head;
    try { head = JSON.parse(new TextDecoder().decode(buf.subarray(4, 4 + headLen))); } catch (e) { head = null; }
    if (!head || typeof head !== 'object') return json({ error: 'Bad request.', code: 'bad-request' }, 400);
    const room = await this.getRoom();
    if (!room || Date.now() >= room.expiresAt) {
      if (room) await this.destroy('expired');
      return json({ gone: true, reason: this.endedReason || 'expired', error: MSG.ended });
    }
    const role = head.role === 'send' ? 'sender' : head.role === 'recv' ? 'receiver' : null;
    if (!role || !this.authorized(room, role, head.token)) return json({ error: MSG.badToken, code: 'bad-token' }, 403);
    this.seen[role] = Date.now();
    let relay = this.relayState(room);
    if (!relay || relay.rid !== head.rid) {
      // The sender's first upload may arrive before its "relay-open" message.
      relay = role === 'sender' ? await this.openRelay(room, head.rid) : null;
      if (!relay) return json({ broken: true, rid: head.rid, reason: 'no relay' });
    }
    const result = this.relayIn(role, buf.subarray(4 + headLen), relay, room);
    if (result !== 'ok') {
      await this.breakRelay(room, result);
      return json({ broken: true, rid: head.rid, reason: result });
    }
    return json({ ok: true, stored: relay.inSeq[role] || 0 });
  }

  // ── Presence, expiry ────────────────────────────────────────────

  online(role, room) {
    let n = 0;
    for (const s of this.ctx.getWebSockets(role)) {
      if (!isOpen(s)) continue;
      if (role === 'receiver' && (!room.receiverToken || attachmentOf(s).token !== room.receiverToken)) continue;
      n++;
    }
    if (Date.now() - this.seen[role] < HTTP_PRESENCE_MS && (role === 'sender' || room.receiverToken)) n++;
    return n;
  }

  /** Sends to the side's open WebSockets; returns how many got it. */
  sendTo(role, obj, room) {
    const data = JSON.stringify(obj);
    let n = 0;
    for (const s of this.ctx.getWebSockets(role)) {
      if (!isOpen(s)) continue;
      if (role === 'receiver' && (!room.receiverToken || attachmentOf(s).token !== room.receiverToken)) continue;
      try { s.send(data); n++; } catch (e) { /* closing */ }
    }
    return n;
  }

  async armAlarm(room) {
    let at = room.expiresAt;
    if (room.idleSince) at = Math.min(at, room.idleSince + RESUME_GRACE_MS);
    if (this.alarmAt === at) return; // already set (setting it again would count as another write)
    await this.ctx.storage.setAlarm(at);
    this.alarmAt = at;
  }

  async alarm() {
    this.alarmAt = null;
    const room = await this.getRoom();
    if (!room) return;
    const now = Date.now();
    if (now >= room.expiresAt || (room.idleSince && now >= room.idleSince + RESUME_GRACE_MS)) {
      await this.destroy('expired');
      return;
    }
    await this.armAlarm(room);
  }

  async destroy(reason) {
    for (const s of this.ctx.getWebSockets()) {
      try { s.send(JSON.stringify({ type: 'session-expired', reason })); } catch (e) { /* ignore */ }
      try { s.close(4002, reason); } catch (e) { /* ignore */ }
    }
    this.wakeRelay();
    this.relay = null;
    this.room = null;
    this.mail = {};
    this.endedReason = reason;
    this.alarmAt = null;
    await this.ctx.storage.deleteAlarm();
    await this.ctx.storage.deleteAll();
    for (const role of ['sender', 'receiver']) {
      const waiting = this.waiters[role];
      this.waiters[role] = [];
      waiting.forEach((wake) => wake());
    }
  }
}

// ── ICE servers (STUN, plus Cloudflare TURN when configured) ──────
function hasTurn(env) {
  return !!(env.TURN_KEY_ID && env.TURN_KEY_API_TOKEN);
}

async function getIceServers(env) {
  const stunOnly = { iceServers: [{ urls: ['stun:stun.cloudflare.com:3478', 'stun:stun.l.google.com:19302'] }], relay: false };
  if (!hasTurn(env)) return stunOnly;
  try {
    const res = await fetch(`https://rtc.live.cloudflare.com/v1/turn/keys/${env.TURN_KEY_ID}/credentials/generate-ice-servers`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${env.TURN_KEY_API_TOKEN}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ ttl: 4 * 60 * 60 }),
      signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(4000) : undefined,
    });
    if (!res.ok) throw new Error(`TURN API returned ${res.status}`);
    const data = await res.json();
    const iceServers = trimIceServers(data.iceServers);
    if (!iceServers.some((s) => s.urls.some((u) => /^turns?:/.test(u)))) throw new Error('TURN API returned no relay servers');
    return { iceServers, relay: true };
  } catch (err) {
    console.log('TURN credentials unavailable:', err && err.message);
    return { ...stunOnly, error: String((err && err.message) || err) };
  }
}

/** ICE settings for a page (without the internal error text). */
async function clientIce(env) {
  const { error, ...ice } = await getIceServers(env);
  return ice;
}

/**
 * Cloudflare offers each relay on several ports. Browsers try every URL they
 * are given (Firefox warns about five or more), so keep one of each kind:
 * STUN, TURN over UDP and TCP on 3478, and TURN over TLS on 443 for networks
 * that only let web traffic out. Port 53 is dropped: browsers block it.
 */
function trimIceServers(list) {
  const keep = [/^stun:[^?]+:3478$/, /^turn:[^?]+:3478\?transport=udp$/, /^turn:[^?]+:3478\?transport=tcp$/, /^turns:[^?]+:443\?transport=tcp$/];
  const servers = (Array.isArray(list) ? list : [list])
    .filter((s) => s && s.urls)
    .map((s) => ({ ...s, urls: (Array.isArray(s.urls) ? s.urls : [s.urls]).filter((u) => typeof u === 'string' && !/:53(\?|$)/.test(u)) }))
    .filter((s) => s.urls.length);
  const trimmed = servers
    .map((s) => ({ ...s, urls: s.urls.filter((u) => keep.some((re) => re.test(u))) }))
    .filter((s) => s.urls.length);
  // If Cloudflare ever changes its URLs, use what it sent rather than nothing.
  return trimmed.some((s) => s.urls.some((u) => /^turns?:/.test(u))) ? trimmed : servers;
}

// ── Helpers ───────────────────────────────────────────────────────
function newRelay(rid, startSeq) {
  return {
    rid,
    inSeq: { sender: startSeq, receiver: startSeq }, // last record taken from each side (null: unknown)
    q: { sender: [], receiver: [] },                 // records waiting for that side's poll
    qBytes: { sender: 0, receiver: 0 },
    waiters: { sender: [], receiver: [] },
  };
}

function validRid(rid) {
  return typeof rid === 'string' && /^[A-Za-z0-9_-]{8,32}$/.test(rid);
}

/** [{seq, bytes}] for each record (bytes include the 9-byte header). */
function splitRecords(u8) {
  const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  const out = [];
  let off = 0;
  while (off < u8.length) {
    if (u8.length - off < REC_HDR) throw new Error('truncated');
    const len = dv.getUint32(off + 5);
    if (len > u8.length - off - REC_HDR) throw new Error('truncated');
    out.push({ seq: dv.getUint32(off), bytes: u8.subarray(off, off + REC_HDR + len) });
    off += REC_HDR + len;
  }
  return out;
}

function recSeq(rec) {
  return new DataView(rec.buffer, rec.byteOffset, rec.byteLength).getUint32(0);
}

function joinBytes(parts, size) {
  const out = new Uint8Array(size);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function validJid(jid) {
  return typeof jid === 'string' && /^[A-Za-z0-9_-]{16,64}$/.test(jid) ? jid : null;
}

function other(role) {
  return role === 'sender' ? 'receiver' : 'sender';
}

function attachmentOf(ws) {
  try { return ws.deserializeAttachment() || {}; } catch (e) { return {}; }
}

function isOpen(ws) {
  return ws.readyState === undefined || ws.readyState === 1;
}

function send(ws, obj) {
  try { ws.send(JSON.stringify(obj)); } catch (e) { /* closing */ }
}

function rejectSocket(message, code) {
  // Accept, explain, close — a failed upgrade would only show "error 1006" in the browser.
  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair);
  server.accept();
  server.send(JSON.stringify({ type: 'error', message, code }));
  server.close(4000, code);
  return new Response(null, { status: 101, webSocket: client });
}

function randomCode() {
  const n = crypto.getRandomValues(new Uint32Array(1))[0];
  return String(100000 + (n % 900000));
}

function randomToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(18));
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function originAllowed(origin, env) {
  const list = String(env.ALLOWED_ORIGINS || '*').split(',').map((s) => s.trim()).filter(Boolean);
  if (!origin || list.includes('*')) return true; // non-browser clients send no Origin
  return list.some((pattern) => {
    if (pattern.endsWith(':*')) {
      const prefix = pattern.slice(0, -1); // keep the ':'
      return origin.startsWith(prefix) && /^\d{1,5}$/.test(origin.slice(prefix.length));
    }
    return origin === pattern;
  });
}

function corsHeaders(origin, env) {
  if (!origin || !originAllowed(origin, env)) return {};
  return { 'Access-Control-Allow-Origin': origin, Vary: 'Origin' };
}

function withCors(res, cors) {
  const headers = new Headers(res.headers);
  for (const [k, v] of Object.entries(cors)) headers.set(k, v);
  headers.set('Cache-Control', 'no-store');
  return new Response(res.body, { status: res.status, headers });
}

function json(obj, status = 200, headers = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers },
  });
}

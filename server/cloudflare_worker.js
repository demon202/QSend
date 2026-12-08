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
 *             wss://HOST/?v=2&role=recv&code=NNNNNN      → join room
 *             …&code=NNNNNN&token=T                      → resume after a drop
 *   client →  {type:"create"} | {type:"join",code} | {type:"offer"|"answer"|"ice",…} | {type:"done"} | "ping"
 *   server →  {type:"created",code,token,ice} | {type:"joined",token,peer,ice} | {type:"resumed",peer}
 *             {type:"peer-joined"} | {type:"peer-disconnected"} | {type:"session-expired"}
 *             {type:"error",message,code} | relayed offer/answer/ice | "pong"
 *
 * HTTP protocol (POST, JSON body sent as text/plain so no CORS preflight is needed)
 *   /h/create {v}                          → {code,token,expiresAt,ice}
 *   /h/join   {v,code[,token]}             → {token,peer,ice}
 *   /h/send   {code,role,token,msgs:[…]}   → {ok}
 *   /h/poll   {code,role,token,after,wait} → {msgs:[{seq,msg}],peer}   (waits up to 20 s unless wait:0)
 *   /h/leave  {code,role,token}            → {ok}                      (ends the session)
 *   errors    {error,code} with HTTP 4xx
 */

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

const MSG = {
  outdated: 'QSend has been updated. Please reload this page (on a phone: close the tab and open it again) and try once more.',
  ended: 'This code has expired, or the sender closed QSend. Ask for a new code.',
  busy: 'Another device has already connected with this code. Ask the sender for a new one.',
  badToken: 'This session can no longer be resumed. Start a new one.',
};

// ── Worker entry point ────────────────────────────────────────────
export default {
  async fetch(request, env) {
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
      return json({ ok: true, proto: PROTO, relay: hasTurn(env), transports: ['websocket', 'http'] }, 200, cors);
    }

    if (url.pathname === '/ice') {
      if (!originAllowed(origin, env)) return json({ error: 'origin not allowed' }, 403);
      return json(await getIceServers(env), 200, cors);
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

    return new Response('QSend signaling server (protocol v2)\n', {
      headers: { 'Content-Type': 'text/plain; charset=utf-8' },
    });
  },
};

function roomStub(env, code) {
  return env.SESSIONS.get(env.SESSIONS.idFromName('room:' + code));
}

async function routeSocket(request, url, env) {
  const role = url.searchParams.get('role');
  const version = Number(url.searchParams.get('v') || 0);
  const code = url.searchParams.get('code');
  const token = url.searchParams.get('token') || '';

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
    const headers = new Headers(request.headers);
    if (creating) headers.set('X-QSend-Create', '1');
    return roomStub(env, roomCode).fetch(new Request(target.toString(), { headers }));
  };

  if (role === 'send' && !code) {
    // New session: pick random codes until we find a free room.
    for (let attempt = 0; attempt < 12; attempt++) {
      const res = await forward(randomCode(), true);
      if (res.status !== 409) return res;
    }
    return rejectSocket('The server is busy. Please try again.', 'busy');
  }
  return forward(code, false);
}

async function routeHttp(request, url, env, cors) {
  const op = url.pathname.slice(3);
  if (['create', 'join', 'send', 'poll', 'leave'].indexOf(op) === -1) return json({ error: 'Not found.', code: 'bad-request' }, 404, cors);
  const text = await request.text();
  if (text.length > MAX_HTTP_BODY) return json({ error: 'Request too large.', code: 'bad-request' }, 413, cors);
  let body;
  try { body = JSON.parse(text || '{}'); } catch (e) { body = null; }
  if (!body || typeof body !== 'object') return json({ error: 'Bad request.', code: 'bad-request' }, 400, cors);
  if ((op === 'create' || op === 'join') && Number(body.v) !== PROTO) return json({ error: MSG.outdated, code: 'outdated' }, 400, cors);

  const call = (code, creating) => roomStub(env, code).fetch(new Request('https://room.internal/h/' + op + '?code=' + code, {
    method: 'POST',
    headers: creating ? { 'X-QSend-Create': '1' } : {},
    body: text,
  }));

  if (op === 'create') {
    for (let attempt = 0; attempt < 12; attempt++) {
      const res = await call(randomCode(), true);
      if (res.status !== 409) return withCors(res, cors);
    }
    return json({ error: 'The server is busy. Please try again.', code: 'busy' }, 503, cors);
  }
  const code = String(body.code || '');
  if (!/^\d{6}$/.test(code)) return json({ error: 'That code is not valid.', code: 'bad-code' }, 400, cors);
  return withCors(await call(code, false), cors);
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

  async pair(room) {
    room.receiverToken = randomToken();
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
  async relay(fromRole, msg, room) {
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

  // ── WebSocket connections ───────────────────────────────────────

  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/h/')) return this.http(url.pathname.slice(3), url, request);

    const role = url.searchParams.get('role') === 'send' ? 'sender' : 'receiver';
    const code = url.searchParams.get('code');
    const token = url.searchParams.get('token');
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
      room.idleSince = null;
      await this.putRoom(room);
      await this.armAlarm(room);
      // Hand over what arrived while it was away (signaling only; presence news is stale by now).
      const box = await this.getMail(role);
      const pending = box.items.filter((i) => i.msg && SIGNALING_TYPES.indexOf(i.msg.type) !== -1).map((i) => i.msg);
      if (box.items.length) await this.putMail(role, { seq: box.seq, items: [] });
      const response = this.acceptSocket(role, { token }, [{
        type: 'resumed',
        code: room.code,
        paired: !!room.receiverToken,
        peer: this.online(other(role), room) > 0,
      }].concat(pending), true);
      if (role === 'receiver') await this.deliver('sender', { type: 'peer-joined', resumed: true }, room);
      else if (room.receiverToken) await this.deliver('receiver', { type: 'peer-resumed' }, room);
      return response;
    }

    // 3) A receiver joins with the code. It becomes "the" receiver when it sends {type:"join"}.
    if (role !== 'receiver') return rejectSocket('Bad request.', 'bad-request');
    if (room.receiverToken) return rejectSocket(MSG.busy, 'busy');
    return this.acceptSocket('receiver', { token: null });
  }

  acceptSocket(role, attachment, firstMessages, replaceExisting) {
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
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws, message) {
    if (typeof message !== 'string') return;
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
        return send(ws, { type: 'created', code: room.code, token: room.senderToken, proto: PROTO, expiresAt: room.expiresAt, ice: await getIceServers(this.env) });

      case 'join': {
        if (att.role !== 'receiver') return send(ws, { type: 'error', message: 'Bad request.' });
        if (String(msg.code) !== room.code) return send(ws, { type: 'error', message: 'Wrong code.', code: 'bad-code' });
        if (room.receiverToken && att.token !== room.receiverToken) {
          send(ws, { type: 'error', message: MSG.busy, code: 'busy' });
          try { ws.close(4003, 'busy'); } catch (e) { /* ignore */ }
          return;
        }
        if (!room.receiverToken) {
          await this.pair(room);
          ws.serializeAttachment({ ...att, token: room.receiverToken });
        }
        send(ws, { type: 'joined', token: room.receiverToken, proto: PROTO, peer: this.online('sender', room) > 0, ice: await getIceServers(this.env) });
        await this.deliver('sender', { type: 'peer-joined', app: typeof msg.app === 'string' ? msg.app.slice(0, 24) : null }, room);
        return;
      }

      case 'offer':
      case 'answer':
      case 'ice':
        if (att.role === 'receiver' && (!room.receiverToken || att.token !== room.receiverToken)) return;
        await this.relay(att.role, msg, room);
        return;

      case 'done':
        await this.destroy('closed');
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
      return json({ code: room.code, token: room.senderToken, proto: PROTO, expiresAt: room.expiresAt, ice: await getIceServers(this.env) });
    }

    if (!room) return json({ error: MSG.ended, code: 'not-found' }, 404);

    if (op === 'join') {
      const resuming = !!room.receiverToken;
      if (resuming && !this.authorized(room, 'receiver', body.token)) return json({ error: MSG.busy, code: 'busy' }, 409);
      if (!resuming) await this.pair(room);
      this.seen.receiver = now;
      await this.deliver('sender', resuming
        ? { type: 'peer-joined', resumed: true }
        : { type: 'peer-joined', app: typeof body.app === 'string' ? body.app.slice(0, 24) : null }, room);
      return json({ token: room.receiverToken, proto: PROTO, peer: this.online('sender', room) > 0, ice: await getIceServers(this.env) });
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
          await this.destroy('closed');
          return json({ ok: true });
        }
        await this.relay(role, msg, room);
      }
      return json({ ok: true });
    }

    if (op === 'leave') {
      await this.destroy('closed');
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
        box = { seq: box.seq, items: box.items.filter((i) => i.seq > after) };
        await this.putMail(role, box);
      }
      if (!box.items.length && body.wait !== 0) {
        await new Promise((resolve) => {
          const timer = setTimeout(resolve, POLL_WAIT_MS);
          this.waiters[role].push(() => { clearTimeout(timer); resolve(); });
        });
        this.seen[role] = Date.now();
        room = await this.getRoom();
        if (!room) return json({ error: MSG.ended, code: 'not-found' }, 404);
        box = await this.getMail(role);
      }
      return json({ msgs: box.items, peer: this.online(other(role), room) > 0 });
    }

    return json({ error: 'Unknown request.', code: 'bad-request' }, 400);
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
    await this.ctx.storage.setAlarm(at);
  }

  async alarm() {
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
    this.room = null;
    this.mail = {};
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
    });
    if (!res.ok) throw new Error(`TURN API returned ${res.status}`);
    const data = await res.json();
    const iceServers = (data.iceServers || [])
      .map((s) => ({ ...s, urls: (Array.isArray(s.urls) ? s.urls : [s.urls]).filter((u) => typeof u === 'string' && !/:53(\?|$)/.test(u)) }))
      .filter((s) => s.urls.length);
    if (!iceServers.length) throw new Error('TURN API returned no servers');
    return { iceServers, relay: true };
  } catch (err) {
    console.log('TURN credentials unavailable:', err && err.message);
    return stunOnly;
  }
}

// ── Helpers ───────────────────────────────────────────────────────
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

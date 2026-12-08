/**
 * QSend signaling server — Cloudflare Worker + Durable Objects (protocol v2)
 *
 * What it does: introduces two browsers to each other. It relays the WebRTC
 * "offer", "answer" and "ice" messages between a sender and a receiver that
 * share a 6-digit code. File data and encryption keys never pass through here
 * (and even the WebRTC handshake it relays is authenticated end-to-end by the
 * app, so a tampered relay is detected).
 *
 * Design
 *   • One Durable Object per room (idFromName("room:<code>")), so sessions are
 *     isolated and a busy room can never block another one.
 *   • WebSocket Hibernation API: idle rooms cost nothing. Everything that must
 *     survive hibernation lives in storage (room record) or in each socket's
 *     attachment (its role and resume token).
 *   • Phones drop WebSockets when the app is backgrounded. Each side gets a
 *     secret resume token so it can reconnect to the same room.
 *   • "ping" → "pong" keep-alives are answered by the runtime without waking
 *     the object (setWebSocketAutoResponse).
 *   • GET /ice returns ICE servers. If the TURN_KEY_ID and TURN_KEY_API_TOKEN
 *     secrets are set, it mints short-lived Cloudflare TURN credentials so
 *     devices behind strict NATs can still connect (see README).
 *
 * Wire protocol (JSON text frames)
 *   connect   wss://HOST/?v=2&role=send                  → new room
 *             wss://HOST/?v=2&role=recv&code=NNNNNN      → join room
 *             …&code=NNNNNN&token=T                      → resume after a drop
 *   client →  {type:"create"} | {type:"join",code} | {type:"offer"|"answer"|"ice",…} | {type:"done"} | "ping"
 *   server →  {type:"created",code,token} | {type:"joined",token,peer} | {type:"resumed",peer}
 *             {type:"peer-joined"} | {type:"peer-disconnected"} | {type:"session-expired"}
 *             {type:"error",message,code} | relayed offer/answer/ice | "pong"
 */

const PROTO = 2;
const WAIT_TTL_MS = 15 * 60 * 1000;         // a new room waits this long for a receiver
const SESSION_TTL_MS = 3 * 60 * 60 * 1000;  // hard limit once paired
const RESUME_GRACE_MS = 3 * 60 * 1000;      // an empty room survives this long, so devices can come back
const MAX_MESSAGE_CHARS = 64 * 1024;        // SDP + ICE messages are a few KB at most

// ── Worker entry point ────────────────────────────────────────────
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = request.headers.get('Origin');
    const cors = corsHeaders(origin, env);

    if (request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: { ...cors, 'Access-Control-Allow-Methods': 'GET', 'Access-Control-Max-Age': '86400' },
      });
    }

    if (url.pathname === '/health') {
      return json({ ok: true, proto: PROTO, relay: hasTurn(env) }, 200, cors);
    }

    if (url.pathname === '/ice') {
      if (!originAllowed(origin, env)) return json({ error: 'origin not allowed' }, 403);
      return json(await getIceServers(env), 200, cors);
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

async function routeSocket(request, url, env) {
  const role = url.searchParams.get('role');
  const version = Number(url.searchParams.get('v') || 0);
  const code = url.searchParams.get('code');
  const token = url.searchParams.get('token') || '';

  // Browsers still running a pre-v2 copy of the app connect without ?v=2.
  // Tell them to reload instead of failing in a confusing way.
  if (version !== PROTO || (role !== 'send' && role !== 'recv')) {
    return rejectSocket('QSend has been updated. Please reload this page (on a phone: close the tab and open it again) and try once more.', 'outdated');
  }
  if (code !== null && !/^\d{6}$/.test(code)) return rejectSocket('That code is not valid.', 'bad-code');
  if (role === 'recv' && !code) return rejectSocket('Missing code.', 'bad-code');
  if (role === 'send' && code && !token) return rejectSocket('Missing session token.', 'bad-request');

  const forward = (roomCode, creating) => {
    const stub = env.SESSIONS.get(env.SESSIONS.idFromName('room:' + roomCode));
    const target = new URL('https://room.internal/connect');
    target.searchParams.set('role', role);
    target.searchParams.set('code', roomCode);
    if (token) target.searchParams.set('token', token);
    const headers = new Headers(request.headers);
    if (creating) headers.set('X-QSend-Create', '1');
    return stub.fetch(new Request(target.toString(), { headers }));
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

// ── Durable Object: one instance per room ─────────────────────────
// The class name and binding (SESSIONS / SessionStore) are kept from v1 so the
// existing deployment needs no new migration.
export class SessionStore {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.room = undefined; // undefined = not loaded yet, null = no room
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

  async fetch(request) {
    const url = new URL(request.url);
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
      room = {
        code,
        createdAt: now,
        expiresAt: now + WAIT_TTL_MS,
        senderToken: randomToken(),
        receiverToken: null,
        idleSince: null,
      };
      await this.putRoom(room);
      await this.armAlarm(room);
      return this.acceptSocket('sender', { token: room.senderToken });
    }

    if (!room) {
      return rejectSocket('This code has expired, or the sender closed QSend. Ask for a new code.', 'not-found');
    }

    // 2) A device that dropped its connection comes back.
    if (token) {
      const expected = role === 'sender' ? room.senderToken : room.receiverToken;
      if (!expected || !safeEqual(token, expected)) {
        return rejectSocket('This session can no longer be resumed. Start a new one.', 'bad-token');
      }
      room.idleSince = null;
      await this.putRoom(room);
      await this.armAlarm(room);
      const response = this.acceptSocket(role, { token }, {
        type: 'resumed',
        code: room.code,
        paired: !!room.receiverToken,
        peer: this.online(other(role), room) > 0,
      }, true);
      if (role === 'receiver') this.sendTo('sender', { type: 'peer-joined', resumed: true }, room);
      else this.sendTo('receiver', { type: 'peer-resumed' }, room);
      return response;
    }

    // 3) A receiver joins with the code. It becomes "the" receiver when it sends {type:"join"}.
    if (role !== 'receiver') return rejectSocket('Bad request.', 'bad-request');
    if (room.receiverToken) {
      return rejectSocket('Another device has already connected with this code. Ask the sender for a new one.', 'busy');
    }
    return this.acceptSocket('receiver', { token: null });
  }

  acceptSocket(role, attachment, firstMessage, replaceExisting) {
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
    if (firstMessage) server.send(JSON.stringify(firstMessage));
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
        return send(ws, { type: 'created', code: room.code, token: room.senderToken, proto: PROTO, expiresAt: room.expiresAt });

      case 'join': {
        if (att.role !== 'receiver') return send(ws, { type: 'error', message: 'Bad request.' });
        if (String(msg.code) !== room.code) return send(ws, { type: 'error', message: 'Wrong code.', code: 'bad-code' });
        if (room.receiverToken && att.token !== room.receiverToken) {
          send(ws, { type: 'error', message: 'Another device has already connected with this code. Ask the sender for a new one.', code: 'busy' });
          try { ws.close(4003, 'busy'); } catch (e) { /* ignore */ }
          return;
        }
        if (!room.receiverToken) {
          room.receiverToken = randomToken();
          room.pairedAt = Date.now();
          room.expiresAt = Date.now() + SESSION_TTL_MS;
          await this.putRoom(room);
          await this.armAlarm(room);
          ws.serializeAttachment({ ...att, token: room.receiverToken });
        }
        send(ws, { type: 'joined', token: room.receiverToken, proto: PROTO, peer: this.online('sender', room) > 0 });
        this.sendTo('sender', { type: 'peer-joined', app: typeof msg.app === 'string' ? msg.app.slice(0, 24) : null }, room);
        return;
      }

      case 'offer':
      case 'answer':
      case 'ice': {
        if (msg.type === 'offer' && att.role !== 'sender') return;
        if (msg.type === 'answer' && att.role !== 'receiver') return;
        if (att.role === 'receiver' && (!room.receiverToken || att.token !== room.receiverToken)) return;
        this.sendTo(other(att.role), msg, room);
        return;
      }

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

    this.sendTo(other(role), { type: 'peer-disconnected' }, room);

    const anyoneLeft = this.ctx.getWebSockets().some((s) => s !== ws && isOpen(s));
    if (!anyoneLeft) {
      room.idleSince = Date.now();
      await this.putRoom(room);
      await this.armAlarm(room);
    }
  }

  online(role, room) {
    let n = 0;
    for (const s of this.ctx.getWebSockets(role)) {
      if (!isOpen(s)) continue;
      if (role === 'receiver' && (!room.receiverToken || attachmentOf(s).token !== room.receiverToken)) continue;
      n++;
    }
    return n;
  }

  sendTo(role, obj, room) {
    const data = JSON.stringify(obj);
    for (const s of this.ctx.getWebSockets(role)) {
      if (role === 'receiver' && (!room.receiverToken || attachmentOf(s).token !== room.receiverToken)) continue;
      try { s.send(data); } catch (e) { /* closing */ }
    }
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
    await this.ctx.storage.deleteAlarm();
    await this.ctx.storage.deleteAll();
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

function json(obj, status = 200, headers = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers },
  });
}

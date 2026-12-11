/*!
 * QSend v2 — private peer-to-peer file transfer in the browser.
 *
 *   sender ──── WebRTC DataChannel (DTLS) + AES-256-GCM frames ────► receiver
 *      └──────── signaling server: SDP / ICE ──────────────────────────┘
 *   When the devices cannot reach each other directly, the same encrypted
 *   frames go through the signaling server instead (the server relay).
 *
 * Sections
 *   1 config   2 utilities   3 log   4 signaling   5 WebRTC link
 *   5b server relay   6 secure channel   7 transfer   8 UI   9 controller   10 boot
 *
 * When releasing a new version bump VERSION here, in version.json, in sw.js,
 * and in the ?v= query strings in index.html.
 */
(function () {
  'use strict';

  // ════════════════════════════════════════════════════════════════
  // 1. CONFIG
  // ════════════════════════════════════════════════════════════════

  const VERSION = '2.0.4';
  const PROTO = 2; // wire protocol: both devices must speak the same one

  // Production signaling server (Cloudflare Worker in server/).
  const PROD_SIGNAL_URL = 'wss://qsend-signal.qsend-test.workers.dev';

  // Used when the server's /ice endpoint is unreachable.
  const DEFAULT_ICE = [{ urls: ['stun:stun.cloudflare.com:3478', 'stun:stun.l.google.com:19302'] }];

  const T = {
    ICE_FETCH: 4000,          // ms to wait for /ice before using public STUN
    SIGNAL_OPEN: 8000,        // ms to open the WebSocket before trying HTTPS
    START_TIMEOUT: 10000,     // ms for the HTTPS create/join request
    START_TRIES: 3,           // extra tries when the server can't be reached at the start
    PING: 25000,              // keep-alive for mobile NATs
    RESUME_TRIES: 7,          // reconnect attempts after the server connection drops
    P2P_ATTEMPT: 20000,       // ms per connection attempt
    P2P_RELAY_AFTER: 10000,   // ms to try a direct connection before using the server relay
    P2P_ATTEMPTS: 3,          // attempts before giving up
    ICE_GRACE: 6000,          // ms of "disconnected" before an ICE restart
    HANDSHAKE: 20000,         // ms for the encryption handshake
    WAIT_HINT: 20000,         // ms before the receiver gets a "still waiting" hint
  };

  const X = {
    READ: 1 << 20,            // read files in 1 MiB blocks
    CHUNK_MIN: 16 << 10,      // 16 KiB frames: safe for every browser pair
    CHUNK_MAX: 64 << 10,      // 64 KiB frames when SCTP allows bigger messages
    RELAY_CHUNK: 256 << 10,   // frames through the server relay (fewer, bigger messages)
    RELAY_POST: 2 << 20,      // relay bytes per HTTPS upload
    WINDOW: 8 << 20,          // max bytes sent but not yet acknowledged
    HIGH: 4 << 20,            // pause while the DataChannel buffer is above this
    LOW: 1 << 20,             // …and resume below this
    ACK: 1 << 20,             // receiver acknowledges every 1 MiB
    SLAB: 16 << 20,           // receiver groups data into 16 MiB Blobs
  };

  const LOCAL = /^(localhost|127\.0\.0\.1|\[::1\])$/.test(location.hostname) || /\.localhost$/.test(location.hostname);
  const IOS = /iP(hone|od|ad)/.test(navigator.userAgent) ||
    (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  const MOBILE = IOS || /Android|Mobi/i.test(navigator.userAgent);

  // Local development: the Node server in server/ serves the page and the
  // signaling socket on the same port. ?signal=ws://localhost:8787 points the
  // page at `wrangler dev` instead. The override only works on localhost.
  const SIGNAL_URL = (function () {
    if (!LOCAL) return PROD_SIGNAL_URL;
    const override = new URLSearchParams(location.search).get('signal');
    return override || (location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + '/';
  })();

  // ?ice=relay sends everything through the TURN relay (to test the relay
  // from a given network). Only the device that opens the page with it is
  // affected; the share link does not carry it.
  const FORCE_RELAY = new URLSearchParams(location.search).get('ice') === 'relay';

  // Base URL of the server's HTTPS endpoints (fallback transport).
  const HTTP_BASE = (function () {
    try {
      const u = new URL(SIGNAL_URL);
      return (u.protocol === 'wss:' ? 'https:' : 'http:') + '//' + u.host;
    } catch (e) {
      return '';
    }
  })();

  const SAS_SYMBOLS = [
    '🐶', '🐱', '🦊', '🐻', '🐼', '🐨', '🐯', '🦁', '🐮', '🐷', '🐸', '🐵', '🐔', '🐧', '🦉', '🐴',
    '🦄', '🐝', '🦋', '🐌', '🐞', '🐢', '🐍', '🐙', '🦀', '🐬', '🐳', '🦈', '🐊', '🦒', '🐘', '🦔',
    '🌵', '🌲', '🌻', '🌹', '🍀', '🍁', '🍄', '🌙', '⭐', '🔥', '🌈', '⛄', '🍎', '🍋', '🍉', '🍇',
    '🍓', '🍒', '🍍', '🥕', '🌽', '🍕', '🍩', '🍪', '🎂', '☕', '🎈', '🎁', '🎸', '🚀', '⚓', '🔑',
  ];

  // ════════════════════════════════════════════════════════════════
  // 2. UTILITIES
  // ════════════════════════════════════════════════════════════════

  const te = new TextEncoder();
  const td = new TextDecoder();
  const subtle = window.crypto && window.crypto.subtle;

  function randBytes(n) {
    return crypto.getRandomValues(new Uint8Array(n));
  }

  function b64u(bytes) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let s = '';
    for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function unb64u(str) {
    if (typeof str !== 'string' || !/^[A-Za-z0-9_-]*$/.test(str)) throw new QError('protocol', 'Malformed data');
    let s = str.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function randId() {
    return b64u(randBytes(9));
  }

  function concatBytes() {
    let len = 0;
    for (let i = 0; i < arguments.length; i++) len += arguments[i].length;
    const out = new Uint8Array(len);
    let off = 0;
    for (let i = 0; i < arguments.length; i++) {
      out.set(arguments[i], off);
      off += arguments[i].length;
    }
    return out;
  }

  function equalBytes(a, b) {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
  }

  function counterIv(n) {
    const iv = new Uint8Array(12);
    const dv = new DataView(iv.buffer);
    dv.setUint32(4, Math.floor(n / 4294967296));
    dv.setUint32(8, n >>> 0);
    return iv;
  }

  function fmtBytes(n) {
    if (!isFinite(n)) return '—';
    if (n < 1024) return n + ' B';
    const units = ['KB', 'MB', 'GB', 'TB'];
    let v = n / 1024;
    let u = 0;
    while (v >= 1024 && u < units.length - 1) { v /= 1024; u++; }
    return (v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)) + ' ' + units[u];
  }

  function fmtDuration(sec) {
    if (!isFinite(sec) || sec < 0) return '';
    if (sec < 60) return Math.ceil(sec) + ' s';
    const m = Math.floor(sec / 60);
    if (m < 60) return m + ' min ' + Math.round(sec % 60) + ' s';
    return Math.floor(m / 60) + ' h ' + (m % 60) + ' min';
  }

  function deferred() {
    let resolve, reject;
    const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
    return { promise, resolve, reject };
  }

  async function readBlob(blob) {
    if (blob.arrayBuffer) return new Uint8Array(await blob.arrayBuffer());
    return new Promise((resolve, reject) => {
      const r = new FileReader();
      r.onload = () => resolve(new Uint8Array(r.result));
      r.onerror = () => reject(r.error || new Error('read failed'));
      r.readAsArrayBuffer(blob);
    });
  }

  function safeName(name) {
    const clean = String(name || '').replace(/[\\/:*?"<>|\u0000-\u001f\u007f]/g, '_').replace(/^\.+/, '_').trim();
    return (clean || 'file').slice(0, 200);
  }

  function fileIcon(name, type) {
    const ext = String(name).split('.').pop().toLowerCase();
    if (/^image\//.test(type) || /^(jpe?g|png|gif|webp|heic|heif|svg|bmp|avif)$/.test(ext)) return '🖼';
    if (/^video\//.test(type) || /^(mp4|mov|mkv|avi|webm|m4v)$/.test(ext)) return '🎬';
    if (/^audio\//.test(type) || /^(mp3|wav|flac|ogg|m4a|aac)$/.test(ext)) return '🎵';
    if (/^(zip|rar|7z|gz|tar|bz2|xz)$/.test(ext)) return '🗜';
    if (ext === 'pdf') return '📕';
    if (/^(xls|xlsx|csv|numbers|ods)$/.test(ext)) return '📊';
    if (/^(doc|docx|txt|md|rtf|pages|odt)$/.test(ext)) return '📝';
    if (/^(exe|msi|dmg|pkg|deb|apk|appimage)$/.test(ext)) return '⚙️';
    return '📄';
  }

  class QError extends Error {
    constructor(code, message, detail) {
      super(message || QError.text(code));
      this.code = code;
      this.detail = detail;
    }

    static text(code) {
      switch (code) {
        case 'auth': return 'Security check failed — the connection may have been tampered with. Nothing was transferred. Start a new session.';
        case 'legacy': return 'The other device is running an old, cached copy of QSend. Reload QSend on that device (on a phone: close the tab and open it again), then start a new session.';
        case 'version': return 'The two devices are running different versions of QSend. Reload the page on both devices and start again.';
        case 'handshake-timeout': return 'The devices connected but could not finish the encryption handshake. Please start again.';
        case 'protocol': return 'The other device sent something unexpected, so the session was stopped. Please start again.';
        case 'closed': return 'The connection to the other device was lost before the transfer finished.';
        case 'expired': return 'This session has expired. Start a new one.';
        case 'p2p-failed': return 'The two devices could not reach each other directly. Some networks block peer-to-peer connections (mobile data, guest or office Wi-Fi, VPNs). Try putting both devices on the same Wi-Fi network and turning off any VPN, then start again.';
        case 'p2p-relay-failed': return 'The devices could not connect, even through the relay server. Check that both are online and that WebRTC is not blocked (VPN, firewall, strict privacy settings), then start again.';
        case 'peer-abort': return 'The other device stopped the session.';
        case 'cancelled': return 'The transfer was cancelled.';
        default: return 'Something went wrong. Please start again.';
      }
    }
  }

  // ════════════════════════════════════════════════════════════════
  // 3. LOG — visible in the "Connection log" panel (no DevTools needed)
  // ════════════════════════════════════════════════════════════════

  const Log = {
    lines: [],
    sink: null,
    write(level, tag, msg, extra) {
      const ts = new Date().toISOString().slice(11, 23);
      let line = ts + ' ' + (level === 'error' ? '✖' : level === 'warn' ? '!' : '·') + ' [' + tag + '] ' + msg;
      if (extra !== undefined && extra !== null && extra !== '') {
        try { line += ' ' + (typeof extra === 'string' ? extra : JSON.stringify(extra)); } catch (e) { /* ignore */ }
      }
      this.lines.push(line);
      if (this.lines.length > 800) this.lines.shift();
      const fn = level === 'error' ? console.error : level === 'warn' ? console.warn : console.log;
      fn.call(console, '[QSend] ' + line);
      if (this.sink) this.sink(line);
    },
    info(tag, msg, extra) { this.write('info', tag, msg, extra); },
    warn(tag, msg, extra) { this.write('warn', tag, msg, extra); },
    error(tag, msg, extra) { this.write('error', tag, msg, extra); },
  };

  // ════════════════════════════════════════════════════════════════
  // 4. SIGNALING — WebSocket to the server, with automatic resume
  // ════════════════════════════════════════════════════════════════

  // ICE servers arrive with the server's created/joined reply. The page makes
  // no other request to the signaling host before its WebSocket: on some
  // setups Chromium-based browsers then fail to open the WebSocket at all.
  let iceConfig = null;

  function setIceConfig(ice) {
    if (!ice || !Array.isArray(ice.iceServers) || !ice.iceServers.length) return;
    iceConfig = { iceServers: ice.iceServers, relay: !!ice.relay };
    const urls = [];
    ice.iceServers.forEach((s) => [].concat(s.urls || []).forEach((u) => urls.push(String(u))));
    Log.info('ice', 'network config from server — TURN relay ' + (ice.relay ? 'available' : 'not configured') + ' · ' + urls.join(' '));
    if (FORCE_RELAY) Log.warn('ice', 'no direct connections (?ice=relay)' + (ice.relay ? ' — using the TURN relay' : ' — no TURN relay here, so the server relay will carry the transfer'));
  }

  function getIceConfig() {
    return Promise.resolve(iceConfig || { iceServers: DEFAULT_ICE, relay: false });
  }

  const TRANSPORT_KEY = 'qsend-transport';
  const FATAL_CODES = ['not-found', 'bad-token', 'busy', 'outdated', 'origin', 'bad-code', 'bad-request'];

  /** 'http' when WebSockets recently failed on this device; ?transport= works on localhost for testing. */
  function preferredTransport() {
    if (LOCAL) {
      const forced = new URLSearchParams(location.search).get('transport');
      if (forced === 'http' || forced === 'ws') return forced;
    }
    try {
      const saved = JSON.parse(localStorage.getItem(TRANSPORT_KEY) || 'null');
      if (saved && saved.t === 'http' && Date.now() - saved.at < 7 * 24 * 3600 * 1000) return 'http';
    } catch (e) { /* storage unavailable */ }
    return 'ws';
  }

  function rememberTransport(t) {
    try {
      if (t === 'http') localStorage.setItem(TRANSPORT_KEY, JSON.stringify({ t, at: Date.now() }));
      else localStorage.removeItem(TRANSPORT_KEY);
    } catch (e) { /* storage unavailable */ }
  }

  /**
   * Connection to the signaling server. Uses a WebSocket when it can and
   * falls back to plain HTTPS requests (long polling) when a WebSocket cannot
   * be opened — e.g. an antivirus web shield or proxy that breaks WebSockets.
   * Both sides of a session may use different transports.
   */
  class Signal {
    constructor(url) {
      this.url = url;
      this.transport = preferredTransport();
      this.wsOpened = false;
      this.wsFailures = 0;
      this.ws = null;
      this.role = null;
      this.code = null;
      this.token = null;
      this.ready = false;
      this.closed = false;
      this.fatal = false;
      this.queue = [];
      this.retries = 0;
      this.retryTimer = null;
      this.pingTimer = null;
      this.waiter = null;
      this.startTries = 0;
      // Identifies this device's join, so a retried join whose first answer got
      // lost is recognised instead of being turned away as "another device".
      this.jid = b64u(randBytes(16));
      this.handlers = {};
      // HTTPS transport
      this.lastSeq = 0;
      this.polling = false;
      this.pollCtrl = null;
      this.wakePoll = null;
      this.outbox = [];
      this.flushing = false;
      this.flushTimer = null;
      // server relay
      this.serverRelay = false;  // the server can carry data when there is no direct connection
      this.relayCh = null;
      this.relayEarly = [];      // relay data that arrived just before its channel
      this.relayPollCtrl = null;
    }

    on(type, fn) {
      this.handlers[type] = fn;
      return this;
    }

    emit(type, data) {
      const fn = this.handlers[type];
      if (!fn) return;
      try { fn(data); } catch (e) { Log.error('signal', 'handler "' + type + '" failed', e && e.message); }
    }

    /** role: 'send' | 'recv'. Resolves with the server's created/joined message. */
    start(role, code) {
      this.role = role;
      this.code = code || null;
      return new Promise((resolve, reject) => {
        this.waiter = { resolve, reject };
        if (this.transport === 'http') {
          Log.info('signal', 'using HTTPS requests (WebSockets failed on this device before)');
          this.httpStart();
        } else {
          this.open(false);
        }
      });
    }

    // ── WebSocket transport ────────────────────────────────────────

    open(resuming) {
      const u = new URL(this.url);
      u.searchParams.set('v', String(PROTO));
      u.searchParams.set('role', this.role);
      if (this.code) u.searchParams.set('code', this.code);
      if (resuming && this.token) u.searchParams.set('token', this.token);
      else if (this.role === 'recv') u.searchParams.set('jid', this.jid);
      let ws;
      try {
        ws = new WebSocket(u.toString());
      } catch (e) {
        this.switchToHttp('the WebSocket could not be created');
        return;
      }
      this.ws = ws;
      ws.binaryType = 'arraybuffer';
      const openTimer = setTimeout(() => {
        if (ws.readyState !== WebSocket.OPEN) {
          Log.warn('signal', 'server did not answer in time');
          try { ws.close(); } catch (e) { /* ignore */ }
        }
      }, T.SIGNAL_OPEN);
      ws.onopen = () => {
        clearTimeout(openTimer);
        ws.qsendOpened = true;
        this.wsOpened = true;
        this.wsFailures = 0;
        rememberTransport('ws');
        Log.info('signal', resuming ? 'reconnected to server, resuming session' : 'connected to server');
        if (!resuming) {
          if (this.role === 'send') this.raw({ type: 'create', v: PROTO, app: VERSION });
          else this.raw({ type: 'join', code: this.code, v: PROTO, app: VERSION, jid: this.jid });
        }
        this.startPing();
      };
      ws.onmessage = (e) => this.onMessage(e.data);
      ws.onerror = () => Log.warn('signal', 'socket error');
      ws.onclose = (e) => {
        clearTimeout(openTimer);
        this.onClose(ws, e);
      };
    }

    onClose(ws, e) {
      if (ws !== this.ws) return;
      this.ws = null;
      this.ready = false;
      this.stopPing();
      // Relay data in flight on that socket is gone: the relay channel can't continue.
      if (this.relayCh && !this.relayCh.http) this.relayCh.lost('the connection to the server dropped');
      Log.info('signal', 'server connection closed (' + e.code + (e.reason ? ' ' + e.reason : '') + ')');
      if (this.closed) return;
      if (!ws.qsendOpened && !this.fatal) {
        // The WebSocket never got through. First connection: go straight to
        // HTTPS. Reconnects: give the WebSocket one more chance first.
        this.wsFailures++;
        if (!this.wsOpened || this.wsFailures >= 2) {
          this.switchToHttp('the WebSocket connection could not be opened');
          return;
        }
      }
      if (this.waiter) {
        if (this.retryStart('the server connection closed before the session started')) return;
        this.failWaiter(new QError('server', 'Could not reach the QSend server. Check your internet connection and try again.'));
        return;
      }
      if (this.fatal) return;
      if (!this.token) {
        this.emit('lost', { resumable: false });
        return;
      }
      this.scheduleResume();
    }

    scheduleResume() {
      if (this.closed || this.retryTimer || this.ws) return;
      if (this.retries >= T.RESUME_TRIES) {
        this.emit('lost', { resumable: true });
        return;
      }
      const delay = Math.min(8000, 400 * Math.pow(2, this.retries++));
      this.emit('reconnecting', { attempt: this.retries });
      this.retryTimer = setTimeout(() => {
        this.retryTimer = null;
        if (!this.closed && !this.ws && this.transport === 'ws') this.open(true);
      }, delay);
    }

    switchToHttp(reason) {
      if (this.closed || this.transport === 'http') return;
      Log.warn('signal', reason + ' — continuing over HTTPS requests');
      this.transport = 'http';
      rememberTransport('http');
      clearTimeout(this.retryTimer);
      this.retryTimer = null;
      this.stopPing();
      this.outbox = this.queue.concat(this.outbox);
      this.queue = [];
      if (this.waiter || !this.token) this.httpStart();
      else this.pollLoop(true);
    }

    onMessage(data) {
      if (typeof data !== 'string') {
        this.onRelayData(data);
        return;
      }
      if (data === 'pong') return;
      let msg;
      try { msg = JSON.parse(data); } catch (e) { return; }
      this.dispatch(msg);
    }

    dispatch(msg) {
      if (!msg || typeof msg.type !== 'string') return;
      switch (msg.type) {
        case 'created':
          if (this.ready && this.code === msg.code) return;
          this.code = msg.code;
          this.token = msg.token || null;
          this.serverRelay = msg.serverRelay === true;
          setIceConfig(msg.ice);
          this.markReady();
          Log.info('signal', 'session ' + msg.code + ' created' + (this.token ? '' : ' (server without reconnect support)'));
          this.settleWaiter(msg);
          return;
        case 'joined':
          this.token = msg.token || this.token;
          this.serverRelay = msg.serverRelay === true;
          setIceConfig(msg.ice);
          this.markReady();
          Log.info('signal', 'joined session ' + this.code);
          this.settleWaiter(msg);
          return;
        case 'resumed':
          this.markReady();
          Log.info('signal', 'session resumed' + (msg.peer ? ' (other device online)' : ''));
          this.emit('resumed', msg);
          return;
        case 'error':
          Log.warn('signal', 'server: ' + msg.message);
          if (msg.code === 'retry' && this.waiter && this.retryStart('the server was busy')) {
            this.dropSocket();
            return;
          }
          if (msg.code && FATAL_CODES.indexOf(msg.code) !== -1) this.fatal = true;
          if (this.waiter) {
            this.failWaiter(new QError('server', msg.message));
            return;
          }
          this.emit('error', msg);
          return;
        case 'session-expired':
          this.fatal = true;
          this.emit('session-expired', msg);
          return;
        default:
          this.emit(msg.type, msg);
      }
    }

    markReady() {
      this.ready = true;
      this.retries = 0;
      this.flush();
    }

    settleWaiter(msg) {
      const w = this.waiter;
      this.waiter = null;
      if (w) w.resolve(msg);
    }

    failWaiter(err) {
      const w = this.waiter;
      this.waiter = null;
      this.close(false);
      if (w) w.reject(err);
    }

    /**
     * The server could not be reached while starting a session (a network
     * blip, a server restart): try again a few times before showing an error.
     */
    retryStart(reason) {
      if (this.closed || !this.waiter || this.startTries >= T.START_TRIES) return false;
      const delay = [800, 2000, 4000][this.startTries++] || 4000;
      Log.warn('signal', reason + ' — trying again in ' + delay / 1000 + ' s (' + this.startTries + '/' + T.START_TRIES + ')');
      clearTimeout(this.retryTimer);
      this.retryTimer = setTimeout(() => {
        this.retryTimer = null;
        if (this.closed || !this.waiter) return;
        if (this.transport === 'http') this.httpStart();
        else this.open(false);
      }, delay);
      return true;
    }

    /** Forget the current WebSocket without treating its end as a failure. */
    dropSocket() {
      const ws = this.ws;
      this.ws = null;
      this.ready = false;
      this.stopPing();
      if (ws) { try { ws.close(); } catch (e) { /* ignore */ } }
    }

    /** Mobile browsers kill connections in the background: reconnect as soon as the page is visible. */
    nudge() {
      if (this.closed || this.fatal || !this.token) return;
      if (this.transport === 'http') {
        if (this.wakePoll) this.wakePoll();
        else if (!this.polling) this.pollLoop(true);
        return;
      }
      if (this.ws) return;
      clearTimeout(this.retryTimer);
      this.retryTimer = null;
      this.retries = 0;
      this.open(true);
    }

    send(obj) {
      if (this.transport === 'http') {
        if (this.closed) return false;
        this.outbox.push(obj);
        this.scheduleFlush();
        return true;
      }
      if (this.ws && this.ws.readyState === WebSocket.OPEN && this.ready) {
        this.raw(obj);
        return true;
      }
      if (this.queue.length < 300) this.queue.push(obj);
      return false;
    }

    raw(obj) {
      try { this.ws.send(JSON.stringify(obj)); } catch (e) { Log.warn('signal', 'send failed', e && e.message); }
    }

    flush() {
      if (this.transport === 'http') {
        this.scheduleFlush();
        return;
      }
      const q = this.queue;
      this.queue = [];
      for (const m of q) this.send(m);
    }

    startPing() {
      this.stopPing();
      this.pingTimer = setInterval(() => {
        if (this.ws && this.ws.readyState === WebSocket.OPEN) {
          try { this.ws.send('ping'); } catch (e) { /* ignore */ }
        }
      }, T.PING);
    }

    stopPing() {
      clearInterval(this.pingTimer);
      this.pingTimer = null;
    }

    // ── HTTPS transport (long polling) ─────────────────────────────

    async http(op, body, timeoutMs) {
      const ctrl = typeof AbortController === 'function' ? new AbortController() : null;
      const timer = setTimeout(() => { if (ctrl) ctrl.abort(); }, timeoutMs || 15000);
      if (op === 'poll') this.pollCtrl = ctrl;
      try {
        let res;
        try {
          res = await fetch(HTTP_BASE + '/h/' + op, {
            method: 'POST',
            headers: { 'Content-Type': 'text/plain;charset=UTF-8' }, // a "simple" request: no CORS preflight
            body: JSON.stringify(body),
            cache: 'no-store',
            credentials: 'omit',
            keepalive: op === 'leave',
            signal: ctrl ? ctrl.signal : undefined,
          });
        } catch (e) {
          const err = new QError('server', 'Could not reach the QSend server. Check your internet connection and try again.');
          err.network = true;
          throw err;
        }
        let data = null;
        try { data = await res.json(); } catch (e) { data = null; }
        if (!res.ok) {
          const err = new QError('server', (data && data.error) || 'The QSend server answered with an error (' + res.status + ').');
          err.status = res.status;
          err.serverCode = data && data.code;
          throw err;
        }
        return data || {};
      } finally {
        clearTimeout(timer);
        if (op === 'poll' && this.pollCtrl === ctrl) this.pollCtrl = null;
      }
    }

    async httpStart() {
      try {
        const msg = this.role === 'send'
          ? await this.http('create', { v: PROTO, app: VERSION }, T.START_TIMEOUT)
          : await this.http('join', { v: PROTO, app: VERSION, code: this.code, token: this.token || undefined, jid: this.jid }, T.START_TIMEOUT);
        if (this.closed) return;
        if (this.role === 'send') this.code = msg.code;
        this.token = msg.token;
        this.serverRelay = msg.serverRelay === true;
        setIceConfig(msg.ice);
        Log.info('signal', (this.role === 'send' ? 'session ' + this.code + ' created' : 'joined session ' + this.code) + ' (HTTPS)');
        this.markReady();
        this.settleWaiter(Object.assign({ type: this.role === 'send' ? 'created' : 'joined' }, msg));
        this.pollLoop(false);
      } catch (e) {
        if (this.closed) return;
        if (e && e.serverCode && FATAL_CODES.indexOf(e.serverCode) !== -1) {
          this.fatal = true;
        } else if (this.waiter && e && (e.network || e.status >= 500 || e.status === 429 || e.serverCode === 'retry')) {
          if (this.retryStart(e.network ? 'could not reach the server' : 'the server answered ' + e.status)) return;
        }
        if (this.waiter) this.failWaiter(e instanceof QError ? e : new QError('server'));
        else this.emit('lost', { resumable: false });
      }
    }

    async pollLoop(resuming) {
      if (this.polling || this.closed) return;
      this.polling = true;
      let failures = 0;
      while (!this.closed && !this.fatal && this.transport === 'http') {
        try {
          // After (re)connecting, the first poll returns at once so the session is usable immediately.
          const quick = !this.ready || resuming;
          const res = await this.http('poll', { code: this.code, role: this.role, token: this.token, after: this.lastSeq, wait: quick ? 0 : 1 }, 35000);
          if (this.closed) break;
          if (res.gone) {
            this.fatal = true;
            this.ready = false;
            this.emit('session-expired', { reason: res.reason || 'expired' });
            break;
          }
          if (!this.ready || resuming) {
            this.markReady();
            if (resuming || failures) {
              Log.info('signal', 'session resumed over HTTPS' + (res.peer ? ' (other device online)' : ''));
              this.emit('resumed', { peer: !!res.peer });
            }
            resuming = false;
          }
          failures = 0;
          for (const item of res.msgs || []) {
            if (!item || typeof item.seq !== 'number' || item.seq <= this.lastSeq) continue;
            this.lastSeq = item.seq;
            this.dispatch(item.msg);
            if (this.closed) break;
          }
        } catch (e) {
          if (this.closed) break;
          if (e.status === 404 || e.status === 403) {
            this.fatal = true;
            this.ready = false;
            this.emit('session-expired', { reason: 'expired' });
            break;
          }
          failures++;
          this.ready = false;
          if (failures === 1) this.emit('reconnecting', { attempt: failures });
          if (failures > 10) {
            this.emit('lost', { resumable: true });
            break;
          }
          await new Promise((resolve) => {
            const t = setTimeout(resolve, Math.min(8000, 400 * Math.pow(2, failures)));
            this.wakePoll = () => { clearTimeout(t); resolve(); };
          });
          this.wakePoll = null;
        }
      }
      this.polling = false;
    }

    scheduleFlush() {
      if (this.flushTimer || this.flushing || this.closed) return;
      this.flushTimer = setTimeout(() => {
        this.flushTimer = null;
        this.flushOutbox();
      }, 15);
    }

    async flushOutbox() {
      if (this.flushing || this.closed || !this.token || !this.outbox.length) return;
      this.flushing = true;
      let failures = 0;
      while (this.outbox.length && !this.closed && !this.fatal) {
        const batch = this.outbox.slice(0, 40);
        try {
          const res = await this.http('send', { code: this.code, role: this.role, token: this.token, msgs: batch });
          if (res.gone) {
            this.outbox = [];
            break;
          }
          this.outbox.splice(0, batch.length);
          failures = 0;
        } catch (e) {
          if (e.status === 404 || e.status === 403) {
            this.outbox = [];
            break;
          }
          if (++failures > 6) break;
          await new Promise((r) => setTimeout(r, Math.min(5000, 300 * Math.pow(2, failures))));
        }
      }
      this.flushing = false;
      if (this.outbox.length && !this.closed && !this.fatal && failures <= 6) this.scheduleFlush();
    }

    // ── Server relay plumbing (used by RelayChannel) ───────────────

    onRelayData(buf) {
      if (this.relayCh) this.relayCh.receive(buf);
      else if (this.relayEarly.length < 512) this.relayEarly.push(buf);
    }

    attachRelay(ch) {
      this.relayCh = ch;
      const early = this.relayEarly;
      this.relayEarly = [];
      for (const b of early) if (this.relayCh === ch) ch.receive(b);
    }

    detachRelay(ch) {
      if (this.relayCh !== ch) return;
      this.relayCh = null;
      if (this.relayPollCtrl) { try { this.relayPollCtrl.abort(); } catch (e) { /* ignore */ } }
    }

    /** WebSocket transport: one binary message. False when the socket isn't usable. */
    sendRelayWs(bytes) {
      if (this.transport !== 'ws' || !this.ws || this.ws.readyState !== WebSocket.OPEN || !this.ready) return false;
      try {
        this.ws.send(bytes);
        return true;
      } catch (e) {
        return false;
      }
    }

    wsBuffered() {
      return this.ws ? this.ws.bufferedAmount : 0;
    }

    /** HTTPS transport: POST to /h/<path>; resolves {json} or {buf} (binary relay data). */
    async relayFetch(path, body, timeoutMs, isPoll) {
      const ctrl = typeof AbortController === 'function' ? new AbortController() : null;
      if (isPoll) this.relayPollCtrl = ctrl;
      const timer = setTimeout(() => { if (ctrl) ctrl.abort(); }, timeoutMs);
      try {
        const res = await fetch(HTTP_BASE + '/h/' + path, {
          method: 'POST',
          headers: { 'Content-Type': 'text/plain;charset=UTF-8' }, // a "simple" request: no CORS preflight
          body,
          cache: 'no-store',
          credentials: 'omit',
          signal: ctrl ? ctrl.signal : undefined,
        });
        const type = res.headers.get('Content-Type') || '';
        if (!res.ok || /json/i.test(type)) {
          let data = null;
          try { data = await res.json(); } catch (e) { data = null; }
          if (!res.ok) {
            const err = new QError('server', (data && data.error) || 'The QSend server answered with an error (' + res.status + ').');
            err.status = res.status;
            err.serverCode = data && data.code;
            throw err;
          }
          return { json: data || {} };
        }
        return { buf: await res.arrayBuffer() };
      } catch (e) {
        if (e instanceof QError) throw e;
        const err = new QError('server', 'Could not reach the QSend server.');
        err.network = true;
        throw err;
      } finally {
        clearTimeout(timer);
        if (isPoll && this.relayPollCtrl === ctrl) this.relayPollCtrl = null;
      }
    }

    relayUpload(rid, records) {
      const head = te.encode(JSON.stringify({ role: this.role, token: this.token, rid }));
      const len = new Uint8Array(4);
      new DataView(len.buffer).setUint32(0, head.length);
      return this.relayFetch('rsend?code=' + encodeURIComponent(this.code), new Blob([len, head].concat(records)), 45000, false);
    }

    relayPoll(rid, after) {
      return this.relayFetch('rpoll', JSON.stringify({ code: this.code, role: this.role, token: this.token, rid, after, wait: 1 }), 35000, true);
    }

    /** endSession: also tells the server to delete the room for both devices. */
    close(endSession) {
      this.closed = true;
      clearTimeout(this.retryTimer);
      clearTimeout(this.flushTimer);
      this.stopPing();
      if (this.wakePoll) this.wakePoll();
      if (this.pollCtrl) { try { this.pollCtrl.abort(); } catch (e) { /* ignore */ } }
      if (this.relayPollCtrl) { try { this.relayPollCtrl.abort(); } catch (e) { /* ignore */ } }
      if (this.transport === 'http' && endSession && this.token) {
        this.http('leave', { code: this.code, role: this.role, token: this.token }).catch(() => {});
      }
      const ws = this.ws;
      this.ws = null;
      if (ws) {
        try {
          if (endSession && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'done' }));
          ws.close(1000, 'bye');
        } catch (e) { /* ignore */ }
      }
    }
  }

  // ════════════════════════════════════════════════════════════════
  // 5. WEBRTC LINK — the sender always makes the offer, so roles never
  //    collide. Every attempt has an id (nid); stale messages are ignored.
  // ════════════════════════════════════════════════════════════════

  class PeerLink {
    constructor(opts) {
      this.role = opts.role;           // 'sender' | 'receiver'
      this.signal = opts.signal;
      this.cb = opts;                  // onOpen, onClose, onRoute, onState, onFailed, onLegacy, canRelay, onFallback
      this.pc = null;
      this.dc = null;
      this.nid = null;
      this.attempt = 0;
      this.localReady = false;
      this.localQueue = [];
      this.remoteQueue = [];
      this.diag = null;
      this.timer = null;
      this.graceTimer = null;
      this.restarting = false;
      this.closed = false;
      this.paused = false;
      this.relay = false;
      this.gaveUp = false;
      this.chain = Promise.resolve();
    }

    /** The sender can switch to the server relay instead of retrying a direct connection. */
    relayable() {
      return this.role === 'sender' && !!(this.cb.canRelay && this.cb.canRelay());
    }

    isOpen() {
      return !!(this.dc && this.dc.readyState === 'open');
    }

    handle(msg) {
      this.chain = this.chain
        .then(() => this.process(msg))
        .catch((e) => Log.warn('p2p', 'could not apply a signaling message', e && e.message));
    }

    async process(msg) {
      if (this.closed) return;
      if (msg.type === 'offer' && this.role === 'receiver') return this.onOffer(msg);
      if (msg.type === 'answer' && this.role === 'sender') return this.onAnswer(msg);
      if (msg.type === 'ice') return this.onIce(msg);
      return undefined;
    }

    /** Sender: start (or restart) a connection attempt. */
    async start(reason) {
      if (this.role !== 'sender' || this.closed) return;
      if (this.isOpen()) return;
      this.paused = false;
      this.gaveUp = false;
      this.attempt++;
      if (this.attempt > T.P2P_ATTEMPTS) {
        this.fail();
        return;
      }
      Log.info('p2p', 'connecting (attempt ' + this.attempt + '/' + T.P2P_ATTEMPTS + (reason ? ', ' + reason : '') + ')');
      const nid = randId();
      this.reset(nid);
      const cfg = await getIceConfig();
      if (this.nid !== nid || this.closed) return;
      this.relay = cfg.relay;
      const pc = this.createPc(nid, cfg);
      this.wireDc(pc.createDataChannel('qsend', { ordered: true }), nid);
      try {
        const offer = await pc.createOffer();
        if (this.nid !== nid) return;
        await pc.setLocalDescription(offer);
        if (this.nid !== nid) return;
        this.signal.send({ type: 'offer', nid, sdp: { type: 'offer', sdp: pc.localDescription.sdp }, app: VERSION });
        this.localReady = true;
        this.flushLocal();
        this.armTimer(nid);
      } catch (e) {
        Log.error('p2p', 'could not create an offer', e && e.message);
        this.armTimer(nid, 1500);
      }
    }

    pause() {
      clearTimeout(this.timer);
      clearTimeout(this.graceTimer);
      this.paused = true;
      this.attempt = 0;
      if (!this.isOpen()) this.teardownPc();
    }

    reset(nid) {
      this.teardownPc();
      this.nid = nid;
      this.localReady = false;
      this.localQueue = [];
      this.remoteQueue = [];
      this.diag = { local: { host: 0, srflx: 0, prflx: 0, relay: 0 }, remote: 0, remoteSkipped: 0, errors: 0 };
    }

    createPc(nid, cfg) {
      const pc = new RTCPeerConnection({ iceServers: cfg.iceServers, iceTransportPolicy: FORCE_RELAY ? 'relay' : 'all' });
      this.pc = pc;
      const counts = this.diag.local;
      pc.onicecandidate = (e) => {
        if (this.nid !== nid) return;
        const c = e.candidate;
        if (!c) {
          Log.info('p2p', 'local network candidates: ' + Object.keys(counts).map((k) => k + ' ' + counts[k]).join(', '));
          if (!Object.keys(counts).some((k) => counts[k] > 0)) this.noCandidates();
          return;
        }
        if (!c.candidate) return; // end-of-candidates marker
        const typ = (/ typ (\w+)/.exec(c.candidate) || [])[1];
        if (typ in counts) counts[typ]++;
        const msg = {
          type: 'ice',
          nid,
          candidate: { candidate: c.candidate, sdpMid: c.sdpMid, sdpMLineIndex: c.sdpMLineIndex, usernameFragment: c.usernameFragment },
        };
        if (this.localReady) this.signal.send(msg);
        else this.localQueue.push(msg);
      };
      pc.onicecandidateerror = (e) => {
        this.diag.errors++;
        if (e && e.errorCode && e.errorCode !== 701) Log.info('p2p', 'ICE server ' + (e.url || '') + ' error ' + e.errorCode + ' ' + (e.errorText || ''));
      };
      pc.onicegatheringstatechange = () => {
        if (this.pc === pc) Log.info('p2p', 'candidate gathering: ' + pc.iceGatheringState);
      };
      pc.oniceconnectionstatechange = () => this.onIceState(pc, nid);
      pc.onconnectionstatechange = () => {
        if (this.pc !== pc) return;
        Log.info('p2p', 'connection ' + pc.connectionState);
        if (pc.connectionState === 'failed') this.onIceState(pc, nid, 'failed');
      };
      return pc;
    }

    async onOffer(msg) {
      if (!msg.nid || !msg.sdp || typeof msg.sdp.sdp !== 'string') {
        if (this.cb.onLegacy) this.cb.onLegacy();
        return;
      }
      const nid = msg.nid;
      let pc = this.pc;
      if (nid !== this.nid || !pc || pc.signalingState === 'closed') {
        Log.info('p2p', 'received a connection offer');
        this.reset(nid);
        const cfg = await getIceConfig();
        if (this.nid !== nid || this.closed) return;
        this.relay = cfg.relay;
        pc = this.createPc(nid, cfg);
        pc.ondatachannel = (e) => {
          if (this.nid === nid) this.wireDc(e.channel, nid);
        };
      } else if (pc.signalingState === 'stable') {
        Log.info('p2p', 'received an ICE-restart offer');
        this.localReady = false;
      } else {
        Log.warn('p2p', 'ignoring an offer in state ' + pc.signalingState);
        return;
      }
      await pc.setRemoteDescription({ type: 'offer', sdp: msg.sdp.sdp });
      if (this.nid !== nid) return;
      await this.flushRemote();
      const answer = await pc.createAnswer();
      if (this.nid !== nid) return;
      await pc.setLocalDescription(answer);
      if (this.nid !== nid) return;
      this.signal.send({ type: 'answer', nid, sdp: { type: 'answer', sdp: pc.localDescription.sdp } });
      this.localReady = true;
      this.flushLocal();
    }

    async onAnswer(msg) {
      if (msg.nid !== this.nid || !this.pc || !msg.sdp) return;
      if (this.pc.signalingState !== 'have-local-offer') {
        Log.info('p2p', 'ignoring a duplicate answer');
        return;
      }
      await this.pc.setRemoteDescription({ type: 'answer', sdp: msg.sdp.sdp });
      await this.flushRemote();
    }

    async onIce(msg) {
      if (msg.failed && this.role === 'receiver') {
        await this.describe('the sender gave up');
        this.fail();
        return;
      }
      if (msg.restart) {
        if (this.role === 'sender' && msg.nid === this.nid) this.recover('the other device asked to reconnect');
        return;
      }
      if (!msg.candidate || !msg.candidate.candidate || msg.nid !== this.nid) return;
      if (!this.pc || !this.pc.remoteDescription) {
        this.remoteQueue.push(msg.candidate);
        return;
      }
      try {
        await this.pc.addIceCandidate(msg.candidate);
        this.diag.remote++;
      } catch (e) {
        this.diag.remoteSkipped++;
        Log.info('p2p', 'skipped a remote candidate', e && e.message);
      }
    }

    async flushRemote() {
      const q = this.remoteQueue;
      this.remoteQueue = [];
      for (const c of q) {
        try {
          await this.pc.addIceCandidate(c);
          this.diag.remote++;
        } catch (e) {
          this.diag.remoteSkipped++;
          Log.info('p2p', 'skipped a remote candidate', e && e.message);
        }
      }
    }

    flushLocal() {
      const q = this.localQueue;
      this.localQueue = [];
      for (const m of q) this.signal.send(m);
    }

    onIceState(pc, nid, forced) {
      if (this.pc !== pc || this.nid !== nid) return;
      const st = forced || pc.iceConnectionState;
      if (!forced) Log.info('p2p', 'ICE ' + st);
      if (this.cb.onState) this.cb.onState(st);
      if (st === 'connected' || st === 'completed') {
        clearTimeout(this.graceTimer);
        this.graceTimer = null;
        this.reportRoute(pc);
      } else if (st === 'disconnected') {
        clearTimeout(this.graceTimer);
        this.graceTimer = setTimeout(() => {
          if (this.pc === pc && pc.iceConnectionState === 'disconnected') this.recover('connection interrupted');
        }, T.ICE_GRACE);
      } else if (st === 'failed') {
        this.recover('connection failed');
      }
    }

    recover(reason) {
      if (this.closed || this.paused) return;
      if (this.role === 'receiver') {
        Log.info('p2p', 'asking the sender to reconnect (' + reason + ')');
        this.signal.send({ type: 'ice', nid: this.nid, restart: true });
        return;
      }
      if (this.isOpen()) this.iceRestart(reason);
      else if (this.relayable()) this.giveUp(reason);
      else this.start(reason);
    }

    /** No candidates at all (blocked WebRTC, relay-only policy without a relay): nothing to try. */
    noCandidates() {
      Log.warn('p2p', 'this device offered no network addresses, so a direct connection is impossible');
      if (this.role === 'sender') {
        if (this.relayable()) this.giveUp('no network addresses on this device');
      } else {
        this.signal.send({ type: 'ice', nid: this.nid, restart: true, why: 'no-candidates' });
      }
    }

    /** Sender: stop trying to connect directly and hand over to the server relay. */
    async giveUp(reason) {
      if (this.role !== 'sender' || this.closed || this.gaveUp || this.isOpen()) return;
      this.gaveUp = true;
      this.paused = true;
      clearTimeout(this.timer);
      clearTimeout(this.graceTimer);
      await this.describe('no direct connection (' + reason + ')');
      if (this.closed) return;
      if (this.isOpen()) { // it connected after all
        this.gaveUp = false;
        this.paused = false;
        return;
      }
      this.teardownPc();
      if (this.cb.onFallback) this.cb.onFallback(reason);
    }

    async iceRestart(reason) {
      const pc = this.pc;
      const nid = this.nid;
      if (this.restarting || !pc || pc.signalingState !== 'stable') return;
      this.restarting = true;
      Log.info('p2p', 'restarting ICE (' + reason + ')');
      // New candidates must not reach the other side before the offer that defines them.
      this.localReady = false;
      try {
        const offer = await pc.createOffer({ iceRestart: true });
        if (this.pc !== pc) return;
        await pc.setLocalDescription(offer);
        if (this.pc !== pc) return;
        this.signal.send({ type: 'offer', nid, sdp: { type: 'offer', sdp: pc.localDescription.sdp } });
      } catch (e) {
        Log.warn('p2p', 'ICE restart failed', e && e.message);
      } finally {
        if (this.pc === pc) {
          this.localReady = true;
          this.flushLocal();
        }
        setTimeout(() => { this.restarting = false; }, 4000);
      }
    }

    armTimer(nid, ms) {
      clearTimeout(this.timer);
      if (this.role !== 'sender') return;
      const relay = this.relayable();
      const wait = ms || (relay ? T.P2P_RELAY_AFTER : T.P2P_ATTEMPT);
      this.timer = setTimeout(() => {
        if (this.nid !== nid || this.isOpen() || this.paused) return;
        if (relay && this.relayable()) {
          this.giveUp('nothing after ' + Math.round(wait / 1000) + ' s');
          return;
        }
        this.describe('attempt timed out').then(() => {
          if (this.nid === nid && !this.isOpen() && !this.paused) this.start('timed out');
        });
      }, wait);
    }

    /** One log line saying where a connection attempt got stuck (for "Copy log" reports). */
    async describe(why) {
      const pc = this.pc;
      const d = this.diag;
      if (!pc || !d) return;
      const fmt = (o) => Object.keys(o).filter((k) => o[k]).map((k) => k + ' ' + o[k]).join(', ') || 'none';
      let pairs = '';
      try {
        const stats = await Promise.race([pc.getStats(), new Promise((r) => setTimeout(() => r(null), 1500))]);
        if (stats) {
          const byState = {};
          stats.forEach((r) => { if (r.type === 'candidate-pair') byState[r.state || '?'] = (byState[r.state || '?'] || 0) + 1; });
          pairs = ', candidate pairs: ' + fmt(byState);
        }
      } catch (e) { /* stats are best-effort */ }
      Log.warn('p2p', why + ' — signaling ' + pc.signalingState + ', gathering ' + pc.iceGatheringState +
        ', ICE ' + pc.iceConnectionState + ', local candidates: ' + fmt(d.local) +
        ', remote candidates: ' + d.remote + (d.remoteSkipped ? ' (+' + d.remoteSkipped + ' unusable)' : '') +
        (d.errors ? ', ICE server errors: ' + d.errors : '') + pairs);
    }

    fail() {
      if (this.closed) return;
      clearTimeout(this.timer);
      Log.error('p2p', 'giving up: no working network path between the devices' + (this.relay ? '' : ' (no TURN relay configured)'));
      if (this.role === 'sender') this.signal.send({ type: 'ice', nid: this.nid, failed: true });
      this.teardownPc();
      if (this.cb.onFailed) this.cb.onFailed(this.relay);
    }

    wireDc(dc, nid) {
      this.dc = dc;
      dc.binaryType = 'arraybuffer';
      let opened = false;
      const onOpen = () => {
        if (opened || this.nid !== nid || this.dc !== dc) return;
        opened = true;
        clearTimeout(this.timer);
        this.attempt = 0;
        Log.info('p2p', 'data channel open');
        this.cb.onOpen(dc, this.pc);
      };
      dc.addEventListener('open', onOpen);
      dc.addEventListener('close', () => {
        Log.info('p2p', 'data channel closed');
        if (this.dc === dc && opened && this.cb.onClose) this.cb.onClose();
      });
      dc.addEventListener('error', (e) => {
        const err = e && (e.error || e);
        Log.warn('p2p', 'data channel error', err && (err.message || err.errorDetail || String(err)));
      });
      if (dc.readyState === 'open') setTimeout(onOpen, 0);
    }

    async reportRoute(pc) {
      try {
        const stats = await pc.getStats();
        let pair = null;
        stats.forEach((r) => {
          if (r.type === 'transport' && r.selectedCandidatePairId) pair = stats.get(r.selectedCandidatePairId) || pair;
        });
        if (!pair) {
          stats.forEach((r) => {
            if (!pair && r.type === 'candidate-pair' && (r.selected || (r.nominated && r.state === 'succeeded'))) pair = r;
          });
        }
        if (!pair) return;
        const l = stats.get(pair.localCandidateId);
        const r = stats.get(pair.remoteCandidateId);
        const lt = l && (l.candidateType || l.type);
        const rt = r && (r.candidateType || r.type);
        const info = {
          relay: lt === 'relay' || rt === 'relay',
          local: lt === 'host' && rt === 'host',
          protocol: l && (l.protocol || l.transport),
        };
        Log.info('p2p', 'route: ' + lt + ' ↔ ' + rt + ' over ' + (info.protocol || '?') + (info.relay ? ' (TURN relay)' : ''));
        if (this.cb.onRoute) this.cb.onRoute(info);
      } catch (e) { /* stats are best-effort */ }
    }

    teardownPc() {
      clearTimeout(this.timer);
      clearTimeout(this.graceTimer);
      const dc = this.dc;
      const pc = this.pc;
      this.dc = null;
      this.pc = null;
      if (dc) { try { dc.close(); } catch (e) { /* ignore */ } }
      if (pc) {
        pc.onicecandidate = null;
        pc.oniceconnectionstatechange = null;
        pc.onconnectionstatechange = null;
        pc.ondatachannel = null;
        try { pc.close(); } catch (e) { /* ignore */ }
      }
    }

    close() {
      this.closed = true;
      this.teardownPc();
    }
  }

  // ════════════════════════════════════════════════════════════════
  // 5b. SERVER RELAY — when the devices cannot reach each other directly,
  //     the secure channel's frames (already end-to-end encrypted) travel
  //     through the signaling server instead of a WebRTC data channel. It
  //     looks like a data channel to the code below, so encryption and
  //     transfer work exactly the same; the server only ever sees ciphertext.
  //
  //   record    [u32 seq][u8 kind: 0 text, 1 binary][u32 length][payload]
  //   WebSocket binary messages carrying records, in both directions
  //   HTTPS     POST /h/rsend?code=…  [u32 n][{role,token,rid}: n bytes][records…] → {stored}
  //             POST /h/rpoll {code,role,token,rid,after,wait} → records with seq > after
  //   Sequence numbers count up from 1 in each direction without gaps. The
  //   server ignores repeats (a retried upload); the receiving page checks
  //   that nothing is missing and stops the channel if something is.
  // ════════════════════════════════════════════════════════════════

  const REC_HDR = 9;

  function packRecord(seq, kind, payload) {
    const out = new Uint8Array(REC_HDR + payload.length);
    const dv = new DataView(out.buffer);
    dv.setUint32(0, seq);
    out[4] = kind;
    dv.setUint32(5, payload.length);
    out.set(payload, REC_HDR);
    return out;
  }

  function parseRecords(buf) {
    const u8 = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
    const out = [];
    let off = 0;
    while (off < u8.length) {
      if (u8.length - off < REC_HDR) throw new Error('truncated record');
      const seq = dv.getUint32(off);
      const kind = u8[off + 4];
      const len = dv.getUint32(off + 5);
      off += REC_HDR;
      if (len > u8.length - off) throw new Error('truncated record');
      out.push({ seq, kind, data: u8.subarray(off, off + len) });
      off += len;
    }
    return out;
  }

  class RelayChannel {
    constructor(signal, rid) {
      this.signal = signal;
      this.rid = rid;
      this.isRelay = true;
      this.http = signal.transport === 'http';
      this.readyState = 'open';
      this.binaryType = 'arraybuffer';
      this.bufferedAmountLowThreshold = 0;
      this.onmessage = null;
      this.listeners = {};
      this.txSeq = 0;
      this.rxSeq = 0;
      this.out = [];        // HTTPS: records the server has not confirmed yet
      this.outBytes = 0;
      this.pumping = false;
      this.lowTimer = null;
      this.stats = { sent: 0, received: 0 };
      signal.attachRelay(this);
      Log.info('relay', 'relaying through the QSend server over ' + (this.http ? 'HTTPS' : 'its WebSocket'));
      if (this.http) this.pollLoop();
    }

    get bufferedAmount() {
      return this.http ? this.outBytes : this.signal.wsBuffered();
    }

    addEventListener(type, fn) {
      (this.listeners[type] = this.listeners[type] || []).push(fn);
    }

    removeEventListener(type, fn) {
      if (this.listeners[type]) this.listeners[type] = this.listeners[type].filter((f) => f !== fn);
    }

    emit(type, ev) {
      const fns = (this.listeners[type] || []).slice();
      if (type === 'message' && typeof this.onmessage === 'function') fns.unshift(this.onmessage);
      for (const fn of fns) {
        try { fn(ev); } catch (e) { Log.warn('relay', type + ' handler failed', e && e.message); }
      }
    }

    send(data) {
      if (this.readyState !== 'open') throw new QError('closed');
      let kind = 1;
      let payload;
      if (typeof data === 'string') {
        kind = 0;
        payload = te.encode(data);
      } else if (data instanceof ArrayBuffer) {
        payload = new Uint8Array(data);
      } else {
        payload = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
      }
      const rec = packRecord(++this.txSeq, kind, payload);
      this.stats.sent += payload.length;
      if (this.http) {
        this.out.push({ seq: this.txSeq, bytes: rec });
        this.outBytes += rec.length;
        this.pump();
      } else if (!this.signal.sendRelayWs(rec)) {
        this.lost('the connection to the server dropped');
        return;
      }
      this.watchBuffer();
    }

    /** Data channels fire "bufferedamountlow"; emulate it. */
    watchBuffer() {
      if (this.lowTimer || this.bufferedAmount <= this.bufferedAmountLowThreshold) return;
      this.lowTimer = setInterval(() => {
        if (this.readyState !== 'open' || this.bufferedAmount <= this.bufferedAmountLowThreshold) {
          clearInterval(this.lowTimer);
          this.lowTimer = null;
          if (this.readyState === 'open') this.emit('bufferedamountlow', {});
        }
      }, 50);
    }

    /** HTTPS: upload records in order; a failed upload is simply sent again. */
    async pump() {
      if (this.pumping || this.readyState !== 'open') return;
      this.pumping = true;
      let failures = 0;
      while (this.out.length && this.readyState === 'open') {
        const batch = [];
        let size = 0;
        for (const r of this.out) {
          if (batch.length && size + r.bytes.length > X.RELAY_POST) break;
          batch.push(r.bytes);
          size += r.bytes.length;
        }
        try {
          const res = (await this.signal.relayUpload(this.rid, batch)).json || {};
          if (this.readyState !== 'open') break;
          if (res.gone || res.broken) {
            this.lost(res.gone ? 'the session ended' : 'the server stopped relaying (' + (res.reason || '?') + ')');
            break;
          }
          const stored = Number(res.stored) || 0;
          while (this.out.length && this.out[0].seq <= stored) {
            this.outBytes -= this.out[0].bytes.length;
            this.out.shift();
          }
          failures = 0;
        } catch (e) {
          if (this.readyState !== 'open') break;
          if (e.status === 403 || e.status === 404 || e.status === 409 || e.status === 413 || e.status === 400 || ++failures > 8) {
            this.lost('could not upload to the server (' + (e.status || 'network') + ')');
            break;
          }
          await new Promise((r) => setTimeout(r, Math.min(5000, 300 * Math.pow(2, failures))));
        }
      }
      this.pumping = false;
    }

    /** HTTPS: long-poll for the other device's records. */
    async pollLoop() {
      let failures = 0;
      while (this.readyState === 'open') {
        try {
          const res = await this.signal.relayPoll(this.rid, this.rxSeq);
          if (this.readyState !== 'open') break;
          if (res.json) {
            if (res.json.gone || res.json.broken) {
              this.lost(res.json.gone ? 'the session ended' : 'the server stopped relaying (' + (res.json.reason || '?') + ')');
              break;
            }
          } else if (res.buf && res.buf.byteLength) {
            this.receive(res.buf);
          }
          failures = 0;
        } catch (e) {
          if (this.readyState !== 'open') break;
          if (e.status === 403 || e.status === 404 || ++failures > 8) {
            this.lost('could not reach the server (' + (e.status || 'network') + ')');
            break;
          }
          await new Promise((r) => setTimeout(r, Math.min(5000, 300 * Math.pow(2, failures))));
        }
      }
    }

    /** Records from the server (a WebSocket message or a poll answer). */
    receive(buf) {
      if (this.readyState !== 'open') return;
      let recs;
      try {
        recs = parseRecords(buf);
      } catch (e) {
        this.lost('unreadable data from the server');
        return;
      }
      for (const r of recs) {
        if (this.readyState !== 'open') return;
        if (r.seq <= this.rxSeq) continue; // already have it (a repeated poll answer)
        if (r.seq !== this.rxSeq + 1) {
          this.lost('data went missing on the way (' + (this.rxSeq + 1) + ' expected, ' + r.seq + ' arrived)');
          return;
        }
        this.rxSeq = r.seq;
        this.stats.received += r.data.length;
        this.emit('message', { data: r.kind === 0 ? td.decode(r.data) : r.data.slice().buffer });
      }
    }

    lost(reason) {
      if (this.readyState === 'closed') return;
      Log.warn('relay', 'relay stopped: ' + reason);
      this.close();
    }

    close() {
      if (this.readyState === 'closed') return;
      this.readyState = 'closed';
      clearInterval(this.lowTimer);
      this.lowTimer = null;
      this.signal.detachRelay(this);
      Log.info('relay', 'relay closed · sent ' + fmtBytes(this.stats.sent) + ', received ' + fmtBytes(this.stats.received));
      this.emit('close', {});
    }
  }

  // ════════════════════════════════════════════════════════════════
  // 6. SECURE CHANNEL — authenticated key exchange + AES-256-GCM frames
  //
  //   sender → {hello, commit = SHA-256(senderPub)}
  //   receiver → {hello, receiverPub, keyed}
  //   sender → {reveal, senderPub}        (commitment makes the security code unforgeable)
  //   both: ECDH P-256 → HKDF-SHA-256 → one AES key per direction
  //         HKDF salt = the link secret from the URL fragment (#k=…), which
  //         never reaches any server. With it, a tampered connection simply
  //         cannot decrypt. Without it (code typed by hand), users compare a
  //         4-symbol security code.
  //   every frame: [kind][AES-GCM(counter IV, AAD=kind)] — reordered,
  //   replayed or modified frames fail to decrypt.
  // ════════════════════════════════════════════════════════════════

  const KIND_CONTROL = 1;
  const KIND_DATA = 2;

  class SecureChannel {
    constructor(opts) {
      this.dc = opts.dc;
      this.role = opts.role;
      this.secret = opts.secret || null;
      this.cb = opts;
      this.state = 'init';
      this.rx = Promise.resolve();
      this.tx = Promise.resolve();
      this.sendSeq = 0;
      this.recvSeq = 0;
      this.peerConfirmed = false;
      this.keyed = false;
    }

    start() {
      this.dc.onmessage = (e) => {
        const data = e.data;
        this.rx = this.rx.then(() => this.receive(data)).catch((err) => this.fail(err));
      };
      this.keysReady = (async () => {
        this.kp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
        this.pub = new Uint8Array(await subtle.exportKey('raw', this.kp.publicKey));
      })();
      this.keysReady.then(async () => {
        if (this.role !== 'sender') return;
        const commit = new Uint8Array(await subtle.digest('SHA-256', this.pub));
        this.sendJson({ t: 'hello', proto: PROTO, app: VERSION, role: 'sender', commit: b64u(commit) });
      }).catch((err) => this.fail(err));
      this.timer = setTimeout(() => {
        if (this.state !== 'ready' && this.state !== 'failed' && this.state !== 'closed') this.fail(new QError('handshake-timeout'));
      }, T.HANDSHAKE);
    }

    async receive(data) {
      await this.keysReady;
      if (this.state === 'failed' || this.state === 'closed') return;
      if (typeof data === 'string') {
        await this.onHandshake(data);
        return;
      }
      if (typeof Blob !== 'undefined' && data instanceof Blob) data = await data.arrayBuffer();
      if (!this.recvKey) throw new QError('protocol', null, 'encrypted frame before key exchange');
      const u8 = new Uint8Array(data);
      if (u8.length < 17) throw new QError('protocol', null, 'short frame');
      const kind = u8[0];
      let plain;
      try {
        plain = await subtle.decrypt({ name: 'AES-GCM', iv: counterIv(this.recvSeq), additionalData: u8.subarray(0, 1) }, this.recvKey, u8.subarray(1));
      } catch (e) {
        throw new QError('auth', null, 'frame ' + this.recvSeq + ' failed authentication');
      }
      this.recvSeq++;
      if (kind === KIND_CONTROL) {
        const msg = JSON.parse(td.decode(plain));
        if (msg.t === 'confirm') {
          this.peerConfirmed = true;
          this.maybeReady();
          return;
        }
        if (!this.peerConfirmed) throw new QError('protocol');
        this.cb.onControl(msg);
      } else if (kind === KIND_DATA) {
        if (!this.peerConfirmed) throw new QError('protocol');
        this.cb.onData(plain);
      } else {
        throw new QError('protocol', null, 'unknown frame kind ' + kind);
      }
    }

    async onHandshake(text) {
      let msg;
      try { msg = JSON.parse(text); } catch (e) { throw new QError('protocol', null, 'unreadable handshake'); }
      if (!msg || typeof msg !== 'object') throw new QError('protocol');
      if (msg.type && !msg.t) throw new QError('legacy'); // pre-v2 app ('ecdh-key', 'file-meta'…)
      if (msg.t === 'abort') throw new QError('peer-abort', msg.reason === 'auth' ? QError.text('auth') : null);

      if (msg.t === 'hello') {
        if (msg.proto !== PROTO) throw new QError('version', null, 'peer app ' + msg.app);
        this.peerApp = typeof msg.app === 'string' ? msg.app : '?';
        if (this.role === 'receiver') {
          if (msg.role !== 'sender' || typeof msg.commit !== 'string') throw new QError('protocol');
          this.peerCommit = unb64u(msg.commit);
          this.sendJson({ t: 'hello', proto: PROTO, app: VERSION, role: 'receiver', pub: b64u(this.pub), keyed: !!this.secret });
        } else {
          if (msg.role !== 'receiver' || typeof msg.pub !== 'string') throw new QError('protocol');
          this.peerPub = checkPub(unb64u(msg.pub));
          this.keyed = msg.keyed === true;
          this.sendJson({ t: 'reveal', pub: b64u(this.pub) });
          await this.deriveKeys(this.pub, this.peerPub);
        }
        return;
      }

      if (msg.t === 'reveal' && this.role === 'receiver') {
        if (!this.peerCommit || typeof msg.pub !== 'string') throw new QError('protocol');
        const peerPub = checkPub(unb64u(msg.pub));
        const digest = new Uint8Array(await subtle.digest('SHA-256', peerPub));
        if (!equalBytes(digest, this.peerCommit)) throw new QError('auth', null, 'commitment mismatch');
        this.peerPub = peerPub;
        this.keyed = !!this.secret;
        await this.deriveKeys(peerPub, this.pub);
        return;
      }
      throw new QError('protocol', null, 'unexpected handshake message ' + msg.t);
    }

    async deriveKeys(senderPub, receiverPub) {
      const peerKey = await subtle.importKey('raw', this.peerPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
      const shared = await subtle.deriveBits({ name: 'ECDH', public: peerKey }, this.kp.privateKey, 256);
      const transcript = new Uint8Array(await subtle.digest('SHA-256', concatBytes(te.encode('QSend v2 transcript'), senderPub, receiverPub)));
      const ikm = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey', 'deriveBits']);
      const salt = this.keyed ? this.secret : new Uint8Array(32);
      const aesKey = (label) => subtle.deriveKey(
        { name: 'HKDF', hash: 'SHA-256', salt, info: concatBytes(te.encode(label), transcript) },
        ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
      );
      const s2r = await aesKey('QSend v2 sender to receiver');
      const r2s = await aesKey('QSend v2 receiver to sender');
      this.sendKey = this.role === 'sender' ? s2r : r2s;
      this.recvKey = this.role === 'sender' ? r2s : s2r;
      const sasBits = new Uint8Array(await subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: concatBytes(te.encode('QSend v2 security code'), transcript) },
        ikm, 32,
      ));
      const n = (sasBits[0] << 16) | (sasBits[1] << 8) | sasBits[2];
      this.sas = [18, 12, 6, 0].map((shift) => SAS_SYMBOLS[(n >> shift) & 63]);
      this.kp = null; // forget the private key
      this.state = 'keyed';
      await this.sendControl({ t: 'confirm' });
      this.maybeReady();
    }

    maybeReady() {
      if (this.state !== 'keyed' || !this.peerConfirmed) return;
      this.state = 'ready';
      clearTimeout(this.timer);
      this.cb.onReady({ keyed: this.keyed, sas: this.sas, peerApp: this.peerApp });
    }

    sendJson(obj) {
      if (this.dc.readyState === 'open') this.dc.send(JSON.stringify(obj));
    }

    sendControl(obj) {
      return this.sendFrame(KIND_CONTROL, te.encode(JSON.stringify(obj)));
    }

    sendData(bytes) {
      return this.sendFrame(KIND_DATA, bytes);
    }

    sendFrame(kind, payload) {
      const job = this.tx.then(async () => {
        if (this.state === 'failed' || this.state === 'closed' || this.dc.readyState !== 'open') throw new QError('closed');
        const iv = counterIv(this.sendSeq++);
        const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: new Uint8Array([kind]) }, this.sendKey, payload));
        const frame = new Uint8Array(ct.length + 1);
        frame[0] = kind;
        frame.set(ct, 1);
        this.dc.send(frame.buffer);
      });
      this.tx = job.catch(() => {});
      return job;
    }

    fail(err) {
      if (this.state === 'failed' || this.state === 'closed') return;
      const q = err instanceof QError ? err : new QError('protocol', null, err && err.message);
      this.state = 'failed';
      clearTimeout(this.timer);
      if (q.code !== 'peer-abort') {
        try { this.sendJson({ t: 'abort', reason: q.code }); } catch (e) { /* ignore */ }
      }
      this.cb.onError(q);
    }

    close() {
      this.state = 'closed';
      clearTimeout(this.timer);
      if (this.dc) this.dc.onmessage = null;
    }
  }

  function checkPub(bytes) {
    if (bytes.length !== 65 || bytes[0] !== 4) throw new QError('protocol', null, 'bad public key');
    return bytes;
  }

  // ════════════════════════════════════════════════════════════════
  // 7. TRANSFER — files are streamed as encrypted chunks. The receiver
  //    acknowledges progress, so memory stays bounded on both sides.
  // ════════════════════════════════════════════════════════════════

  function chunkSizeFor(pc) {
    const max = pc && pc.sctp && pc.sctp.maxMessageSize;
    return max && max >= X.CHUNK_MAX + 1024 ? X.CHUNK_MAX : X.CHUNK_MIN;
  }

  class Outgoing {
    constructor(chan, dc, chunk) {
      this.chan = chan;
      this.dc = dc;
      this.chunk = chunk;
      this.sent = 0;
      this.acked = 0;
      this.waiters = [];
      this.batches = {};
      this.cancelled = false;
      dc.bufferedAmountLowThreshold = X.LOW;
      dc.addEventListener('bufferedamountlow', () => this.wake());
    }

    wake() {
      const w = this.waiters;
      this.waiters = [];
      for (const fn of w) fn();
    }

    sleep(ms) {
      return new Promise((resolve) => {
        const t = setTimeout(resolve, ms);
        this.waiters.push(() => { clearTimeout(t); resolve(); });
      });
    }

    async room() {
      while (!this.cancelled && (this.sent - this.acked > X.WINDOW || this.dc.bufferedAmount > X.HIGH)) {
        if (this.dc.readyState !== 'open') throw new QError('closed');
        await this.sleep(250);
      }
      if (this.cancelled) throw new QError('cancelled');
      if (this.dc.readyState !== 'open') throw new QError('closed');
    }

    /** files: File[]; view: UI callbacks. Resolves once the receiver has stored every file. */
    async send(files, view) {
      const id = randId();
      const list = files.map((f, i) => ({
        i,
        name: f.name || 'file-' + (i + 1),
        size: f.size,
        type: f.type || 'application/octet-stream',
        lastModified: f.lastModified || Date.now(),
      }));
      const total = list.reduce((a, f) => a + f.size, 0);
      const done = deferred();
      this.batches[id] = { done, view };
      await this.chan.sendControl({ t: 'meta', batch: id, files: list, total });
      let batchSent = 0;
      for (let i = 0; i < files.length; i++) {
        const file = files[i];
        view.fileStart(i);
        await this.chan.sendControl({ t: 'file', batch: id, i });
        let off = 0;
        while (off < file.size) {
          const end = Math.min(off + X.READ, file.size);
          let block = null;
          for (let tryNo = 1; !block; tryNo++) {
            try {
              block = await readBlob(file.slice(off, end));
            } catch (e) {
              // Phones occasionally fail a read (e.g. right after returning from the background): retry briefly.
              if (tryNo >= 3) throw new QError('read', 'Could not read “' + file.name + '”. If it was changed or moved, pick it again.');
              Log.warn('transfer', 'read failed, retrying: ' + (e && e.message));
              await this.sleep(300 * tryNo);
            }
          }
          if (block.length !== end - off) throw new QError('read', 'Could not read “' + file.name + '” completely.');
          for (let p = 0; p < block.length; p += this.chunk) {
            await this.room();
            const piece = block.subarray(p, Math.min(p + this.chunk, block.length));
            await this.chan.sendData(piece);
            this.sent += piece.length;
            batchSent += piece.length;
            view.progress(i, off + p + piece.length, batchSent, total);
          }
          off = end;
        }
        await this.chan.sendControl({ t: 'eof', batch: id, i, size: file.size });
        view.fileSent(i);
      }
      await this.chan.sendControl({ t: 'end', batch: id });
      view.allSent();
      return done.promise;
    }

    onControl(msg) {
      if (msg.t === 'ack') {
        if (typeof msg.bytes === 'number' && msg.bytes > this.acked) {
          this.acked = msg.bytes;
          this.wake();
        }
        return;
      }
      const b = this.batches[msg.batch];
      if (!b) return;
      if (msg.t === 'got') b.view.fileDelivered(msg.i);
      else if (msg.t === 'done') {
        delete this.batches[msg.batch];
        b.done.resolve();
      }
    }

    cancel() {
      this.cancelled = true;
      this.wake();
      for (const id of Object.keys(this.batches)) this.batches[id].done.reject(new QError('cancelled'));
      this.batches = {};
    }
  }

  class Incoming {
    constructor(chan, view) {
      this.chan = chan;
      this.view = view;
      this.total = 0;
      this.lastAck = 0;
      this.batch = null;
      this.cur = null;
    }

    reply(msg) {
      this.chan.sendControl(msg).catch(() => {});
    }

    onControl(msg) {
      switch (msg.t) {
        case 'meta': {
          if (!Array.isArray(msg.files) || msg.files.length > 10000) throw new QError('protocol');
          const files = msg.files.map((f, i) => {
            const size = Number(f.size);
            if (!isFinite(size) || size < 0 || size > Number.MAX_SAFE_INTEGER) throw new QError('protocol');
            return {
              i,
              name: safeName(f.name),
              size,
              type: typeof f.type === 'string' && f.type.length < 200 ? f.type : 'application/octet-stream',
              lastModified: Number(f.lastModified) || Date.now(),
              received: 0,
              parts: [],
              partBytes: 0,
              slabs: [],
              file: null,
              url: null,
            };
          });
          this.batch = { id: msg.batch, files, total: files.reduce((a, f) => a + f.size, 0), received: 0 };
          this.view.batch(this.batch);
          return;
        }
        case 'file': {
          const f = this.batch && this.batch.files[msg.i];
          if (!f || msg.batch !== this.batch.id) throw new QError('protocol');
          this.cur = f;
          this.view.fileStart(f);
          return;
        }
        case 'eof':
          this.finishFile(msg);
          return;
        case 'end':
          if (!this.batch || msg.batch !== this.batch.id) throw new QError('protocol');
          this.lastAck = this.total;
          this.reply({ t: 'ack', bytes: this.total });
          this.reply({ t: 'done', batch: this.batch.id });
          this.view.batchDone(this.batch);
          return;
        default:
          return;
      }
    }

    onData(buf) {
      const f = this.cur;
      if (!f) throw new QError('protocol', null, 'data outside a file');
      f.parts.push(buf);
      f.partBytes += buf.byteLength;
      f.received += buf.byteLength;
      this.batch.received += buf.byteLength;
      this.total += buf.byteLength;
      if (f.received > f.size) throw new QError('protocol', null, 'more data than announced');
      if (f.partBytes >= X.SLAB) this.consolidate(f);
      if (this.total - this.lastAck >= X.ACK) {
        this.lastAck = this.total;
        this.reply({ t: 'ack', bytes: this.total });
      }
      this.view.progress(f, this.batch);
    }

    consolidate(f) {
      if (!f.parts.length) return;
      f.slabs.push(new Blob(f.parts));
      f.parts = [];
      f.partBytes = 0;
    }

    finishFile(msg) {
      const f = this.batch && this.batch.files[msg.i];
      if (!f || f !== this.cur) throw new QError('protocol');
      if (f.received !== f.size || msg.size !== f.size) {
        throw new QError('integrity', '“' + f.name + '” arrived incomplete (' + f.received + ' of ' + f.size + ' bytes).');
      }
      this.consolidate(f);
      let file;
      try {
        file = new File(f.slabs, f.name, { type: f.type, lastModified: f.lastModified });
      } catch (e) {
        file = new Blob(f.slabs, { type: f.type });
      }
      f.slabs = [];
      f.file = file;
      f.url = URL.createObjectURL(file);
      this.cur = null;
      this.lastAck = this.total;
      this.reply({ t: 'ack', bytes: this.total });
      this.reply({ t: 'got', batch: this.batch.id, i: f.i });
      this.view.fileDone(f);
    }
  }

  // ════════════════════════════════════════════════════════════════
  // 8. UI
  // ════════════════════════════════════════════════════════════════

  const $ = (id) => document.getElementById(id);

  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  }

  const UI = {
    init() {
      $('app-version').textContent = VERSION;
      const site = (location.host + location.pathname.replace(/index\.html$/, '')).replace(/\/$/, '');
      $('site-host').textContent = site;
      $('site-host-share').textContent = site;
      const logBox = $('log');
      logBox.textContent = Log.lines.join('\n') + (Log.lines.length ? '\n' : '');
      Log.sink = (line) => {
        logBox.textContent += line + '\n';
        if (logBox.textContent.length > 200000) logBox.textContent = logBox.textContent.slice(-150000);
        logBox.scrollTop = logBox.scrollHeight;
      };
    },

    show(id, on) {
      $(id).hidden = !on;
    },

    conn(state, label) {
      $('conn').setAttribute('data-state', state);
      $('conn-label').textContent = label;
    },

    status(text, kind) {
      const s = $('status');
      s.textContent = text || '';
      s.className = 'status' + (kind ? ' ' + kind : '');
      s.hidden = !text;
    },

    banner(kind, text, actions) {
      const b = $('banner');
      b.className = 'banner ' + kind;
      $('banner-text').textContent = text;
      const box = $('banner-actions');
      box.textContent = '';
      (actions || []).forEach((a) => {
        const btn = el('button', 'btn ' + (a.primary ? 'primary' : 'ghost') + ' small', a.label);
        btn.type = 'button';
        btn.addEventListener('click', a.onClick);
        box.appendChild(btn);
      });
      b.hidden = false;
      if (kind === 'error' && b.scrollIntoView) b.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    },

    clearBanner() {
      $('banner').hidden = true;
    },

    enc(text, on) {
      const e = $('enc-state');
      e.textContent = text;
      e.classList.toggle('on', !!on);
    },

    renderPicked(files, removable) {
      const list = $('send-files');
      list.textContent = '';
      files.forEach((f, i) => {
        const li = el('li', 'file-row');
        li.appendChild(el('div', 'file-icon', fileIcon(f.name, f.type)));
        const main = el('div', 'file-main');
        main.appendChild(el('div', 'file-name', f.name || 'file'));
        main.appendChild(el('div', 'file-meta', fmtBytes(f.size)));
        li.appendChild(main);
        if (removable) {
          const rm = el('button', 'icon-btn', '✕');
          rm.type = 'button';
          rm.title = 'Remove';
          rm.setAttribute('aria-label', 'Remove ' + (f.name || 'file'));
          rm.addEventListener('click', () => removeFile(i));
          li.appendChild(rm);
        }
        list.appendChild(li);
      });
      list.hidden = !files.length;
      const total = files.reduce((a, f) => a + f.size, 0);
      $('send-files-total').textContent = files.length > 1 ? files.length + ' files · ' + fmtBytes(total) : '';
    },

    showShare(code, url) {
      $('share-code').textContent = code.slice(0, 3) + ' ' + code.slice(3);
      renderQr($('qr'), url);
      $('share-link-btn').hidden = !(navigator.share && /^https:/.test(url));
    },

    verify(box, info, isSender) {
      const v = $(box);
      v.textContent = '';
      v.hidden = false;
      if (info.keyed) {
        v.className = 'verify ok';
        v.appendChild(el('div', 'verify-title', '🔒 End-to-end encrypted · other device verified'));
        v.appendChild(el('div', 'verify-sub', 'The secret in the link confirmed the other device. Nobody else — not even the server — can read your files.'));
        return;
      }
      v.className = 'verify check';
      v.appendChild(el('div', 'verify-title', '🔒 End-to-end encrypted — compare these symbols'));
      const sas = el('div', 'sas');
      sas.setAttribute('aria-label', 'Security code: ' + info.sas.join(' '));
      info.sas.forEach((s) => sas.appendChild(el('span', '', s)));
      v.appendChild(sas);
      v.appendChild(el('div', 'verify-sub', isSender
        ? 'The code was typed in by hand, so check that the receiving device shows the same four symbols before you send.'
        : 'Check that the sending device shows the same four symbols. If they differ, tap “Start over”.'));
    },

    /** Both people compared the symbols: shrink the box to a confirmation. */
    confirmed(box, sas) {
      const v = $(box);
      v.textContent = '';
      v.hidden = false;
      v.className = 'verify ok';
      v.appendChild(el('div', 'verify-title', '🔒 End-to-end encrypted · symbols confirmed'));
      const row = el('div', 'sas small');
      row.setAttribute('aria-label', 'Security code: ' + sas.join(' '));
      sas.forEach((s) => row.appendChild(el('span', '', s)));
      v.appendChild(row);
      UI.enc('Encrypted · verified', true);
    },

    route(info) {
      if (info.server) UI.conn('relay', 'Connected · via QSend server');
      else if (info.relay) UI.conn('relay', 'Connected · via relay');
      else UI.conn('ok', info.local ? 'Connected · local network' : 'Connected · direct');
    },
  };

  /** One batch of files with progress bars, appended to a container (history is kept). */
  function ProgressList(containerId, files) {
    const box = $(containerId);
    box.hidden = false;
    const group = el('div', 'batch');
    const list = el('ul', 'file-list');
    const summary = el('div', 'summary');
    group.appendChild(list);
    group.appendChild(summary);
    box.appendChild(group);
    const rows = files.map((f) => {
      const li = el('li', 'file-row');
      li.setAttribute('data-state', 'queued');
      li.appendChild(el('div', 'file-icon', fileIcon(f.name, f.type)));
      const main = el('div', 'file-main');
      main.appendChild(el('div', 'file-name', f.name));
      const meta = el('div', 'file-meta');
      const stat = el('span', 'file-stat', 'Waiting');
      meta.appendChild(el('span', '', fmtBytes(f.size) + ' · '));
      meta.appendChild(stat);
      main.appendChild(meta);
      const bar = el('div', 'bar');
      const fill = el('div', 'bar-fill');
      bar.appendChild(fill);
      main.appendChild(bar);
      li.appendChild(main);
      const actions = el('div', 'file-actions');
      li.appendChild(actions);
      list.appendChild(li);
      return { li, stat, fill, actions, size: f.size, done: 0 };
    });
    const total = files.reduce((a, f) => a + f.size, 0);
    let doneBytes = 0;
    let lastT = 0;
    let lastB = 0;
    let speed = 0;
    let dirty = false;
    let finished = false;
    if (group.scrollIntoView) group.scrollIntoView({ block: 'nearest', behavior: 'smooth' });

    function paint() {
      dirty = false;
      if (finished) return;
      rows.forEach((r) => {
        const state = r.li.getAttribute('data-state');
        const pct = r.size ? Math.min(100, (r.done / r.size) * 100) : (state === 'queued' ? 0 : 100);
        r.fill.style.width = pct.toFixed(1) + '%';
        if (state === 'active' && r.size) r.stat.textContent = Math.floor(pct) + '%';
      });
      const now = performance.now();
      if (!lastT) { lastT = now; lastB = doneBytes; }
      if (now - lastT >= 800) {
        const inst = ((doneBytes - lastB) / (now - lastT)) * 1000;
        speed = speed ? speed * 0.6 + inst * 0.4 : inst;
        lastT = now;
        lastB = doneBytes;
      }
      const left = speed > 1 ? (total - doneBytes) / speed : NaN;
      summary.textContent = fmtBytes(doneBytes) + ' of ' + fmtBytes(total) +
        (doneBytes < total && speed > 1 ? ' · ' + fmtBytes(speed) + '/s · ' + fmtDuration(left) + ' left' : '');
    }

    function schedule() {
      if (dirty) return;
      dirty = true;
      if (document.hidden) setTimeout(paint, 500);
      else requestAnimationFrame(paint);
    }

    return {
      rows,
      setState(i, state, text) {
        const r = rows[i];
        r.li.setAttribute('data-state', state);
        if (state === 'done') r.done = r.size;
        if (text) r.stat.textContent = text;
        schedule();
      },
      set(i, fileBytes, allBytes) {
        rows[i].done = fileBytes;
        doneBytes = allBytes;
        schedule();
      },
      finish(text) {
        doneBytes = total;
        rows.forEach((r) => { r.fill.style.width = '100%'; });
        finished = true;
        summary.textContent = text;
      },
    };
  }

  function renderQr(box, text) {
    box.textContent = '';
    if (typeof window.qrcode !== 'function') {
      box.appendChild(el('div', 'qr-fallback', 'QR code unavailable — use the link or code below.'));
      return;
    }
    const qr = window.qrcode(0, 'M');
    qr.addData(text);
    qr.make();
    const n = qr.getModuleCount();
    const quiet = 4;
    const size = n + quiet * 2;
    let d = '';
    for (let r = 0; r < n; r++) {
      let c = 0;
      while (c < n) {
        if (!qr.isDark(r, c)) { c++; continue; }
        const start = c;
        while (c < n && qr.isDark(r, c)) c++;
        d += 'M' + (start + quiet) + ' ' + (r + quiet) + 'h' + (c - start) + 'v1h-' + (c - start) + 'z';
      }
    }
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 ' + size + ' ' + size);
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'QR code containing the receive link');
    svg.setAttribute('shape-rendering', 'crispEdges');
    const bg = document.createElementNS(ns, 'rect');
    bg.setAttribute('width', String(size));
    bg.setAttribute('height', String(size));
    bg.setAttribute('fill', '#ffffff');
    const path = document.createElementNS(ns, 'path');
    path.setAttribute('d', d);
    path.setAttribute('fill', '#060c18');
    svg.appendChild(bg);
    svg.appendChild(path);
    box.appendChild(svg);
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (e) {
      const ta = el('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.className = 'offscreen';
      document.body.appendChild(ta);
      ta.select();
      let ok = false;
      try { ok = document.execCommand('copy'); } catch (err) { ok = false; }
      ta.remove();
      return ok;
    }
  }

  function flash(btn, text) {
    const old = btn.getAttribute('data-label') || btn.textContent;
    btn.setAttribute('data-label', old);
    btn.textContent = text;
    setTimeout(() => { btn.textContent = old; }, 1600);
  }

  function saveFile(f) {
    const a = document.createElement('a');
    a.href = f.url;
    a.download = f.name;
    a.rel = 'noopener';
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

  // Keep the screen on while waiting/transferring (a locked phone pauses everything).
  const Wake = {
    lock: null,
    want: false,
    async on() {
      this.want = true;
      if (this.lock || !('wakeLock' in navigator) || document.visibilityState !== 'visible') return;
      try {
        this.lock = await navigator.wakeLock.request('screen');
        this.lock.addEventListener('release', () => { this.lock = null; });
      } catch (e) { /* not allowed right now */ }
    },
    off() {
      this.want = false;
      if (this.lock) { try { this.lock.release(); } catch (e) { /* ignore */ } }
      this.lock = null;
    },
  };

  // ════════════════════════════════════════════════════════════════
  // 9. CONTROLLER
  // ════════════════════════════════════════════════════════════════

  const S = {
    mode: null,        // null | 'send' | 'recv'
    phase: 'idle',
    files: [],         // sender: files waiting to be sent
    signal: null,
    link: null,
    chan: null,
    out: null,
    inc: null,
    chunk: X.CHUNK_MIN,
    code: null,
    secret: null,
    shareUrl: null,
    keyed: false,
    sas: null,
    localOk: false,    // sender: user confirmed the symbols (manual-code sessions)
    peerOk: false,     // sender: receiver confirmed the symbols
    accepted: false,   // receiver: user confirmed the symbols
    sending: false,
    received: [],      // receiver: finished files (kept until "Start over")
    waitTimer: null,
    pastedSecret: null,
    route: null,       // how the devices are connected (direct / local network / relay)
    relay: null,       // RelayChannel while the data goes through the server
    peerApp: null,     // sender: the receiver's QSend version
  };

  // Phases
  //   sender:   idle → creating → waiting → connecting → securing → [confirm] → sending ⇄ linked
  //   receiver: idle → joining → connecting → securing → [confirm] → ready → receiving ⇄ received
  //   both:     → ended | error
  const SEND_CAN_ADD = ['waiting', 'confirm', 'sending', 'linked'];

  function setPhase(p) {
    S.phase = p;
    document.body.setAttribute('data-phase', p);
    render();
  }

  function render() {
    const p = S.phase;
    const send = S.mode === 'send';
    const recv = S.mode === 'recv';
    const over = p === 'ended' || p === 'error';
    const canAdd = !S.mode || (send && SEND_CAN_ADD.indexOf(p) !== -1);
    document.body.setAttribute('data-mode', S.mode || '');

    // Send panel
    UI.show('send-pick', !recv && !over && (canAdd || S.files.length > 0));
    UI.show('drop-zone', canAdd);
    $('drop-zone').classList.toggle('compact', send);
    $('drop-hint').textContent = !send ? 'Choose files or drop them here' : p === 'sending' ? 'Add files to send next' : 'Add more files';
    UI.renderPicked(S.files, canAdd);
    UI.show('create-btn', !S.mode || (send && p === 'creating'));
    $('create-btn').disabled = !S.files.length || p === 'creating';
    $('create-btn').textContent = p === 'creating' ? 'Creating…' : 'Get share code';
    UI.show('send-share', send && p === 'waiting');
    UI.show('start-btn', send && p === 'confirm');
    $('start-btn').disabled = S.localOk;
    $('start-btn').textContent = S.localOk ? 'Waiting for the receiver to confirm…' : 'Symbols match — start transfer';
    const n = S.files.length;
    UI.show('send-more-btn', send && p === 'linked' && n > 0);
    $('send-more-btn').textContent = 'Send ' + n + (n === 1 ? ' file' : ' files');

    // Receive panel
    UI.show('recv-enter', !send && (!S.mode || p === 'joining'));
    $('code-input').disabled = p === 'joining';
    $('join-btn').disabled = p === 'joining' || $('code-input').value.length !== 6;
    $('join-btn').textContent = p === 'joining' ? 'Connecting…' : 'Connect';
    UI.show('accept-btn', recv && p === 'confirm');

    UI.show('reset-btn', !!S.mode);
    $('reset-btn').textContent = S.sending || p === 'receiving' ? 'Stop' : 'Start over';
  }

  function isP2POpen() {
    return !!(S.link && S.link.isOpen());
  }

  /** a.b.c ≥ min (versions of QSend). */
  function versionAtLeast(v, min) {
    const a = String(v || '').split('.').map(Number);
    const b = min.split('.').map(Number);
    for (let i = 0; i < 3; i++) {
      if ((a[i] || 0) !== b[i]) return (a[i] || 0) > b[i];
    }
    return true;
  }

  /** Sender: may the data go through the server when there is no direct connection? */
  function canRelay() {
    return !!(S.mode === 'send' && S.signal && S.signal.serverRelay && versionAtLeast(S.peerApp, '2.0.4'));
  }

  // ── Sender ─────────────────────────────────────────────────────

  function addFiles(list) {
    if (S.mode === 'recv') return;
    if (S.mode && SEND_CAN_ADD.indexOf(S.phase) === -1) return;
    const added = Array.prototype.slice.call(list || []).filter((f) => f && typeof f.size === 'number');
    if (!added.length) return;
    S.files = S.files.concat(added);
    Log.info('files', 'added ' + added.length + ' file(s), ' + fmtBytes(added.reduce((a, f) => a + f.size, 0)));
    if (IOS && added.some((f) => f.size > 1.5 * 1024 * 1024 * 1024)) {
      UI.banner('warn', 'Very large files (over ~1.5 GB) can fail on iPhone/iPad because Safari limits how much memory a page may use.');
    }
    render();
  }

  function removeFile(i) {
    S.files.splice(i, 1);
    render();
  }

  async function createSession() {
    if (!S.files.length || S.mode) return;
    UI.clearBanner();
    S.mode = 'send';
    S.secret = randBytes(16);
    setPhase('creating');
    UI.conn('wait', 'Connecting…');
    const sig = wireSignal(new Signal(SIGNAL_URL));
    try {
      const msg = await sig.start('send');
      if (S.signal !== sig) return;
      S.code = msg.code;
      S.shareUrl = location.origin + location.pathname + (LOCAL ? location.search : '') + '#r=' + msg.code + '&k=' + b64u(S.secret);
      UI.showShare(msg.code, S.shareUrl);
      UI.conn('wait', 'Waiting for receiver');
      UI.status('Waiting for the other device… keep this page open.');
      setPhase('waiting');
      Wake.on();
    } catch (e) {
      if (S.signal === sig || !S.signal) fail(e);
    }
  }

  function onPeerJoined(msg) {
    if (msg && typeof msg.app === 'string') S.peerApp = msg.app;
    if (S.mode !== 'send' || ['waiting', 'connecting'].indexOf(S.phase) === -1) return;
    if (isP2POpen() || S.relay) return;
    Log.info('session', 'receiver ' + (msg && msg.resumed ? 'is back' : 'joined') + (msg && msg.app ? ' (QSend ' + msg.app + ')' : ''));
    setPhase('connecting');
    UI.conn('wait', 'Connecting…');
    UI.status('Receiver found — opening a direct, encrypted connection…');
    const link = ensureLink('sender');
    link.attempt = 0;
    link.start('receiver joined');
  }

  function startTransferClicked() {
    if (S.phase !== 'confirm' || S.localOk) return;
    S.localOk = true;
    render();
    if (S.peerOk) {
      UI.confirmed('send-verify', S.sas);
      startSending();
    } else {
      UI.status('Waiting for the receiving device to confirm the symbols too…');
    }
  }

  async function startSending() {
    if (!S.out || S.sending) return;
    if (!S.files.length) {
      setPhase('linked');
      UI.status('Connected securely — add files to send them.', 'ok');
      return;
    }
    const files = S.files;
    S.files = [];
    S.sending = true;
    setPhase('sending');
    UI.status('Sending… keep QSend open on both devices until it finishes.');
    Wake.on();
    const pl = ProgressList('send-batches', files);
    const view = {
      fileStart: (i) => pl.setState(i, 'active', '0%'),
      progress: (i, fileBytes, allBytes) => pl.set(i, fileBytes, allBytes),
      fileSent: (i) => pl.setState(i, 'active', 'Sent — confirming…'),
      fileDelivered: (i) => pl.setState(i, 'done', 'Delivered ✓'),
      allSent: () => UI.status('All data sent — waiting for the receiver to confirm…'),
    };
    try {
      await S.out.send(files, view);
      const bytes = files.reduce((a, f) => a + f.size, 0);
      pl.finish(fmtBytes(bytes) + ' delivered ✓');
      Log.info('transfer', 'delivered ' + files.length + ' file(s), ' + fmtBytes(bytes));
      S.sending = false;
      if (S.files.length) {
        setTimeout(startSending, 0); // files added while this batch was going
        return;
      }
      setPhase('linked');
      UI.status('Done — ' + (files.length === 1 ? 'the file' : 'all ' + files.length + ' files') + ' arrived intact. Add more files to send them over the same connection.', 'ok');
      Wake.off();
    } catch (e) {
      S.sending = false;
      if (S.phase !== 'error' && S.phase !== 'ended' && S.mode) fail(e);
    }
  }

  // ── Receiver ───────────────────────────────────────────────────

  async function joinSession(code, secret) {
    if (S.mode || !/^\d{6}$/.test(code)) return;
    UI.clearBanner();
    S.mode = 'recv';
    S.code = code;
    S.secret = secret || null;
    setPhase('joining');
    UI.conn('wait', 'Connecting…');
    const sig = wireSignal(new Signal(SIGNAL_URL));
    ensureLink('receiver');
    try {
      const msg = await sig.start('recv', code);
      if (S.signal !== sig) return;
      setPhase('connecting');
      UI.status(msg.peer === false
        ? 'Joined — the sending device seems to be offline. Waiting for it to come back…'
        : 'Joined — opening a direct, encrypted connection to the sender…');
      Wake.on();
      S.waitTimer = setTimeout(() => {
        if (S.phase === 'connecting') UI.status('Still connecting… make sure QSend is still open on the sending device.');
      }, T.WAIT_HINT);
    } catch (e) {
      if (S.signal !== sig) return;
      teardown();
      S.mode = null;
      setPhase('idle');
      UI.conn('idle', 'Ready');
      UI.status('');
      UI.banner('error', (e && e.message) || QError.text());
    }
  }

  function acceptClicked() {
    if (S.mode !== 'recv' || S.phase !== 'confirm' || !S.chan) return;
    S.accepted = true;
    S.chan.sendControl({ t: 'accept' }).catch(() => {});
    UI.confirmed('recv-verify', S.sas);
    setPhase('ready');
    UI.status('Confirmed — waiting for the sender to start the transfer…');
  }

  function receiverView() {
    let pl = null;
    return {
      batch(batch) {
        clearTimeout(S.waitTimer);
        setPhase('receiving');
        UI.status('Receiving ' + batch.files.length + (batch.files.length === 1 ? ' file' : ' files') + '… keep QSend open until it finishes.');
        Wake.on();
        pl = ProgressList('recv-batches', batch.files);
      },
      fileStart(f) { pl.setState(f.i, 'active', '0%'); },
      progress(f, batch) { pl.set(f.i, f.received, batch.received); },
      fileDone(f) {
        S.received.push(f);
        pl.setState(f.i, 'done', 'Received ✓');
        addSaveButtons(pl.rows[f.i], f);
        if (!IOS) saveFile(f); // desktop & Android: straight to Downloads
      },
      batchDone(batch) {
        pl.finish(fmtBytes(batch.total) + ' received ✓');
        setPhase('received');
        Wake.off();
        UI.status(IOS
          ? 'All files received ✓ Tap “Save” to keep each one (or “Share” → Save to Photos / Files).'
          : 'All files received ✓ They are in your Downloads folder.', 'ok');
        updateShareAll();
      },
    };
  }

  function canShareFiles(files) {
    if (!MOBILE || !navigator.canShare || !files.length) return false;
    try { return navigator.canShare({ files }); } catch (e) { return false; }
  }

  function addSaveButtons(row, f) {
    const save = el('button', 'btn ghost small', IOS ? 'Save' : 'Download again');
    save.type = 'button';
    save.addEventListener('click', () => saveFile(f));
    row.actions.appendChild(save);
    if (f.file instanceof File && canShareFiles([f.file])) {
      const share = el('button', 'btn ghost small', 'Share');
      share.type = 'button';
      share.addEventListener('click', () => {
        navigator.share({ files: [f.file] }).catch((e) => {
          if (e && e.name !== 'AbortError') Log.warn('save', 'share failed: ' + e.message);
        });
      });
      row.actions.appendChild(share);
    }
    if (/^image\/(png|jpe?g|gif|webp|avif|bmp)$/.test(f.type) && f.size < 30 * 1024 * 1024) {
      const img = el('img', 'thumb');
      img.alt = '';
      img.decoding = 'async';
      img.src = f.url;
      row.li.appendChild(img);
    }
  }

  function updateShareAll() {
    const files = S.received.map((f) => f.file).filter((f) => f instanceof File);
    const ok = files.length > 1 && canShareFiles(files);
    UI.show('share-all-btn', ok);
    if (ok) $('share-all-btn').textContent = 'Save / share all ' + files.length + ' files…';
  }

  // ── Shared plumbing ────────────────────────────────────────────

  function wireSignal(sig) {
    S.signal = sig;
    const mine = () => S.signal === sig;
    const forward = (msg) => { if (mine() && S.link) S.link.handle(msg); };
    sig.on('offer', forward).on('answer', forward).on('ice', forward);
    sig.on('peer-joined', (m) => { if (mine()) onPeerJoined(m); });
    sig.on('peer-disconnected', () => { if (mine()) onPeerLeftServer(); });
    sig.on('description', () => { if (mine()) fail(new QError('legacy')); });
    sig.on('session-expired', (m) => { if (mine()) onSessionExpired(m); });
    sig.on('error', (m) => { if (mine()) onServerError(m); });
    sig.on('reconnecting', () => {
      if (mine() && !isP2POpen() && ['waiting', 'connecting', 'joining'].indexOf(S.phase) !== -1) UI.conn('wait', 'Reconnecting…');
    });
    sig.on('resumed', (m) => {
      if (!mine()) return;
      if (S.phase === 'waiting') UI.conn('wait', 'Waiting for receiver');
      if (S.phase === 'connecting' && !isP2POpen()) UI.conn('wait', 'Connecting…');
      if (S.mode === 'send' && m.peer && ['waiting', 'connecting'].indexOf(S.phase) !== -1 && !isP2POpen()) onPeerJoined({ resumed: true });
    });
    sig.on('lost', () => { if (mine()) onServerLost(); });
    sig.on('relay-open', (m) => { if (mine()) onRelayOpen(m); });
    sig.on('relay-broken', (m) => {
      if (mine() && S.relay && (!m.rid || m.rid === S.relay.rid)) S.relay.lost('the server stopped relaying (' + (m.reason || '?') + ')');
    });
    return sig;
  }

  function ensureLink(role) {
    if (S.link) return S.link;
    S.link = new PeerLink({
      role,
      signal: S.signal,
      onOpen: onChannelOpen,
      onClose: onChannelClosed,
      onRoute: (info) => {
        S.route = info;
        if (S.chan) UI.route(info);
      },
      onState: (st) => {
        if (st === 'checking' && !isP2POpen()) UI.conn('wait', 'Connecting…');
        if ((st === 'disconnected' || st === 'failed') && isP2POpen()) UI.conn('wait', 'Reconnecting…');
      },
      onFailed: (relay) => fail(new QError(relay ? 'p2p-relay-failed' : 'p2p-failed')),
      onLegacy: () => fail(new QError('legacy')),
      canRelay,
      onFallback: startRelay,
    });
    return S.link;
  }

  // ── Server relay ───────────────────────────────────────────────

  /** Sender: no direct connection — carry the encrypted channel through the server. */
  function startRelay(reason) {
    if (S.mode !== 'send' || !S.signal || S.relay || ['connecting', 'waiting'].indexOf(S.phase) === -1) return;
    Log.info('relay', 'no direct connection (' + reason + ') — continuing through the QSend server');
    const rid = randId();
    S.signal.send({ type: 'relay-open', rid });
    openRelay(rid);
  }

  /** Receiver: the sender switched to the server relay. */
  function onRelayOpen(m) {
    if (S.mode !== 'recv' || !m || typeof m.rid !== 'string' || !/^[\w-]{8,32}$/.test(m.rid)) return;
    if (S.relay && S.relay.rid === m.rid) return;
    if (['connecting', 'securing', 'confirm', 'ready', 'received'].indexOf(S.phase) === -1) return;
    Log.info('relay', 'the sender could not connect directly — continuing through the QSend server');
    openRelay(m.rid);
  }

  function openRelay(rid) {
    if (S.link) { S.link.close(); S.link = null; }
    if (S.relay) {
      const old = S.relay;
      S.relay = null;
      old.close();
    }
    const ch = new RelayChannel(S.signal, rid);
    S.relay = ch;
    ch.addEventListener('close', () => {
      if (S.relay !== ch) return;
      S.relay = null;
      onChannelClosed();
    });
    S.route = { relay: true, server: true };
    onChannelOpen(ch, null);
  }

  function onChannelOpen(dc, pc) {
    clearTimeout(S.waitTimer);
    if (S.chan) S.chan.close();
    S.chunk = dc.isRelay ? X.RELAY_CHUNK : chunkSizeFor(pc);
    setPhase('securing');
    if (S.route) UI.route(S.route);
    else UI.conn('ok', 'Connected');
    UI.status(dc.isRelay
      ? 'These networks don’t allow a direct connection, so the transfer goes through the QSend server — still end-to-end encrypted. Setting up encryption…'
      : 'Direct connection established — setting up end-to-end encryption…');
    const chan = new SecureChannel({
      dc,
      role: S.mode === 'send' ? 'sender' : 'receiver',
      secret: S.secret,
      onReady: (info) => { if (S.chan === chan) onSecureReady(info, dc); },
      onControl: (msg) => { if (S.chan === chan) onControl(msg); },
      onData: (buf) => { if (S.chan === chan && S.inc) S.inc.onData(buf); },
      onError: (err) => { if (S.chan === chan) fail(err); },
    });
    S.chan = chan;
    chan.start();
  }

  function onSecureReady(info, dc) {
    S.keyed = info.keyed;
    S.sas = info.sas;
    Log.info('secure', 'end-to-end encryption ready — ' + (info.keyed ? 'verified by the link secret' : 'manual code, security symbols ' + info.sas.join(' ')) + ' · ' + (S.chunk >> 10) + ' KiB frames · peer QSend ' + info.peerApp);
    UI.enc(info.keyed ? 'Encrypted · verified' : 'Encrypted · compare symbols', true);
    if (S.mode === 'send') {
      UI.verify('send-verify', info, true);
      S.out = new Outgoing(S.chan, dc, S.chunk);
      if (info.keyed) {
        S.localOk = true;
        S.peerOk = true;
        startSending();
      } else {
        setPhase('confirm');
        UI.status('Compare the four symbols with the receiving device, then tap “Symbols match”.');
      }
    } else {
      UI.verify('recv-verify', info, false);
      S.inc = new Incoming(S.chan, receiverView());
      if (info.keyed) {
        S.accepted = true;
        setPhase('ready');
        UI.status('Secure connection ready — waiting for the sender’s files…');
      } else {
        setPhase('confirm');
        UI.status('Compare the four symbols with the sending device, then tap “Symbols match”.');
      }
    }
  }

  function onControl(msg) {
    if (!msg || typeof msg.t !== 'string') throw new QError('protocol');
    if (msg.t === 'bye') {
      onPeerBye();
      return;
    }
    if (S.mode === 'send') {
      if (msg.t === 'accept') {
        S.peerOk = true;
        if (S.phase === 'confirm' && S.localOk) {
          UI.confirmed('send-verify', S.sas);
          startSending();
        }
        return;
      }
      if (S.out) S.out.onControl(msg);
      return;
    }
    if (msg.t === 'meta' && !S.accepted) throw new QError('protocol', null, 'files offered before the symbols were confirmed');
    if (S.inc) S.inc.onControl(msg);
  }

  function onPeerBye() {
    Log.info('session', 'the other device ended the session');
    const mid = S.sending || S.phase === 'receiving';
    endSession(mid ? 'The other device stopped the transfer.' : 'The other device closed the session.', mid ? 'warn' : '');
  }

  function onChannelClosed() {
    if (!S.mode || ['ended', 'error', 'idle'].indexOf(S.phase) !== -1) return;
    if (S.sending || ['receiving', 'securing'].indexOf(S.phase) !== -1) {
      fail(new QError('closed'));
      return;
    }
    endSession('The other device disconnected.', '');
  }

  function onPeerLeftServer() {
    if (isP2POpen()) return;
    if (S.relay) { // the relay runs over that connection
      S.relay.lost('the other device lost its connection to the server');
      return;
    }
    if (S.mode === 'send' && S.phase === 'connecting') {
      if (S.link) S.link.pause();
      setPhase('waiting');
      UI.conn('wait', 'Waiting for receiver');
      UI.status('The receiving device went offline — waiting for it to come back…');
    } else if (S.mode === 'recv' && S.phase === 'connecting') {
      UI.status('The sending device went offline — waiting for it to come back…');
    }
  }

  function onSessionExpired(m) {
    if (isP2POpen() || ['idle', 'ended', 'error'].indexOf(S.phase) !== -1) {
      if (isP2POpen()) Log.info('session', 'server session closed — the direct connection is not affected');
      return;
    }
    if (S.relay && ['linked', 'received'].indexOf(S.phase) !== -1) {
      endSession(m && m.reason === 'closed' ? 'The other device closed the session.' : 'The session has ended.', '');
      return;
    }
    fail(new QError(m && m.reason === 'closed' ? 'peer-abort' : 'expired'));
  }

  function onServerError(m) {
    if (isP2POpen()) return;
    if (['not-found', 'bad-token', 'busy', 'outdated'].indexOf(m.code) !== -1) fail(new QError('server', m.message));
  }

  function onServerLost() {
    if (S.relay) {
      S.relay.lost('lost the connection to the server');
      return;
    }
    if (isP2POpen() || ['linked', 'received', 'ended', 'error', 'idle'].indexOf(S.phase) !== -1) {
      Log.info('signal', 'server connection closed — not needed while the direct connection is up');
      return;
    }
    fail(new QError('server', 'Lost the connection to the QSend server. Check your internet connection and start again.'));
  }

  function fail(err) {
    const q = err instanceof QError ? err : new QError('unexpected', null, err && err.message);
    if (S.phase === 'error') return;
    Log.error('app', q.message, q.detail);
    if (S.out) S.out.cancel();
    if (S.signal) S.signal.close(true); // also ends the session for the other device
    S.signal = null;
    teardown();
    setPhase('error');
    UI.conn('bad', 'Disconnected');
    UI.enc('Not connected', false);
    UI.status('');
    UI.banner('error', q.message, [{ label: 'Start over', primary: true, onClick: () => resetAll() }]);
    Wake.off();
  }

  function endSession(text, kind) {
    if (S.out) S.out.cancel();
    teardown();
    setPhase('ended');
    UI.conn('idle', 'Session ended');
    UI.enc('Session ended', false);
    UI.status(text, kind || '');
    Wake.off();
  }

  function teardown() {
    clearTimeout(S.waitTimer);
    if (S.chan) { S.chan.close(); S.chan = null; }
    if (S.link) { S.link.close(); S.link = null; }
    if (S.relay) {
      const r = S.relay;
      S.relay = null;
      r.close();
    }
    if (S.signal) { S.signal.close(false); S.signal = null; }
    S.out = null;
    S.inc = null;
    S.sending = false;
  }

  async function resetAll() {
    if (S.chan && S.chan.state === 'ready') {
      try { await Promise.race([S.chan.sendControl({ t: 'bye' }), new Promise((r) => setTimeout(r, 300))]); } catch (e) { /* ignore */ }
    }
    if (S.signal) S.signal.close(true);
    S.signal = null;
    teardown();
    S.received.forEach((f) => { try { URL.revokeObjectURL(f.url); } catch (e) { /* ignore */ } });
    Object.assign(S, {
      mode: null, files: [], received: [], code: null, secret: null, shareUrl: null,
      keyed: false, sas: null, localOk: false, peerOk: false, accepted: false, pastedSecret: null, route: null,
      relay: null, peerApp: null,
    });
    ['send-batches', 'recv-batches'].forEach((id) => { $(id).textContent = ''; $(id).hidden = true; });
    ['send-verify', 'recv-verify', 'share-all-btn'].forEach((id) => { $(id).hidden = true; });
    $('code-input').value = '';
    $('qr').textContent = '';
    UI.clearBanner();
    UI.status('');
    UI.conn('idle', 'Ready');
    UI.enc('Not connected', false);
    Wake.off();
    setPhase('idle');
    Log.info('app', 'reset');
  }

  // ════════════════════════════════════════════════════════════════
  // 10. BOOT
  // ════════════════════════════════════════════════════════════════

  function environmentProblem() {
    if (!window.isSecureContext) return 'QSend must be opened over HTTPS (or on localhost). Browsers turn off encryption and peer-to-peer features on insecure pages.';
    if (typeof RTCPeerConnection !== 'function' || !RTCPeerConnection.prototype.createDataChannel) {
      return IOS
        ? 'WebRTC is turned off in this browser. If Lockdown Mode is on, exclude this site: Settings → Privacy & Security → Lockdown Mode → Configure Web Browsing.'
        : 'This browser does not support WebRTC data channels. Please use a current version of Chrome, Edge, Firefox, Brave or Safari.';
    }
    if (!subtle) return 'This browser does not provide the Web Crypto API needed for encryption.';
    return null;
  }

  function parseLink(text) {
    const s = String(text || '');
    const i = s.indexOf('#');
    if (i === -1) return null;
    const params = new URLSearchParams(s.slice(i + 1));
    const code = params.get('r');
    if (!code || !/^\d{6}$/.test(code)) return null;
    let secret = null;
    const k = params.get('k');
    if (k) {
      try {
        const b = unb64u(k);
        if (b.length === 16) secret = b;
      } catch (e) { secret = null; }
    }
    return { code, secret };
  }

  function openLinkFromHash() {
    const link = parseLink(location.hash);
    if (!link) return false;
    // Keep the secret out of the address bar and the history.
    history.replaceState(null, '', location.pathname + location.search);
    if (S.mode) {
      if (S.sending || S.phase === 'receiving') {
        UI.banner('warn', 'Finish or stop the current transfer before opening another QSend link.');
        return true;
      }
      resetAll().then(() => joinSession(link.code, link.secret));
      return true;
    }
    joinSession(link.code, link.secret);
    return true;
  }

  async function checkForUpdate() {
    try {
      const res = await fetch('version.json?t=' + Date.now(), { cache: 'no-store' });
      if (!res.ok) return;
      const data = await res.json();
      if (!data || !data.version || data.version === VERSION) return;
      Log.warn('boot', 'newer version ' + data.version + ' available (running ' + VERSION + ')');
      let already = true;
      try {
        already = sessionStorage.getItem('qsend-reloaded') === data.version;
        if (!already) sessionStorage.setItem('qsend-reloaded', data.version);
      } catch (e) { already = true; }
      if (!already && !S.mode) {
        location.reload();
        return;
      }
      UI.banner('info', 'A newer version of QSend is available.', [{ label: 'Reload', primary: true, onClick: () => location.reload() }]);
    } catch (e) { /* offline */ }
  }

  function registerServiceWorker() {
    if (!('serviceWorker' in navigator)) return;
    navigator.serviceWorker.register('sw.js', { scope: './', updateViaCache: 'none' })
      .then((reg) => { if (reg.update) reg.update().catch(() => {}); })
      .catch((e) => Log.info('boot', 'service worker unavailable: ' + (e && e.message)));
    // QSend 1.x cached its files forever; delete those caches.
    if (window.caches && caches.keys) {
      caches.keys().then((keys) => keys.forEach((k) => {
        if (/^qsend-v\d/.test(k) || k === 'qsend-share-tmp') caches.delete(k);
      })).catch(() => {});
    }
  }

  async function takeSharedFiles() {
    const params = new URLSearchParams(location.search);
    if (!params.has('shared') || !window.caches) return;
    history.replaceState(null, '', location.pathname + location.hash);
    try {
      const cache = await caches.open('qsend-share');
      const keys = await cache.keys();
      const files = [];
      for (const req of keys) {
        const res = await cache.match(req);
        if (!res) continue;
        const blob = await res.blob();
        let name = 'shared-file';
        try { name = decodeURIComponent(res.headers.get('x-name') || name); } catch (e) { /* keep default */ }
        const modified = Number(res.headers.get('x-modified')) || Date.now();
        files.push(new File([blob], name, { type: blob.type, lastModified: modified }));
        await cache.delete(req);
      }
      if (files.length) addFiles(files);
    } catch (e) {
      Log.warn('boot', 'could not read shared files: ' + (e && e.message));
    }
  }

  function bindEvents() {
    const input = $('file-input');
    input.addEventListener('change', () => {
      addFiles(input.files);
      input.value = '';
    });

    const zone = $('drop-zone');
    ['dragenter', 'dragover'].forEach((ev) => zone.addEventListener(ev, (e) => { e.preventDefault(); zone.classList.add('over'); }));
    ['dragleave', 'drop'].forEach((ev) => zone.addEventListener(ev, () => zone.classList.remove('over')));
    document.addEventListener('dragover', (e) => e.preventDefault());
    document.addEventListener('drop', (e) => {
      e.preventDefault();
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) addFiles(e.dataTransfer.files);
    });
    document.addEventListener('paste', (e) => {
      const files = e.clipboardData && e.clipboardData.files;
      if (files && files.length && document.activeElement !== $('code-input')) addFiles(files);
    });

    $('create-btn').addEventListener('click', createSession);
    $('start-btn').addEventListener('click', startTransferClicked);
    $('send-more-btn').addEventListener('click', () => startSending());
    $('accept-btn').addEventListener('click', acceptClicked);

    $('copy-link-btn').addEventListener('click', async (e) => {
      const btn = e.currentTarget;
      if (S.shareUrl) flash(btn, (await copyText(S.shareUrl)) ? 'Copied ✓' : 'Copy failed');
    });
    $('copy-code-btn').addEventListener('click', async (e) => {
      const btn = e.currentTarget;
      if (S.code) flash(btn, (await copyText(S.code)) ? 'Copied ✓' : 'Copy failed');
    });
    $('share-link-btn').addEventListener('click', () => {
      if (!S.shareUrl || !navigator.share) return;
      navigator.share({ title: 'QSend', text: 'Open this link to receive my files (end-to-end encrypted):', url: S.shareUrl })
        .catch((e) => { if (e && e.name !== 'AbortError') Log.warn('share', e.message); });
    });

    const codeInput = $('code-input');
    codeInput.addEventListener('input', () => {
      const link = parseLink(codeInput.value);
      if (link) {
        codeInput.value = link.code;
        S.pastedSecret = link.secret;
      } else {
        const digits = codeInput.value.replace(/\D/g, '').slice(0, 6);
        if (digits !== codeInput.value) codeInput.value = digits;
        S.pastedSecret = null;
      }
      render();
    });
    codeInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && codeInput.value.length === 6) joinSession(codeInput.value, S.pastedSecret);
    });
    $('join-btn').addEventListener('click', () => joinSession(codeInput.value, S.pastedSecret));

    $('share-all-btn').addEventListener('click', () => {
      const files = S.received.map((f) => f.file).filter((f) => f instanceof File);
      if (!files.length) return;
      navigator.share({ files }).catch((e) => {
        if (e && e.name !== 'AbortError') Log.warn('save', 'share failed: ' + e.message);
      });
    });
    $('reset-btn').addEventListener('click', () => resetAll());
    $('copy-log-btn').addEventListener('click', async (e) => {
      const btn = e.currentTarget;
      const text = 'QSend ' + VERSION + ' · ' + navigator.userAgent + '\n' + Log.lines.join('\n');
      flash(btn, (await copyText(text)) ? 'Copied ✓' : 'Copy failed');
    });

    window.addEventListener('hashchange', openLinkFromHash);
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState !== 'visible') return;
      if (Wake.want) Wake.on();
      if (S.signal && !isP2POpen()) S.signal.nudge();
    });
    window.addEventListener('beforeunload', (e) => {
      if (S.sending || S.phase === 'receiving') {
        e.preventDefault();
        e.returnValue = '';
      }
    });
    window.addEventListener('error', (e) => Log.error('js', (e && e.message) || 'script error'));
    window.addEventListener('unhandledrejection', (e) => {
      const r = e && e.reason;
      Log.warn('js', 'unhandled: ' + (r && r.message ? r.message : String(r)));
    });
  }

  /**
   * QSend 1.x pages load "app.js" without a version. If such a page comes out of
   * a browser cache while this file is new, the page and the script do not
   * match: drop the 1.x service worker and load a fresh copy (once).
   */
  function outdatedPage() {
    if (document.getElementById('app-version')) return false;
    let tried = false;
    try {
      tried = sessionStorage.getItem('qsend-refresh') === VERSION;
      sessionStorage.setItem('qsend-refresh', VERSION);
    } catch (e) { tried = false; }
    if (tried) return true;
    const go = () => location.replace(location.pathname + '?fresh=' + Date.now() + location.hash);
    const sw = navigator.serviceWorker;
    if (!sw || !sw.getRegistrations) { go(); return true; }
    sw.getRegistrations()
      .then((regs) => Promise.all(regs.map((r) => r.unregister())))
      .then(() => (window.caches ? caches.keys().then((keys) => Promise.all(keys.filter((k) => /^qsend-v\d/.test(k)).map((k) => caches.delete(k)))) : null))
      .catch(() => {})
      .then(go);
    return true;
  }

  function boot() {
    if (outdatedPage()) return;
    if (/[?&]fresh=\d+/.test(location.search)) {
      history.replaceState(null, '', location.pathname + location.search.replace(/([?&])fresh=\d+&?/, '$1').replace(/[?&]$/, '') + location.hash);
    }
    UI.init();
    bindEvents();
    Log.info('boot', 'QSend ' + VERSION + ' · ' + navigator.userAgent);
    Log.info('boot', 'signaling server ' + SIGNAL_URL);
    setPhase('idle');
    UI.conn('idle', 'Ready');

    const problem = environmentProblem();
    if (problem) {
      UI.banner('error', problem);
      $('create-btn').disabled = true;
      $('join-btn').disabled = true;
      $('file-input').disabled = true;
      Log.error('boot', problem);
      return;
    }

    registerServiceWorker();
    checkForUpdate();
    takeSharedFiles();

    if (!openLinkFromHash()) {
      const legacy = new URLSearchParams(location.search).get('receive');
      if (legacy && /^\d{6}$/.test(legacy)) {
        $('code-input').value = legacy;
        render();
      }
    }
  }

  // Small hook for automated tests and remote debugging.
  window.__qsend = {
    version: VERSION,
    state: () => ({ mode: S.mode, phase: S.phase, code: S.code, keyed: S.keyed, sas: S.sas, chunk: S.chunk, p2p: isP2POpen(), relay: !!S.relay, queued: S.files.length, received: S.received.length }),
    log: () => Log.lines.slice(),
    debug: {
      shareUrl: () => S.shareUrl,
      transport: () => (S.signal ? S.signal.transport : null),
      dropSignal() {
        if (!S.signal) return;
        if (S.signal.ws) S.signal.ws.close(4999, 'test');
        else if (S.signal.pollCtrl) S.signal.pollCtrl.abort(); // HTTPS mode: interrupt the poll
      },
    },
  };

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();

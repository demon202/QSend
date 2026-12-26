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
 *   5b server relay   5c extra connections   6 secure channel   7 transfer
 *   7b paced sending   8 UI   9 controller   10 boot
 *
 * When releasing a new version bump VERSION here, in version.json, in sw.js,
 * and in the ?v= query strings in index.html.
 */
(function () {
  'use strict';

  // ════════════════════════════════════════════════════════════════
  // 1. CONFIG
  // ════════════════════════════════════════════════════════════════

  const VERSION = '2.2.0';
  const PROTO = 2; // wire protocol: both devices must speak the same one
  const LEVEL = 1; // 1: numbered frames, paced sending, several connections (when both devices know it)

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
    NO_ADDR_GRACE: 3000,      // ms a device without addresses of its own waits to be reached anyway
    P2P_ATTEMPTS: 3,          // attempts before giving up
    ICE_GRACE: 6000,          // ms of "disconnected" before an ICE restart
    HANDSHAKE: 15000,         // ms for the encryption handshake
    WAIT_HINT: 20000,         // ms before the receiver gets a "still waiting" hint
    STALL: 20000,             // ms with data outstanding but no progress: the connection is stuck
    RECOVER_MAX: 5,           // automatic reconnects in a row before giving up
    RECOVER_WAIT: 60000,      // receiver: ms to wait for the sender to reconnect
    RESUME_WAIT: 15000,       // ms for the receiver to say where an interrupted batch stopped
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
    PAINT: 250,               // ms between updates of the progress display
    // Paced sending (both devices at level 1)
    READ_AHEAD: 4 << 20,      // file bytes being read while earlier ones are sent
    QUEUE: 1 << 20,           // bytes encrypted in advance
    AHEAD: 16 << 20,          // max bytes the receiver may have to hold back to keep the order
    FRAMES: 2048,             // …and frames (many small files)
    LANES: 4,                 // connections used for a big batch
    LANES_MAX: 8,             // …and on lines that lose packets
    LANES_FROM: 8 << 20,      // batches from this size get more than one
    LANE_OPEN: 15000,         // ms for an extra connection to open
    LANE_LOW: 16 << 10,       // refill a connection when the browser has this much left to send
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
  // WebRTC can be switched off (iPhone Lockdown Mode, Firefox's media.peerconnection.enabled,
  // privacy extensions). Then everything goes through the server relay instead.
  const HAS_RTC = typeof RTCPeerConnection === 'function' && !!(RTCPeerConnection.prototype && RTCPeerConnection.prototype.createDataChannel);

  // Tests on localhost can shorten timeouts and make the first connection of a
  // receiver silently drop everything (?stall=ms&hs=ms&blackhole=1).
  const TEST = { blackholeFirst: false, level: LEVEL, long: 48 << 10 };
  if (LOCAL) {
    const q = new URLSearchParams(location.search);
    if (Number(q.get('stall')) > 0) T.STALL = Number(q.get('stall'));
    if (Number(q.get('hs')) > 0) T.HANDSHAKE = Number(q.get('hs'));
    TEST.blackholeFirst = q.get('blackhole') === '1';
    if (Number(q.get('lanes')) > 0) X.LANES = X.LANES_MAX = Number(q.get('lanes'));
    if (q.get('level') === '0') TEST.level = 0;
    if (Number(q.get('long')) > 0) TEST.long = Number(q.get('long'));
  }

  // Base URL of the server's HTTPS endpoints (fallback transport).
  const HTTP_BASE = (function () {
    try {
      const u = new URL(SIGNAL_URL);
      return (u.protocol === 'wss:' ? 'https:' : 'http:') + '//' + u.host;
    } catch (e) {
      return '';
    }
  })();

  // QSend Classic, for old devices (PSP, PS Vita, old phones), is served by the
  // signaling server: this is the address to type there.
  const CLASSIC_HOME = (function () {
    try {
      return new URL(HTTP_BASE).host + (LOCAL ? '/c' : '');
    } catch (e) {
      return '';
    }
  })();
  const CLASSIC_PIECE = 4 << 20; // bytes per upload request when sending to an old device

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
      this.relayPollCtrl = null;
      this.relayUploadCtrl = null;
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
      // The server announces a relay ("relay-open") before its data, so data that
      // finds no channel belongs to a relay that is already gone: drop it.
      if (this.relayCh) this.relayCh.receive(buf);
    }

    attachRelay(ch) {
      this.relayCh = ch;
    }

    detachRelay(ch) {
      if (this.relayCh !== ch) return;
      this.relayCh = null;
      for (const c of [this.relayPollCtrl, this.relayUploadCtrl]) {
        if (c) { try { c.abort(); } catch (e) { /* ignore */ } }
      }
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

    /** Messages sent now go out right away (not queued while reconnecting). */
    isUp() {
      if (this.closed || this.fatal) return false;
      if (this.transport === 'http') return !!this.token;
      return !!(this.ws && this.ws.readyState === WebSocket.OPEN && this.ready);
    }

    /** HTTPS transport: POST to /h/<path>; resolves {json} or {buf} (binary relay data). */
    async relayFetch(path, body, timeoutMs, isPoll) {
      const ctrl = typeof AbortController === 'function' ? new AbortController() : null;
      if (isPoll) this.relayPollCtrl = ctrl;
      else this.relayUploadCtrl = ctrl;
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
        if (!isPoll && this.relayUploadCtrl === ctrl) this.relayUploadCtrl = null;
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
          if (!Object.keys(counts).some((k) => counts[k] > 0)) this.noCandidates(pc, nid);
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
      this.signal.send({ type: 'answer', nid, sdp: { type: 'answer', sdp: pc.localDescription.sdp }, app: VERSION });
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

    /**
     * This device gathered no addresses of its own (WebRTC limited to proxies, "public interface
     * only" while STUN is blocked, relay-only without a relay). A direct connection can still come
     * up: the other device may reach this one with its connectivity checks (a peer-reflexive
     * address). Give that a moment, then use the server relay instead of waiting the full 10 s.
     */
    noCandidates(pc, nid) {
      const reached = () => this.isOpen() || (this.pc === pc && ['connected', 'completed'].indexOf(pc.iceConnectionState) !== -1);
      if (reached()) {
        Log.info('p2p', 'this device offered no network addresses of its own, but the other device reached it');
        return;
      }
      Log.warn('p2p', 'this device offered no network addresses of its own — waiting briefly to be reached');
      clearTimeout(this.noAddrTimer);
      this.noAddrTimer = setTimeout(() => {
        if (this.closed || this.nid !== nid || this.pc !== pc || reached()) return;
        Log.warn('p2p', 'no direct connection is possible from this device');
        if (this.role === 'sender') {
          if (this.relayable()) this.giveUp('no network addresses on this device');
        } else {
          this.signal.send({ type: 'ice', nid: this.nid, restart: true, why: 'no-candidates' });
        }
      }, FORCE_RELAY ? 0 : T.NO_ADDR_GRACE); // relay-only (?ice=relay) never connects directly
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
          rtt: pair.currentRoundTripTime > 0 ? pair.currentRoundTripTime * 1000 : 0,
        };
        Log.info('p2p', 'route: ' + lt + ' ↔ ' + rt + ' over ' + (info.protocol || '?') + (info.relay ? ' (TURN relay)' : '') + (info.rtt ? ' · ' + Math.round(info.rtt) + ' ms' : ''));
        if (this.cb.onRoute) this.cb.onRoute(info);
      } catch (e) { /* stats are best-effort */ }
    }

    teardownPc() {
      clearTimeout(this.timer);
      clearTimeout(this.graceTimer);
      clearTimeout(this.noAddrTimer);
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
  // 5c. EXTRA CONNECTIONS ("lanes") — a big batch is spread over several
  //     WebRTC connections: when one of them loses packets and slows down,
  //     the others keep going. They are set up through the encrypted channel
  //     (not the server), carry frames of that same channel, and exist only
  //     while the batch is being sent. If they can't be opened, nothing is
  //     lost: the first connection carries everything.
  // ════════════════════════════════════════════════════════════════

  class Lanes {
    constructor(opts) {
      this.role = opts.role;
      this.allowed = opts.allowed;
      this.tell = opts.tell;           // sends a set-up message through the encrypted channel
      this.onMessage = opts.onMessage; // (data, number)
      this.onOpen = opts.onOpen;       // (dc, number)
      this.onClose = opts.onClose;     // (number)
      this.all = new Map();            // number → {i, pc, dc, timer, told, out, in, chain, open}
      this.last = 0;                   // highest number used so far (never used twice)
      this.pending = new Map();        // receiver: number → candidates that are here before the connection
      this.closed = false;
    }

    /** Sender: open n more. */
    async open(n) {
      const cfg = await laneConfig();
      for (let k = 0; k < n && !this.closed && this.last < 60000; k++) {
        const l = this.create(++this.last, cfg);
        this.wire(l, l.pc.createDataChannel('qsend-' + l.i, { ordered: true }));
        this.run(l, async () => {
          await l.pc.setLocalDescription(await l.pc.createOffer());
          this.tell({ t: 'lane', i: l.i, sdp: l.pc.localDescription.sdp });
          this.flush(l);
        });
      }
    }

    create(i, cfg) {
      const pc = new RTCPeerConnection(cfg);
      const l = { i, pc, dc: null, told: false, open: false, out: [], in: [], chain: Promise.resolve(), timer: null };
      pc.onicecandidate = (e) => {
        const c = e.candidate;
        if (!c || !c.candidate) return;
        const msg = { t: 'lane-ice', i, c: { candidate: c.candidate, sdpMid: c.sdpMid, sdpMLineIndex: c.sdpMLineIndex, usernameFragment: c.usernameFragment } };
        if (l.told) this.tell(msg);
        else l.out.push(msg);
      };
      pc.onconnectionstatechange = () => { if (pc.connectionState === 'failed') this.drop(i); };
      l.timer = setTimeout(() => { if (!l.open) this.drop(i); }, X.LANE_OPEN);
      this.all.set(i, l);
      return l;
    }

    wire(l, dc) {
      l.dc = dc;
      dc.binaryType = 'arraybuffer';
      dc.onmessage = (e) => this.onMessage(e.data, l.i);
      const opened = () => {
        if (l.open || this.all.get(l.i) !== l) return;
        l.open = true;
        clearTimeout(l.timer);
        this.onOpen(dc, l.i);
      };
      dc.addEventListener('open', opened);
      dc.addEventListener('close', () => this.drop(l.i));
      if (dc.readyState === 'open') setTimeout(opened, 0);
    }

    /** One step after the other per connection; a failure only costs that connection. */
    run(l, step) {
      l.chain = l.chain.then(() => (this.all.get(l.i) === l ? step() : null)).catch((e) => {
        Log.info('lanes', 'extra connection ' + l.i + ' failed', e && e.message);
        this.drop(l.i);
      });
    }

    flush(l) {
      l.told = true;
      l.out.forEach((m) => this.tell(m));
      l.out = [];
    }

    async remote(l, type, sdp) {
      await l.pc.setRemoteDescription({ type, sdp });
      const q = l.in;
      l.in = null;
      for (const c of q) await l.pc.addIceCandidate(c).catch(() => {});
    }

    async handle(msg) {
      if (this.closed) return;
      if (msg.t === 'lane-end') {
        this.clear();
        return;
      }
      const i = msg.i;
      if (!Number.isInteger(i) || i < 1 || i > 65535) return;
      if (msg.t === 'lane') {
        if (this.role !== 'receiver' || !this.allowed || typeof msg.sdp !== 'string' || i <= this.last || this.all.size >= 16) return;
        this.last = i;
        const early = [];
        this.pending.set(i, early);
        const cfg = await laneConfig();
        if (this.closed || !this.pending.delete(i)) return; // the batch is over already
        const lane = this.create(i, cfg);
        lane.in = early;
        lane.pc.ondatachannel = (e) => this.wire(lane, e.channel);
        this.run(lane, async () => {
          await this.remote(lane, 'offer', msg.sdp);
          await lane.pc.setLocalDescription(await lane.pc.createAnswer());
          this.tell({ t: 'lane-ok', i, sdp: lane.pc.localDescription.sdp });
          this.flush(lane);
        });
        return;
      }
      const l = this.all.get(i);
      if (msg.t === 'lane-ok') {
        if (l && this.role === 'sender' && typeof msg.sdp === 'string') this.run(l, () => this.remote(l, 'answer', msg.sdp));
      } else if (msg.t === 'lane-ice' && msg.c && typeof msg.c.candidate === 'string') {
        if (!l) {
          if (this.pending.has(i)) this.pending.get(i).push(msg.c);
        } else {
          this.run(l, () => (l.in ? l.in.push(msg.c) : l.pc.addIceCandidate(msg.c).catch(() => {})));
        }
      }
    }

    count() {
      let n = 0;
      this.all.forEach((l) => { if (l.open) n++; });
      return n;
    }

    channel(i) {
      const l = this.all.get(i);
      return l && l.dc;
    }

    drop(i) {
      const l = this.all.get(i);
      if (!l) return;
      this.all.delete(i);
      clearTimeout(l.timer);
      l.pc.onicecandidate = null;
      l.pc.onconnectionstatechange = null;
      l.pc.ondatachannel = null;
      if (l.dc) {
        l.dc.onmessage = null;
        try { l.dc.close(); } catch (e) { /* ignore */ }
      }
      try { l.pc.close(); } catch (e) { /* ignore */ }
      this.onClose(i, l.open);
    }

    clear() {
      this.pending.clear();
      Array.from(this.all.keys()).forEach((i) => this.drop(i));
    }

    close() {
      this.closed = true;
      this.clear();
    }
  }

  /** Extra connections are direct ones: no TURN relay for them. */
  async function laneConfig() {
    const cfg = await getIceConfig();
    const stun = cfg.iceServers.map((s) => ({ urls: [].concat(s.urls || []).filter((u) => /^stuns?:/i.test(u)) })).filter((s) => s.urls.length);
    return { iceServers: stun };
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
  //
  //   Level 1 (both hellos say x ≥ 1): the frames after "confirm" carry
  //   their number, so they can be encrypted and decrypted side by side,
  //   travel over several connections, and be sent again when one is stuck:
  //     [u8 kind][u32 number][u8 hint][AES-GCM(IV from number, AAD = kind + number)]
  //   The receiver handles them in the order of their numbers and ignores
  //   repeats. Acknowledgements and urgent messages have their own numbers
  //   (and IVs) and are handled as soon as they arrive. The hint says after
  //   how many bytes the sender wants the next acknowledgement (0 = now).
  // ════════════════════════════════════════════════════════════════

  const KIND_CONTROL = 1;
  const KIND_DATA = 2;
  const F_CONTROL = 0x11;     // JSON, in order
  const F_DATA = 0x12;        // file bytes, in order
  const F_PART = 0x13;        // first part(s) of a long JSON message
  const F_ACK = 0x14;         // [u32 next number][f64 file bytes handled][f64 clock]([u16 connection][u32 frames arrived])*
  const F_NOW = 0x15;         // JSON, handled right away
  const F_HDR = 6;
  const ACK_HDR = 20;
  const F_STEP = 16384;       // unit of the hint
  const F_LONG = TEST.long;   // JSON messages longer than this are sent in parts

  function frameIv(kind, n) {
    const iv = counterIv(n);
    if (kind >= F_ACK) iv[0] = 1; // their own numbers must not repeat an IV
    return iv;
  }

  class SecureChannel {
    constructor(opts) {
      this.dc = opts.dc;
      this.role = opts.role;
      this.secret = opts.secret || null;
      // {key, tag} from an earlier, verified connection of this session: if both
      // devices still have it, it authenticates this handshake like the link
      // secret does, so the symbols don't have to be compared again.
      this.resume = opts.resume || null;
      this.usedResume = false;
      this.nextResume = null;
      this.blackhole = false; // tests: ignore everything that arrives
      this.cb = opts;
      this.state = 'init';
      this.rx = Promise.resolve();
      this.tx = Promise.resolve();
      this.sendSeq = 0;
      this.recvSeq = 0;
      this.peerConfirmed = false;
      this.keyed = false;
      // Level 1
      this.level = 0;
      this.early = [];         // numbered frames that arrive while "confirm" is still being checked
      this.recvNext = 1;       // next number to handle ("confirm" was 0)
      this.held = new Map();   // number → frame that is being decrypted or waits for an earlier one
      this.parts = [];
      this.gotBytes = 0;       // file bytes handled
      this.counts = new Map([[0, 0]]); // connection → frames arrived
      this.unacked = 0;        // bytes arrived since the last acknowledgement
      this.urgentSeq = 0;
      this.urgentSeen = 0;
      this.urgentRx = Promise.resolve();
      this.urgentTx = Promise.resolve();
      this.pipe = null;        // sender: paces what is sent
      this.lanes = null;       // extra connections
    }

    start() {
      this.dc.onmessage = (e) => this.arrived(e.data, 0);
      this.keysReady = (async () => {
        this.kp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
        this.pub = new Uint8Array(await subtle.exportKey('raw', this.kp.publicKey));
      })();
      this.keysReady.then(async () => {
        if (this.role !== 'sender') return;
        const commit = new Uint8Array(await subtle.digest('SHA-256', this.pub));
        this.sendJson({ t: 'hello', proto: PROTO, app: VERSION, role: 'sender', commit: b64u(commit), rt: this.resume ? this.resume.tag : null, x: TEST.level });
      }).catch((err) => this.fail(err));
      this.timer = setTimeout(() => {
        if (this.state !== 'ready' && this.state !== 'failed' && this.state !== 'closed') this.fail(new QError('handshake-timeout'));
      }, T.HANDSHAKE);
    }

    /** A message from one of the connections (0 is the main one). */
    arrived(data, lane) {
      if (this.blackhole || this.state === 'failed' || this.state === 'closed') return;
      if (this.level && typeof Blob !== 'undefined' && data instanceof Blob) { // (a browser that ignores binaryType)
        data.arrayBuffer().then((buf) => this.arrived(buf, lane)).catch((err) => this.fail(err));
        return;
      }
      if (this.level && data instanceof ArrayBuffer && data.byteLength && new Uint8Array(data, 0, 1)[0] >= F_CONTROL) {
        if (this.early) this.early.push([data, lane]);
        else this.onFrame(new Uint8Array(data), lane);
        return;
      }
      if (lane) return;
      this.rx = this.rx.then(() => this.receive(data)).catch((err) => this.fail(err));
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
        this.level = Math.min(TEST.level, Number(msg.x) || 0);
        if (this.role === 'receiver') {
          if (msg.role !== 'sender' || typeof msg.commit !== 'string') throw new QError('protocol');
          this.peerCommit = unb64u(msg.commit);
          this.usedResume = this.sameResume(msg.rt);
          this.sendJson({ t: 'hello', proto: PROTO, app: VERSION, role: 'receiver', pub: b64u(this.pub), keyed: !!this.secret, rt: this.resume ? this.resume.tag : null, x: TEST.level });
        } else {
          if (msg.role !== 'receiver' || typeof msg.pub !== 'string') throw new QError('protocol');
          this.peerPub = checkPub(unb64u(msg.pub));
          this.usedResume = this.sameResume(msg.rt);
          this.keyed = this.usedResume || msg.keyed === true;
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
        this.keyed = this.usedResume || !!this.secret;
        await this.deriveKeys(peerPub, this.pub);
        return;
      }
      throw new QError('protocol', null, 'unexpected handshake message ' + msg.t);
    }

    /** Both devices kept the same resume key (they announce a hash of it, never the key). */
    sameResume(peerTag) {
      return !!(this.resume && typeof peerTag === 'string' && peerTag === this.resume.tag);
    }

    async deriveKeys(senderPub, receiverPub) {
      const peerKey = await subtle.importKey('raw', this.peerPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
      const shared = await subtle.deriveBits({ name: 'ECDH', public: peerKey }, this.kp.privateKey, 256);
      const transcript = new Uint8Array(await subtle.digest('SHA-256', concatBytes(te.encode('QSend v2 transcript'), senderPub, receiverPub)));
      const ikm = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey', 'deriveBits']);
      const salt = this.usedResume ? this.resume.key : this.keyed ? this.secret : new Uint8Array(32);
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
      // Key for authenticating later reconnects of this session (kept only once it is verified).
      const resumeKey = new Uint8Array(await subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt, info: concatBytes(te.encode('QSend v2 resume'), transcript) },
        ikm, 128,
      ));
      const tag = new Uint8Array(await subtle.digest('SHA-256', concatBytes(te.encode('QSend v2 resume tag'), resumeKey)));
      this.nextResume = { key: resumeKey, tag: b64u(tag.subarray(0, 12)) };
      this.kp = null; // forget the private key
      this.state = 'keyed';
      await this.sendControl({ t: 'confirm' });
      this.maybeReady();
    }

    maybeReady() {
      if (this.state !== 'keyed' || !this.peerConfirmed) return;
      this.state = 'ready';
      clearTimeout(this.timer);
      this.cb.onReady({ keyed: this.keyed, sas: this.sas, peerApp: this.peerApp, resumed: this.usedResume, resume: this.nextResume });
      const early = this.early;
      this.early = null;
      for (const [data, lane] of early) this.arrived(data, lane);
    }

    // ── Level 1 ──

    async seal(kind, n, payload) {
      const head = new Uint8Array(F_HDR - 1);
      head[0] = kind;
      new DataView(head.buffer).setUint32(1, n);
      const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: frameIv(kind, n), additionalData: head }, this.sendKey, payload));
      const frame = (this.pipe && this.pipe.spare(F_HDR + ct.length)) || new Uint8Array(F_HDR + ct.length);
      frame.set(head);
      frame[F_HDR - 1] = 255;
      frame.set(ct, F_HDR);
      return frame;
    }

    open(kind, n, u8) {
      return subtle.decrypt({ name: 'AES-GCM', iv: frameIv(kind, n), additionalData: u8.subarray(0, F_HDR - 1) }, this.recvKey, u8.subarray(F_HDR));
    }

    onFrame(u8, lane) {
      const kind = u8[0];
      const forged = () => this.fail(new QError('auth', null, 'frame ' + n + ' failed authentication'));
      if (u8.length < F_HDR + 16) {
        this.fail(new QError('protocol', null, 'short frame'));
        return;
      }
      const n = new DataView(u8.buffer, u8.byteOffset).getUint32(1);
      if (kind === F_ACK) {
        this.open(kind, n, u8).then((plain) => { if (this.pipe) this.pipe.onAck(new DataView(plain)); }, forged);
        return;
      }
      if (kind === F_NOW) {
        const job = this.open(kind, n, u8);
        job.catch(() => {});
        this.urgentRx = this.urgentRx.then(() => job.then((plain) => {
          if (n <= this.urgentSeen || this.state !== 'ready') return;
          this.urgentSeen = n;
          this.onUrgent(JSON.parse(td.decode(plain)));
        }, forged)).catch((err) => this.fail(err));
        return;
      }
      const hint = u8[F_HDR - 1];
      if (this.role === 'receiver') {
        this.counts.set(lane, (this.counts.get(lane) || 0) + 1);
        this.unacked += u8.length;
        if (this.unacked >= hint * F_STEP) this.sendAck(lane);
      }
      if (n < this.recvNext || this.held.has(n)) return; // sent again over another connection
      if (n - this.recvNext > 4 * X.FRAMES) {
        this.fail(new QError('protocol', null, 'frame ' + n + ' is too far ahead'));
        return;
      }
      this.held.set(n, null);
      this.open(kind, n, u8).then((plain) => {
        this.held.set(n, { kind, plain, ask: !hint });
        this.handle();
      }, forged);
    }

    /** Hand on what is complete, in the order it was sent. */
    handle() {
      try {
        for (let f = this.held.get(this.recvNext); f && this.state === 'ready'; f = this.held.get(this.recvNext)) {
          this.held.delete(this.recvNext);
          this.recvNext++;
          if (f.kind === F_DATA) {
            this.gotBytes += f.plain.byteLength;
            this.cb.onData(f.plain);
          } else if (f.kind === F_PART) {
            this.parts.push(new Uint8Array(f.plain));
            if (this.parts.length > 1000) throw new QError('protocol', null, 'message too long');
          } else if (f.kind === F_CONTROL) {
            const text = concatBytes.apply(null, this.parts.concat(new Uint8Array(f.plain)));
            this.parts = [];
            this.cb.onControl(JSON.parse(td.decode(text)));
          } else {
            throw new QError('protocol', null, 'unknown frame kind ' + f.kind);
          }
          if (f.ask && this.role === 'receiver') this.sendAck(0);
        }
      } catch (err) {
        this.fail(err);
      }
    }

    onUrgent(msg) {
      if (!msg || typeof msg.t !== 'string') throw new QError('protocol');
      if (msg.t === 'ping') this.sendUrgent({ t: 'pong', at: msg.at });
      else if (msg.t === 'pong') { if (this.pipe) this.pipe.onPong(Number(msg.at)); }
      else if (/^lane/.test(msg.t)) this.laneSet().handle(msg).catch((e) => Log.info('lanes', 'could not apply a message', e && e.message));
      else this.cb.onControl(msg);
    }

    /** Number the frame now, encrypt it alongside others, send it when it is ready. */
    post(kind, payload, onSent) {
      while (kind === F_CONTROL && payload.length > F_LONG) {
        this.post(F_PART, payload.subarray(0, F_LONG)).catch(() => {});
        payload = payload.subarray(F_LONG);
      }
      const n = this.sendSeq++;
      if (this.pipe) return this.pipe.add(n, payload.length, kind === F_DATA, this.seal(kind, n, payload), onSent);
      return this.seal(kind, n, payload).then((frame) => {
        if (this.state !== 'ready' || this.dc.readyState !== 'open') throw new QError('closed');
        this.dc.send(frame.buffer);
      });
    }

    /** A message that must not wait behind file data. */
    sendUrgent(obj) {
      if (!this.level) return this.sendControl(obj);
      const job = this.urgentTx.then(async () => {
        const frame = await this.seal(F_NOW, ++this.urgentSeq, te.encode(JSON.stringify(obj)));
        if (this.state !== 'ready' || this.dc.readyState !== 'open') throw new QError('closed');
        this.dc.send(frame.buffer);
      });
      this.urgentTx = job.catch(() => {});
      return job;
    }

    /** Receiver: say what has arrived — over the connection that just delivered, so it surely works. */
    sendAck(lane) {
      this.unacked = 0;
      const out = new DataView(new ArrayBuffer(ACK_HDR + 6 * this.counts.size));
      out.setUint32(0, this.recvNext);
      out.setFloat64(4, this.gotBytes);
      out.setFloat64(12, performance.now());
      let at = ACK_HDR;
      this.counts.forEach((c, i) => {
        out.setUint16(at, i);
        out.setUint32(at + 2, c);
        at += 6;
      });
      this.seal(F_ACK, ++this.urgentSeq, new Uint8Array(out.buffer)).then((frame) => {
        if (this.state !== 'ready') return;
        const extra = lane && this.lanes && this.lanes.channel(lane);
        const dc = extra && extra.readyState === 'open' ? extra : this.dc;
        if (dc.readyState === 'open') dc.send(frame.buffer);
      }).catch(() => {});
    }

    laneSet() {
      if (!this.lanes) {
        this.lanes = new Lanes({
          role: this.role,
          allowed: !this.dc.isRelay && HAS_RTC && !FORCE_RELAY, // through the relay, addresses stay private
          tell: (msg) => { this.sendUrgent(msg).catch(() => {}); },
          onMessage: (data, i) => this.arrived(data, i),
          onOpen: (dc, i) => {
            this.counts.set(i, 0);
            if (this.pipe) this.pipe.addLane(i, dc);
          },
          onClose: (i) => {
            this.counts.delete(i);
            if (this.pipe) this.pipe.dropLane(i);
          },
        });
      }
      return this.lanes;
    }

    sendJson(obj) {
      if (this.dc.readyState === 'open') this.dc.send(JSON.stringify(obj));
    }

    sendControl(obj) {
      const bytes = te.encode(JSON.stringify(obj));
      return this.level && this.state === 'ready' ? this.post(F_CONTROL, bytes) : this.sendFrame(KIND_CONTROL, bytes);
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
      if (q.code !== 'peer-abort' && q.code !== 'handshake-timeout' && q.code !== 'closed') {
        try { this.sendJson({ t: 'abort', reason: q.code }); } catch (e) { /* ignore */ }
      }
      this.cb.onError(q);
    }

    close() {
      this.state = 'closed';
      clearTimeout(this.timer);
      if (this.dc) this.dc.onmessage = null;
      if (this.pipe) this.pipe.stop();
      if (this.lanes) this.lanes.close();
      this.early = [];
      this.held.clear();
      this.parts = [];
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
      this.lastAckAt = Date.now();
      this.waiters = [];
      this.batches = {};
      this.have = null;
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
      if (this.sent === this.acked) this.lastAckAt = Date.now(); // nothing outstanding until now
    }

    /** Data has been waiting for an acknowledgement for too long: the connection is stuck. */
    stalled() {
      return !this.cancelled && this.sent > this.acked && Date.now() - this.lastAckAt > T.STALL;
    }

    /**
     * Sends a batch {id, files, list, total, view} and resolves once the receiver
     * has stored every file. With resume (after a reconnect), the receiver first
     * says how far it got, and the batch continues from that file and byte.
     */
    async run(batch, resume) {
      const done = deferred();
      done.promise.catch(() => {}); // may be cancelled before anyone waits for it
      this.batches[batch.id] = { done, batch };
      if (resume) {
        this.have = deferred();
        this.have.promise.catch(() => {});
      }
      await this.chan.sendControl({ t: 'meta', batch: batch.id, files: batch.list, total: batch.total, resume: !!resume });
      let from = { i: 0, bytes: 0 };
      if (resume) {
        const timer = setTimeout(() => { if (this.have) this.have.reject(new QError('stalled', null, 'no answer to the resume request')); }, T.RESUME_WAIT);
        try {
          from = await this.have.promise;
        } finally {
          clearTimeout(timer);
          this.have = null;
        }
        Log.info('transfer', 'continuing at file ' + Math.min(from.i + 1, batch.files.length) + '/' + batch.files.length + (from.bytes ? ' from ' + fmtBytes(from.bytes) : ''));
      }
      let before = from.bytes;
      for (let k = 0; k < from.i; k++) {
        before += batch.files[k].size;
        batch.view.fileDelivered(k);
      }
      await this.sendFiles(batch, from, before);
      return done.promise;
    }

    async readBlock(file, off, end) {
      for (let tryNo = 1; ; tryNo++) {
        let block;
        try {
          block = await readBlob(file.slice(off, end));
        } catch (e) {
          // Phones occasionally fail a read (e.g. right after returning from the background): retry briefly.
          if (tryNo >= 3) throw new QError('read', 'Could not read “' + file.name + '”. If it was changed or moved, pick it again.');
          Log.warn('transfer', 'read failed, retrying: ' + (e && e.message));
          await this.sleep(300 * tryNo);
          continue;
        }
        if (block.length !== end - off) throw new QError('read', 'Could not read “' + file.name + '” completely.');
        return block;
      }
    }

    /** One chunk after the other (for devices with QSend 2.1 and older; see PacedOutgoing). */
    async sendFiles(batch, from, before) {
      const { files, view } = batch;
      let batchSent = before;
      for (let i = from.i; i < files.length; i++) {
        const file = files[i];
        view.fileStart(i);
        let off = i === from.i ? from.bytes : 0;
        await this.chan.sendControl({ t: 'file', batch: batch.id, i, offset: off });
        while (off < file.size) {
          const end = Math.min(off + X.READ, file.size);
          const block = await this.readBlock(file, off, end);
          for (let p = 0; p < block.length; p += this.chunk) {
            await this.room();
            const piece = block.subarray(p, Math.min(p + this.chunk, block.length));
            await this.chan.sendData(piece);
            this.sent += piece.length;
            batchSent += piece.length;
            view.progress(i, off + p + piece.length, batchSent, batch.total);
          }
          off = end;
        }
        await this.chan.sendControl({ t: 'eof', batch: batch.id, i, size: file.size });
        view.fileSent(i);
      }
      await this.chan.sendControl({ t: 'end', batch: batch.id });
      view.allSent();
    }

    onControl(msg) {
      if (msg.t === 'ack') {
        if (typeof msg.bytes === 'number' && msg.bytes > this.acked) {
          this.acked = msg.bytes;
          this.lastAckAt = Date.now();
          this.wake();
        }
        return;
      }
      const b = this.batches[msg.batch];
      if (!b) return;
      if (msg.t === 'have') {
        const n = b.batch.files.length;
        const i = Number(msg.i);
        const bytes = Number(msg.bytes);
        const ok = Number.isInteger(i) && i >= 0 && i <= n && Number.isFinite(bytes) && bytes >= 0 && (i < n ? bytes <= b.batch.files[i].size : bytes === 0);
        if (this.have) {
          if (ok) this.have.resolve({ i, bytes });
          else this.have.reject(new QError('protocol', null, 'bad resume point'));
        }
        return;
      }
      if (msg.t === 'got') b.batch.view.fileDelivered(msg.i);
      else if (msg.t === 'done') {
        delete this.batches[msg.batch];
        this.finished();
        b.done.resolve();
      }
    }

    finished() { /* see PacedOutgoing */ }

    cancel() {
      this.cancelled = true;
      this.wake();
      if (this.have) this.have.reject(new QError('cancelled'));
      for (const id of Object.keys(this.batches)) this.batches[id].done.reject(new QError('cancelled'));
      this.batches = {};
    }
  }

  class Incoming {
    constructor(chan, view) {
      this.chan = chan;
      this.view = view;
      this.total = 0;       // bytes received over the current connection (acknowledgements)
      this.lastAck = 0;
      this.lastAckAt = 0;
      this.lastDataAt = Date.now();
      this.batch = null;
      this.cur = null;
    }

    /** A new connection of the same session: batches and partly received files carry over. */
    attach(chan) {
      this.chan = chan;
      this.total = 0;
      this.lastAck = 0;
      this.lastDataAt = Date.now();
    }

    detach() {
      this.chan = null;
    }

    idleFor() {
      return Date.now() - this.lastDataAt;
    }

    reply(msg) {
      if (this.chan) this.chan.sendControl(msg).catch(() => {});
    }

    resetFile(f) {
      if (!f || f.file) return;
      this.batch.received -= f.received;
      f.received = 0;
      f.parts = [];
      f.partBytes = 0;
      f.slabs = [];
    }

    onControl(msg) {
      switch (msg.t) {
        case 'meta': {
          this.lastDataAt = Date.now();
          if (msg.resume && this.batch && this.batch.id === msg.batch) {
            // The sender reconnected: tell it which file (and byte) to continue from.
            const files = this.batch.files;
            let k = 0;
            while (k < files.length && files[k].file) k++;
            const f = files[k];
            let bytes = 0;
            if (f && this.cur === f) bytes = f.received; // what arrived so far is a complete prefix
            else if (f) this.resetFile(f);
            this.cur = null;
            this.reply({ t: 'have', batch: msg.batch, i: k, bytes });
            Log.info('transfer', 'the sender continues at file ' + Math.min(k + 1, files.length) + '/' + files.length + (bytes ? ' from ' + fmtBytes(bytes) : ''));
            this.view.resumed(this.batch);
            return;
          }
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
          this.batch = { id: msg.batch, files, total: files.reduce((a, f) => a + f.size, 0), received: 0, finished: false };
          this.cur = null;
          this.view.batch(this.batch);
          if (msg.resume) this.reply({ t: 'have', batch: msg.batch, i: 0, bytes: 0 });
          return;
        }
        case 'file': {
          const f = this.batch && this.batch.files[msg.i];
          if (!f || msg.batch !== this.batch.id || f.file) throw new QError('protocol');
          const offset = Number(msg.offset) || 0;
          if (offset !== f.received) {
            if (offset !== 0) throw new QError('protocol', null, 'continues at ' + offset + ' but ' + f.received + ' bytes arrived');
            this.resetFile(f);
          }
          this.cur = f;
          this.view.fileStart(f);
          return;
        }
        case 'eof':
          this.finishFile(msg);
          return;
        case 'end':
          if (!this.batch || msg.batch !== this.batch.id) throw new QError('protocol');
          this.ack();
          this.reply({ t: 'done', batch: this.batch.id });
          if (!this.batch.finished) {
            this.batch.finished = true;
            this.view.batchDone(this.batch);
          }
          return;
        default:
          return;
      }
    }

    onData(buf) {
      this.lastDataAt = Date.now();
      const f = this.cur;
      if (!f) throw new QError('protocol', null, 'data outside a file');
      f.parts.push(buf);
      f.partBytes += buf.byteLength;
      f.received += buf.byteLength;
      this.batch.received += buf.byteLength;
      this.total += buf.byteLength;
      if (f.received > f.size) throw new QError('protocol', null, 'more data than announced');
      if (f.partBytes >= X.SLAB) this.consolidate(f);
      // Every 1 MiB, and at least every 2 s on slow links (so a slow transfer never looks stuck).
      // (At level 1 the channel does it.)
      const now = Date.now();
      if (!this.chan.level && (this.total - this.lastAck >= X.ACK || now - this.lastAckAt > 2000)) {
        this.lastAckAt = now;
        this.ack();
      }
      this.view.progress(f, this.batch);
    }

    ack() {
      this.lastAck = this.total;
      if (!this.chan) return;
      if (this.chan.level) this.chan.sendAck(0);
      else this.reply({ t: 'ack', bytes: this.total });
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
      if (!this.chan.level) this.ack();
      this.reply({ t: 'got', batch: this.batch.id, i: f.i });
      this.view.fileDone(f);
    }
  }

  // ════════════════════════════════════════════════════════════════
  // 7b. PACED SENDING — when both devices are at level 1.
  //     A browser sends into a WebRTC connection until the router's queue
  //     overflows, loses hundreds of packets at once, and then repairs them
  //     one per round trip: seconds of crawling, minutes on long distances.
  //     So QSend itself limits what is on the way: just enough to keep the
  //     slowest link busy, with a queue of about 40 ms, and nothing is lost.
  // ════════════════════════════════════════════════════════════════

  /**
   * How many bytes may be on the way (handed to the browser, not confirmed yet). For every frame:
   *   whole = time from handing it to the browser until it had arrived and that was known here
   *   path  = the same without the wait in the browser's own buffer
   *   got   = bytes that arrived meanwhile; got / whole is a speed the path surely takes
   * goal = the shortest round trip seen + Q + slack (time of one frame, gaps between bursts).
   * About once per round trip: shrink when the path took longer than the goal, else grow to
   * speed × goal if the window was the limit. (If not, WebRTC's own congestion control was.)
   */
  class Flow {
    constructor() {
      this.Q = this.Q0 = 40;      // ms of queue to aim for
      this.w = 96 << 10;
      this.min = 32 << 10;
      this.cap = 8 << 20;
      this.start = 70;            // at first, until a queue shows up, grow faster (ms instead of Q)
      this.rttMin = Infinity;     // round trip of an empty path
      this.rttMinAt = 0;
      this.srtt = 0;
      this.probe = null;
      this.fall = null;
      this.calmAt = 0;
      this.best = 0;              // highest speed of the last 5 to 10 s, bytes per ms…
      this.bestOld = 0;
      this.bestAt = 0;
      this.rateAt = 0;            // …measured over intervals that start here
      this.rateBytes = 0;
      this.slowAt = 0;            // since when it has been much slower than that
      this.probedAt = 0;
      this.probeAgain = 4000;     // ms
      this.lanes = 1;             // connections in use
      this.wasFull = true;        // the window was the limit in the last round
      this.gap = 0;               // how long nothing arrives in between (Wi-Fi sends in bursts), ms
      this.gapMax = 0;
      this.gapFrom = 0;
      this.lastAt = 0;
      this.startRound(performance.now());
    }

    /** Bytes were confirmed: how fast is this path, and how evenly do they arrive? */
    delivered(t, bytes, flying) {
      if (flying && this.lastAt) this.gapMax = Math.max(this.gapMax, Math.min(25, t - this.lastAt));
      this.lastAt = t;
      if (t - this.gapFrom > Math.max(50, this.srtt)) {
        this.gap = this.gap * 0.8 + this.gapMax * 0.2;
        this.gapMax = 0;
        this.gapFrom = t;
      }
      this.rateBytes += bytes;
      const dt = t - this.rateAt;
      if (dt < Math.max(100, this.srtt)) return;
      if (dt < 2000) this.best = Math.max(this.best, this.rateBytes / dt);
      if (this.rateBytes / dt > 0.7 * Math.max(this.best, this.bestOld)) this.slowAt = 0;
      else if (!this.slowAt) this.slowAt = t;
      this.rateAt = t;
      this.rateBytes = 0;
      if (t - this.bestAt > 5000) {
        this.bestOld = this.best;
        this.best = 0;
        this.bestAt = t;
      }
    }

    /** What a small frame itself takes to go through the slowest link (matters on slow lines only). */
    own() {
      const rate = Math.max(this.best, this.bestOld);
      return rate ? Math.min(300, 16384 / rate) : 0;
    }

    /** What a round trip takes longer than the shortest one without there being a queue. */
    slack() {
      return Math.max(this.own(), this.gap);
    }

    limit() {
      return this.probe ? Math.min(this.probe.w, this.w) : this.w;
    }

    /** The sender would like to send more than the window allows. */
    full() {
      if (!this.fullAt) this.fullAt = performance.now();
    }

    /** A small message made the round trip: a good first idea of the shortest one, and of where to start. */
    hint(rtt) {
      if (!(rtt > 0 && rtt < this.rttMin)) return;
      this.rttMin = rtt;
      this.rttMinAt = performance.now();
      // (On long distances WebRTC's own slow start is the limit at first, not the window.)
      if (!this.srtt) this.w = Math.round(Math.max(64, Math.min(1024, (rtt + 40) * (1.2 + Math.max(0, rtt - 60) / 30))) * 1024);
    }

    /**
     * A frame arrived at the other device: sent = when it was handed to the browser, gone = when it
     * left the browser's buffer, back = when its acknowledgement reached this browser (t: when the
     * page got to it), got = bytes confirmed in between, flying = bytes on the way until now.
     */
    sample(t, back, sent, gone, got, flying) {
      const own = this.own();
      const whole = Math.max(0.5, back - sent);
      const path = Math.max(0.5, back - gone);
      this.srtt = this.srtt ? this.srtt * 0.9 + path * 0.1 : path;
      if (this.probe) {
        if (sent > this.probe.at) this.probe.min = Math.min(this.probe.min, whole);
        if (t - this.probe.at > Math.max(60, 1.5 * this.probe.base) && this.probe.min < Infinity) {
          // Much longer than before? Perhaps the queue didn't drain completely: only go half way.
          const now = Math.max(1, this.probe.min - own);
          this.rttMin = now > this.rttMin * 1.1 + 5 ? (this.rttMin + now) / 2 : Math.max(now, this.rttMin * 0.9);
          this.rttMinAt = t;
          this.probeAgain = this.probe.min > 0.75 * this.probe.base ? 20000 : 4000; // did it help?
          this.probe = null;
          this.fall = null;
          this.startRound(t);
        }
        return;
      }
      if (whole <= this.rttMin * 1.05) {
        this.rttMin = Math.min(this.rttMin, whole);
        this.rttMinAt = t;
      }
      this.peak = Math.max(this.peak, flying);
      if (sent > this.roundAt) {
        this.path = Math.min(this.path, path);
        this.fit = Math.max(this.fit, got / whole);
        this.n++;
      }
      if (this.n >= 3) {
        const slack = this.slack();
        const goal = this.rttMin + this.Q + slack;
        if (this.path > goal * (this.fullAt ? 1 : 1.15)) { // a queue builds up
          this.start = 0;
          this.set(Math.min(this.w, this.peak) * (1 + goal / this.path) / 2, t, this.path);
        } else if (this.fullAt) { // the window was the limit
          const fits = this.fit * (this.rttMin + Math.max(this.Q + slack, this.start));
          const each = this.lanes > 1 ? this.lanes * (32 << 10) : 0; // several connections need something to do each
          this.set(Math.max(this.w, Math.min(this.w * 2, Math.max(fits, each))), t, this.path);
        } else { // no more than twice of what was used: nobody knows whether that would fit
          this.set(Math.min(this.w, this.peak * 2), t, this.path);
        }
      }
      // Drain the queue for a moment to measure the empty path again: now and then, and when the
      // speed dropped (a longer path looks like a queue).
      if (t - this.rttMinAt > 10000 || (this.slowAt && t - this.slowAt > 1000 && t - this.probedAt > this.probeAgain)) {
        this.probedAt = t;
        this.slowAt = 0;
        this.probe = { at: t, base: this.srtt, min: Infinity, w: Math.max(this.min / 2, this.w * 0.4 * Math.min(1, this.rttMin / this.srtt + 0.2)) };
      }
      if (this.Q < this.Q0 && t - this.calmAt > 5000) {
        this.Q = Math.min(this.Q0, this.Q * 1.1);
        this.calmAt = t;
      }
    }

    set(w, t, path) {
      w = Math.max(this.min, Math.min(this.cap, w));
      if (w < this.w || w === this.min) {
        if (!this.fall) this.fall = { w: Math.min(this.w, this.peak || this.w), path, at: t };
        const { fall } = this;
        const rounds = (t - fall.at) / Math.max(20, this.srtt);
        if (rounds >= 2 && w <= Math.max(this.min, fall.w * 0.62) && path >= fall.path * 0.85 && path > this.rttMin + this.Q * 1.3 + this.slack()) {
          // Sending less did not shorten the round trip: the path got longer, or others fill it. That is the new normal.
          this.rttMin = Math.max(1, path - this.Q / 2 - this.slack());
          this.rttMinAt = t;
          w = Math.max(w, fall.w * 0.9);
          this.fall = null;
        }
      } else {
        this.fall = null;
      }
      this.w = w;
      this.wasFull = !!this.fullAt;
      this.startRound(t);
    }

    startRound(t) {
      this.roundAt = t;         // this round: frames sent from now on…
      this.n = 0;               // …how many arrived
      this.path = Infinity;     // …their shortest path time
      this.fit = 0;             // …and the highest speed, bytes per ms
      this.peak = 0;            // most bytes on the way
      this.fullAt = 0;          // when the window was full
    }

    /** Data got stuck: this path takes less than we thought. (Several connections at once count as one event.) */
    trouble() {
      const t = performance.now();
      this.start = 0;
      if (t - this.calmAt < Math.max(1000, 4 * this.srtt)) return;
      this.calmAt = t;
      // Losses without a long queue: the router has a small buffer. (Else others fill it.)
      if (this.srtt < this.rttMin + this.Q * 1.5 + this.slack()) this.Q = Math.max(15, this.Q * 0.7);
      if (!this.fall) this.fall = { w: this.w, path: this.srtt, at: t };
      this.w = Math.max(this.min, this.w * 0.7);
      this.startRound(t);
    }
  }

  /** Sends numbered frames over one or more connections, never more than the path takes. */
  class Pipe {
    constructor(chan, chunk) {
      this.chan = chan;
      this.relay = !!chan.dc.isRelay;
      this.maxChunk = chunk;
      this.flow = this.relay ? null : new Flow(); // the server relay has TCP's own control
      this.queue = [];        // frames in order, encrypted or being encrypted
      this.queued = 0;        // bytes in it
      this.sealing = 0;
      this.lanes = [];
      this.next = 1;          // the receiver has handled every frame before this one
      this.count = 0;         // frames sent
      this.conf = 0;          // bytes confirmed, all connections together
      this.sent = 0;          // file bytes sent…
      this.acked = 0;         // …and handled by the receiver
      this.lastAckAt = Date.now();
      this.tight = 0;         // since when every connection is full although the path has room
      this.lag = [Infinity, Infinity, 0]; // shortest time from the receiver's clock to ours (last 3 s, before that, since)
      this.waiters = [];
      this.stopped = null;
      this.timer = null;
      this.onSpeed = null;    // this path is fast enough for several connections
      this.onTight = null;    // more connections would help
      this.onStuck = null;    // (number) this one needs replacing
      this.onAlone = null;    // the only connection doesn't get anything through
      this.stats = { pings: 0, rescued: 0 };
      this.pool = [];         // buffers of confirmed frames, to use again
      this.poolSize = 0;
      chan.pipe = this;
      this.addLane(0, chan.dc);
      if (this.flow) this.ping();
    }

    ping() {
      this.stats.pings++;
      this.chan.sendUrgent({ t: 'ping', at: performance.now() }).catch(() => {});
    }

    onPong(at) {
      this.flow.hint(performance.now() - at);
      if (this.stats.pings < 3) this.ping();
    }

    addLane(i, dc) {
      if (this.stopped) return;
      dc.bufferedAmountLowThreshold = this.relay ? X.LOW : X.LANE_LOW;
      const lane = {
        i,
        dc,
        out: [],       // sent, not confirmed: {n, frame, pos, at, wait}
        wire: 0,       // index of the first one that is still in the browser's buffer
        put: 0,        // bytes handed to the browser
        conf: 0,       // …and confirmed
        done: 0,       // frames confirmed
        seen: performance.now(), // when the last confirmed frame had been sent (or the connection opened)
        moved: 0,      // when it last got anything done…
        left: 0,       // …seen by the bytes that had left the browser's buffer
        stuck: false,
        stuckAt: 0,
        rescued: false, // what it owes was sent again over the others
        low: () => this.pump(),
      };
      dc.addEventListener('bufferedamountlow', lane.low);
      this.lanes.push(lane);
      this.pump();
    }

    /** A buffer of that size that is no longer needed (saves allocating 64 KB for every frame). */
    spare(size) {
      if (size !== this.poolSize) {
        if (size < 16384) return null;
        this.pool = [];
        this.poolSize = size;
      }
      return this.pool.pop();
    }

    /** A connection is gone: send what it still owed over the others. */
    dropLane(i) {
      const k = this.lanes.findIndex((l) => l.i === i);
      if (k === -1) return;
      const lane = this.lanes.splice(k, 1)[0];
      lane.dc.removeEventListener('bufferedamountlow', lane.low);
      if (!this.stopped && !lane.rescued) this.rescue(lane);
    }

    rescue(lane) {
      let others = this.lanes.filter((l) => l !== lane && l.dc.readyState === 'open');
      if (others.some((l) => !l.stuck)) others = others.filter((l) => !l.stuck);
      if (!others.length) return; // the whole connection is gone: it will be replaced
      lane.rescued = true;
      let k = 0;
      for (const f of lane.out) {
        if (f.n < this.next) continue; // arrived anyway
        this.stats.rescued++;
        f.shared = true;
        for (let tries = 0; tries < others.length && !this.put(others[k++ % others.length], f.n, f.frame, 0, true); tries++);
        if (this.stopped) return;
      }
    }

    /**
     * Small frames while the window is small: they tell more often how the path is doing. If the
     * window isn't the limit but this device is, big ones: less work per megabyte.
     */
    chunk() {
      if (this.relay) return this.maxChunk;
      const parts = this.flow.wasFull || this.flow.w < 256 << 10 ? 4 : 1;
      const each = this.flow.w / (this.usable() * parts);
      return Math.min(this.maxChunk, each >= 65536 && !this.flow.start ? 65536 : each >= 32768 ? 32768 : 16384);
    }

    /** Bytes to encrypt in advance. */
    ahead() {
      return this.flow ? Math.max(256 << 10, Math.min(X.QUEUE, this.flow.w * 4)) : X.QUEUE;
    }

    /** Queue a frame that is being encrypted. Resolves once it was sent. */
    add(n, size, isData, sealed, onSent) {
      const sent = deferred();
      sent.promise.catch(() => {});
      const f = { n, size, data: isData ? size : 0, frame: null, onSent, sent };
      if (this.stopped) {
        sent.reject(this.stopped);
        return sent.promise;
      }
      this.queue.push(f);
      this.queued += size;
      this.sealing++;
      sealed.then((frame) => {
        this.sealing--;
        f.frame = frame;
        this.pump();
      }, (e) => this.stop(new QError('protocol', null, e && e.message)));
      return sent.promise;
    }

    /** Wait until there is room for more frames. */
    async space() {
      while (this.queued >= this.ahead()) {
        if (this.stopped) throw this.stopped;
        await new Promise((resolve) => this.waiters.push(resolve));
      }
      if (this.stopped) throw this.stopped;
    }

    /** Connections that take data. */
    usable() {
      let extra = 0;
      for (const l of this.lanes) if (l.i && !l.stuck && l.dc.readyState === 'open') extra++;
      return Math.max(1, extra);
    }

    /** Bytes on the way (what a stuck connection still owes was sent again over the others). */
    flying() {
      let sum = 0;
      for (const l of this.lanes) if (!l.stuck) sum += l.put - l.conf;
      return sum;
    }

    /** The connection with the least on the way. With enough others, the main one is kept free for messages. */
    pick(size) {
      let best = null;
      const others = this.usable() > 1;
      for (const l of this.lanes) {
        if (l.stuck || l.dc.readyState !== 'open' || (!l.i && others)) continue;
        // (Below LANE_LOW the browser reports nothing any more, so always fill up to there.)
        if (l.dc.bufferedAmount > (this.relay ? X.HIGH : Math.max(size, X.LANE_LOW))) continue;
        if (!best || l.put - l.conf < best.put - best.conf) best = l;
      }
      return best;
    }

    pump() {
      if (this.stopped) return;
      this.push();
      if (this.waiters.length && this.queued < this.ahead()) this.wake();
    }

    /** Send as many frames as the window and the connections take. */
    push() {
      while (this.queue.length && this.queue[0].frame) {
        const f = this.queue[0];
        const size = f.frame.length;
        const flying = this.flying();
        if (flying && flying + size > (this.flow ? this.flow.limit() : X.WINDOW)) {
          if (this.flow) this.flow.full();
          this.tight = 0;
          return;
        }
        if (this.sent - this.acked > X.AHEAD || this.count - this.next > X.FRAMES) return;
        const lane = this.pick(size);
        if (!lane) {
          if (!this.tight) this.tight = performance.now();
          return;
        }
        this.queue.shift();
        this.queued -= f.size;
        this.count = f.n;
        if (this.sent === this.acked && !flying) this.lastAckAt = Date.now(); // nothing outstanding until now
        // Ask for an acknowledgement about ten times per window, and for the last frame before a pause.
        const every = this.relay ? X.ACK : Math.max(F_STEP, this.flow.limit() / 10);
        if (!this.put(lane, f.n, f.frame, this.queue.length || this.sealing ? Math.max(1, Math.min(254, Math.floor(every / F_STEP))) : 0)) {
          this.queue.unshift(f);
          this.queued += f.size;
          return;
        }
        this.sent += f.data;
        if (f.onSent) f.onSent();
        f.sent.resolve();
      }
      this.tight = 0; // nothing left to send
    }

    wake() {
      const w = this.waiters;
      this.waiters = [];
      for (const fn of w) fn();
    }

    put(lane, n, frame, hint, shared) {
      frame[F_HDR - 1] = hint;
      try {
        lane.dc.send(frame.buffer);
      } catch (e) {
        Log.info('transfer', 'connection ' + lane.i + ' did not take a frame', e && e.message);
        lane.stuck = true;
        if (!lane.i) this.stop(new QError('closed'));
        return false;
      }
      const t = performance.now();
      if (!lane.out.length) lane.moved = t;
      lane.put += frame.length;
      lane.out.push({ n, frame, pos: lane.put, at: t, wait: 0, conf: this.conf, shared: !!shared });
      return true;
    }

    /** Note which frames still wait in the browser's buffer: that wait is not part of the round trip. */
    look(l, t) {
      const gone = l.put - l.dc.bufferedAmount + 2048;
      for (; l.wire < l.out.length && l.out[l.wire].pos <= gone; l.wire++) {
        const f = l.out[l.wire];
        if (f.wait) f.wait = (f.wait + t) / 2; // it left some time since the last look
      }
      for (let k = l.wire; k < l.out.length; k++) l.out[k].wait = t;
    }

    /**
     * When this acknowledgement reached the browser. The page may only get to it later, when it is
     * busy, and what the browser reports about its buffers is just as old; so go by the receiver's clock.
     */
    arrival(t, clock) {
      const lag = this.lag;
      if (t - lag[2] > 3000) {
        lag[1] = lag[0];
        lag[0] = Infinity;
        lag[2] = t;
      }
      lag[0] = Math.min(lag[0], t - clock);
      return Math.min(t, clock + Math.min(lag[0], lag[1]));
    }

    onAck(dv) {
      if (this.stopped || dv.byteLength < ACK_HDR) return;
      const t = performance.now();
      const back = this.arrival(t, dv.getFloat64(12));
      if (this.flow) for (const l of this.lanes) this.look(l, back);
      const flying = this.flying();
      const next = dv.getUint32(0);
      const bytes = dv.getFloat64(4);
      const before = this.conf;
      const samples = [];
      for (let at = ACK_HDR; at + 6 <= dv.byteLength; at += 6) {
        const i = dv.getUint16(at);
        const arrived = dv.getUint32(at + 2);
        const l = this.lanes.find((x) => x.i === i);
        if (!l) continue;
        let last = null;
        while (l.out.length && l.done < arrived) {
          last = l.out.shift();
          l.done++;
          if (l.wire) l.wire--;
          if (last.frame.length === this.poolSize && !last.shared && this.pool.length < 64) this.pool.push(last.frame);
          last.frame = null;
        }
        if (!last) continue;
        this.conf += last.pos - l.conf;
        l.conf = last.pos;
        l.seen = last.at;
        l.moved = t;
        if (!l.stuck) samples.push(last);
        else if (!l.out.length) l.stuck = l.rescued = false;
      }
      if (this.flow) {
        for (const f of samples) this.flow.sample(t, back, f.at, Math.max(f.at, f.wait), this.conf - f.conf, flying);
        this.flow.delivered(back, this.conf - before, flying);
      }
      if (next > this.next) this.next = next;
      if (this.conf > before || bytes > this.acked) this.lastAckAt = Date.now();
      if (bytes > this.acked && bytes <= this.sent) this.acked = bytes;
      this.pump();
    }

    /** While a batch is on its way, 20 times a second. */
    check() {
      if (this.stopped) return;
      if (this.chan.dc.readyState !== 'open') {
        this.stop(new QError('closed'));
        return;
      }
      const t = performance.now();
      if (this.flow) {
        this.flow.lanes = this.usable();
        const late = 250 + 3 * (this.flow.srtt || 200);
        const stuck = [];
        for (const l of this.lanes) {
          const left = l.put - l.dc.bufferedAmount;
          if (left > l.left) { // still sending new data (e.g. a new connection that starts slowly)
            l.left = left;
            l.moved = t;
          }
          if (l.stuck || !l.out.length || t - l.moved < late) continue;
          // Stuck only if the others got frames through that were sent later (else the whole path is slow).
          if (this.lanes.some((o) => o !== l && !o.stuck && o.dc.readyState === 'open' && o.seen > l.out[0].at + 50)) stuck.push(l);
          else if (this.onAlone && !this.lanes.some((o) => o !== l && !o.stuck)) this.onAlone();
        }
        for (const l of stuck) {
          l.stuck = true;
          l.stuckAt = t;
          this.flow.trouble();
          this.rescue(l);
        }
        // After losing a lot at once, a connection repairs that one packet per round trip: a new one is faster.
        const lame = this.onStuck && this.lanes.find((l) => l.i && l.stuck && t - l.stuckAt > 2000);
        if (lame) this.onStuck(lame.i);
      }
      if (this.onSpeed && this.flow.w >= 256 << 10) this.onSpeed();
      if (this.tight && t - this.tight > 1000 && this.onTight) this.onTight(t - this.tight);
      this.pump();
    }

    /** Data has been on the way for too long without any sign of the receiver. */
    stalled() {
      return !this.stopped && (this.sent > this.acked || this.flying() > 0) && Date.now() - this.lastAckAt > T.STALL;
    }

    begin() {
      if (this.flow) {
        const t = performance.now();
        if (this.flow.srtt) this.flow.rttMinAt = t; // (a pause is no reason to measure again right away)
        this.flow.startRound(t);
      }
      clearInterval(this.timer);
      this.timer = setInterval(() => this.check(), 50);
    }

    end() {
      clearInterval(this.timer);
      this.timer = null;
      this.onSpeed = null;
      this.onTight = null;
      this.onStuck = null;
      this.onAlone = null;
      // The receiver has confirmed the whole batch: whatever is still on the way are repeats.
      this.acked = this.sent;
      for (const l of this.lanes) {
        l.done += l.out.length;
        l.conf = l.put;
        l.out = [];
        l.wire = 0;
        l.stuck = l.rescued = false;
      }
    }

    stop(err) {
      if (this.stopped) return;
      this.stopped = err || new QError('cancelled');
      clearInterval(this.timer);
      for (const l of this.lanes) {
        l.dc.removeEventListener('bufferedamountlow', l.low);
        l.out = [];
      }
      for (const f of this.queue) f.sent.reject(this.stopped);
      this.queue = [];
      this.wake();
      if (this.onStop) this.onStop(this.stopped);
    }
  }

  /** Reads a batch from {i, bytes} on, some blocks ahead of what is being sent. */
  class BatchReader {
    constructor(files, from, read) {
      this.files = files;
      this.read = read;
      this.i = from.i;
      this.off = from.bytes;
      this.open = false;
      this.items = [];
      this.bytes = 0;
    }

    fill() {
      while (this.i < this.files.length && this.items.length < 60 && this.bytes < X.READ_AHEAD) {
        const file = this.files[this.i];
        const i = this.i;
        if (!this.open) {
          this.open = true;
          this.items.push({ t: 'file', i, off: this.off });
        }
        if (this.off < file.size) {
          const off = this.off;
          const end = Math.min(off + X.READ, file.size);
          const block = this.read(file, off, end);
          block.catch(() => {}); // reported when its turn comes
          this.items.push({ t: 'block', i, off, size: end - off, block });
          this.bytes += end - off;
          this.off = end;
        }
        if (this.off >= file.size) {
          this.items.push({ t: 'eof', i });
          this.i++;
          this.off = 0;
          this.open = false;
        }
      }
    }

    next() {
      this.fill();
      const item = this.items.shift() || null;
      if (item && item.size) {
        this.bytes -= item.size;
        this.fill();
      }
      return item;
    }
  }

  class PacedOutgoing extends Outgoing {
    constructor(chan, dc, chunk) {
      super(chan, dc, chunk);
      this.pipe = new Pipe(chan, chunk);
      this.pipe.onStop = (err) => {
        if (this.cancelled) return;
        for (const id of Object.keys(this.batches)) this.batches[id].done.reject(err);
      };
      this.mayUseLanes = () => false;
      this.routeRtt = () => 0;
    }

    stalled() {
      return !this.cancelled && this.pipe.stalled();
    }

    async sendFiles(batch, from, before) {
      const { files, view } = batch;
      const { chan, pipe } = this;
      const post = (msg, onSent) => chan.post(F_CONTROL, te.encode(JSON.stringify(msg)), onSent).catch(() => {});
      const reader = new BatchReader(files, from, (file, off, end) => this.readBlock(file, off, end));
      const left = batch.total - before;
      const t0 = performance.now();
      let batchSent = before;
      if (pipe.flow) pipe.flow.hint(this.routeRtt());
      pipe.begin();
      if (pipe.flow && X.LANES > 1 && this.mayUseLanes()) this.useLanes(left >= X.LANES_FROM);
      for (let item = reader.next(); item; item = reader.next()) {
        const i = item.i;
        if (item.t === 'file') {
          post({ t: 'file', batch: batch.id, i, offset: item.off }, () => view.fileStart(i));
        } else if (item.t === 'eof') {
          post({ t: 'eof', batch: batch.id, i, size: files[i].size }, () => view.fileSent(i));
        } else {
          const block = await item.block;
          for (let p = 0; p < block.length;) {
            await pipe.space();
            const piece = block.subarray(p, p + pipe.chunk());
            p += piece.length;
            batchSent += piece.length;
            const fileBytes = item.off + p;
            const allBytes = batchSent;
            chan.post(F_DATA, piece, () => view.progress(i, fileBytes, allBytes)).catch(() => {});
          }
        }
        if (pipe.stopped) throw pipe.stopped;
      }
      this.t0 = t0;
      this.left = left;
      await chan.post(F_CONTROL, te.encode(JSON.stringify({ t: 'end', batch: batch.id })));
      view.allSent();
    }

    /** Open extra connections when they help. */
    useLanes(big) {
      const { pipe } = this;
      const { flow } = pipe;
      const lanes = this.chan.laneSet();
      const open = (n) => lanes.open(n).catch((e) => Log.info('lanes', 'no extra connections', e && e.message));
      const used = lanes.last;
      let replaced = 0;
      let aloneAt = 0;
      if (big) {
        // A big batch on a line that is fast enough to share. (Slow lines are easily filled by one.)
        // Every connection starts slowly and speeds up once per round trip, so long distances get more.
        pipe.onSpeed = () => {
          pipe.onSpeed = null;
          if (lanes.last === used) open(flow.rttMin > 100 ? X.LANES_MAX : X.LANES);
        };
        // The connections are full although the window has room: they lose packets, so share that among
        // more of them. (Not so soon on slow lines, or when someone else seems to fill the line.)
        pipe.onTight = (ms) => {
          if (lanes.all.size >= X.LANES_MAX || flow.best > 12000) return;
          const busy = flow.srtt > flow.rttMin + flow.slack() + 15;
          if (ms < (flow.best < 1000 ? 4000 : busy ? 3000 : 1000)) return;
          pipe.onSpeed = null;
          if (lanes.last === used) {
            open(X.LANES);
            return;
          }
          Log.info('lanes', 'the line has room for more connections — opening ' + (X.LANES_MAX - lanes.all.size));
          open(X.LANES_MAX - lanes.all.size);
        };
      }
      pipe.onStuck = (i) => {
        Log.info('lanes', 'connection ' + i + ' got stuck' + (replaced < 20 ? ' — replacing it' : ''));
        lanes.drop(i);
        if (replaced++ < 20) open(1);
      };
      // One connection that lost a lot at once needs seconds to repair that: a second one is faster.
      pipe.onAlone = () => {
        const t = performance.now();
        if (lanes.all.size || t - aloneAt < 5000) return;
        aloneAt = t;
        Log.info('lanes', 'the connection got stuck — opening another one');
        open(2);
      };
    }

    /** The receiver has everything. */
    finished() {
      const { pipe, chan } = this;
      const sec = (performance.now() - this.t0) / 1000;
      if (this.left) {
        Log.info('transfer', fmtBytes(this.left) + ' in ' + sec.toFixed(1) + ' s (' + fmtBytes(this.left / sec) + '/s)' + (pipe.flow
          ? ' · connections ' + pipe.lanes.length + ' · round trip ' + Math.round(pipe.flow.rttMin) + ' ms · window ' + fmtBytes(pipe.flow.w) + (pipe.stats.rescued ? ' · sent again ' + pipe.stats.rescued : '')
          : ''));
      }
      pipe.end();
      if (chan.lanes) {
        chan.sendUrgent({ t: 'lane-end' }).catch(() => {});
        chan.lanes.clear();
      }
    }

    cancel() {
      super.cancel();
      this.pipe.stop();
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
      // The log panel is filled when it is opened, and only kept up to date while it is.
      const logBox = $('log');
      const panel = logBox.closest('details');
      const showLog = () => {
        logBox.textContent = Log.lines.join('\n') + (Log.lines.length ? '\n' : '');
        logBox.scrollTop = logBox.scrollHeight;
      };
      let logTimer = null;
      Log.sink = () => {
        if (!panel.open || logTimer) return;
        logTimer = setTimeout(() => { logTimer = null; if (panel.open) showLog(); }, 200);
      };
      panel.addEventListener('toggle', () => { if (panel.open) showLog(); });
      if (panel.open) showLog();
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
      return { li, stat, fill, actions, size: f.size, done: 0, state: 'queued', width: '', text: '' };
    });
    const total = files.reduce((a, f) => a + f.size, 0);
    let doneBytes = 0;
    let lastT = 0;
    let lastB = 0;
    let speed = 0;
    let paintTimer = null;
    let paintedAt = 0;
    let finished = false;
    const changed = new Set(); // rows to repaint
    if (group.scrollIntoView) group.scrollIntoView({ block: 'nearest', behavior: 'smooth' });

    // Repainting on every frame took a quarter of the CPU of a fast transfer:
    // a few times a second is enough, and only the rows that changed.
    function paint() {
      paintTimer = null;
      if (finished) return;
      paintedAt = performance.now();
      changed.forEach((r) => {
        const pct = r.size ? Math.min(100, (r.done / r.size) * 100) : (r.state === 'queued' ? 0 : 100);
        const width = pct.toFixed(1) + '%';
        if (width !== r.width) r.fill.style.width = r.width = width;
        if (r.state === 'active' && r.size) {
          const text = Math.floor(pct) + '%';
          if (text !== r.text) r.stat.textContent = r.text = text;
        }
      });
      changed.clear();
      const now = paintedAt;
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

    function schedule(r) {
      if (r) changed.add(r);
      if (paintTimer || finished) return;
      const every = document.hidden ? 1000 : X.PAINT;
      paintTimer = setTimeout(paint, Math.max(0, Math.min(every, paintedAt + every - performance.now())));
    }

    return {
      rows,
      setState(i, state, text) {
        const r = rows[i];
        if (r.state !== state) {
          r.state = state;
          r.li.setAttribute('data-state', state);
        }
        if (state === 'done') r.done = r.size;
        if (text) r.stat.textContent = r.text = text;
        schedule(r);
      },
      set(i, fileBytes, allBytes) {
        const r = rows[i];
        r.done = fileBytes;
        doneBytes = allBytes;
        schedule(r);
      },
      finish(text) {
        doneBytes = total;
        rows.forEach((r) => { r.fill.style.width = '100%'; });
        finished = true;
        clearTimeout(paintTimer);
        summary.textContent = text;
      },
    };
  }

  // Only the device that shares needs the QR code library: it is loaded when files are picked.
  let qrLibrary = null;
  function loadQr() {
    if (typeof window.qrcode === 'function') return Promise.resolve();
    qrLibrary = qrLibrary || new Promise((resolve) => {
      const attempt = (left) => {
        const s = document.createElement('script');
        s.src = 'assets/qrcode.js?v=1.4.4';
        s.onload = resolve;
        s.onerror = () => {
          s.remove();
          if (left) setTimeout(() => attempt(left - 1), 1000);
          else { qrLibrary = null; resolve(); }
        };
        document.head.appendChild(s);
      };
      attempt(2);
    });
    return qrLibrary;
  }

  function renderQr(box, text) {
    box.textContent = '';
    if (typeof window.qrcode === 'function') drawQr(box, text);
    else loadQr().then(() => { if (S.shareUrl === text && !box.firstChild) drawQr(box, text); });
  }

  function drawQr(box, text) {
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

  // Received files go to the Downloads folder by themselves. Chrome silently ignores a page that
  // starts more than 10 downloads within a second, so many small files are saved in groups.
  const Saver = {
    queue: [],
    from: 0,
    n: 0,
    timer: null,
    add(f) {
      this.queue.push(f);
      if (!this.timer) this.run();
    },
    run() {
      this.timer = null;
      const now = Date.now();
      if (now - this.from > 1200) {
        this.from = now;
        this.n = 0;
      }
      while (this.queue.length && this.n < 8) {
        const f = this.queue.shift();
        this.n++;
        saveFile(f);
        if (f.dropped) setTimeout(() => URL.revokeObjectURL(f.url), 30000); // "Start over" was pressed meanwhile
      }
      if (this.queue.length) this.timer = setTimeout(() => this.run(), this.from + 1250 - now);
      else if (S.phase === 'received' && !IOS) UI.status(savedText(), 'ok');
    },
  };

  const savedText = () => (IOS ? 'All files received ✓ Tap “Save” to keep each one (or “Share” → Save to Photos / Files).'
    : Saver.queue.length ? 'All files received ✓ Saving them to your Downloads folder — keep this page open a moment…'
      : 'All files received ✓ They are in your Downloads folder.');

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
    peerApp: null,     // the other device's QSend version, once known
    // Automatic recovery (see connectionLost)
    batch: null,       // sender: the batch being sent, kept across reconnects
    confirmed: false,  // the other device is verified (link secret, or both confirmed the symbols)
    resume: null,      // {key, tag}: authenticates reconnects of this session
    pendingResume: null,
    recover: { count: 0, timer: null, readyAt: 0 },
    preferRelay: false, // after a broken connection, reconnect through the server relay
    chanRef: null,     // id of the current connection (WebRTC nid or relay rid)
    peerOnline: true,
    sessionGone: false,
    watchdog: null,
    // QSend Classic (old devices; see onClassicJoin / onClassicJoined)
    classic: null,      // sender: {files, pl, uploading, uploaded, got[]} once an old device is allowed
    classicQueue: [],   // sender: old devices waiting for an answer
    classicAsking: null,
    classicRx: null,    // receiver: the files come from an old device
  };

  // Phases
  //   sender:   idle → creating → waiting → connecting → securing → [confirm] → sending ⇄ linked
  //   receiver: idle → joining → connecting → securing → [confirm] → ready → receiving ⇄ received
  //   both:     → ended | error
  //   A broken connection goes back to "connecting" and heals itself (connectionLost).
  //   QSend Classic: sender waiting → classic (old devices download from the server);
  //   receiver joining → classic (the files come from an old device).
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
    UI.show('send-share', send && (p === 'waiting' || p === 'classic'));
    $('send-share').classList.toggle('classic', p === 'classic');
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
    // An unknown version is assumed to be current (the version can arrive late, e.g. after a reconnect).
    return !!(S.mode === 'send' && S.signal && S.signal.serverRelay && (!S.peerApp || versionAtLeast(S.peerApp, '2.0.4')));
  }

  // ── Sender ─────────────────────────────────────────────────────

  function addFiles(list) {
    if (S.mode === 'recv') return;
    if (S.mode && SEND_CAN_ADD.indexOf(S.phase) === -1) return;
    const added = Array.prototype.slice.call(list || []).filter((f) => f && typeof f.size === 'number');
    if (!added.length) return;
    S.files = S.files.concat(added);
    loadQr();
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
      startWatchdog();
    } catch (e) {
      if (S.signal === sig || !S.signal) fail(e);
    }
  }

  function onPeerJoined(msg) {
    if (msg && typeof msg.app === 'string') S.peerApp = msg.app;
    S.peerOnline = true;
    if (S.mode !== 'send' || ['waiting', 'connecting'].indexOf(S.phase) === -1) return;
    if (isP2POpen() || S.relay || S.chan) return;
    Log.info('session', 'receiver ' + (msg && msg.resumed ? 'is back' : 'joined') + (msg && msg.app ? ' (QSend ' + msg.app + ')' : ''));
    UI.status(S.recover.count
      ? 'The receiving device is back — reconnecting…'
      : 'Receiver found — opening a direct, encrypted connection…');
    connectToPeer(msg && msg.resumed ? 'receiver is back' : 'receiver joined');
  }

  /** Sender: (re)connect to the receiver — directly, or through the server relay after a failure. */
  function connectToPeer(reason) {
    if (S.mode !== 'send' || !S.signal || S.sessionGone || isP2POpen() || S.relay || S.chan) return;
    if (['waiting', 'connecting'].indexOf(S.phase) === -1) return;
    clearTimeout(S.recover.timer);
    if (!S.signal.isUp()) { // the server connection is coming back: try again then
      S.recover.timer = setTimeout(() => connectToPeer(reason), 1000);
      return;
    }
    setPhase('connecting');
    UI.conn('wait', S.recover.count ? 'Reconnecting…' : 'Connecting…');
    if ((S.preferRelay || !HAS_RTC) && canRelay()) {
      startRelay(HAS_RTC ? reason : 'WebRTC is turned off in this browser');
      return;
    }
    if (!HAS_RTC) {
      fail(new QError('server', IOS
        ? 'WebRTC is turned off in this browser and the other device can’t use the QSend server relay. Update QSend on both devices, or if Lockdown Mode is on, exclude this site: Settings → Privacy & Security → Lockdown Mode → Configure Web Browsing.'
        : 'WebRTC is turned off in this browser and the other device can’t use the QSend server relay. Reload QSend on both devices, or turn WebRTC back on.'));
      return;
    }
    const link = ensureLink('sender');
    link.attempt = 0;
    link.start(reason);
  }

  function startTransferClicked() {
    if (S.phase !== 'confirm' || S.localOk) return;
    S.localOk = true;
    render();
    if (S.peerOk) {
      UI.confirmed('send-verify', S.sas);
      confirmSession(S.pendingResume);
      startSending();
    } else {
      UI.status('Waiting for the receiving device to confirm the symbols too…');
    }
  }

  function newBatch(files) {
    const pl = ProgressList('send-batches', files);
    return {
      id: randId(),
      files,
      list: files.map((f, i) => ({
        i,
        name: f.name || 'file-' + (i + 1),
        size: f.size,
        type: f.type || 'application/octet-stream',
        lastModified: f.lastModified || Date.now(),
      })),
      total: files.reduce((a, f) => a + f.size, 0),
      pl,
      view: {
        fileStart: (i) => pl.setState(i, 'active', '0%'),
        progress: (i, fileBytes, allBytes) => pl.set(i, fileBytes, allBytes),
        fileSent: (i) => pl.setState(i, 'active', 'Sent — confirming…'),
        fileDelivered: (i) => pl.setState(i, 'done', 'Delivered ✓'),
        allSent: () => UI.status('All data sent — waiting for the receiver to confirm…'),
      },
    };
  }

  async function startSending() {
    if (!S.out || S.sending) return;
    const resume = !!S.batch; // a batch that a broken connection interrupted
    if (!resume) {
      if (!S.files.length) {
        S.recover.count = 0;
        setPhase('linked');
        UI.status('Connected securely — add files to send them.', 'ok');
        return;
      }
      S.batch = newBatch(S.files);
      S.files = [];
    }
    const batch = S.batch;
    const out = S.out;
    S.sending = true;
    setPhase('sending');
    UI.status(resume ? 'Reconnected — continuing the transfer…' : 'Sending… keep QSend open on both devices until it finishes.');
    Wake.on();
    try {
      await out.run(batch, resume && versionAtLeast(S.peerApp, '2.0.5'));
      if (S.out !== out || S.batch !== batch) return;
      S.batch = null;
      S.sending = false;
      S.recover.count = 0;
      batch.pl.finish(fmtBytes(batch.total) + ' delivered ✓');
      Log.info('transfer', 'delivered ' + batch.files.length + ' file(s), ' + fmtBytes(batch.total));
      if (S.files.length) {
        setTimeout(startSending, 0); // files added while this batch was going
        return;
      }
      setPhase('linked');
      UI.status('Done — ' + (batch.files.length === 1 ? 'the file' : 'all ' + batch.files.length + ' files') + ' arrived intact. Add more files to send them over the same connection.', 'ok');
      Wake.off();
    } catch (e) {
      if (S.out !== out) return; // a newer connection took over and continues the batch
      S.sending = false;
      if (e && (e.code === 'closed' || e.code === 'stalled') && connectionLost(e.detail || e.message)) return;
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
    if (HAS_RTC) ensureLink('receiver');
    try {
      const msg = await sig.start('recv', code);
      if (S.signal !== sig) return;
      startWatchdog();
      if (msg.classic) {
        onClassicJoined(msg.classic);
        return;
      }
      if (msg.peer === false) S.peerOnline = false;
      if (S.phase !== 'joining') return; // the connection is already being set up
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
    confirmSession(S.pendingResume);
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
      resumed() {
        clearTimeout(S.waitTimer);
        setPhase('receiving');
        UI.status('Reconnected — continuing the transfer… keep QSend open until it finishes.');
        Wake.on();
      },
      fileStart(f) { pl.setState(f.i, 'active', '0%'); },
      progress(f, batch) { pl.set(f.i, f.received, batch.received); },
      fileDone(f) {
        S.received.push(f);
        pl.setState(f.i, 'done', 'Received ✓');
        addSaveButtons(pl.rows[f.i], f);
        if (!IOS) Saver.add(f); // desktop & Android: straight to Downloads
      },
      batchDone(batch) {
        S.recover.count = 0;
        pl.finish(fmtBytes(batch.total) + ' received ✓');
        setPhase('received');
        Wake.off();
        UI.status(savedText(), 'ok');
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
    sig.on('offer', (m) => {
      if (!mine()) return;
      if (m && typeof m.app === 'string') S.peerApp = m.app;
      if (!HAS_RTC) { // can't answer: ask the sender to switch to the server relay right away
        if (S.mode === 'recv' && m && m.nid) sig.send({ type: 'ice', nid: m.nid, restart: true, why: 'no-webrtc' });
        return;
      }
      // After a relay or a broken connection the receiver has no WebRTC link: a new offer means "reconnect".
      if (S.mode === 'recv' && !S.link && ['idle', 'ended', 'error'].indexOf(S.phase) === -1) ensureLink('receiver');
      forward(m);
    });
    sig.on('answer', (m) => {
      if (!mine()) return;
      if (m && typeof m.app === 'string') S.peerApp = m.app;
      forward(m);
    });
    sig.on('ice', (m) => {
      if (!mine()) return;
      if (m && m.lost) onPeerLostChannel(m);
      else forward(m);
    });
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
      if (typeof m.peer === 'boolean') S.peerOnline = m.peer;
      if (S.phase === 'waiting') UI.conn('wait', 'Waiting for receiver');
      if (S.phase === 'connecting' && !isP2POpen()) UI.conn('wait', 'Connecting…');
      if (S.mode === 'send' && m.peer && ['waiting', 'connecting'].indexOf(S.phase) !== -1 && !isP2POpen()) onPeerJoined({ resumed: true });
    });
    sig.on('lost', () => { if (mine()) onServerLost(); });
    sig.on('classic-join', (m) => { if (mine()) onClassicJoin(m); });
    sig.on('classic-allowed', (m) => { if (mine()) onClassicAllowed(m); });
    sig.on('classic-got', (m) => { if (mine()) onClassicGot(m); });
    sig.on('classic-error', (m) => { if (mine()) onClassicError(m); });
    sig.on('classic-ready', (m) => { if (mine() && m) showClassicFiles(m.ticket, m.files); });
    sig.on('classic-denied', () => { if (mine()) fail(new QError('server', 'The old device declined to send its files to this one.')); });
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
    if (['joining', 'connecting', 'securing', 'confirm', 'ready', 'receiving', 'received'].indexOf(S.phase) === -1) return;
    Log.info('relay', S.chan || S.recover.count
      ? 'the sender reconnected through the QSend server'
      : 'the sender could not connect directly — continuing through the QSend server');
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
    if (ch.readyState !== 'open') { // died while starting (e.g. the server connection just dropped)
      if (!connectionLost('the relay could not start')) fail(new QError('closed'));
      return;
    }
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
    clearTimeout(S.recover.timer);
    // A new connection replaces whatever was there (the sender reconnected).
    if (!dc.isRelay && S.relay) {
      const r = S.relay;
      S.relay = null;
      r.close();
    }
    if (S.chan) {
      const c = S.chan;
      S.chan = null;
      c.close();
    }
    if (S.out) {
      const o = S.out;
      S.out = null;
      o.cancel();
      S.sending = false;
    }
    if (S.inc) S.inc.detach();
    S.chanRef = dc.isRelay ? dc.rid : (S.link && S.link.nid) || null;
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
      resume: S.resume,
      onReady: (info) => { if (S.chan === chan) onSecureReady(info, dc); },
      onControl: (msg) => { if (S.chan === chan) onControl(msg); },
      onData: (buf) => { if (S.chan === chan && S.inc) S.inc.onData(buf); },
      onError: (err) => {
        if (S.chan !== chan) return;
        if (err && (err.code === 'handshake-timeout' || err.code === 'closed') && connectionLost(err.message)) return;
        fail(err);
      },
    });
    if (TEST.blackholeFirst && S.mode === 'recv') {
      TEST.blackholeFirst = false;
      chan.blackhole = true;
    }
    S.chan = chan;
    chan.start();
  }

  function onSecureReady(info, dc) {
    if (info.peerApp && info.peerApp !== '?') S.peerApp = info.peerApp;
    S.recover.readyAt = Date.now();
    const again = S.confirmed; // a reconnect of a session that was already verified
    S.keyed = info.keyed;
    S.sas = info.sas;
    Log.info('secure', 'end-to-end encryption ready — ' + (info.resumed ? 'verified by the earlier connection'
      : info.keyed ? 'verified by the link secret' : 'manual code, security symbols ' + info.sas.join(' '))
      + ' · ' + (S.chunk >> 10) + ' KiB frames · peer QSend ' + info.peerApp);
    UI.enc(info.keyed ? 'Encrypted · verified' : 'Encrypted · compare symbols', true);
    if (S.mode === 'send') {
      S.out = S.chan.level ? new PacedOutgoing(S.chan, dc, S.chunk) : new Outgoing(S.chan, dc, S.chunk);
      S.out.mayUseLanes = () => !dc.isRelay && HAS_RTC && !FORCE_RELAY && !(S.route && S.route.relay);
      S.out.routeRtt = () => (S.route && S.route.rtt) || 0;
      if (info.keyed) {
        if (!again) UI.verify('send-verify', info, true);
        S.localOk = true;
        S.peerOk = true;
        confirmSession(info.resume);
        startSending();
      } else {
        // A new, unverified key exchange (also after a reconnect that couldn't reuse the old one).
        S.confirmed = false;
        S.localOk = false;
        S.peerOk = false;
        S.pendingResume = info.resume;
        UI.verify('send-verify', info, true);
        setPhase('confirm');
        UI.status('Compare the four symbols with the receiving device, then tap “Symbols match”.');
      }
    } else {
      if (S.inc) S.inc.attach(S.chan);
      else S.inc = new Incoming(S.chan, receiverView());
      if (info.keyed) {
        if (!again) UI.verify('recv-verify', info, false);
        S.accepted = true;
        confirmSession(info.resume);
        const midBatch = S.inc.batch && !S.inc.batch.finished;
        setPhase(midBatch ? 'receiving' : S.received.length ? 'received' : 'ready');
        UI.status(midBatch ? 'Reconnected — waiting for the sender to continue…'
          : again ? 'Reconnected.' : 'Secure connection ready — waiting for the sender’s files…', again && !midBatch ? 'ok' : '');
      } else {
        S.confirmed = false;
        S.accepted = false;
        S.pendingResume = info.resume;
        UI.verify('recv-verify', info, false);
        setPhase('confirm');
        UI.status('Compare the four symbols with the sending device, then tap “Symbols match”.');
      }
    }
  }

  /** The other device is verified: keep a key that authenticates reconnects (the first one stays). */
  function confirmSession(resume) {
    S.confirmed = true;
    if (resume && !S.resume) S.resume = resume;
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
          confirmSession(S.pendingResume);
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
    if (connectionLost('the connection closed')) return;
    if (S.sending || ['receiving', 'securing'].indexOf(S.phase) !== -1) {
      fail(new QError('closed'));
      return;
    }
    endSession('The other device disconnected.', '');
  }

  function onPeerLeftServer() {
    S.peerOnline = false;
    if (isP2POpen()) return;
    if (S.relay) { // the relay runs over that connection
      S.relay.lost('the other device lost its connection to the server');
      return;
    }
    if (S.mode === 'send' && S.phase === 'connecting') {
      clearTimeout(S.recover.timer);
      if (S.link) S.link.pause();
      if (!S.recover.count && !S.batch) setPhase('waiting');
      UI.conn('wait', 'Waiting for receiver');
      UI.status('The receiving device went offline — waiting for it to come back…');
    } else if (S.mode === 'recv' && S.phase === 'connecting') {
      UI.status('The sending device went offline — waiting for it to come back…');
    }
  }

  function onSessionExpired(m) {
    S.sessionGone = true;
    if (isP2POpen() || ['idle', 'ended', 'error'].indexOf(S.phase) !== -1) {
      if (isP2POpen()) Log.info('session', 'server session closed — the direct connection is not affected');
      return;
    }
    const closed = m && m.reason === 'closed';
    if ((S.relay && ['linked', 'received'].indexOf(S.phase) !== -1) || (closed && S.recover.count && !S.batch && !(S.inc && S.inc.batch && !S.inc.batch.finished))) {
      endSession(closed ? 'The other device closed the session.' : 'The session has ended.', '');
      return;
    }
    fail(new QError(m && m.reason === 'closed' ? 'peer-abort' : 'expired'));
  }

  function onServerError(m) {
    if (isP2POpen()) return;
    if (['not-found', 'bad-token', 'busy', 'outdated'].indexOf(m.code) !== -1) fail(new QError('server', m.message));
  }

  function onServerLost() {
    S.sessionGone = true; // the server can't be reached any more: no reconnecting through it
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

  // ── QSend Classic: old devices ─────────────────────────────────
  // Old browsers (PSP, PS Vita, old phones) can't run this app, so the server
  // gives them plain pages (server/classic.mjs). Those transfers are NOT end-to-
  // end encrypted: the files go through the server. The device that has the
  // files has to allow each old device.

  /** Sender: an old device entered our code on a QSend Classic page. */
  function onClassicJoin(m) {
    if (S.mode !== 'send' || !m || typeof m.id !== 'string' || !S.signal) return;
    const free = (S.phase === 'waiting' && S.files.length > 0) || (S.phase === 'classic' && S.classic);
    if (!free) {
      S.signal.send({ type: 'classic-deny', id: m.id });
      Log.info('classic', 'declined an old device (' + (m.dev || '?') + '): this session is busy with another device');
      return;
    }
    Log.info('classic', 'an old device asks for the files: ' + (m.dev || '?'));
    S.classicQueue.push({ id: m.id, dev: String(m.dev || 'old device').slice(0, 60) });
    nextClassicPrompt();
  }

  function nextClassicPrompt() {
    if (S.classicAsking || !S.classicQueue.length) return;
    const req = S.classicQueue.shift();
    S.classicAsking = req;
    const n = (S.classic ? S.classic.files : S.files).length;
    UI.banner('warn', 'An old device (' + req.dev + ') wants ' + (n === 1 ? 'this file' : 'these ' + n + ' files') + ' through QSend Classic. '
      + 'Classic is not end-to-end encrypted: the files go through the QSend server and stay there until this session ends '
      + '(30 minutes after the last download at most). Only allow a device you know.', [
      { label: 'Allow', primary: true, onClick: () => answerClassic(req, true) },
      { label: 'Deny', onClick: () => answerClassic(req, false) },
    ]);
    $('banner').setAttribute('data-classic', req.id);
  }

  function answerClassic(req, allow) {
    if (S.classicAsking !== req) return;
    S.classicAsking = null;
    $('banner').removeAttribute('data-classic');
    UI.clearBanner();
    if (S.mode === 'send' && S.signal) {
      if (!allow) {
        S.signal.send({ type: 'classic-deny', id: req.id });
        Log.info('classic', 'denied ' + req.dev);
      } else {
        const first = !S.classic;
        if (first) {
          S.classic = { files: S.files.slice(), pl: null, uploading: false, uploaded: false, got: [] };
          S.files = [];
        }
        S.signal.send({
          type: 'classic-allow',
          id: req.id,
          files: first ? S.classic.files.map((f) => ({ name: f.name || 'file', size: f.size, type: f.type || '' })) : undefined,
        });
        Log.info('classic', 'allowed ' + req.dev + ' — the files go through the QSend server (not end-to-end encrypted)');
        if (first) {
          setPhase('classic');
          UI.conn('relay', 'QSend Classic');
          UI.enc('Not end-to-end encrypted (Classic)', false);
          S.classic.pl = ProgressList('send-batches', S.classic.files);
          UI.status('Getting the files ready for the old device…');
          Wake.on();
        }
      }
    }
    nextClassicPrompt();
  }

  /** The server took the "allow": upload the files once (later devices share them). */
  function onClassicAllowed(m) {
    const c = S.classic;
    if (S.mode !== 'send' || !c || c.uploading || c.uploaded) return;
    classicUpload(c, Array.isArray(m && m.stored) ? m.stored : []).catch((e) => {
      if (S.classic === c) fail(e);
    });
  }

  async function classicUpload(c, stored) {
    c.uploading = true;
    const files = c.files;
    const total = files.reduce((a, f) => a + f.size, 0);
    let sent = 0;
    UI.status('Uploading for the old device… keep QSend open.');
    for (let i = 0; i < files.length; i++) {
      const f = files[i];
      let off = Math.min(f.size, Math.max(0, Number(stored[i]) || 0));
      sent += off;
      c.pl.setState(i, 'active', f.size ? Math.floor((off / f.size) * 100) + '%' : 'Uploading');
      while (off < f.size) {
        const end = Math.min(f.size, off + CLASSIC_PIECE);
        const bytes = new Uint8Array(await readBlob(f.slice(off, end)));
        if (S.classic !== c) return;
        const res = await classicPut(i, off, bytes);
        if (S.classic !== c) return;
        sent += res.stored - off;
        off = res.stored;
        c.pl.set(i, off, sent);
      }
      if (!c.got[i]) c.pl.setState(i, 'active', 'Ready — waiting for the old device');
    }
    c.uploading = false;
    c.uploaded = true;
    c.pl.finish(fmtBytes(total) + ' ready on the server');
    Log.info('classic', 'uploaded ' + files.length + ' file(s), ' + fmtBytes(total) + ' for old devices');
    if (c.got.filter(Boolean).length < files.length) {
      UI.status('The files are ready. Waiting for the old device to download them — keep QSend open until it has.', 'ok');
    }
  }

  /** One piece of a file → POST /h/cput (resumes where the server says it is). */
  async function classicPut(i, off, bytes) {
    const head = te.encode(JSON.stringify({ role: 'send', token: S.signal && S.signal.token, i, off }));
    const body = new Uint8Array(4 + head.length + bytes.length);
    new DataView(body.buffer).setUint32(0, head.length);
    body.set(head, 4);
    body.set(bytes, 4 + head.length);
    let wait = 1000;
    for (let attempt = 1; ; attempt++) {
      let status = 0;
      let data = null;
      try {
        const res = await fetch(HTTP_BASE + '/h/cput?code=' + S.code, {
          method: 'POST',
          headers: { 'Content-Type': 'text/plain;charset=UTF-8' }, // a "simple" request: no CORS preflight
          body,
          cache: 'no-store',
          credentials: 'omit',
        });
        status = res.status;
        data = await res.json().catch(() => null);
      } catch (e) {
        status = 0;
      }
      if (data && typeof data.stored === 'number' && (status === 200 || data.code === 'offset')) return data;
      if (data && data.gone) throw new QError('expired');
      if (status === 400 || status === 403 || status === 413) throw new QError('server', (data && data.error) || 'The QSend server refused the files.');
      if (attempt >= 6) throw new QError('server', 'Could not upload the files for the old device. Check your internet connection and start again.');
      Log.warn('classic', 'upload failed (' + (status || 'network') + '), retrying');
      await new Promise((r) => setTimeout(r, wait));
      wait = Math.min(wait * 2, 8000);
    }
  }

  function onClassicGot(m) {
    const c = S.classic;
    if (!c || !m || typeof m.i !== 'number' || !c.files[m.i]) return;
    if (!c.got[m.i]) Log.info('classic', 'an old device downloaded "' + (c.files[m.i].name || 'file') + '"');
    c.got[m.i] = true;
    c.pl.setState(m.i, 'done', 'Downloaded ✓');
    if (c.files.every((f, i) => c.got[i])) {
      UI.status('The old device has downloaded everything ✓ You can close QSend now (that deletes the files from the server), or let another old device enter the same code.', 'ok');
      Wake.off();
    }
  }

  function onClassicError(m) {
    const text = (m && m.message) || 'The QSend server refused the old device.';
    Log.warn('classic', text);
    const c = S.classic;
    if (c && !c.uploading && !c.uploaded) { // nothing uploaded yet: back to waiting
      S.files = c.files;
      S.classic = null;
      $('send-batches').textContent = '';
      $('send-batches').hidden = true;
      setPhase('waiting');
      UI.conn('wait', 'Waiting for receiver');
      UI.enc('Not connected', false);
    }
    UI.banner('error', text);
  }

  /** Receiver: the code belongs to an old device that sent files with QSend Classic. */
  function onClassicJoined(info) {
    if (S.link) {
      S.link.close();
      S.link = null;
    }
    S.classicRx = info;
    clearTimeout(S.waitTimer);
    setPhase('classic');
    UI.conn('relay', 'QSend Classic');
    UI.enc('Not end-to-end encrypted (Classic)', false);
    const dev = String(info.dev || 'old device').slice(0, 60);
    Log.info('classic', 'these files come from an old device (' + dev + ') using QSend Classic');
    UI.banner('warn', 'This code belongs to QSend Classic on an old device (' + dev + '). Its files are not end-to-end encrypted: they went through the QSend server.');
    if (info.state === 'denied') {
      fail(new QError('server', 'The old device declined to send its files to this one.'));
    } else if (info.state === 'allowed' && info.ticket) {
      showClassicFiles(info.ticket, info.files);
    } else {
      UI.status('Waiting for the ' + dev + ' to allow this device — press “Allow” on it.');
    }
  }

  function showClassicFiles(ticket, files) {
    if (S.mode !== 'recv' || typeof ticket !== 'string' || !Array.isArray(files)) return;
    if (S.phase !== 'classic') setPhase('classic');
    const box = $('recv-batches');
    box.textContent = '';
    box.hidden = false;
    const list = el('ul', 'file-list');
    files.forEach((f, k) => {
      const i = typeof f.i === 'number' ? f.i : k;
      const name = String(f.name || 'file');
      const li = el('li', 'file-row');
      li.setAttribute('data-state', 'done');
      li.appendChild(el('div', 'file-icon', fileIcon(name, '')));
      const main = el('div', 'file-main');
      main.appendChild(el('div', 'file-name', name));
      main.appendChild(el('div', 'file-meta', fmtBytes(Number(f.size) || 0)));
      li.appendChild(main);
      const actions = el('div', 'file-actions');
      const a = el('a', 'btn ghost small classic-save', 'Save');
      a.href = HTTP_BASE + '/c/d/' + S.code + '/' + encodeURIComponent(ticket) + '/' + i + '/' + encodeURIComponent(name);
      a.setAttribute('download', name);
      a.rel = 'noopener';
      actions.appendChild(a);
      li.appendChild(actions);
      list.appendChild(li);
    });
    box.appendChild(list);
    Log.info('classic', 'the old device allowed this one: ' + files.length + ' file(s) to save');
    UI.status('Tap “Save” next to each file to download it.', 'ok');
  }

  // ── Automatic recovery ─────────────────────────────────────────

  /**
   * The connection to the other device broke — closed, stuck, or its key
   * exchange timed out — while the session on the server is fine. Instead of
   * failing, reconnect and carry on where the transfer stopped: what "Start
   * over" would do, without anyone having to press it. The sender reconnects
   * (through the server relay, which works on any network); the receiver tells
   * the sender and waits. Returns false when that isn't possible.
   */
  function connectionLost(reason) {
    if (!S.mode || !S.signal || S.signal.closed || S.signal.fatal || S.sessionGone) return false;
    if (['connecting', 'securing', 'confirm', 'ready', 'linked', 'sending', 'receiving', 'received'].indexOf(S.phase) === -1) return false;
    if (S.peerApp && !versionAtLeast(S.peerApp, '2.0.5')) return false; // older QSend can't reconnect
    if (S.recover.readyAt && Date.now() - S.recover.readyAt > 30000) S.recover.count = 0; // it had been working
    if (S.recover.count >= T.RECOVER_MAX) {
      Log.warn('recover', 'giving up after ' + S.recover.count + ' reconnects in a row');
      return false;
    }
    S.recover.count++;
    S.recover.readyAt = 0;
    if (canRelay() || S.mode === 'recv') S.preferRelay = true;
    const lostRef = S.chanRef;
    Log.warn('recover', 'connection lost (' + reason + ') — reconnecting automatically (' + S.recover.count + '/' + T.RECOVER_MAX + ')');
    dropChannel();
    setPhase('connecting');
    UI.conn('wait', 'Reconnecting…');
    UI.enc('Reconnecting…', false);
    UI.status('The connection was interrupted — reconnecting automatically…');
    clearTimeout(S.recover.timer);
    if (S.mode === 'send') {
      if (!S.peerOnline) {
        UI.status('The receiving device went offline — waiting for it to come back…');
        return true; // onPeerJoined reconnects
      }
      S.recover.timer = setTimeout(() => connectToPeer('reconnecting'), Math.min(3000, 300 * S.recover.count));
    } else {
      // The sender may not have noticed: tell it which connection broke.
      if (lostRef) S.signal.send({ type: 'ice', nid: lostRef, lost: true, ref: lostRef, why: String(reason).slice(0, 80) });
      S.recover.timer = setTimeout(() => {
        if (S.mode === 'recv' && S.phase === 'connecting' && !S.chan) fail(new QError('closed'));
      }, T.RECOVER_WAIT);
    }
    return true;
  }

  /** Close the current connection (WebRTC or relay) but keep the session and the transfer state. */
  function dropChannel() {
    clearTimeout(S.waitTimer);
    if (S.out) {
      const o = S.out;
      S.out = null;
      o.cancel();
    }
    S.sending = false;
    if (S.inc) S.inc.detach();
    if (S.chan) {
      const c = S.chan;
      S.chan = null;
      c.close();
    }
    if (S.link) {
      const l = S.link;
      S.link = null;
      l.close();
    }
    if (S.relay) {
      const r = S.relay;
      S.relay = null;
      r.close();
    }
    S.chanRef = null;
    S.route = null;
  }

  /** Sender: the receiver says the current connection broke on its side. */
  function onPeerLostChannel(m) {
    if (S.mode !== 'send' || !m.ref || m.ref !== S.chanRef) return; // about an older connection
    connectionLost('the receiving device lost the connection (' + String(m.why || '?').slice(0, 80) + ')');
  }

  /** Notice connections that stopped moving without closing. */
  function startWatchdog() {
    clearInterval(S.watchdog);
    S.watchdog = setInterval(() => {
      if (S.mode === 'send' && S.out && S.out.stalled()) {
        connectionLost('no progress for ' + Math.round(T.STALL / 1000) + ' s');
      } else if (S.mode === 'recv' && S.phase === 'receiving' && S.inc && S.inc.chan && S.inc.idleFor() > T.STALL * 1.5) {
        connectionLost('nothing arrived for ' + Math.round((T.STALL * 1.5) / 1000) + ' s');
      }
    }, 1000);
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
    clearTimeout(S.recover.timer);
    clearInterval(S.watchdog);
    S.watchdog = null;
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
    S.batch = null;
    S.classic = null;
    S.classicQueue = [];
    S.classicAsking = null;
    S.classicRx = null;
  }

  async function resetAll() {
    if (S.chan && S.chan.state === 'ready') {
      try { await Promise.race([S.chan.sendUrgent({ t: 'bye' }), new Promise((r) => setTimeout(r, 300))]); } catch (e) { /* ignore */ }
    }
    if (S.signal) S.signal.close(true);
    S.signal = null;
    teardown();
    S.received.forEach((f) => {
      if (Saver.queue.indexOf(f) !== -1) f.dropped = true; // still to be saved
      else URL.revokeObjectURL(f.url);
    });
    Object.assign(S, {
      mode: null, files: [], received: [], code: null, secret: null, shareUrl: null,
      keyed: false, sas: null, localOk: false, peerOk: false, accepted: false, pastedSecret: null, route: null,
      relay: null, peerApp: null, batch: null, confirmed: false, resume: null, pendingResume: null,
      recover: { count: 0, timer: null, readyAt: 0 }, preferRelay: false, chanRef: null, peerOnline: true, sessionGone: false,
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
    maybeCheckForUpdate();
  }

  // ════════════════════════════════════════════════════════════════
  // 10. BOOT
  // ════════════════════════════════════════════════════════════════

  function environmentProblem() {
    if (!window.isSecureContext) return 'QSend must be opened over HTTPS (or on localhost). Browsers turn off encryption and peer-to-peer features on insecure pages.';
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

  // Nothing to lose: no session, no picked or received files.
  const isIdle = () => !S.mode && !S.files.length && !S.received.length;
  let lastUpdateCheck = 0;

  /** A tab left open for days would keep running old code: check again when it is idle. */
  function maybeCheckForUpdate() {
    if (isIdle() && document.visibilityState === 'visible' && Date.now() - lastUpdateCheck > 5 * 60 * 1000) checkForUpdate();
  }

  async function checkForUpdate() {
    lastUpdateCheck = Date.now();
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
      if (!already && isIdle()) {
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
      maybeCheckForUpdate();
    });
    window.addEventListener('beforeunload', (e) => {
      if (S.sending || S.phase === 'receiving' || Saver.queue.length) {
        e.preventDefault();
        e.returnValue = '';
      }
    });
    // Closing or leaving the page ends the session for the other device right away
    // (instead of it waiting for a reconnect that will never come).
    window.addEventListener('pagehide', () => {
      if (!S.mode || !S.signal || ['ended', 'error'].indexOf(S.phase) !== -1) return;
      if (S.chan && S.chan.state === 'ready') S.chan.sendUrgent({ t: 'bye' }).catch(() => {});
      S.signal.close(true);
    });
    window.addEventListener('pageshow', (e) => {
      if (e.persisted && S.mode) resetAll(); // back from the browser's page cache: that session is over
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

  /** Does this browser's Web Crypto do everything the encrypted mode needs? */
  async function cryptoWorks() {
    try {
      const kp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
      await subtle.exportKey('raw', kp.publicKey);
      const bits = await subtle.deriveBits({ name: 'ECDH', public: kp.publicKey }, kp.privateKey, 256);
      const ikm = await subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey', 'deriveBits']);
      const key = await subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: new Uint8Array(1) }, ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
      await subtle.encrypt({ name: 'AES-GCM', iv: new Uint8Array(12) }, key, new Uint8Array(16));
      await subtle.digest('SHA-256', new Uint8Array(1));
      return true;
    } catch (e) {
      Log.warn('boot', 'Web Crypto is incomplete here: ' + ((e && e.message) || e));
      return false;
    }
  }

  /** This browser can't run the encrypted mode: QSend Classic (compat.js knows where it is). */
  function goClassic(reason) {
    Log.warn('boot', 'this browser can\'t run the encrypted mode (' + reason + ') — opening QSend Classic');
    if (typeof window.QSEND_CLASSIC === 'function') window.QSEND_CLASSIC(reason);
    else location.replace(HTTP_BASE + '/c');
  }

  function boot() {
    if (window.QSEND_COMPAT) return; // compat.js found this browser too old and is opening QSend Classic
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

    if (!subtle && window.isSecureContext) { // no Web Crypto (and compat.js didn't catch it)
      goClassic('Web Crypto');
      return;
    }
    const problem = environmentProblem();
    if (problem) {
      UI.banner('error', problem);
      $('create-btn').disabled = true;
      $('join-btn').disabled = true;
      $('file-input').disabled = true;
      Log.error('boot', problem);
      return;
    }

    $('classic-home').textContent = CLASSIC_HOME;
    $('classic-link').href = HTTP_BASE + '/c';
    cryptoWorks().then((ok) => {
      if (!ok) {
        goClassic('Web Crypto');
        return;
      }
      if (!HAS_RTC) Log.warn('boot', 'WebRTC is turned off in this browser — transfers will go through the QSend server (still end-to-end encrypted)');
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
    });
  }

  // Small hook for automated tests and remote debugging.
  window.__qsend = {
    version: VERSION,
    state: () => ({ mode: S.mode, phase: S.phase, code: S.code, keyed: S.keyed, sas: S.sas, chunk: S.chunk, p2p: isP2POpen(), relay: !!S.relay, queued: S.files.length, received: S.received.length, reconnects: S.recover.count, confirmed: S.confirmed,
      level: S.chan ? S.chan.level : null, lanes: S.chan && S.chan.lanes ? S.chan.lanes.count() : 0,
      bytes: S.mode === 'recv' ? (S.inc && S.inc.batch ? S.inc.batch.received : 0) : (S.out ? (S.out.pipe || S.out).sent : 0) }),
    log: () => Log.lines.slice(),
    debug: {
      shareUrl: () => S.shareUrl,
      transport: () => (S.signal ? S.signal.transport : null),
      dropSignal() {
        if (!S.signal) return;
        if (S.signal.ws) S.signal.ws.close(4999, 'test');
        else if (S.signal.pollCtrl) S.signal.pollCtrl.abort(); // HTTPS mode: interrupt the poll
      },
      // Break the direct (WebRTC) connection: both devices see it close.
      killDirect() {
        if (S.link && S.link.dc) S.link.dc.close();
      },
      pipe: () => S.out && S.out.pipe,
      // Break one of the extra connections of a big batch.
      killLane() {
        const lanes = S.chan && S.chan.lanes;
        const l = lanes && Array.from(lanes.all.values()).find((x) => x.open);
        if (l) l.dc.close();
        return !!l;
      },
      // From now on, ignore everything that arrives over the current connection (a silent dead link).
      blackhole() {
        if (S.chan) S.chan.blackhole = true;
      },
    },
  };

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();

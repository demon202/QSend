/**
 * QSend Classic — transfers for old devices (PSP, PS Vita, old phones)
 *
 * Old browsers can't run the encrypted QSend app: no Web Crypto, no WebRTC,
 * no modern JavaScript, and the stock PSP browser can't even open HTTPS sites.
 * Classic mode serves them plain HTML from this server — forms, links and
 * <meta refresh>, no JavaScript at all.
 *
 * Classic transfers are NOT end-to-end encrypted. Files are stored in the room
 * (1 MiB rows) until they are downloaded, and deleted with the room: 30 minutes
 * after the last activity, 3 hours after the session started at the latest, or
 * as soon as either device ends the session. The device that has the files
 * must allow every device that asks for them.
 *
 * Shared by the Cloudflare Worker (Durable Object storage) and the Node server
 * (memory). Both hand the room handlers a context:
 *   { now(), getRoom(), putRoom(room), newRoom(code, now), alive(room),
 *     armAlarm(room), destroy(reason), deliver(role, msg, room),
 *     authorized(room, role, token), store: { get(key), put(key, value) } }
 *
 * Pages — no JavaScript; all of it works in the stock PSP browser
 *   GET  /  (worker) and /c                home: type a code to receive, or pick files to send
 *   GET  /c/r?code=NNNNNN                  ask for the files of a session → /c/t/…
 *   GET  /c/t/CODE/TICKET                  receiver: waiting, or the files with download links
 *   GET  /c/d/CODE/TICKET/I/NAME           download (Range requests resume)
 *   POST /c/send  (multipart/form-data)    an old device sends files → /c/s/…
 *   GET  /c/s/CODE/TICKET                  old sender: the code, requests to allow or deny
 *   POST /c/s/CODE/TICKET/allow|deny|end
 *
 * Modern devices (app.js)
 *   sender   ← {type:"classic-join",id,dev}            an old device asks for the sender's files
 *   sender   → {type:"classic-allow",id,files:[{name,size,type}]} | {type:"classic-deny",id}
 *   sender   ← {type:"classic-allowed",id,stored:[bytes already on the server, per file]}
 *   sender   → POST /h/cput?code=N  body [u32 n][{role:"send",token,i,off}][bytes]  → {stored,done}
 *   sender   ← {type:"classic-got",id,i} | {type:"classic-error",message}
 *   receiver of an old device: "joined" carries classic:{dev,state,files[,ticket]},
 *            later {type:"classic-ready",ticket,files} or {type:"classic-denied"}
 */

export const CLASSIC = {
  CHUNK: 1 << 20,                         // bytes per stored row (rows may hold 2 MB at most)
  PIECE: 4 << 20,                         // largest upload piece from the app
  MAX_FILES: 50,
  MAX_TOTAL: 2 * 1024 * 1024 * 1024,      // bytes per session
  MAX_RX: 8,                              // devices that may ask for the files of one session
  TTL_MS: 30 * 60 * 1000,                 // kept this long after the last activity…
  TOUCH_MS: 60 * 1000,                    // (to the minute)
  MAX_AGE_MS: 3 * 60 * 60 * 1000,         // …and never longer than this
  REFRESH_S: 5,                           // waiting pages reload themselves this often
  POST_LIMIT_TEXT: '100 MB',              // Cloudflare's free plan accepts requests up to this size
  APP_URL: 'https://demon202.github.io/QSend/',
};

const te = new TextEncoder();
const CRLF = te.encode('\r\n');
const CRLFCRLF = te.encode('\r\n\r\n');

let randomBytes = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));
/** Node 18 has no global crypto: the Node server passes its own source of random bytes. */
export function useRandom(fn) { randomBytes = fn; }

export function randomToken() {
  let s = '';
  const b = randomBytes(18);
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function shortId() {
  return randomToken().slice(0, 10);
}

export function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export class ClassicError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status || 400;
  }
}

// ── Routing ───────────────────────────────────────────────────────

/** Which Classic page a path is, or null. "/" is only routed here by the worker. */
export function classicPath(pathname) {
  if (pathname === '/' || pathname === '/c' || pathname === '/c/') return { page: 'home' };
  if (pathname === '/c/r') return { page: 'join' };
  if (pathname === '/c/send') return { page: 'send' };
  let m = /^\/c\/t\/(\d{6})\/([A-Za-z0-9_-]{24})$/.exec(pathname);
  if (m) return { page: 'rx', code: m[1], ticket: m[2] };
  m = /^\/c\/d\/(\d{6})\/([A-Za-z0-9_-]{24})\/(\d{1,3})(?:\/[^/]*)?$/.exec(pathname);
  if (m) return { page: 'dl', code: m[1], ticket: m[2], i: Number(m[3]) };
  m = /^\/c\/s\/(\d{6})\/([A-Za-z0-9_-]{24})(?:\/(allow|deny|end))?$/.exec(pathname);
  if (m) return { page: m[3] ? 'act' : 'tx', code: m[1], ticket: m[2], action: m[3] || null };
  return null;
}

/** The code someone typed ("123 456", "123-456") or null. */
export function typedCode(text) {
  const digits = String(text || '').replace(/\D/g, '');
  return /^\d{6}$/.test(digits) ? digits : null;
}

// ── Device names (shown to the device that has to allow it) ──────

export function deviceName(ua) {
  const s = String(ua || '');
  if (/Tilefinch/i.test(s)) return 'PSP (Tilefinch)';
  if (/PlayStation Portable|\bPSP\b/i.test(s)) return 'PSP';
  if (/PlayStation Vita/i.test(s)) return 'PS Vita';
  if (/PlayStation/i.test(s)) return 'PlayStation';
  if (/Nintendo 3DS/i.test(s)) return 'Nintendo 3DS';
  if (/Nintendo/i.test(s)) return 'Nintendo console';
  let m = /(iPhone|iPad|iPod)[^)]*?OS (\d+)[_.](\d+)/.exec(s);
  if (m) return m[1] + ' (iOS ' + m[2] + '.' + m[3] + ')';
  if (/iPhone|iPad|iPod/.test(s)) return /iPad/.test(s) ? 'iPad' : 'iPhone';
  m = /Android (\d+(?:\.\d+)?)/.exec(s);
  if (m) return 'Android ' + m[1] + ' device';
  if (/Kindle|Silk\//.test(s)) return 'Kindle';
  if (/Windows Phone/.test(s)) return 'Windows Phone';
  if (/KAIOS/i.test(s)) return 'KaiOS phone';
  if (/Opera Mini/.test(s)) return 'Opera Mini';
  if (/Windows/.test(s)) return 'Windows PC';
  if (/Macintosh|Mac OS X/.test(s)) return 'Mac';
  if (/CrOS/.test(s)) return 'Chromebook';
  if (/Linux/.test(s)) return 'Linux PC';
  return 'device';
}

// ── Small helpers ─────────────────────────────────────────────────

function esc(text) {
  return String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

export function fmtBytes(n) {
  if (!(n >= 0)) return '?';
  if (n < 1024) return n + ' B';
  const u = ['KB', 'MB', 'GB', 'TB'];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return (v >= 100 ? Math.round(v) : v.toFixed(1)) + ' ' + u[i];
}

function fmtCode(code) {
  return code.slice(0, 3) + ' ' + code.slice(3);
}

/** A file name that is safe on any file system (FAT on a PSP Memory Stick included). */
export function cleanName(name) {
  let n = String(name || '').replace(/\\/g, '/');
  n = n.slice(n.lastIndexOf('/') + 1);
  n = n.replace(/[\u0000-\u001f\u007f<>:"|?*]/g, '_').replace(/^[.\s]+/, '').trim();
  if (n.length > 180) {
    const dot = n.lastIndexOf('.');
    const ext = dot > 0 && n.length - dot <= 12 ? n.slice(dot) : '';
    n = n.slice(0, 180 - ext.length) + ext;
  }
  return n || 'file';
}

const TYPES = {
  jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', gif: 'image/gif', bmp: 'image/bmp', tif: 'image/tiff', tiff: 'image/tiff',
  mp3: 'audio/mpeg', m4a: 'audio/mp4', aac: 'audio/aac', wav: 'audio/wav', wma: 'audio/x-ms-wma', oma: 'audio/x-oma', at3: 'audio/x-at3',
  mp4: 'video/mp4', m4v: 'video/mp4', avi: 'video/x-msvideo', mov: 'video/quicktime', '3gp': 'video/3gpp',
  pdf: 'application/pdf', zip: 'application/zip', rar: 'application/x-rar-compressed', '7z': 'application/x-7z-compressed', txt: 'text/plain',
};

/**
 * The Content-Type a download is served with. The PSP sorts downloads into
 * folders by type (pictures → PICTURE, music → MUSIC, videos → VIDEO, the rest
 * → PSP/COMMON); anything that a browser could run (HTML, SVG…) is served as
 * plain bytes.
 */
export function mimeFor(name) {
  const m = /\.([A-Za-z0-9]{1,5})$/.exec(name || '');
  return (m && TYPES[m[1].toLowerCase()]) || 'application/octet-stream';
}

function disposition(name, inline) {
  const ascii = name.replace(/[^\x20-\x7e]/g, '_').replace(/["\\]/g, '_');
  const utf8 = encodeURIComponent(name).replace(/['()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
  return (inline ? 'inline' : 'attachment') + '; filename="' + ascii + '"; filename*=UTF-8\'\'' + utf8;
}

/**
 * Safari before iOS 13 can't save downloads at all, but it can show pictures,
 * videos, music and PDFs, and offers "Save Image" / "Open in…" there.
 */
function showInline(ua, type) {
  return /iPhone|iPad|iPod/.test(ua || '') && /^(image|video|audio)\/|^application\/pdf$/.test(type);
}

function chunkKey(i, n) {
  return 'cf:' + i + ':' + n;
}

function concat(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

/** First index of `needle` in `hay` at or after `from`, or -1. */
function find(hay, needle, from) {
  const first = needle[0];
  const last = hay.length - needle.length;
  let i = from;
  while (i <= last) {
    i = hay.indexOf(first, i);
    if (i === -1 || i > last) return -1;
    let k = 1;
    while (k < needle.length && hay[i + k] === needle[k]) k++;
    if (k === needle.length) return i;
    i++;
  }
  return -1;
}

function decodeText(bytes) {
  try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch (e) { /* not UTF-8 */ }
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return s;
}

// ── Pages ─────────────────────────────────────────────────────────

const CSS = 'body{margin:0;padding:6px 10px;background:#0b1424;color:#e8eefc;font-family:Arial,Helvetica,sans-serif;font-size:16px;line-height:1.35}'
  + 'h1{font-size:20px;margin:2px 0 8px;color:#5fe1ff}h2{font-size:17px;margin:12px 0 4px}'
  + 'a{color:#5fe1ff}p{margin:6px 0}small,.dim{color:#9fb0cf;font-size:13px}'
  + '.box{border:1px solid #2a3a5c;background:#101c33;padding:6px 8px;margin:8px 0}'
  + '.code{font-size:34px;font-weight:bold;letter-spacing:3px;color:#fff}'
  + '.warn{color:#ffd166}.ok{color:#7cf0a8}.err{color:#ff9a9a}'
  + 'input.t{font-size:24px;width:7em}input.b{font-size:18px;padding:4px 14px}'
  + '.file{margin:5px 0}.big{font-size:18px}';

function page(title, body, o) {
  const opts = o || {};
  return '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN" "http://www.w3.org/TR/html4/loose.dtd">\n'
    + '<html lang="en"><head><meta http-equiv="Content-Type" content="text/html; charset=utf-8">'
    + '<meta name="viewport" content="width=device-width, initial-scale=1">'
    + (opts.refresh ? '<meta http-equiv="refresh" content="' + opts.refresh + '">' : '')
    + '<meta name="robots" content="noindex">'
    + '<title>' + esc(title) + '</title><style>' + CSS + '</style></head><body>'
    + '<h1>QSend Classic</h1>'
    + (opts.insecure ? '<p class="warn"><small>Plain http:// connection: these files are not encrypted on the way. Use https:// if this device can.</small></p>' : '')
    + body
    + '<p class="dim"><small>QSend Classic is for old devices. Files go through the QSend server and are not end-to-end encrypted. They are deleted once the session ends (after 30 minutes without activity at the latest).</small></p>'
    + '</body></html>';
}

function headersHtml(extra) {
  return Object.assign({
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'X-Frame-Options': 'DENY',
    'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  }, extra || {});
}

export function htmlResponse(markup, status, extra) {
  return new Response(markup, { status: status || 200, headers: headersHtml(extra) });
}

function redirect(location) {
  // 302 rather than 303: some very old browsers only know 302 (and turn the POST into a GET).
  return new Response(null, { status: 302, headers: { Location: location, 'Cache-Control': 'no-store' } });
}

/** A short page that explains a problem. */
export function classicProblem(text, status, view) {
  const v = view || {};
  return htmlResponse(page('QSend Classic', '<p class="err big">' + esc(text) + '</p><p><a href="' + esc((v.base || '') + '/c') + '">Back to QSend Classic</a></p>', v), status || 400);
}

function endedPage(view) {
  return classicProblem('This session has ended (it expired, or the other device closed it). The files were deleted from the server.', 410, view);
}

/** Home page: receive with a code, or send files. */
export function classicHome(view) {
  const v = view || {};
  const base = v.base || '';
  const inputs = [1, 2, 3, 4].map((n) => '<input type="file" name="f' + n + '"><br>').join('');
  const body = '<div class="box"><h2>Receive files</h2>'
    + '<form method="get" action="' + esc(base + '/c/r') + '">'
    + '<p>Code from the other device:<br><input class="t" type="text" name="code" maxlength="7" size="7" inputmode="numeric" autocomplete="off"> '
    + '<input class="b" type="submit" value="Receive"></p></form></div>'
    + '<div class="box"><h2>Send files</h2>'
    + '<form method="post" enctype="multipart/form-data" action="' + esc(base + '/c/send') + '">'
    + '<p>' + inputs + '<small>Up to ' + CLASSIC.POST_LIMIT_TEXT + ' in total. On a PSP you can pick files from PSP/COMMON, PICTURE, DCIM and PSP/PHOTO.</small></p>'
    + '<p><input class="b" type="submit" value="Send"></p></form></div>'
    + '<p class="dim"><small>Modern phone or computer? Use the encrypted QSend app instead: <a href="' + esc(CLASSIC.APP_URL) + '">' + esc(CLASSIC.APP_URL.replace(/^https:\/\//, '').replace(/\/$/, '')) + '</a></small></p>';
  return htmlResponse(page('QSend Classic', body, v));
}

function publicFiles(c) {
  return c.files.map((f, i) => ({ i, name: f.name, size: f.size, done: !!f.done }));
}

function fileLinks(c, code, rx, base) {
  if (!c.files.length) return '<p>Waiting for the files…</p>';
  return c.files.map((f, i) => {
    if (!f.done) {
      const pct = f.size ? Math.floor((f.stored / f.size) * 100) : 0;
      return '<div class="file">' + esc(f.name) + ' <span class="dim">' + fmtBytes(f.size) + ' · uploading ' + pct + '%</span></div>';
    }
    const href = base + '/c/d/' + code + '/' + rx.ticket + '/' + i + '/' + encodeURIComponent(f.name);
    return '<div class="file big"><a href="' + esc(href) + '">' + esc(f.name) + '</a> <span class="dim">' + fmtBytes(f.size) + '</span>'
      + (rx.got && rx.got[i] ? ' <span class="ok">✓ downloaded</span>' : '') + '</div>';
  }).join('');
}

// ── Room state ────────────────────────────────────────────────────

function newClassic(src) {
  return { src, files: [], rx: [], active: src === 'classic', uploading: false };
}

/**
 * Activity keeps a Classic session alive (TTL_MS), up to MAX_AGE_MS after it started. In steps of a
 * minute: waiting pages reload every few seconds, and each change is written to storage. Returns
 * whether there is something to save.
 */
function touch(room, now) {
  const until = Math.min(now + CLASSIC.TTL_MS, room.createdAt + CLASSIC.MAX_AGE_MS);
  if (until - (room.expiresAt || 0) < CLASSIC.TOUCH_MS) return false;
  room.expiresAt = until;
  return true;
}

function findRx(c, ticket) {
  return c.rx.find((r) => safeEqual(r.ticket, ticket)) || null;
}

async function save(ctx, room) {
  if (!ctx.alive(room)) return false;
  await ctx.putRoom(room);
  await ctx.armAlarm(room);
  return true;
}

/** A device finished downloading file i. */
async function markGot(ctx, room, rx, i) {
  if (!ctx.alive(room)) return;
  rx.got = rx.got || [];
  if (rx.got[i]) return;
  rx.got[i] = true;
  await ctx.putRoom(room);
  if (room.classic.src === 'app') await ctx.deliver('sender', { type: 'classic-got', id: rx.id, i }, room);
}

/** Streams bytes [start, end] of file i from storage. */
function fileStream(ctx, i, start, end, onDone) {
  let pos = start;
  return new ReadableStream({
    async pull(controller) {
      if (pos > end) {
        controller.close();
        if (onDone) await onDone().catch(() => {});
        return;
      }
      const n = Math.floor(pos / CLASSIC.CHUNK);
      let chunk = await ctx.store.get(chunkKey(i, n));
      if (!chunk) {
        controller.error(new Error('file data missing'));
        return;
      }
      if (!(chunk instanceof Uint8Array)) chunk = new Uint8Array(chunk);
      const from = pos - n * CLASSIC.CHUNK;
      const to = Math.min(chunk.length, end - n * CLASSIC.CHUNK + 1);
      if (to <= from) {
        controller.error(new Error('file data truncated'));
        return;
      }
      controller.enqueue(chunk.subarray(from, to));
      pos = n * CLASSIC.CHUNK + to;
    },
  });
}

/** A stream with a known length, so the response carries Content-Length (old browsers like that better). */
function sized(stream, length) {
  if (typeof FixedLengthStream === 'function') {
    const fixed = new FixedLengthStream(length);
    stream.pipeTo(fixed.writable).catch(() => {});
    return fixed.readable;
  }
  return stream;
}

/** Collects a file's bytes into 1 MiB rows. */
function fileWriter(ctx, room, f, i, limits) {
  let buf = new Uint8Array(CLASSIC.CHUNK);
  let fill = 0;
  let n = 0;
  const flush = async () => {
    if (!ctx.alive(room)) throw new ClassicError('The session ended during the upload.', 410);
    await ctx.store.put(chunkKey(i, n++), fill === CLASSIC.CHUNK ? buf : buf.slice(0, fill));
    if (n % 8 === 0 && ctx.store.sync) await ctx.store.sync(); // keep written rows from piling up in memory
    buf = new Uint8Array(CLASSIC.CHUNK);
    fill = 0;
  };
  return {
    async write(bytes) {
      limits.total += bytes.length;
      if (limits.total > CLASSIC.MAX_TOTAL) throw new ClassicError('That is too much data for one session (' + fmtBytes(CLASSIC.MAX_TOTAL) + ' at most).', 413);
      let off = 0;
      while (off < bytes.length) {
        const take = Math.min(CLASSIC.CHUNK - fill, bytes.length - off);
        buf.set(bytes.subarray(off, off + take), fill);
        fill += take;
        off += take;
        f.stored += take;
        if (fill === CLASSIC.CHUNK) await flush();
      }
    },
    async close() {
      if (fill) await flush();
      f.size = f.stored;
      f.done = true;
      room.classic.bytes = (room.classic.bytes || 0) + f.size;
    },
  };
}

// ── multipart/form-data, streamed ─────────────────────────────────

function parseHeaders(bytes) {
  const out = {};
  const lines = decodeText(bytes).split('\r\n');
  for (let k = 0; k < lines.length; k++) {
    const line = lines[k];
    const c = line.indexOf(':');
    if (c > 0) out[line.slice(0, c).trim().toLowerCase()] = line.slice(c + 1).trim();
  }
  return out;
}

function dispositionParams(value) {
  const out = {};
  const re = /;\s*([^=;\s]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^;]*))/g;
  let m;
  while ((m = re.exec(value || ''))) {
    const key = m[1].toLowerCase();
    let val = m[2] !== undefined ? m[2].replace(/\\(.)/g, '$1') : m[3].trim();
    if (key.endsWith('*')) {
      const ext = /^[\w-]+'[^']*'(.*)$/.exec(val);
      if (ext) {
        try { val = decodeURIComponent(ext[1]); } catch (e) { val = ext[1]; }
        out[key.slice(0, -1)] = val;
      }
      continue;
    }
    if (!(key in out)) out[key] = val;
  }
  return out;
}

/**
 * Reads a multipart/form-data body part by part without buffering it.
 * onPart({name, filename, type}) returns a writer {write(bytes), close()} or
 * null to skip the part.
 */
export async function readMultipart(body, contentType, onPart) {
  const m = /boundary=(?:"([^"]{1,200})"|([^;\s,]{1,200}))/i.exec(contentType || '');
  if (!/^multipart\/form-data/i.test(contentType || '') || !m || !body) throw new ClassicError('The upload could not be read. Please try again.');
  const delim = te.encode('\r\n--' + (m[1] || m[2]));
  const reader = body.getReader();
  let buf = CRLF; // the first boundary line has no CRLF in front; pretend it has
  let ended = false;
  const fill = async () => {
    if (ended) return false;
    const r = await reader.read();
    if (r.done) { ended = true; return false; }
    const chunk = r.value instanceof Uint8Array ? r.value : new Uint8Array(r.value);
    buf = buf.length ? concat(buf, chunk) : chunk;
    return true;
  };
  const early = () => new ClassicError('The upload was interrupted. Please try again.');
  try {
    let at;
    while ((at = find(buf, delim, 0)) === -1) {
      if (buf.length > delim.length) buf = buf.subarray(buf.length - delim.length);
      if (!(await fill())) throw early();
    }
    buf = buf.subarray(at + delim.length);
    for (;;) {
      while (buf.length < 2) if (!(await fill())) throw early();
      if (buf[0] === 45 && buf[1] === 45) break; // "--": that was the last part
      let eol;
      while ((eol = find(buf, CRLF, 0)) === -1) {
        if (buf.length > 1024 || !(await fill())) throw early();
      }
      buf = buf.subarray(eol + 2);
      while (buf.length < 2) if (!(await fill())) throw early();
      let headers = {};
      if (buf[0] === 13 && buf[1] === 10) {
        buf = buf.subarray(2); // a part without headers
      } else {
        let end;
        while ((end = find(buf, CRLFCRLF, 0)) === -1) {
          if (buf.length > 16384) throw new ClassicError('The upload could not be read.');
          if (!(await fill())) throw early();
        }
        headers = parseHeaders(buf.subarray(0, end));
        buf = buf.subarray(end + 4);
      }
      const params = dispositionParams(headers['content-disposition']);
      const writer = await onPart({ name: params.name || '', filename: params.filename, type: headers['content-type'] || '' });
      for (;;) {
        const d = find(buf, delim, 0);
        if (d !== -1) {
          if (writer && d) await writer.write(buf.subarray(0, d));
          buf = buf.subarray(d + delim.length);
          break;
        }
        const keep = Math.min(buf.length, delim.length - 1);
        const out = buf.length - keep;
        if (writer && out) await writer.write(buf.subarray(0, out));
        buf = buf.subarray(out);
        if (!(await fill())) throw early();
      }
      if (writer) await writer.close();
    }
  } finally {
    try { await reader.cancel(); } catch (e) { /* done anyway */ }
  }
}

// ── Requests that need a room ─────────────────────────────────────

function viewOf(request) {
  const base = request.headers.get('X-QSend-Base') || '';
  return {
    base,
    home: request.headers.get('X-QSend-Home') || base.replace(/^https?:\/\//, ''),
    insecure: request.headers.get('X-QSend-Secure') === '0',
  };
}

/**
 * A Classic request for one room. `sub` is the page's path ("/c/t/…"), or
 * "/reserve" / "/upload" for the two steps of an old device's upload.
 */
export async function classicInRoom(request, sub, query, ctx) {
  const now = ctx.now();
  const view = viewOf(request);
  const ua = request.headers.get('User-Agent') || '';
  let room = await ctx.getRoom();
  if (room && now >= room.expiresAt) {
    await ctx.destroy('expired');
    room = null;
  }

  // An old device sends files, step 1: a new room (the code is picked by the caller).
  if (sub === '/reserve') {
    if (room) return new Response('busy', { status: 409 });
    room = ctx.newRoom(query.get('code'), now);
    room.classic = newClassic('classic');
    room.classic.dev = deviceName(ua);
    room.classic.senderTicket = randomToken();
    room.classic.uploading = true;
    room.expiresAt = now + CLASSIC.TTL_MS;
    await ctx.putRoom(room);
    await ctx.armAlarm(room);
    return new Response(JSON.stringify({ code: room.code, ticket: room.classic.senderTicket }), { headers: { 'Content-Type': 'application/json' } });
  }

  // Step 2: the files, straight from the form into storage.
  if (sub === '/upload') {
    const c = room && room.classic;
    if (!c || c.src !== 'classic' || !c.uploading || !safeEqual(query.get('ticket') || '', c.senderTicket)) return classicProblem('This upload is not valid any more. Please try again.', 409, view);
    const limits = { total: 0 };
    try {
      await readMultipart(request.body, request.headers.get('Content-Type'), async (part) => {
        if (!part.filename) return null; // a file field left empty, or a text field
        if (c.files.length >= CLASSIC.MAX_FILES) throw new ClassicError('Too many files (' + CLASSIC.MAX_FILES + ' at most).', 413);
        const f = { name: cleanName(part.filename), size: 0, stored: 0, done: false };
        c.files.push(f);
        return fileWriter(ctx, room, f, c.files.length - 1, limits);
      });
    } catch (e) {
      if (ctx.alive(room)) await ctx.destroy('failed');
      return classicProblem(e instanceof ClassicError ? e.message : 'The upload failed. Please try again.', e instanceof ClassicError ? e.status : 400, view);
    }
    if (!ctx.alive(room)) return endedPage(view);
    if (!c.files.length) {
      await ctx.destroy('failed');
      return classicProblem('Choose at least one file to send.', 400, view);
    }
    c.uploading = false;
    touch(room, now);
    await save(ctx, room);
    return redirect(view.base + '/c/s/' + room.code + '/' + c.senderTicket);
  }

  const route = classicPath(sub);
  if (!route || route.page === 'home' || route.page === 'send') return classicProblem('Page not found.', 404, view);

  if (route.page === 'join') {
    const code = typedCode(query.get('code'));
    if (!room) return classicProblem('There is no session with the code ' + (code ? fmtCode(code) : '') + '. Check the code, or ask for a new one.', 404, view);
    if (!room.classic) room.classic = newClassic('app');
    const c = room.classic;
    // A modern receiver already has an end-to-end encrypted connection to the sender.
    if (c.src === 'app' && room.receiverToken) return classicProblem('Another device is already connected with this code. Ask for a new code.', 409, view);
    if (c.rx.filter((r) => r.state !== 'denied').length >= CLASSIC.MAX_RX || c.rx.length >= 4 * CLASSIC.MAX_RX) {
      return classicProblem('Too many devices have asked for these files. Ask for a new code.', 409, view);
    }
    const rx = { id: shortId(), ticket: randomToken(), kind: 'classic', dev: deviceName(ua), state: 'pending', at: now, got: [] };
    c.rx.push(rx);
    if (c.active) touch(room, now);
    await save(ctx, room);
    if (c.src === 'app') await ctx.deliver('sender', { type: 'classic-join', id: rx.id, dev: rx.dev }, room);
    return redirect(view.base + '/c/t/' + room.code + '/' + rx.ticket);
  }

  if (!room) return endedPage(view);
  const c = room.classic;
  if (!c) return classicProblem('This link is not valid.', 404, view);

  if (route.page === 'rx') {
    const rx = findRx(c, route.ticket);
    if (!rx) return classicProblem('This link is not valid.', 404, view);
    if (c.active && touch(room, now)) await save(ctx, room);
    const who = c.src === 'app' ? 'the sending device' : 'the other device (' + esc(c.dev || 'old device') + ')';
    if (rx.state === 'denied') return htmlResponse(page('Declined', '<p class="err big">The other device declined.</p><p><a href="' + esc(view.base + '/c') + '">Back to QSend Classic</a></p>', view));
    if (rx.state === 'pending') {
      const slow = now - rx.at > 90 * 1000;
      const body = '<p class="big">Waiting for ' + who + ' to allow this one…</p>'
        + (c.src === 'app' ? '<p>On the other device, QSend asks whether to send the files to this ' + esc(rx.dev) + '. Tap <b>Allow</b> there.</p>'
          : '<p>On the other device, press <b>Allow</b> next to this ' + esc(rx.dev) + '.</p>')
        + (slow && c.src === 'app' ? '<p class="warn">Still waiting? QSend on the other device needs version 2.1 or newer: reload it there.</p>' : '')
        + '<p><a href="' + esc(view.base + '/c/t/' + room.code + '/' + rx.ticket) + '">Refresh</a></p>';
      return htmlResponse(page('Waiting…', body, Object.assign({ refresh: CLASSIC.REFRESH_S }, view)));
    }
    const waiting = !c.files.length || c.files.some((f) => !f.done);
    const body = '<p class="big">Files from ' + who + ':</p>' + fileLinks(c, room.code, rx, view.base)
      + (waiting ? '<p class="dim">This page updates by itself until every file is ready. <a href="' + esc(view.base + '/c/t/' + room.code + '/' + rx.ticket) + '">Refresh</a></p>'
        : '<p class="dim">Select a file to download it. On a PSP, pictures go to PICTURE, music to MUSIC, videos to VIDEO, everything else to PSP/COMMON.</p>');
    return htmlResponse(page('Files', body, Object.assign({ refresh: waiting ? CLASSIC.REFRESH_S : 0 }, view)));
  }

  if (route.page === 'dl') {
    const rx = findRx(c, route.ticket);
    if (!rx || rx.state !== 'allowed') return classicProblem('This download link is not valid any more.', 404, view);
    const f = c.files[route.i];
    if (!f || !f.done) return classicProblem('This file is not ready yet. Go back and wait until it shows as a link.', 404, view);
    let start = 0;
    let end = f.size - 1;
    let status = 200;
    const range = /^bytes=(\d*)-(\d*)$/.exec((request.headers.get('Range') || '').trim());
    if (range && (range[1] || range[2]) && f.size > 0) {
      if (range[1]) {
        start = Number(range[1]);
        end = range[2] ? Math.min(Number(range[2]), f.size - 1) : f.size - 1;
      } else {
        start = Math.max(0, f.size - Number(range[2]));
      }
      if (start > end || start >= f.size) return new Response(null, { status: 416, headers: { 'Content-Range': 'bytes */' + f.size, 'Cache-Control': 'no-store' } });
      status = 206;
    }
    const length = f.size ? end - start + 1 : 0;
    const type = mimeFor(f.name);
    const headers = {
      'Content-Type': type,
      'Content-Disposition': disposition(f.name, showInline(ua, type)),
      'Content-Length': String(length),
      'Accept-Ranges': 'bytes',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "sandbox; default-src 'none'",
    };
    if (status === 206) headers['Content-Range'] = 'bytes ' + start + '-' + end + '/' + f.size;
    if (touch(room, now)) await save(ctx, room);
    if (request.method === 'HEAD') return new Response(null, { status, headers });
    if (!length) {
      await markGot(ctx, room, rx, route.i);
      return new Response(null, { status, headers });
    }
    const finished = end === f.size - 1 ? () => markGot(ctx, room, rx, route.i) : null;
    return new Response(sized(fileStream(ctx, route.i, start, end, finished), length), { status, headers });
  }

  // The old device that sent the files.
  if (c.src !== 'classic' || !safeEqual(route.ticket, c.senderTicket)) return classicProblem('This link is not valid.', 404, view);
  const self = view.base + '/c/s/' + room.code + '/' + c.senderTicket;

  if (route.page === 'act') {
    if (request.method !== 'POST') return redirect(self);
    if (route.action === 'end') {
      await ctx.destroy('closed');
      return htmlResponse(page('Session ended', '<p class="ok big">Session ended. The files were deleted from the server.</p><p><a href="' + esc(view.base + '/c') + '">Back to QSend Classic</a></p>', view));
    }
    const form = new URLSearchParams((await request.text()).slice(0, 2048));
    const rx = c.rx.find((r) => r.id === form.get('id'));
    if (rx && rx.state === 'pending') {
      rx.state = route.action === 'allow' ? 'allowed' : 'denied';
      touch(room, now);
      await save(ctx, room);
      if (rx.kind === 'app') {
        await ctx.deliver('receiver', rx.state === 'allowed'
          ? { type: 'classic-ready', ticket: rx.ticket, files: publicFiles(c) }
          : { type: 'classic-denied' }, room);
      }
    }
    return redirect(self);
  }

  // route.page === 'tx': the old sender's own page
  if (touch(room, now)) await save(ctx, room);
  const pending = c.rx.filter((r) => r.state === 'pending');
  const allowed = c.rx.filter((r) => r.state === 'allowed');
  const host = view.home || (view.base || '').replace(/^https?:\/\//, '');
  let body = '<p>Your code:</p><div class="code">' + fmtCode(room.code) + '</div>'
    + '<p>On the other device, open QSend and enter this code:<br><small>• phone or computer: ' + esc(CLASSIC.APP_URL.replace(/^https:\/\//, '').replace(/\/$/, ''))
    + '<br>• old device: ' + esc(host || 'this site') + '</small></p>';
  body += '<h2>' + c.files.length + (c.files.length === 1 ? ' file' : ' files') + ' · ' + fmtBytes(c.bytes || 0) + '</h2>'
    + c.files.map((f) => '<div class="file">' + esc(f.name) + ' <span class="dim">' + fmtBytes(f.size) + '</span></div>').join('');
  if (pending.length) {
    body += '<h2 class="warn">Wants your files:</h2>' + pending.map((r) => '<div class="box">' + esc(r.dev) + (r.kind === 'app' ? ' (QSend app)' : '')
      + '<form method="post" action="' + esc(self + '/allow') + '"><input type="hidden" name="id" value="' + esc(r.id) + '"><input class="b" type="submit" value="Allow"></form>'
      + '<form method="post" action="' + esc(self + '/deny') + '"><input type="hidden" name="id" value="' + esc(r.id) + '"><input class="b" type="submit" value="Deny"></form></div>').join('');
  }
  if (allowed.length) {
    body += '<h2>Allowed</h2>' + allowed.map((r) => {
      const got = (r.got || []).filter(Boolean).length;
      return '<div class="file">' + esc(r.dev) + (r.kind === 'app' ? ' (QSend app)' : '') + ' <span class="' + (r.kind !== 'app' && got >= c.files.length ? 'ok' : 'dim') + '">'
        + (r.kind === 'app' ? 'can download now' : 'downloaded ' + got + '/' + c.files.length) + '</span></div>';
    }).join('');
  }
  if (!pending.length && !allowed.length) body += '<p class="dim">Nobody has entered the code yet. This page updates by itself.</p>';
  body += '<p><a href="' + esc(self) + '">Refresh</a></p>'
    + '<form method="post" action="' + esc(self + '/end') + '"><input class="b" type="submit" value="End session and delete the files"></form>';
  // No automatic reload while a request is waiting: it would move the cursor away from the buttons.
  return htmlResponse(page('Your code ' + fmtCode(room.code), body, Object.assign({ refresh: pending.length ? 0 : CLASSIC.REFRESH_S }, view)));
}

// ── Modern devices ────────────────────────────────────────────────

/** {type:"classic-allow"|"classic-deny"} from the modern sender. */
export async function classicMessage(role, msg, ctx, room) {
  const c = room.classic;
  if (role !== 'sender' || !c || c.src !== 'app' || !msg || typeof msg.id !== 'string') return;
  const rx = c.rx.find((r) => r.id === msg.id);
  if (!rx || rx.state !== 'pending') return;
  if (msg.type === 'classic-deny') {
    rx.state = 'denied';
    await save(ctx, room);
    return;
  }
  if (msg.type !== 'classic-allow') return;
  const refuse = async (message) => {
    rx.state = 'denied';
    await save(ctx, room);
    await ctx.deliver('sender', { type: 'classic-error', id: rx.id, message }, room);
  };
  if (room.receiverToken) return refuse('Another device is already connected with this code.');
  if (!c.files.length) {
    const list = Array.isArray(msg.files) ? msg.files : [];
    if (!list.length || list.length > CLASSIC.MAX_FILES) return refuse('Old devices can get between 1 and ' + CLASSIC.MAX_FILES + ' files per session.');
    const files = [];
    let total = 0;
    for (const f of list) {
      const size = Number(f && f.size);
      if (!Number.isSafeInteger(size) || size < 0) return refuse('A file has an invalid size.');
      total += size;
      files.push({ name: cleanName(f.name), size, stored: 0, done: size === 0 });
    }
    if (total > CLASSIC.MAX_TOTAL) return refuse('That is too much for an old device in one session (' + fmtBytes(CLASSIC.MAX_TOTAL) + ' at most).');
    c.files = files;
    c.bytes = total;
  }
  c.active = true;
  rx.state = 'allowed';
  touch(room, ctx.now());
  await save(ctx, room);
  // The sender uploads once, from where the server is (after a reconnect, part may be there already).
  await ctx.deliver('sender', { type: 'classic-allowed', id: rx.id, stored: c.files.map((f) => f.stored) }, room);
}

/** POST /h/cput: a piece of a file from the modern sender, for the old devices it allowed. */
export async function classicPiece(request, ctx) {
  const reply = (obj, status) => new Response(JSON.stringify(obj), { status: status || 200, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
  const buf = new Uint8Array(await request.arrayBuffer());
  if (buf.length > CLASSIC.PIECE + 65536) return reply({ error: 'Request too large.', code: 'bad-request' }, 413);
  const n = buf.length >= 4 ? new DataView(buf.buffer, buf.byteOffset, buf.byteLength).getUint32(0) : -1;
  if (n < 2 || n > 4096 || 4 + n > buf.length) return reply({ error: 'Bad request.', code: 'bad-request' }, 400);
  let head = null;
  try { head = JSON.parse(new TextDecoder().decode(buf.subarray(4, 4 + n))); } catch (e) { head = null; }
  if (!head || typeof head !== 'object') return reply({ error: 'Bad request.', code: 'bad-request' }, 400);
  const room = await ctx.getRoom();
  if (!room || ctx.now() >= room.expiresAt) {
    if (room) await ctx.destroy('expired');
    return reply({ gone: true, error: 'This session has ended.' });
  }
  if (!ctx.authorized(room, 'sender', head.token)) return reply({ error: 'This session can no longer be resumed. Start a new one.', code: 'bad-token' }, 403);
  const c = room.classic;
  if (!c || c.src !== 'app' || !c.active) return reply({ error: 'No old device is waiting for these files.', code: 'bad-request' }, 409);
  const f = c.files[Number(head.i)];
  const off = Number(head.off);
  if (!f || !Number.isSafeInteger(off) || off < 0) return reply({ error: 'Bad request.', code: 'bad-request' }, 400);
  const data = buf.subarray(4 + n);
  if (off < f.stored || f.done) return reply({ stored: f.stored, done: f.done }); // a retried piece that already arrived
  const aligned = off % CLASSIC.CHUNK === 0 && (data.length % CLASSIC.CHUNK === 0 || off + data.length === f.size);
  if (off !== f.stored || !aligned || off + data.length > f.size || (!data.length && f.size)) return reply({ stored: f.stored, done: f.done, code: 'offset' }, 409);
  for (let p = 0; p < data.length; p += CLASSIC.CHUNK) {
    await ctx.store.put(chunkKey(Number(head.i), (off + p) / CLASSIC.CHUNK), data.slice(p, p + CLASSIC.CHUNK));
  }
  f.stored = off + data.length;
  if (f.stored === f.size) f.done = true;
  touch(room, ctx.now());
  await save(ctx, room);
  return reply({ stored: f.stored, done: f.done });
}

/**
 * A modern device joins a session whose files come from an old device. It is
 * paired as usual (for its mailbox); this adds its request to the old
 * device's list and returns the "classic" part of the "joined" answer.
 */
export async function classicAppJoin(room, ctx, ua) {
  const c = room.classic;
  const now = ctx.now();
  let rx = c.rx.find((r) => r.kind === 'app');
  if (!rx) {
    rx = { id: shortId(), ticket: randomToken(), kind: 'app', dev: deviceName(ua), state: 'pending', at: now, got: [] };
    c.rx.push(rx);
  }
  // Pairing gave the room the 3-hour limit of a live session; Classic sessions keep their own.
  room.expiresAt = Math.min(now + CLASSIC.TTL_MS, room.createdAt + CLASSIC.MAX_AGE_MS);
  await save(ctx, room);
  const info = { dev: c.dev || 'old device', state: rx.state, files: publicFiles(c) };
  if (rx.state === 'allowed') info.ticket = rx.ticket;
  return info;
}

/** May a modern receiver pair with this room? (Not once the sender serves old devices.) */
export function classicBlocksJoin(room) {
  return !!(room.classic && room.classic.src === 'app' && room.classic.active);
}

export function isClassicSenderRoom(room) {
  return !!(room && room.classic && room.classic.src === 'classic');
}

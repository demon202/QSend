/*
 * QSend compatibility check. Runs before app.js in every browser.
 *
 * Browsers that can't run the encrypted app (no Web Crypto, too old for its
 * JavaScript, a PSP or PS Vita) are sent to QSend Classic: plain pages on the
 * QSend server that work without JavaScript. A share link's code comes along,
 * so the other device is asked right away whether it may send to this one.
 *
 * Written in old-style JavaScript (var, function, no arrows or classes) on
 * purpose: it has to run where app.js can't even be parsed.
 */
(function () {
  var w = window;
  var SERVER = 'qsend-signal.qsend-test.workers.dev';

  function missing() {
    try {
      var c = w.crypto;
      if (!c || !c.subtle || typeof c.subtle.deriveBits !== 'function' || typeof c.getRandomValues !== 'function') return 'Web Crypto';
      if (typeof w.Promise !== 'function') return 'Promise';
      if (typeof w.TextEncoder !== 'function' || typeof w.TextDecoder !== 'function') return 'TextEncoder';
      if (typeof w.Uint8Array !== 'function' || typeof w.DataView !== 'function') return 'typed arrays';
      if (typeof w.Blob !== 'function' || !w.URL || typeof w.URL.createObjectURL !== 'function') return 'Blob';
      if (typeof w.fetch !== 'function') return 'fetch';
      if (typeof Object.entries !== 'function' || typeof String.prototype.padStart !== 'function') return 'modern JavaScript';
      // Browsers that pass the checks but can't hold large files in memory: PSP and
      // PS Vita browsers (Tilefinch included), handheld consoles, and anything with
      // a PSP-sized 480×272 screen.
      if (/Tilefinch|PlayStation Portable|\bPSP\b|PlayStation Vita|Nintendo/i.test(navigator.userAgent || '')) return 'device';
      var sc = w.screen;
      if (sc && sc.width > 0 && sc.height > 0 && Math.max(sc.width, sc.height) <= 480 && Math.min(sc.width, sc.height) <= 272) return 'device';
    } catch (e) {
      return 'error';
    }
    return '';
  }

  function isLocal() {
    return /^(localhost|127\.0\.0\.1|\[::1\])$/.test(location.hostname);
  }

  function param(name) {
    var parts = (location.search || '').replace(/^\?/, '').split('&');
    for (var i = 0; i < parts.length; i++) {
      var kv = parts[i].split('=');
      try {
        if (decodeURIComponent(kv[0]) === name) return decodeURIComponent((kv[1] || '').replace(/\+/g, ' '));
      } catch (e) { /* malformed */ }
    }
    return '';
  }

  /** Where QSend Classic is: the signaling server (on localhost the dev server itself, or ?signal=). */
  function servers() {
    if (isLocal()) {
      var m = /^wss?:\/\/([^\/?#]+)/.exec(param('signal'));
      return { secure: '', plain: 'http://' + (m ? m[1] : location.host) };
    }
    return { secure: 'https://' + SERVER, plain: 'http://' + SERVER };
  }

  function linkCode() {
    var m = /[#&]r=(\d{6})/.exec(location.hash || '') || /[?&]receive=(\d{6})/.exec(location.search || '');
    return m ? m[1] : '';
  }

  function notice(text, href) {
    var box = document.getElementById('banner');
    var p = document.getElementById('banner-text');
    if (!box || !p) return;
    while (p.firstChild) p.removeChild(p.firstChild);
    p.appendChild(document.createTextNode(text + ' '));
    var a = document.createElement('a');
    a.href = href;
    a.appendChild(document.createTextNode('Open QSend Classic'));
    p.appendChild(a);
    box.className = 'banner warn';
    box.removeAttribute('hidden');
    box.style.display = 'block';
  }

  var going = false;
  function classic(reason) {
    if (going) return;
    going = true;
    w.QSEND_COMPAT = reason || 'unsupported';
    var s = servers();
    var code = linkCode();
    var path = code ? '/c/r?code=' + code : '/c';
    var text = 'This browser can\u2019t run QSend\u2019s encrypted mode' + (reason && reason !== 'device' && reason !== 'app' ? ' (it has no ' + reason + ')' : '') + ', so QSend Classic is opening.';
    var done = false;
    function go(base) {
      if (done) return;
      done = true;
      notice(text, base + path);
      try { location.replace(base + path); } catch (e) { location.href = base + path; }
    }
    if (!s.secure) {
      go(s.plain);
      return;
    }
    // https:// when this device can reach the server that way (old certificate stores can't), plain http:// otherwise.
    try {
      var x = new XMLHttpRequest();
      x.open('GET', s.secure + '/health', true);
      x.onreadystatechange = function () {
        if (x.readyState === 4) go(x.status === 200 ? s.secure : s.plain);
      };
      x.send(null);
      setTimeout(function () { go(s.plain); }, 6000);
    } catch (e) {
      go(s.plain);
    }
  }

  w.QSEND_CLASSIC = classic;
  var why = missing();
  w.QSEND_COMPAT = why;
  if (why) {
    classic(why);
    return;
  }
  // The app can still fail to start (syntax this browser doesn't know): check once the page has loaded.
  if (w.addEventListener) {
    w.addEventListener('load', function () {
      setTimeout(function () { if (!w.__qsend) classic('app'); }, 3000);
    }, false);
  }
})();

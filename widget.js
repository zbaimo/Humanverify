/*!
 * HumanVerify widget — 自托管人机验证（工作量证明 + 行为信号）
 *
 * 用法:
 *   <script src="https://你的验证域名/widget.js" async></script>
 *   <form method="post" action="/submit">
 *     <div data-hv data-callback="onPass"></div>   // 通过后会在表单里自动加入 <input name="hv-token">
 *     <button>提交</button>
 *   </form>
 *
 * 可选属性: data-name (隐藏域名称, 默认 hv-token) / data-callback (全局函数名) / data-lang (zh|en)
 * JS API:  HumanVerify.render(el, opts) · HumanVerify.getToken(el) · HumanVerify.reset(el)
 */
(function () {
  'use strict';

  var script = document.currentScript;
  var BASE = (function () {
    try { return new URL(script && script.src ? script.src : location.href).origin; }
    catch (e) { return ''; }
  })();

  var I18N = {
    zh: { idle: '确认您是真人', working: '正在验证…', done: '验证成功', fail: '验证失败，点击重试', aria: '人机验证', brand: '安全验证' },
    en: { idle: 'Verify you are human', working: 'Verifying…', done: 'Verified', fail: 'Failed, click to retry', aria: 'Human verification', brand: 'Security check' }
  };

  // <worker> —— 以下函数会被序列化后放进 Web Worker，不能引用外部变量
  function workerMain() {
    var K = new Uint32Array([
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ]);
    var W = new Uint32Array(64);
    var buf = new Uint8Array(64);

    function solve(nonce, diff, start, step) {
      var prefix = new TextEncoder().encode(nonce + ':');
      var plen = prefix.length;
      buf.fill(0);
      buf.set(prefix);
      var counter = start;
      for (;;) {
        var s = String(counter);
        var len = plen + s.length;
        if (len > 55) throw new Error('input too long');
        for (var i = 0; i < s.length; i++) buf[plen + i] = s.charCodeAt(i);
        buf[len] = 0x80;
        for (i = len + 1; i < 62; i++) buf[i] = 0;
        var bits = len * 8;
        buf[62] = (bits >>> 8) & 255;
        buf[63] = bits & 255;

        for (i = 0; i < 16; i++) {
          W[i] = (buf[i * 4] << 24) | (buf[i * 4 + 1] << 16) | (buf[i * 4 + 2] << 8) | buf[i * 4 + 3];
        }
        for (i = 16; i < 64; i++) {
          var w15 = W[i - 15], w2 = W[i - 2];
          var s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
          var s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
          W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
        }
        var a = 0x6a09e667, b = 0xbb67ae85, c = 0x3c6ef372, d = 0xa54ff53a,
            e = 0x510e527f, f = 0x9b05688c, g = 0x1f83d9ab, h = 0x5be0cd19;
        for (i = 0; i < 64; i++) {
          var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
          var ch = (e & f) ^ (~e & g);
          var t1 = (h + S1 + ch + K[i] + W[i]) | 0;
          var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
          var maj = (a & b) ^ (a & c) ^ (b & c);
          var t2 = (S0 + maj) | 0;
          h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
        }
        var r0 = (0x6a09e667 + a) | 0;
        var r1 = (0xbb67ae85 + b) | 0;
        var ok = diff <= 32 ? Math.clz32(r0) >= diff : (r0 === 0 && Math.clz32(r1) >= diff - 32);
        if (ok) return counter;
        counter += step;
      }
    }

    self.onmessage = function (ev) {
      var m = ev.data;
      try {
        self.postMessage({ counter: solve(m.nonce, m.diff, m.start, m.step) });
      } catch (err) {
        self.postMessage({ error: String(err) });
      }
    };
  }
  // </worker>

  var workerURL = null;
  function getWorkerURL() {
    if (!workerURL) {
      var src = '(' + workerMain.toString() + ')()';
      workerURL = URL.createObjectURL(new Blob([src], { type: 'application/javascript' }));
    }
    return workerURL;
  }

  function solvePoW(nonce, diff) {
    return new Promise(function (resolve, reject) {
      var n = Math.max(1, Math.min(4, (navigator.hardwareConcurrency || 2) - 1));
      var workers = [];
      var done = false;
      function finish(fn, v) {
        if (done) return;
        done = true;
        workers.forEach(function (w) { w.terminate(); });
        fn(v);
      }
      try {
        for (var i = 0; i < n; i++) {
          var w = new Worker(getWorkerURL());
          w.onmessage = function (ev) {
            if (ev.data && ev.data.error) finish(reject, new Error(ev.data.error));
            else finish(resolve, ev.data.counter);
          };
          w.onerror = function (ev) { finish(reject, new Error(ev.message || 'worker error')); };
          w.postMessage({ nonce: nonce, diff: diff, start: i, step: n });
          workers.push(w);
        }
      } catch (err) {
        finish(reject, err);
      }
      setTimeout(function () { finish(reject, new Error('timeout')); }, 60000);
    });
  }

  // —— 行为信号：只统计事件数量，不记录坐标/按键内容 ——
  var events = 0;
  ['pointermove', 'pointerdown', 'keydown', 'touchstart', 'wheel', 'click'].forEach(function (t) {
    document.addEventListener(t, function () { if (events < 1e6) events++; }, { capture: true, passive: true });
  });
  function collectSignals() {
    return { wd: !!navigator.webdriver, ev: events };
  }

  var CSS = [
    ':host{display:inline-block;max-width:100%;font:14px/1.4 system-ui,-apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;color-scheme:light dark}',
    '*{box-sizing:border-box}',
    '.box{--bg:#fff;--bd:#d0d5dd;--fg:#1f2937;--mut:#6b7280;--ok:#16a34a;--err:#dc2626;--ac:#2563eb;',
    'display:flex;align-items:center;gap:12px;width:300px;max-width:100%;height:64px;padding:0 14px;background:var(--bg);border:1px solid var(--bd);border-radius:8px;color:var(--fg);user-select:none}',
    '@media (prefers-color-scheme:dark){.box{--bg:#1c1f26;--bd:#3a4150;--fg:#e5e7eb;--mut:#9ca3af}}',
    '.box[data-state=done]{border-color:var(--ok)}',
    '.box[data-state=fail]{border-color:var(--err)}',
    'button.cb{all:unset;cursor:pointer;width:26px;height:26px;flex:none;border:2px solid var(--bd);border-radius:5px;display:grid;place-items:center;background:var(--bg);transition:border-color .15s}',
    'button.cb:hover{border-color:var(--ac)}',
    'button.cb:focus-visible{outline:2px solid var(--ac);outline-offset:2px}',
    '.box[data-state=working] button.cb,.box[data-state=done] button.cb{cursor:default;pointer-events:none}',
    '.box[data-state=working] button.cb{border-color:transparent}',
    '.spin{display:none;width:22px;height:22px;border:3px solid var(--bd);border-top-color:var(--ac);border-radius:50%;animation:r .8s linear infinite}',
    '.box[data-state=working] .spin{display:block}',
    '.box[data-state=working] button.cb svg,.box[data-state=working] button.cb{border:0}',
    '.box[data-state=working] button.cb>svg{display:none}',
    'svg{width:18px;height:18px;display:none}',
    '.box[data-state=done] svg.ok{display:block;color:#fff}',
    '.box[data-state=done] button.cb{background:var(--ok);border-color:var(--ok)}',
    '.box[data-state=fail] svg.bad{display:block;color:var(--err)}',
    '.box[data-state=fail] button.cb{border-color:var(--err)}',
    '.label{flex:1;min-width:0;font-weight:500;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}',
    '.brand{font-size:11px;color:var(--mut);text-align:right;line-height:1.2}',
    '@keyframes r{to{transform:rotate(360deg)}}',
    '@media (prefers-reduced-motion:reduce){.spin{animation-duration:2.4s}}'
  ].join('');

  function Widget(el, opts) {
    opts = opts || {};
    var self = this;
    this.el = el;
    this.base = opts.base || el.getAttribute('data-base') || BASE;
    this.name = opts.name || el.getAttribute('data-name') || 'hv-token';
    this.lang = opts.lang || el.getAttribute('data-lang') || ((navigator.language || '').indexOf('zh') === 0 ? 'zh' : 'en');
    this.t = I18N[this.lang] || I18N.zh;
    this.callbackName = opts.callbackName || el.getAttribute('data-callback') || '';
    this.callback = opts.callback || null;
    this.token = '';
    this.state = 'idle';
    this.timer = null;

    var root = el.attachShadow({ mode: 'open' });
    root.innerHTML =
      '<style>' + CSS + '</style>' +
      '<div class="box" data-state="idle" role="group" aria-label="' + this.t.aria + '">' +
      '<button class="cb" type="button" aria-live="polite">' +
      '<svg class="ok" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><path d="M4 10.5l4 4 8-9"/></svg>' +
      '<svg class="bad" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round"><path d="M5 5l10 10M15 5L5 15"/></svg>' +
      '</button><div class="spin"></div><div class="label"></div><div class="brand">' + this.t.brand + '</div></div>';
    this.box = root.querySelector('.box');
    this.btn = root.querySelector('button.cb');
    this.label = root.querySelector('.label');

    this.input = document.createElement('input');
    this.input.type = 'hidden';
    this.input.name = this.name;
    this.input.value = '';
    el.appendChild(this.input); // light DOM，随表单提交

    this.btn.addEventListener('click', function () { self.start(); });
    this.set('idle');
  }

  Widget.prototype.set = function (state, text) {
    this.state = state;
    this.box.setAttribute('data-state', state);
    this.label.textContent = text || this.t[state === 'idle' ? 'idle' : state === 'working' ? 'working' : state === 'done' ? 'done' : 'fail'];
    this.btn.setAttribute('aria-label', this.label.textContent);
  };

  Widget.prototype.start = function () {
    var self = this;
    if (this.state === 'working' || this.state === 'done') return;
    this.set('working');
    var api = this.base;
    var t0 = 0;
    fetch(api + '/api/challenge', { cache: 'no-store' })
      .then(function (r) { if (!r.ok) throw new Error('challenge ' + r.status); return r.json(); })
      .then(function (c) {
        t0 = Date.now();
        return solvePoW(c.nonce, c.difficulty).then(function (counter) {
          var wait = Math.max(0, 700 - (Date.now() - t0)); // 服务端要求题目发出后至少 0.5s
          return new Promise(function (res) { setTimeout(res, wait); }).then(function () {
            return fetch(api + '/api/verify', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ challenge: c.challenge, counter: counter, signals: collectSignals() })
            });
          });
        });
      })
      .then(function (r) { return r.json().then(function (j) { if (!j.success) throw new Error(j.error || 'failed'); return j; }); })
      .then(function (j) {
        self.token = j.token;
        self.input.value = j.token;
        self.set('done');
        var ms = Math.max(1000, j.expires - Date.now() - 5000);
        clearTimeout(self.timer);
        self.timer = setTimeout(function () { self.reset(); }, ms); // 令牌过期前自动重置
        self.fire(j.token);
      })
      .catch(function (err) {
        self.token = '';
        self.input.value = '';
        self.set('fail');
        if (window.console) console.warn('[HumanVerify]', err && err.message);
        self.fire('');
      });
  };

  Widget.prototype.fire = function (token) {
    var cb = this.callback || (this.callbackName && window[this.callbackName]);
    if (typeof cb === 'function') { try { cb(token); } catch (e) { console.error(e); } }
    this.el.dispatchEvent(new CustomEvent('hv-change', { detail: { token: token }, bubbles: true }));
  };

  Widget.prototype.reset = function () {
    clearTimeout(this.timer);
    this.token = '';
    this.input.value = '';
    this.set('idle');
    this.fire('');
  };

  var instances = new WeakMap();

  var HV = {
    render: function (el, opts) {
      if (typeof el === 'string') el = document.querySelector(el);
      if (!el) return null;
      if (instances.has(el)) return instances.get(el);
      var w = new Widget(el, opts);
      instances.set(el, w);
      return w;
    },
    getToken: function (el) {
      if (typeof el === 'string') el = document.querySelector(el);
      var w = el && instances.get(el);
      return w ? w.token : '';
    },
    reset: function (el) {
      if (typeof el === 'string') el = document.querySelector(el);
      var w = el && instances.get(el);
      if (w) w.reset();
    }
  };
  window.HumanVerify = HV;

  function auto() {
    var nodes = document.querySelectorAll('[data-hv]');
    for (var i = 0; i < nodes.length; i++) HV.render(nodes[i]);
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', auto);
  else auto();
})();

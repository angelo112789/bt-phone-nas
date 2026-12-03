/*
 * Phone NAS — a password-protected, static (GitHub Pages) web app for sharing photos, videos
 * and files with a group. The storage is an always-on Mac or laptop running server/nas_server.py,
 * which saves every upload as a normal file in a folder (~/PhoneNAS/<uploader>/<file>).
 *
 * How it works
 *  - The group password is stretched with PBKDF2 into a verifier (checked at the lock screen)
 *    and an API token. The NAS server knows only a hash of that token, never the password.
 *  - Phones talk to the NAS over HTTPS (Tailscale Funnel / Cloudflare Tunnel give the Mac a
 *    public address), so it works from any Wi-Fi or mobile data. No peer-to-peer, no relays.
 *  - Uploads go in 4 MB chunks and resume after a dropped connection.
 */
(() => {
'use strict';

const CFG = Object.assign({
  APP_NAME: 'Phone NAS', GROUP_NAME: 'family', PASSWORD_VERIFIER: '', NAS_URL: '',
}, window.NAS_CONFIG || {});

const APP_VERSION = 19;           // bump together with version.json and sw.js VERSION on every release
const NAS = String(CFG.NAS_URL || '').trim().replace(/\/+$/, '');
const CHUNK = 4 * 1024 * 1024;    // upload chunk size
const PARALLEL = 3;               // chunks in flight
const BASE = new URL(document.baseURI).href; // captured before any pushState
const ROUTES = ['upload', 'download', 'settings'];
const enc = new TextEncoder();

/* =========================================================================
 * Small helpers
 * ========================================================================= */
const hex = (b) => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, '0')).join('');
const unhex = (s) => new Uint8Array(s.match(/../g).map((x) => parseInt(x, 16)));
const randHex = (n = 16) => hex(crypto.getRandomValues(new Uint8Array(n)));
const uid = () => randHex(12);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const LS = {
  get: (k) => localStorage.getItem('nas.' + k),
  set: (k, v) => (v == null ? localStorage.removeItem('nas.' + k) : localStorage.setItem('nas.' + k, v)),
};
const isIOS = /iP(hone|ad|od)/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
const isAndroid = /Android/i.test(navigator.userAgent);
const isStandalone = () => matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'style') el.style.cssText = v;
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (['value', 'checked', 'disabled', 'muted', 'playsInline', 'controls'].includes(k)) el[k] = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat(Infinity)) if (c != null && c !== false) el.append(c instanceof Node ? c : String(c));
  return el;
}

function fmtSize(n) {
  if (!n) return '0 B';
  const u = ['B', 'KB', 'MB', 'GB', 'TB']; const i = Math.min(u.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
  return (n / 1024 ** i).toFixed(i ? 1 : 0) + ' ' + u[i];
}
function fmtDate(t) {
  const d = new Date(t); const now = new Date();
  const sameDay = d.toDateString() === now.toDateString();
  return sameDay ? d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' }) : d.toLocaleDateString([], { month: 'short', day: 'numeric', year: d.getFullYear() === now.getFullYear() ? undefined : 'numeric' });
}
const kindOf = (type = '') => (type.startsWith('image/') ? 'photo' : type.startsWith('video/') ? 'video' : 'other');
const iconOf = (type) => ({ photo: '🖼️', video: '🎬', other: '📄' })[kindOf(type)];

async function pool(n, k, fn) {
  let i = 0; let err = null;
  const worker = async () => { while (i < n && !err) { const s = i++; try { await fn(s); } catch (e) { err = e; } } };
  await Promise.all(Array.from({ length: Math.min(k, n) }, worker));
  if (err) throw err;
}
function withTimeout(p, ms) {
  return Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), ms))]);
}

/* Event bus */
const bus = new EventTarget();
const emit = (t) => bus.dispatchEvent(new Event(t));
const on = (t, f) => bus.addEventListener(t, f);

/* =========================================================================
 * Crypto: password → keys
 * ========================================================================= */
let KEYS = null; // { raw, verifier, token }

async function deriveRaw(password) {
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: enc.encode('bt-phone-nas/v1/' + CFG.GROUP_NAME), iterations: 210000, hash: 'SHA-256' }, base, 768);
  return new Uint8Array(bits);
}
async function keysFromRaw(b) {
  const authKey = await crypto.subtle.importKey('raw', b.slice(32, 64), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return {
    raw: hex(b),
    verifier: hex(b.slice(0, 32)),
    token: hex(await crypto.subtle.sign('HMAC', authKey, enc.encode('nas-api-v1'))), // the NAS server stores only sha256(token)
  };
}

/* =========================================================================
 * This device
 * ========================================================================= */
const ME = {
  get id() { let v = LS.get('deviceId'); if (!v) { v = uid(); LS.set('deviceId', v); } return v; },
  get name() {
    let v = LS.get('deviceName');
    if (!v) {
      const kind = /iPhone/.test(navigator.userAgent) ? 'iPhone' : /iPad/.test(navigator.userAgent) || (isIOS && !/iPhone/.test(navigator.userAgent)) ? 'iPad' : isAndroid ? 'Android' : 'Computer';
      v = kind + ' ' + this.id.slice(0, 4).toUpperCase(); LS.set('deviceName', v);
    }
    return v;
  },
  set name(v) { LS.set('deviceName', String(v).trim().slice(0, 40) || null); },
};

/* =========================================================================
 * NAS connection (HTTPS to the Mac)
 * ========================================================================= */
const Nas = {
  status: 'locked', info: null, rev: 0, timer: null,
  setStatus(s) { if (this.status !== s) { this.status = s; emit('status'); } },
  headers(json) {
    const hd = { Authorization: 'Bearer ' + KEYS.token, 'X-Device-Id': ME.id, 'X-Device-Name': unescape(encodeURIComponent(ME.name)) };
    if (json) hd['Content-Type'] = 'application/json';
    return hd;
  },
  async req(method, path, body, { raw = false, timeout = 30000 } = {}) {
    if (!KEYS) throw new Error('Locked');
    if (!NAS) throw new Error('No NAS address set (NAS_URL in config.js)');
    const ctl = new AbortController(); const to = setTimeout(() => ctl.abort(), timeout);
    let r;
    try {
      r = await fetch(NAS + path, {
        method, headers: this.headers(body != null && !raw), cache: 'no-store', signal: ctl.signal,
        body: body == null ? undefined : raw ? body : JSON.stringify(body),
      });
    } catch (e) {
      this.setStatus('offline');
      throw new Error(e.name === 'AbortError' ? 'The NAS didn’t answer in time' : 'Can’t reach the NAS');
    } finally { clearTimeout(to); }
    let data = null; try { data = await r.json(); } catch {}
    if (r.status === 401) {
      // Often an old cached config.js (other group/password): fetch a fresh copy and reload, once per session.
      if (!sessionStorage.getItem('nas.cfgReload')) {
        sessionStorage.setItem('nas.cfgReload', '1');
        await Promise.all(['config.js', 'app.js', '', 'upload/', 'download/', 'settings/'].map((f) => fetch(new URL(f, BASE), { cache: 'reload' }).catch(() => {})));
        location.reload();
      }
      this.setStatus('denied'); throw new Error('Password mismatch');
    }
    if (r.status === 403 && data?.error === 'removed') {
      App.lock(true); toast('This device was removed from the NAS. Log in again to rejoin.', 6000); throw new Error('Removed');
    }
    if (!r.ok) {
      if (r.status >= 500 && r.status !== 507) this.setStatus('offline'); // e.g. 502: the Mac's server isn't running
      throw new Error(data?.error || `NAS error ${r.status}`);
    }
    if (this.status !== 'ready' && path !== '/api/join') this.poll();
    return data;
  },
  async poll() {
    if (!KEYS || !NAS) return;
    if (this.polling) return; this.polling = true;
    try {
      const i = await this.req('GET', '/api/info', null, { timeout: 15000 });
      const changed = i.rev !== this.rev; this.rev = i.rev;
      const adminChanged = !!this.info?.admin !== !!i.admin;
      this.info = i; this.setStatus('ready');
      if (changed) { emit('files'); emit('members'); }
      LS.set('admin', i.admin ? '1' : null);
      if (adminChanged) { emit('members'); emit('status'); }
    } catch {} finally { this.polling = false; }
  },
  async start(fresh) {
    this.stop();
    this.info = null; this.rev = 0;
    this.setStatus(NAS ? 'connecting' : 'nourl'); emit('status');
    if (!NAS) return;
    if (fresh) await this.req('POST', '/api/join', {}).catch(() => {}); // logging in with the password undoes a "Remove"
    this.poll();
    this.timer = setInterval(() => { if (document.visibilityState === 'visible') this.poll(); }, 10000);
  },
  stop() { clearInterval(this.timer); this.timer = null; },
};

/* =========================================================================
 * Api — what the views call
 * ========================================================================= */
const Api = {
  ready: () => Nas.status === 'ready',
  isAdmin: () => (Nas.info ? !!Nas.info.admin : LS.get('admin') === '1'), // remembered until the NAS confirms
  list: () => Nas.req('GET', '/api/files'),
  members: () => Nas.req('GET', '/api/members'),
  async remove(id) { await Nas.req('DELETE', '/api/files/' + encodeURIComponent(id)); Nas.poll(); },
  url: (f, dl) => `${NAS}/api/files/${encodeURIComponent(f.id)}?k=${KEYS.token}&d=${encodeURIComponent(ME.id)}${dl ? '&dl=1' : ''}`,
  thumbUrl: (f) => `${NAS}/api/files/${encodeURIComponent(f.id)}/thumb?k=${KEYS.token}`,

  /* src: a File/Blob (or anything with size, type, name and slice(a, b).arrayBuffer()).
   * state: kept by the caller between retries, so a retried upload resumes where it stopped. */
  async upload(src, onProg, state = {}, extra = {}) {
    const size = src.size; const chunks = Math.max(1, Math.ceil(size / CHUNK));
    let have = new Set();
    if (state.uploadId) {
      try { have = new Set((await Nas.req('GET', '/api/uploads/' + state.uploadId)).have); } catch { state.uploadId = null; }
    }
    if (!state.uploadId) {
      const thumb = 'thumb' in extra ? extra.thumb : await makeThumb(src).catch(() => null);
      const r = await Nas.req('POST', '/api/uploads', {
        name: src.name || 'file', type: src.type || 'application/octet-stream', size, chunkSize: CHUNK, thumb, ...(extra.meta || {}),
      });
      if (r.exists) { onProg(1); return r; }
      state.uploadId = r.id;
    }
    const id = state.uploadId;
    let done = have.size; onProg(done / chunks);
    const todo = [...Array(chunks).keys()].filter((s) => !have.has(s));
    await pool(todo.length, PARALLEL, async (i) => {
      const seq = todo[i];
      const buf = await src.slice(seq * CHUNK, Math.min(size, (seq + 1) * CHUNK)).arrayBuffer();
      for (let attempt = 0; ; attempt++) {
        try { await Nas.req('PUT', `/api/uploads/${id}/${seq}`, buf, { raw: true, timeout: 180000 }); break; }
        catch (e) { if (attempt >= 3 || /Password|Removed|Locked/.test(e.message)) throw e; await sleep(1500 * (attempt + 1)); }
      }
      onProg(++done / chunks);
    });
    const f = await Nas.req('POST', `/api/uploads/${id}/done`, {});
    state.uploadId = null;
    Nas.poll();
    return f;
  },

  async download(f, onProg) {
    let r;
    try { r = await fetch(this.url(f), { cache: 'no-store' }); } catch { throw new Error('Can’t reach the NAS'); }
    if (!r.ok) throw new Error(r.status === 404 ? 'File not found on the NAS' : r.status === 401 ? 'Password mismatch' : `NAS error ${r.status}`);
    if (!r.body?.getReader) { const b = await r.blob(); onProg(1); return b; }
    const total = +r.headers.get('Content-Length') || f.size || 1;
    const rd = r.body.getReader(); const parts = []; let got = 0;
    for (;;) {
      const { done, value } = await rd.read();
      if (done) break;
      parts.push(value); got += value.length; onProg(Math.min(1, got / total));
    }
    return new Blob(parts, { type: f.type });
  },
};

/* =========================================================================
 * Old phone-NAS storage (IndexedDB) — read only, to move files to the Mac once
 * ========================================================================= */
const OLD_CHUNK = 64 * 1024;
const OldStore = {
  _p: null,
  async exists() {
    if (indexedDB.databases) { try { return (await indexedDB.databases()).some((d) => d.name === 'bt-phone-nas'); } catch {} }
    return true;
  },
  open() {
    return this._p || (this._p = new Promise((res, rej) => {
      const r = indexedDB.open('bt-phone-nas', 1);
      r.onupgradeneeded = () => { const d = r.result; d.createObjectStore('files', { keyPath: 'id' }); d.createObjectStore('chunks'); d.createObjectStore('kv'); };
      r.onsuccess = () => res(r.result);
      r.onerror = () => rej(r.error);
    }));
  },
  async tx(store, mode, fn) {
    const d = await this.open();
    return new Promise((res, rej) => {
      const t = d.transaction(store, mode); let out;
      const r = fn(t.objectStore(store));
      if (r) r.onsuccess = () => { out = r.result; };
      t.oncomplete = () => res(out);
      t.onerror = t.onabort = () => rej(t.error || new Error('Storage error'));
    });
  },
  async list() {
    if (!(await this.exists())) return [];
    return ((await this.tx('files', 'readonly', (o) => o.getAll())) || []).filter((f) => f.complete);
  },
  chunk(id, seq) { return this.tx('chunks', 'readonly', (o) => o.get(id + ':' + String(seq).padStart(8, '0'))); },
  /* A Blob-like view of a stored file that reads its 64 KB pieces only when needed. */
  source(f) {
    return {
      size: f.size, type: f.type, name: f.name,
      slice: (a, b) => ({
        arrayBuffer: async () => {
          const out = new Uint8Array(b - a);
          for (let s = Math.floor(a / OLD_CHUNK); s * OLD_CHUNK < b; s++) {
            const buf = await OldStore.chunk(f.id, s);
            if (!buf) throw new Error('Missing data in “' + f.name + '”');
            const part = new Uint8Array(buf); const start = s * OLD_CHUNK;
            const from = Math.max(a, start); const to = Math.min(b, start + part.length);
            out.set(part.subarray(from - start, to - start), from - a);
          }
          return out.buffer;
        },
      }),
    };
  },
  async clear() {
    this._p?.then((d) => d.close()).catch(() => {}); this._p = null;
    await new Promise((res) => { const r = indexedDB.deleteDatabase('bt-phone-nas'); r.onsuccess = r.onerror = r.onblocked = () => res(); });
  },
};

/* =========================================================================
 * Media helpers
 * ========================================================================= */
function drawThumb(src, w, hgt) {
  if (!w || !hgt) return null;
  const max = 220; const s = Math.min(1, max / Math.max(w, hgt));
  const c = document.createElement('canvas');
  c.width = Math.round(w * s); c.height = Math.round(hgt * s);
  c.getContext('2d').drawImage(src, 0, 0, c.width, c.height);
  return c.toDataURL('image/jpeg', 0.66);
}
async function makeThumb(file) {
  const kind = kindOf(file.type);
  if (kind === 'other' || !(file instanceof Blob)) return null;
  const url = URL.createObjectURL(file);
  try {
    if (kind === 'photo') {
      const img = new Image(); img.decoding = 'async'; img.src = url;
      await withTimeout(img.decode(), 8000);
      return drawThumb(img, img.naturalWidth, img.naturalHeight);
    }
    const v = document.createElement('video');
    v.muted = true; v.playsInline = true; v.setAttribute('playsinline', ''); v.preload = 'auto'; v.src = url;
    await withTimeout(new Promise((res, rej) => { v.onloadedmetadata = res; v.onerror = rej; }), 6000);
    v.currentTime = Math.min(0.5, (v.duration || 1) / 2);
    await withTimeout(new Promise((res) => { v.onseeked = res; }), 6000);
    return drawThumb(v, v.videoWidth, v.videoHeight);
  } finally { URL.revokeObjectURL(url); }
}
function canShareFiles(type) {
  try { return !!navigator.canShare && navigator.canShare({ files: [new File([new Uint8Array(1)], 'x', { type: type || 'application/octet-stream' })] }); } catch { return false; }
}
async function shareBlob(blob, name) {
  try { await navigator.share({ files: [new File([blob], name, { type: blob.type })] }); }
  catch (e) { if (e.name !== 'AbortError') { toast('Sharing failed — using download instead'); downloadBlob(blob, name); } }
}
function downloadBlob(blob, name) {
  const url = URL.createObjectURL(blob);
  const a = h('a', { href: url, download: name, style: 'display:none' });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}

/* =========================================================================
 * UI primitives: toast, modal, sections
 * ========================================================================= */
let toastBox;
function toast(msg, ms = 3200) {
  if (!toastBox) { toastBox = h('div', { class: 'toasts' }); document.body.append(toastBox); }
  const t = h('div', { class: 'toast' }, msg); toastBox.append(t);
  setTimeout(() => t.remove(), ms);
}
function modal(build) {
  const close = () => { ov.remove(); ov.dispatchEvent(new Event('closed')); };
  const sheet = h('div', { class: 'sheet', role: 'dialog' });
  const ov = h('div', { class: 'overlay', onclick: (e) => { if (e.target === ov && !ov.locked) close(); } }, sheet);
  ov.close = close;
  sheet.append(...[].concat(build(close, ov)));
  document.body.append(ov);
  return ov;
}
function confirmBox(title, body, okLabel = 'OK', danger = false) {
  return new Promise((resolve) => {
    let answered = false;
    const ov = modal((close) => [
      h('h2', {}, title), body ? h('p', { class: 'muted' }, body) : null,
      h('div', { class: 'btn-row' },
        h('button', { class: 'btn', onclick: () => { answered = true; resolve(false); close(); } }, 'Cancel'),
        h('button', { class: 'btn ' + (danger ? 'danger' : 'primary'), onclick: () => { answered = true; resolve(true); close(); } }, okLabel)),
    ]);
    ov.addEventListener('closed', () => { if (!answered) resolve(false); });
  });
}

/* Sections re-render themselves when their events fire. */
let SECS = [];
/* loading: optional () => node shown while an async section loads for the first time.
 * On later refreshes the old content stays, dimmed, until the new content arrives. */
function sec(events, fn, cls = 'sec', loading = null) {
  const s = { el: h('div', { class: cls }), fn, events, tok: 0, loading };
  SECS.push(s); fill(s); return s.el;
}
function fill(s) {
  const tok = ++s.tok;
  const put = (v) => {
    if (s.tok !== tok) return;
    s.el.classList.remove('refreshing');
    s.el.replaceChildren(...[].concat(v).filter((x) => x != null && x !== false));
  };
  try {
    const out = s.fn();
    if (out instanceof Promise) {
      if (s.loading) { if (s.el.childElementCount && !s.el.querySelector('.loader')) s.el.classList.add('refreshing'); else s.el.replaceChildren(s.loading()); }
      out.then(put).catch((e) => put(h('p', { class: 'muted' }, '⚠️ ' + e.message)));
    } else put(out);
  } catch (e) { console.error(e); put(h('p', { class: 'muted' }, '⚠️ ' + e.message)); }
}
for (const ev of ['status', 'files', 'members', 'queue', 'filter', 'install', 'migrate']) {
  on(ev, () => { for (const s of SECS) if (s.events.includes(ev)) fill(s); });
}

/* =========================================================================
 * Router
 * ========================================================================= */
function currentRoute() {
  const base = new URL(BASE).pathname;
  let rel = location.pathname.startsWith(base) ? location.pathname.slice(base.length) : '';
  rel = rel.replace(/index\.html$/, '').replace(/\/+$/, '');
  return ROUTES.includes(rel) ? rel : 'upload'; // home = Upload
}
function go(route) {
  const url = new URL(route + '/', BASE).href;
  if (url !== location.href) history.pushState({}, '', url);
  render(); scrollTo(0, 0);
}
addEventListener('popstate', () => render());

/* =========================================================================
 * Status text
 * ========================================================================= */
function statusInfo() {
  return ({
    locked: ['Locked', ''], nourl: ['No NAS set', 'bad'], connecting: ['Connecting…', 'warn'],
    ready: ['Connected', 'ok'], offline: ['NAS offline', 'bad'], denied: ['Password mismatch', 'bad'],
  })[Nas.status] || [Nas.status, ''];
}
const statusPill = () => { const [t, c] = statusInfo(); return h('span', { class: 'pill ' + c }, t); };

/* Spinner card. slowHint replaces the subtitle if we're still waiting after 8s. */
function Loader(title, sub, slowHint) {
  const subEl = h('p', { class: 'muted small' }, sub);
  const el = h('div', { class: 'card center loader' }, h('div', { class: 'spinner', role: 'status', 'aria-label': 'Loading' }), h('h2', {}, title), subEl);
  if (slowHint) setTimeout(() => { if (el.isConnected) subEl.textContent = slowHint; }, 8000);
  return el;
}

function notReadyCard() {
  if (Api.ready()) return null;
  const s = Nas.status;
  if (s === 'connecting') {
    return Loader('Connecting to the NAS…', 'Reaching the NAS computer over the internet…',
      'Still trying… The NAS computer needs to be on, awake and online.');
  }
  const msg = {
    nourl: ['No NAS set up yet', 'Put the NAS computer’s address in NAS_URL in config.js and push it to GitHub (see README).', '🖥️'],
    offline: ['The NAS is offline', 'The NAS computer may be asleep, turned off or offline. Uploads wait here and continue automatically when it’s back.', '📴'],
    denied: ['Password mismatch', 'The NAS was set up with a different group password. Run the server setup again with the current password.', '🔑'],
  }[s] || ['Not connected', '', '⏳'];
  return h('div', { class: 'card center' },
    h('div', { style: 'font-size:2.2rem' }, msg[2]),
    h('h2', {}, msg[0]), h('p', { class: 'muted' }, msg[1]),
    s === 'offline' ? h('button', { class: 'btn', onclick: () => { Nas.setStatus('connecting'); Nas.poll(); } }, 'Try again') : null);
}

/* =========================================================================
 * Views
 * ========================================================================= */
function render() {
  SECS = [];
  const app = document.getElementById('app');
  if (!KEYS) { app.replaceChildren(LockView()); return; }
  let route = currentRoute();
  // Settings is for admin devices only (those that entered the NAS admin code).
  if (route === 'settings' && !Api.isAdmin()) { route = 'upload'; history.replaceState({}, '', new URL('upload/', BASE).href); }
  const view = { upload: UploadView, download: DownloadView, settings: SettingsView }[route];
  const tab = (r, ico, label) => h('a', {
    href: new URL(r + '/', BASE).href, class: r === route ? 'active' : '',
    onclick: (e) => { e.preventDefault(); go(r); },
  }, h('span', { class: 'ico' }, ico), label);
  document.title = `${CFG.APP_NAME} · ${route[0].toUpperCase() + route.slice(1)}`;
  app.replaceChildren(
    h('header', { class: 'topbar' },
      h('h1', {}, h('img', { src: new URL('icons/icon-192.png', BASE).href, alt: '' }), CFG.APP_NAME),
      h('div', { class: 'top-actions' },
        sec(['status'], statusPill, 'status-wrap'),
        h('button', { class: 'btn sm ghost logout', onclick: logout, 'aria-label': 'Log out' }, '⏻ Log out'))),
    h('main', {},
      sec(['status', 'queue'], UpdateBanner),
      ...[].concat(view()),
      sec(['status'], AddressFooter)),
    sec(['status'], () => [tab('upload', '⬆️', 'Upload'), tab('download', '🗂️', 'Download'), Api.isAdmin() ? tab('settings', '⚙️', 'Settings') : null], 'tabbar'),
  );
}

async function logout() {
  const busy = queue.some((q) => q.state === 'uploading' || q.state === 'waiting');
  const ok = await confirmBox('Log out?',
    (busy ? 'Uploads in progress will stop. ' : '') + 'You’ll need the group password to log in again.', 'Log out', busy);
  if (!ok) return;
  history.replaceState({}, '', new URL('upload/', BASE).href); // land on Upload after the next login
  App.lock(true);
  toast('Logged out');
}

on('status', () => { if (KEYS && currentRoute() === 'settings' && !Api.isAdmin()) go('upload'); });

function adminLogin() {
  const code = h('input', { type: 'text', placeholder: 'Admin code', autocomplete: 'off', autocapitalize: 'characters', maxlength: 16 });
  const err = h('p', { class: 'err' });
  modal((close) => [
    h('h2', {}, 'Admin'),
    h('p', { class: 'muted' }, 'Admins get Settings: devices, storage and the NAS folder, and can delete anyone’s files. The admin code is shown on the NAS computer (installer output, or the top of ~/PhoneNAS/.nas/server.log).'),
    code, err,
    h('div', { class: 'btn-row' },
      h('button', { class: 'btn', onclick: close }, 'Cancel'),
      h('button', { class: 'btn primary', onclick: async () => {
        err.textContent = '';
        try { await Nas.req('POST', '/api/admin', { code: code.value }); await Nas.poll(); close(); toast('🛡️ This device is now an admin'); go('settings'); }
        catch (e) { err.textContent = e.message; }
      } }, 'Unlock')),
  ]);
  setTimeout(() => code.focus(), 50);
}

function AddressFooter() {
  const host = NAS ? new URL(NAS).host : 'not set';
  return h('p', { class: 'addr small muted' }, 'NAS ', h('span', { class: 'mono' }, host), ' · ', statusInfo()[0].toLowerCase(),
    Nas.info?.name ? ` · “${Nas.info.name}”` : '',
    h('br'), `App version ${APP_VERSION}`, Update.newer ? ' · update available' : '',
    Api.ready() && !Api.isAdmin() ? [' · ', h('a', { href: '#', onclick: (e) => { e.preventDefault(); adminLogin(); } }, 'Admin')] : null);
}

/* ---------- Auto-update: phones always run the newest version pushed to GitHub ---------- */
const Update = {
  newer: 0,
  async check() {
    if (location.protocol !== 'https:') return;
    let v = 0;
    try { v = (await (await fetch(new URL('version.json?t=' + Date.now(), BASE), { cache: 'no-store' })).json()).v | 0; } catch { return; }
    if (v <= APP_VERSION) return;
    this.newer = v; emit('status');
    if (queueRunning || Migrate.running || sessionStorage.getItem('nas.updTried') === String(v)) return; // banner instead of reloading
    this.apply(v);
  },
  async apply(v = this.newer) {
    sessionStorage.setItem('nas.updTried', String(v));
    // Refresh the browser's HTTP cache (GitHub Pages caches for 10 min) and the service worker first.
    const files = ['', 'upload/', 'download/', 'settings/', 'app.js', 'app.css', 'config.js', 'sw.js'];
    await Promise.all(files.map((f) => fetch(new URL(f, BASE), { cache: 'reload' }).catch(() => {})));
    try { await (await navigator.serviceWorker?.getRegistration())?.update(); } catch {}
    location.reload();
  },
};

function UpdateBanner() {
  if (!Update.newer) return null;
  return h('div', { class: 'banner' },
    h('span', { style: 'font-size:1.5rem' }, '✨'),
    h('div', { class: 'grow' }, h('strong', {}, 'A new version is available'),
      h('div', { class: 'small muted' }, queueRunning ? 'It installs when your uploads finish, or tap Update now.' : 'Tap Update to load it.')),
    h('button', { class: 'btn sm primary', onclick: () => Update.apply() }, 'Update'));
}

/* ---------- Lock ---------- */
function LockView() {
  const err = h('div', { class: 'err' });
  const pw = h('input', { type: 'password', placeholder: 'Group password', autocomplete: 'current-password', required: true });
  const remember = h('input', { type: 'checkbox', checked: true });
  const btn = h('button', { class: 'btn primary big', type: 'submit' }, 'Unlock');
  const form = h('form', {
    onsubmit: async (e) => {
      e.preventDefault(); err.textContent = '';
      if (!window.crypto?.subtle) { err.textContent = 'Open this page over HTTPS.'; return; }
      btn.disabled = true; btn.textContent = 'Checking…';
      try {
        const keys = await keysFromRaw(await deriveRaw(pw.value));
        if (CFG.PASSWORD_VERIFIER && keys.verifier !== CFG.PASSWORD_VERIFIER) throw new Error('Wrong password');
        await App.unlocked(keys, remember.checked, true);
      } catch (ex) {
        err.textContent = ex.message; btn.disabled = false; btn.textContent = 'Unlock'; pw.select();
      }
    },
  },
    h('img', { class: 'logo', src: new URL('icons/icon-192.png', BASE).href, alt: '' }),
    h('h1', {}, CFG.APP_NAME),
    h('p', { class: 'muted' }, 'Private photo & video sharing for your group.'),
    pw, h('label', { class: 'check', style: 'justify-content:center' }, remember, 'Remember on this device'),
    btn, err,
    !CFG.PASSWORD_VERIFIER ? h('p', { class: 'notice' }, '⚠️ No PASSWORD_VERIFIER set in config.js — any password unlocks.') : null,
  );
  setTimeout(() => pw.focus(), 50);
  return h('div', { class: 'lock' }, form);
}

/* ---------- Upload ---------- */
const queue = []; let queueRunning = false;
function enqueue(files) {
  for (const f of files) queue.push({ id: uid(), file: f, state: 'waiting', progress: 0, error: '', preview: null, up: {} });
  emit('queue'); runQueue();
}
async function runQueue() {
  if (queueRunning) return; queueRunning = true;
  try {
    for (;;) {
      const item = queue.find((q) => q.state === 'waiting');
      if (!item || !Api.ready()) break;
      item.state = 'uploading'; emit('queue');
      try {
        await Api.upload(item.file, (p) => { item.progress = p; if (item.bar) item.bar.style.width = (p * 100).toFixed(1) + '%'; if (item.pct) item.pct.textContent = Math.round(p * 100) + '%'; }, item.up);
        item.state = 'done'; item.file = null; item.doneAt = Date.now();
      } catch (e) {
        if (!KEYS) return;
        // Lost the NAS mid-upload: wait and resume automatically when it's back.
        if (!Api.ready()) item.state = 'waiting'; else { item.state = 'error'; item.error = e.message; }
      }
      emit('queue');
    }
  } finally { queueRunning = false; Update.check(); }
}
on('status', () => runQueue());

function UploadView() {
  const picker = (label, accept, primary) => h('label', { class: 'btn big ' + (primary ? 'primary' : '') }, label,
    h('input', { type: 'file', class: 'vh', multiple: true, accept, onchange: (e) => { enqueue([...e.target.files]); e.target.value = ''; } }));
  const drop = h('div', { class: 'card drop' },
    h('h2', {}, 'Upload to the NAS'),
    h('p', { class: 'muted' }, 'Everyone in your group can see and download what you upload.'),
    h('div', { class: 'btn-row' }, picker('📷 Photos & Videos', 'image/*,video/*', true), picker('📄 Other files', undefined, false)));
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('drag'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('drag'));
  drop.addEventListener('drop', (e) => { e.preventDefault(); drop.classList.remove('drag'); enqueue([...e.dataTransfer.files]); });

  return [
    sec(['status'], notReadyCard),
    drop,
    sec(['queue', 'status'], () => {
      if (!queue.length) return null;
      const doneCount = queue.filter((q) => q.state === 'done').length;
      return h('div', { class: 'card' },
        h('div', { class: 'row between' }, h('h2', {}, 'Transfers'),
          h('span', { class: 'small muted' }, `${doneCount}/${queue.length} done`),
          doneCount ? h('button', { class: 'btn sm ghost', onclick: () => { for (let i = queue.length - 1; i >= 0; i--) if (queue[i].state === 'done') { if (queue[i].preview) URL.revokeObjectURL(queue[i].preview); queue.splice(i, 1); } emit('queue'); } }, 'Clear done') : null),
        h('div', { class: 'queue' }, orderedQueue().map(QueueRow)));
    }),
    h('p', { class: 'small muted', style: 'text-align:center' }, 'Keep this screen open until uploads finish.'),
  ];
}
/* Uploading first, then queued, then failed; finished uploads drop to the end in the order they finished. */
function orderedQueue() {
  const rank = { uploading: 0, waiting: 1, error: 2, done: 3 };
  return queue.map((q, i) => [q, i])
    .sort(([a, ai], [b, bi]) => rank[a.state] - rank[b.state] || (a.state === 'done' ? a.doneAt - b.doneAt : ai - bi))
    .map(([q]) => q);
}
function QueueRow(q) {
  const name = q.file?.name || q.name || 'file'; q.name = name;
  const size = q.file?.size ?? q.size; q.size = size;
  const kind = q.file ? kindOf(q.file.type) : q.kind; q.kind = kind;
  if (!q.preview && q.file && kind === 'photo' && q.file.size < 25e6) q.preview = URL.createObjectURL(q.file);
  q.bar = h('i', { style: `width:${(q.progress * 100).toFixed(1)}%` });
  q.pct = h('span', {}, Math.round(q.progress * 100) + '%');
  const label = { waiting: Api.ready() ? 'Queued' : 'Waiting for NAS', uploading: q.pct, done: '✓ Uploaded', error: '✕ ' + q.error }[q.state];
  return h('div', { class: 'qitem' },
    q.preview ? h('img', { class: 'thumb', src: q.preview, alt: '' }) : h('div', { class: 'thumb' }, { photo: '🖼️', video: '🎬', other: '📄' }[kind]),
    h('div', { style: 'min-width:0;display:grid;gap:4px' },
      h('div', { class: 'name' }, name),
      q.state === 'uploading' ? h('div', { class: 'progress' }, q.bar) : h('div', { class: 'state ' + q.state }, label),
      h('div', { class: 'small muted' }, fmtSize(size))),
    q.state === 'error' ? h('button', { class: 'btn sm', onclick: () => { q.state = 'waiting'; emit('queue'); runQueue(); } }, 'Retry')
      : q.state === 'uploading' ? h('span', { class: 'state' }, q.pct) : h('span'));
}

/* ---------- Download ---------- */
let filter = 'all';
const collapsed = new Set(); // uploader groups the user has folded away
function DownloadView() {
  const chip = (k, label) => h('button', { class: 'chip ' + (filter === k ? 'active' : ''), onclick: () => { filter = k; emit('filter'); } }, label);
  return [
    sec(['status'], notReadyCard),
    sec(['filter', 'status'], () => Api.ready() ? h('div', { class: 'row between' },
      h('div', { class: 'chips' }, chip('all', 'All'), chip('photo', 'Photos'), chip('video', 'Videos'), chip('other', 'Other'), chip('mine', 'Mine')),
      h('button', { class: 'btn sm ghost', onclick: () => emit('files'), 'aria-label': 'Refresh' }, '↻')) : null),
    sec(['files', 'filter', 'status'], async () => {
      if (!Api.ready()) return null;
      const all = await Api.list();
      const files = all.filter((f) => filter === 'all' || (filter === 'mine' ? f.uploaderId === ME.id : kindOf(f.type) === filter));
      if (!files.length) {
        return h('div', { class: 'card empty' }, h('div', { style: 'font-size:2.4rem' }, '🗂️'),
          h('p', {}, all.length ? 'Nothing matches this filter.' : 'No files on the NAS yet.'),
          all.length ? null : h('button', { class: 'btn primary', onclick: () => go('upload') }, 'Upload something'));
      }
      const total = all.reduce((a, f) => a + f.size, 0);
      // Group by uploader. Use each device's current name from the member list (it may have been renamed).
      const names = new Map();
      try { for (const m of await Api.members()) names.set(m.deviceId, m.name); } catch {}
      const groups = new Map();
      for (const f of files) { // files are newest first, so each group's first file is its latest upload
        if (!groups.has(f.uploaderId)) groups.set(f.uploaderId, { id: f.uploaderId, name: names.get(f.uploaderId) || f.uploader || 'Unknown', files: [] });
        groups.get(f.uploaderId).files.push(f);
      }
      const ordered = [...groups.values()].sort((a, b) => (b.id === ME.id) - (a.id === ME.id) || b.files[0].date - a.files[0].date);
      const tile = (f) => h('button', { class: 'tile', onclick: () => openFile(f) },
        f.hasThumb ? h('img', { src: Api.thumbUrl(f), alt: f.name, loading: 'lazy' }) : h('div', { class: 'ph' }, iconOf(f.type)),
        kindOf(f.type) === 'video' ? h('span', { class: 'vid' }, '▶ video') : null,
        h('span', { class: 'cap' }, f.name));
      return [
        h('p', { class: 'small muted' }, `${files.length} of ${all.length} files · ${fmtSize(total)} on the NAS · ${ordered.length} ${ordered.length === 1 ? 'person' : 'people'}`),
        ...ordered.map((g) => {
          const det = h('details', { class: 'group', open: !collapsed.has(g.id) },
            h('summary', {},
              h('span', { class: 'avatar' }, g.name.trim()[0]?.toUpperCase() || '?'),
              h('span', { class: 'grow' }, h('strong', {}, g.name), g.id === ME.id ? h('span', { class: 'muted' }, ' (you)') : null,
                h('div', { class: 'small muted' }, `${g.files.length} file${g.files.length === 1 ? '' : 's'} · ${fmtSize(g.files.reduce((a, f) => a + f.size, 0))} · latest ${fmtDate(g.files[0].date)}`)),
              h('span', { class: 'chev' }, '›')),
            h('div', { class: 'grid' }, g.files.map(tile)));
          det.addEventListener('toggle', () => { det.open ? collapsed.delete(g.id) : collapsed.add(g.id); });
          return det;
        }),
      ];
    }, 'sec', () => Loader('Loading files from the NAS…', 'Getting the file list.',
      'The NAS is slow to answer — it may be on a weak connection. Still trying…')),
  ];
}

function openFile(f) {
  const k = kindOf(f.type);
  // Members: only their own uploads. Admins: everything.
  const canDelete = f.uploaderId === ME.id || Api.isAdmin();
  const ovPct = h('div', { class: 'pct' }, ''); const ovSub = h('div', { class: 'small' }, 'Loading from the NAS…');
  const overlay = h('div', { class: 'preview-loading' }, h('div', { class: 'spinner light' }), ovPct, ovSub);
  const loading = (on) => { if (on) preview.append(overlay); else overlay.remove(); };
  const status = h('p', { class: 'small muted', style: 'text-align:center' });
  const bar = h('i'); const prog = h('div', { class: 'progress', style: 'display:none' }, bar);

  // Photos and videos stream straight from the NAS (videos play while they load).
  let media = null;
  if (k === 'photo') media = h('img', { src: Api.url(f), alt: f.name, onload: () => loading(false), onerror: () => { loading(false); status.textContent = '⚠️ Couldn’t load the photo from the NAS'; } });
  else if (k === 'video') media = h('video', { src: Api.url(f), controls: true, playsInline: true, playsinline: true, preload: 'metadata', onloadeddata: () => loading(false), onerror: () => { loading(false); status.textContent = '⚠️ This video can’t play here — use Download.'; } });
  const preview = h('div', { class: 'preview' }, media || (f.hasThumb ? h('img', { src: Api.thumbUrl(f), alt: '' }) : h('div', { class: 'ph' }, iconOf(f.type))));
  if (media) loading(true);

  async function saveToPhone() {
    actions.querySelectorAll('button,a').forEach((b) => { b.disabled = true; });
    prog.style.display = ''; ov.locked = true; status.textContent = 'Loading from the NAS… 0%';
    try {
      const blob = await Api.download(f, (p) => { bar.style.width = (p * 100).toFixed(1) + '%'; status.textContent = `Loading from the NAS… ${Math.round(p * 100)}% · ${fmtSize(p * f.size)} of ${fmtSize(f.size)}`; });
      status.textContent = isIOS ? 'Tip: “Save Image” / “Save Video” puts it in your Photos.' : '';
      await shareBlob(blob, f.name);
    } catch (e) { status.textContent = '⚠️ ' + e.message; }
    prog.style.display = 'none'; ov.locked = false;
    actions.querySelectorAll('button,a').forEach((b) => { b.disabled = false; });
  }
  const share = canShareFiles(f.type);
  const actions = h('div', { class: 'btn-row' },
    share ? h('button', { class: 'btn primary', onclick: saveToPhone }, isIOS ? '📥 Save to Photos / Files' : '📤 Save / Share') : null,
    h('a', { class: 'btn' + (share ? '' : ' primary'), href: Api.url(f, true), download: f.name }, `💾 Download (${fmtSize(f.size)})`));

  const ov = modal((close) => [
    h('div', { class: 'row between' }, h('h2', { class: 'grow', style: 'word-break:break-word' }, f.name), h('button', { class: 'btn sm ghost', onclick: close }, '✕')),
    preview,
    h('p', { class: 'small muted' }, `${fmtSize(f.size)} · from ${f.uploader} · ${fmtDate(f.date)}`),
    prog, actions, status,
    canDelete ? h('button', {
      class: 'btn danger ghost', onclick: async () => {
        if (!(await confirmBox('Delete this file?', `“${f.name}” will be removed from the NAS for everyone.`, 'Delete', true))) return;
        try { await Api.remove(f.id); close(); toast('Deleted'); } catch (e) { toast('⚠️ ' + e.message); }
      },
    }, '🗑️ Delete from NAS') : null,
  ]);
  ov.addEventListener('closed', () => { if (media) { media.removeAttribute('src'); media.load?.(); } });
}

/* ---------- Settings ---------- */
let installPrompt = null;
addEventListener('beforeinstallprompt', (e) => { e.preventDefault(); installPrompt = e; emit('install'); });

function SettingsView() {
  return [
    sec(['status', 'members'], DeviceCard),
    sec(['migrate', 'status'], MigrateCard),
    sec(['status', 'files'], NasCard),
    sec(['members', 'status'], MembersCard),
    sec(['install'], InstallCard),
    SecurityCard(),
  ];
}

function DeviceCard() {
  const name = h('input', { type: 'text', value: ME.name, maxlength: 40, 'aria-label': 'Device name' });
  return h('div', { class: 'card' },
    h('div', { class: 'row between' }, h('h2', {}, 'This device'), h('span', { class: 'badge' }, Api.isAdmin() ? 'Admin' : 'Member')),
    h('div', { class: 'row' }, h('div', { class: 'grow' }, name),
      h('button', { class: 'btn', onclick: () => { ME.name = name.value; Nas.poll().then(() => emit('members')); toast('Name saved'); } }, 'Save')),
    h('p', { class: 'small muted' }, 'Your uploads are saved on the NAS in a folder with this name. Device ID ', h('span', { class: 'mono' }, ME.id.slice(0, 8)), '.'));
}

async function NasCard() {
  if (!Api.ready()) {
    return h('div', { class: 'card' }, h('div', { class: 'row between' }, h('h2', {}, 'NAS'), statusPill()),
      h('p', { class: 'small muted' }, 'Address: ', h('span', { class: 'mono path' }, NAS || 'not set (NAS_URL in config.js)')));
  }
  const i = Nas.info;
  const files = await Api.list().catch(() => []);
  const groups = new Map();
  for (const f of files) {
    const folder = (f.path || '').split('/')[0] || f.uploader || 'Unknown';
    if (!groups.has(folder)) groups.set(folder, []);
    groups.get(folder).push(f);
  }
  const rows = [h('div', { class: 'tree-row root' }, h('span', {}, '🗄️ ' + i.folder + '/'), h('span', { class: 'muted' }, `${files.length} files · ${fmtSize(i.used)}`))];
  const g = [...groups.entries()];
  g.forEach(([folder, list], gi) => {
    const lastG = gi === g.length - 1;
    rows.push(h('div', { class: 'tree-row' }, h('span', {}, (lastG ? '└─ ' : '├─ ') + '📁 ' + folder + '/'),
      h('span', { class: 'muted' }, `${list.length} · ${fmtSize(list.reduce((a, f) => a + f.size, 0))}`)));
    list.forEach((f, n) => rows.push(h('div', { class: 'tree-row file' },
      h('span', {}, (lastG ? '   ' : '│  ') + (n === list.length - 1 ? '└─ ' : '├─ ') + iconOf(f.type) + ' ' + (f.path || '').split('/').slice(1).join('/')),
      h('span', { class: 'muted' }, `${fmtSize(f.size)} · ${fmtDate(f.date)}`))));
  });
  const usedPct = i.diskTotal ? ((i.diskTotal - i.diskFree) / i.diskTotal) * 100 : 0;
  const kv = (key, v) => h('div', { class: 'kv' }, h('span', { class: 'muted' }, key), h('span', {}, v));
  return h('div', { class: 'card' },
    h('div', { class: 'row between' }, h('h2', {}, 'NAS storage'), statusPill()),
    h('div', { class: 'kvs' },
      kv('Name', i.name),
      kv('Address', h('span', { class: 'mono path' }, NAS)),
      kv('Folder', h('span', { class: 'mono path' }, i.folder)),
      kv('Files', `${i.count} · ${fmtSize(i.used)}`)),
    h('div', {}, h('div', { class: 'meter' }, h('i', { style: `width:${usedPct.toFixed(1)}%` })),
      h('p', { class: 'small muted' }, `${fmtSize(i.diskFree)} free of ${fmtSize(i.diskTotal)} on the NAS disk`)),
    h('p', { class: 'small muted' }, 'Uploads are saved as normal files, one folder per person, so you can open them in Finder, back them up with Time Machine, or import them into Photos.'),
    files.length ? h('details', { class: 'tree' }, h('summary', {}, `Browse folders (${files.length} files)`), h('div', { class: 'tree-list mono' }, rows)) : null);
}

async function shareLink() {
  const url = BASE;
  if (navigator.share) { try { await navigator.share({ title: CFG.APP_NAME, url }); return; } catch (e) { if (e.name === 'AbortError') return; } }
  try { await navigator.clipboard.writeText(url); toast('Link copied'); } catch { toast(url, 6000); }
}

async function MembersCard() {
  if (!Api.ready()) return null;
  const list = await Api.members();
  const admin = Api.isAdmin();
  return h('div', { class: 'card' },
    h('div', { class: 'row between' }, h('h2', {}, 'Devices'), h('span', { class: 'small muted' }, `${list.filter((m) => m.online).length}/${list.length} online`)),
    h('p', { class: 'small muted' }, 'Anyone who opens the app and enters the group password joins automatically.'),
    h('button', { class: 'btn', onclick: shareLink }, '🔗 Share app link'),
    h('div', { class: 'list' }, list.map((m) => h('div', { class: 'li' },
      h('span', { class: 'dot ' + (m.online ? 'on' : '') }),
      h('div', { class: 'grow' },
        h('div', {}, h('strong', {}, m.name), m.deviceId === ME.id ? h('span', { class: 'muted' }, ' (this device)') : null, ' ', m.admin ? h('span', { class: 'badge' }, 'Admin') : null),
        h('div', { class: 'small muted' }, m.online ? 'Online' : m.lastSeen ? 'Last seen ' + fmtDate(m.lastSeen) : 'Offline')),
      admin && m.deviceId !== ME.id ? h('button', { class: 'btn sm danger', onclick: async () => {
        if (!(await confirmBox(`Remove “${m.name}”?`, 'It’s taken off this list and logged out. Files it uploaded stay on the NAS. It can log in again with the group password and will reappear here.', 'Remove', true))) return;
        try { await Nas.req('DELETE', '/api/members/' + encodeURIComponent(m.deviceId)); emit('members'); toast(`Removed “${m.name}” — its files stay on the NAS`); } catch (e) { toast('⚠️ ' + e.message); }
      } }, 'Remove') : null))),
    h('p', { class: 'small muted' }, '🛡️ Admin devices can open Settings, remove devices and delete anyone’s files.'));
}

/* One-time move of files stored on this phone when it was the old phone-NAS. */
const Migrate = { running: false, done: 0, total: 0, files: 0, msg: '' };
async function MigrateCard() {
  const old = await OldStore.list().catch(() => []);
  if (!old.length) return null;
  const bytes = old.reduce((a, f) => a + f.size, 0);
  const m = Migrate;
  if (m.running) {
    return h('div', { class: 'card' }, h('h2', {}, 'Moving files to the NAS…'),
      h('div', { class: 'progress' }, h('i', { style: `width:${m.total ? ((m.done / m.total) * 100).toFixed(1) : 0}%` })),
      h('p', { class: 'small muted' }, m.msg), h('p', { class: 'small muted' }, 'Keep this screen open until it finishes.'));
  }
  return h('div', { class: 'card' },
    h('h2', {}, 'Files from the old phone NAS'),
    h('p', {}, `This phone still holds ${old.length} files (${fmtSize(bytes)}) from when it was the NAS.`),
    m.msg ? h('p', { class: 'small muted' }, m.msg) : null,
    h('div', { class: 'btn-row' },
      h('button', { class: 'btn primary', disabled: !Api.ready(), onclick: () => runMigration(old) }, '📤 Move them to the NAS'),
      h('button', { class: 'btn danger ghost', onclick: async () => {
        if (!(await confirmBox('Delete files from this phone?', `Removes the ${old.length} old NAS files stored on this phone. Files already moved to the NAS are not affected.`, 'Delete', true))) return;
        await OldStore.clear(); m.msg = ''; emit('migrate'); toast('Phone storage cleared');
      } }, 'Clear phone storage')),
    Api.ready() ? null : h('p', { class: 'small muted' }, 'Connect to the NAS first.'));
}
async function runMigration(old) {
  const m = Migrate; if (m.running) return;
  Object.assign(m, { running: true, done: 0, total: old.reduce((a, f) => a + f.size, 0), msg: 'Starting…' }); emit('migrate');
  let moved = 0; let failed = 0;
  for (const [i, f] of old.entries()) {
    const base = m.done;
    m.msg = `File ${i + 1} of ${old.length}: ${f.name}`;
    try {
      await Api.upload(OldStore.source(f), (p) => { m.done = base + p * f.size; emit('migrate'); }, {}, {
        thumb: f.thumb || null, meta: { origId: f.id, uploader: f.uploader, uploaderId: f.uploaderId, date: f.date },
      });
      moved++;
    } catch (e) { failed++; console.warn('migrate', f.name, e); }
    m.done = base + f.size; emit('migrate');
  }
  m.running = false;
  m.msg = failed ? `Moved ${moved} files; ${failed} failed — tap Move again to retry them (already-moved files are skipped).`
    : `✓ All ${moved} files are on the NAS. You can clear this phone’s storage now.`;
  emit('migrate'); emit('files');
}

function InstallCard() {
  let body;
  if (isStandalone()) body = h('p', { class: 'notice' }, '✅ Running from the home screen.');
  else if (isIOS) body = h('p', { class: 'small' }, 'In Safari tap the Share button ', h('strong', {}, '⬆︎'), ', then ', h('strong', {}, 'Add to Home Screen'), '.');
  else if (installPrompt) body = h('button', { class: 'btn primary', onclick: async () => { installPrompt.prompt(); await installPrompt.userChoice; installPrompt = null; emit('install'); } }, '📲 Install app');
  else body = h('p', { class: 'small' }, isAndroid ? 'In Chrome open the ⋮ menu → “Add to Home screen” / “Install app”.' : 'Use your browser menu to install or add this page to your home screen.');
  return h('div', { class: 'card' }, h('h2', {}, 'Home screen'), body);
}

function SecurityCard() {
  const npw = h('input', { type: 'password', placeholder: 'New group password', autocomplete: 'new-password' });
  const out = h('div');
  return h('div', { class: 'card' },
    h('h2', {}, 'Security'),
    h('div', { class: 'btn-row' },
      h('button', { class: 'btn', onclick: () => App.lock(false) }, '🔒 Lock now'),
      h('button', { class: 'btn danger', onclick: () => App.lock(true) }, 'Forget password')),
    h('details', {},
      h('summary', {}, 'Change the group password'),
      h('p', { class: 'small muted' }, 'Put the new verifier in config.js and push to GitHub, then run the server setup on the NAS computer with the new password. Everyone logs in again; files stay where they are.'),
      h('div', { class: 'row' }, h('div', { class: 'grow' }, npw),
        h('button', { class: 'btn', onclick: async () => {
          if (npw.value.length < 10) { toast('Use at least 10 characters'); return; }
          out.replaceChildren(h('p', { class: 'small muted' }, 'Computing…'));
          const k = await keysFromRaw(await deriveRaw(npw.value));
          const line = `PASSWORD_VERIFIER: '${k.verifier}',`;
          out.replaceChildren(h('pre', { class: 'code' }, line),
            h('button', { class: 'btn sm', onclick: () => navigator.clipboard?.writeText(line).then(() => toast('Copied')) }, 'Copy'));
        } }, 'Generate')),
      out),
    h('p', { class: 'small muted' }, 'Files travel encrypted (HTTPS) between your phone and the NAS computer and are never stored on GitHub. Only devices that know the group password can see or upload anything.'));
}

/* =========================================================================
 * App lifecycle
 * ========================================================================= */
const App = {
  async boot() {
    if ('serviceWorker' in navigator && location.protocol === 'https:') navigator.serviceWorker.register(new URL('sw.js', BASE)).catch(() => {});
    const saved = LS.get('keys') || sessionStorage.getItem('nas.keys');
    if (saved) {
      try {
        const k = await keysFromRaw(unhex(saved));
        if (!CFG.PASSWORD_VERIFIER || k.verifier === CFG.PASSWORD_VERIFIER) { await this.unlocked(k, !!LS.get('keys')); return; }
      } catch {}
      LS.set('keys', null); sessionStorage.removeItem('nas.keys');
    }
    render();
  },
  async unlocked(keys, remember, fresh = false) {
    KEYS = keys;
    sessionStorage.setItem('nas.keys', keys.raw);
    LS.set('keys', remember ? keys.raw : null);
    render();
    await Nas.start(fresh);
  },
  lock(forget) {
    Nas.stop(); KEYS = null; Nas.status = 'locked'; Nas.info = null;
    sessionStorage.removeItem('nas.keys');
    if (forget) { LS.set('keys', null); LS.set('admin', null); }
    render();
  },
};

document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible') { Nas.poll(); Update.check(); }
});
setInterval(() => Update.check(), 5 * 60 * 1000);
addEventListener('online', () => Nas.poll());

App.boot();
Update.check();
})();

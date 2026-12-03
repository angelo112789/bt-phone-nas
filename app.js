/*
 * Phone NAS — a password-protected, static (GitHub Pages) web app that turns one phone
 * into shared storage for a group of phones that share one password.
 *
 * How it works
 *  - The group password is stretched with PBKDF2 into: a verifier (checked at the lock
 *    screen), an HMAC key (device authentication), and the NAS's secret network address.
 *  - The device appointed as NAS stores files in its browser storage (IndexedDB).
 *  - Members connect to the NAS phone directly with WebRTC data channels (encrypted,
 *    peer-to-peer). A public PeerJS server is only used to introduce the two phones.
 *  - Any device that unlocks with the group password joins the NAS automatically.
 *  - Only one NAS exists: the first device to set itself up claims the NAS's network
 *    address, every device that has seen it remembers it, and NAS_LOCKED in config.js
 *    makes that global. After that, only the NAS can hand over the role.
 */
(() => {
'use strict';

const CFG = Object.assign({
  APP_NAME: 'Phone NAS', GROUP_NAME: 'family', PASSWORD_VERIFIER: '', NAS_LOCKED: false, NAS_EPOCH: 1, PEER_OPTIONS: {}, ICE_SERVERS: null, TURN_URL: '',
}, window.NAS_CONFIG || {});

const APP_VERSION = 16;      // bump together with version.json and sw.js VERSION on every release
const CHUNK = 64 * 1024;     // bytes per transfer chunk
const WINDOW = 8;            // chunks in flight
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
let KEYS = null; // { verifier, authKey, nasId, raw }

async function deriveRaw(password) {
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: enc.encode('bt-phone-nas/v1/' + CFG.GROUP_NAME), iterations: 210000, hash: 'SHA-256' }, base, 768);
  return new Uint8Array(bits);
}
async function keysFromRaw(b) {
  return {
    raw: hex(b),
    verifier: hex(b.slice(0, 32)),
    authKey: await crypto.subtle.importKey('raw', b.slice(32, 64), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']),
    nasId: 'btnas-' + hex(b.slice(64, 84)),
  };
}
const hmac = async (str) => hex(await crypto.subtle.sign('HMAC', KEYS.authKey, enc.encode(str)));
/* What this device knows about the group's NAS. Once known, no other device may set itself up as NAS. */
const NasInfo = {
  read() {
    try { const v = JSON.parse(LS.get('nasInfo') || 'null'); return v && v.epoch === String(CFG.NAS_EPOCH) ? v : null; } catch { return null; }
  },
  write(deviceId, name) { LS.set('nasInfo', JSON.stringify({ deviceId, name, epoch: String(CFG.NAS_EPOCH) })); },
  get configured() { return !!CFG.NAS_LOCKED || !!this.read(); },
};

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
 * Local storage (IndexedDB) — used by the NAS device
 * ========================================================================= */
const DB = {
  _p: null,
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
  get: (s, k) => DB.tx(s, 'readonly', (o) => o.get(k)),
  put: (s, v, k) => DB.tx(s, 'readwrite', (o) => (k === undefined ? o.put(v) : o.put(v, k))),
  all: (s) => DB.tx(s, 'readonly', (o) => o.getAll()),
  del: (s, k) => DB.tx(s, 'readwrite', (o) => o.delete(k)),
  count: (s) => DB.tx(s, 'readonly', (o) => o.count()),
};
const ck = (id, seq) => id + ':' + String(seq).padStart(8, '0');

const Store = {
  async list() { return (await DB.all('files')).filter((f) => f.complete).sort((a, b) => b.date - a.date); },
  begin: (meta) => DB.put('files', { ...meta, complete: false }),
  chunk: (id, seq, buf) => DB.put('chunks', buf, ck(id, seq)),
  readChunk: (id, seq) => DB.get('chunks', ck(id, seq)),
  async finish(id) {
    const m = await DB.get('files', id); if (!m) throw new Error('Unknown upload');
    m.complete = true; await DB.put('files', m); return m;
  },
  async remove(id) { await DB.del('files', id); await DB.del('chunks', IDBKeyRange.bound(id + ':', id + ':￿')); },
  async cleanup() { for (const f of await DB.all('files')) if (!f.complete) await Store.remove(f.id); },
  async usage() { const fs = await Store.list(); return { count: fs.length, bytes: fs.reduce((a, f) => a + f.size, 0) }; },
};

/* Relay (TURN) servers. With TURN_URL set, short-lived Cloudflare credentials come from a small
 * Worker (the secret stays there). They're cached and refreshed. If the Worker can't be reached,
 * the static ICE_SERVERS in config.js (Metered) are the backup. */
const Ice = {
  servers: null, src: 'config',
  cached() { try { const c = JSON.parse(localStorage.getItem('nas.ice') || 'null'); return c && c.exp > Date.now() ? c : null; } catch { return null; } },
  async load(force) {
    if (!CFG.TURN_URL) return;
    const c = !force && this.cached();
    if (c && c.exp - Date.now() > 12 * 3600e3) { this.servers = c.servers; this.src = 'cloudflare'; return; }
    try {
      const ctl = new AbortController(); const to = setTimeout(() => ctl.abort(), 5000);
      const r = await fetch(CFG.TURN_URL, { cache: 'no-store', signal: ctl.signal }); clearTimeout(to);
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const list = (await r.json()).iceServers;
      if (!Array.isArray(list) || !list.some((x) => [].concat(x.urls).some((u) => /^turns?:/.test(u)))) throw new Error('no TURN servers');
      this.servers = [...list, { urls: 'stun:stun.l.google.com:19302' }]; this.src = 'cloudflare';
      localStorage.setItem('nas.ice', JSON.stringify({ servers: this.servers, exp: Date.now() + 47 * 3600e3 }));
    } catch (e) {
      console.warn('TURN credentials unavailable, using config.js backup:', e.message || e);
      if (c) { this.servers = c.servers; this.src = 'cloudflare'; } // still valid, just due for refresh
      else if (!this.servers) this.src = 'config';
    }
    // Long-running NAS: new connections pick up fresh credentials without restarting the peer.
    if (NODE?.peer?.options && this.list()) NODE.peer.options.config = { ...(NODE.peer.options.config || {}), iceServers: this.list() };
  },
  list() { return this.servers || CFG.ICE_SERVERS || null; },
};
if (CFG.TURN_URL) setInterval(() => Ice.load(), 6 * 3600e3);

function peerOpts() {
  const o = { debug: 1, ...CFG.PEER_OPTIONS };
  const list = Ice.list();
  if (list) o.config = { ...(o.config || {}), iceServers: list };
  return o;
}

/* =========================================================================
 * NAS server — runs on the device appointed as NAS storage
 * ========================================================================= */
class NasServer {
  constructor({ claimRetries = 0, onSetupConflict = null } = {}) {
    this.conns = new Set(); this.members = [];
    this.status = 'starting'; this.claimRetries = claimRetries;
    this.onSetupConflict = onSetupConflict; // first-time setup: someone else got there first
  }
  setStatus(s) { this.status = s; emit('status'); }

  async start() {
    // Drop devices we haven't heard from in 20s (phone lost signal, app killed…).
    this.sweepT = setInterval(() => {
      for (const c of [...this.conns]) if (Date.now() - (c.heard || 0) > 20000) { try { c.conn.close(); } catch {} this.drop(c); }
    }, 5000);
    this.members = (await DB.get('kv', 'members')) || [];
    if (!this.members.some((m) => m.deviceId === ME.id)) this.members.unshift({ deviceId: ME.id, name: ME.name, pairedAt: Date.now() });
    await this.saveMembers();
    await Store.cleanup();
    this.open(0);
  }
  open(attempt) {
    if (this.stopped) return;
    this.setStatus('starting');
    const p = this.peer = new Peer(KEYS.nasId, peerOpts());
    p.on('open', () => { this.everOnline = true; NasInfo.write(ME.id, ME.name); this.setStatus('online'); });
    p.on('connection', (c) => this.accept(c));
    p.on('disconnected', () => { if (!this.stopped) { this.setStatus('reconnecting'); this.heal(2000); } });
    p.on('error', (e) => {
      if (this.stopped) return;
      if (e.type === 'unavailable-id') {
        p.destroy();
        if (this.onSetupConflict && !this.everOnline) { this.onSetupConflict(); return; }
        // The address is still held, usually by this device's own previous session (app killed,
        // signal lost) which the signalling server releases within about a minute. The real NAS
        // never gives up; other devices can't legitimately hold it (one-NAS rules).
        const established = this.everOnline || NasInfo.read()?.deviceId === ME.id;
        if (established || attempt < this.claimRetries) {
          this.setStatus('reclaiming');
          clearTimeout(this.claimT);
          this.claimT = setTimeout(() => this.open(attempt + 1), established ? 5000 : 3000);
        } else this.setStatus('conflict');
      } else if (['network', 'server-error', 'socket-error', 'socket-closed'].includes(e.type)) {
        this.setStatus('reconnecting'); this.heal(5000);
      } else console.warn('NAS peer error', e.type, e);
    });
  }
  heal(ms) {
    clearTimeout(this.healT);
    this.healT = setTimeout(() => {
      if (this.stopped) return;
      const p = this.peer;
      if (!p || p.destroyed) this.open(0); else if (p.disconnected) p.reconnect();
    }, ms);
  }
  wake() { if (this.peer && (this.peer.disconnected || this.peer.destroyed)) this.heal(0); }
  stop() { this.stopped = true; clearTimeout(this.healT); clearTimeout(this.claimT); clearInterval(this.sweepT); this.peer?.destroy(); this.conns.clear(); }

  saveMembers() { return DB.put('kv', this.members, 'members'); }
  memberList() {
    return this.members.map((m) => ({
      ...m, isNas: m.deviceId === ME.id,
      online: m.deviceId === ME.id || [...this.conns].some((c) => c.member && c.deviceId === m.deviceId),
    }));
  }
  broadcast(msg) { for (const c of this.conns) if (c.member && c.conn.open) c.conn.send(msg); }
  changed() { emit('files'); this.broadcast({ t: 'changed' }); }
  membersChanged() { emit('members'); this.broadcast({ t: 'members-changed' }); }

  accept(conn) {
    const md = conn.metadata || {};
    const c = {
      conn, deviceId: String(md.deviceId || '').slice(0, 64), name: String(md.name || 'Device').slice(0, 40),
      nonce: randHex(16), authed: false, member: false, uploads: new Set(),
    };
    conn.on('open', async () => {
      this.conns.add(c);
      conn.send({ t: 'challenge', nonce: c.nonce, proof: await hmac('nas:' + String(md.cnonce || '')) });
    });
    c.heard = Date.now();
    conn.on('data', (m) => { c.heard = Date.now(); this.onData(c, m).catch((e) => console.warn(e)); });
    conn.on('close', () => this.drop(c));
    conn.on('error', () => this.drop(c));
  }
  drop(c) {
    if (!this.conns.delete(c)) return;
    for (const id of c.uploads) Store.remove(id);
    if (c.member) this.membersChanged();
  }
  connFor(deviceId) { return [...this.conns].find((c) => c.authed && c.deviceId === deviceId); }

  async onData(c, m) {
    if (!m || typeof m !== 'object') return;
    if (m.t === 'ping') { if (c.conn.open) c.conn.send({ t: 'pong' }); return; }
    if (m.t === 'auth') {
      const expect = await hmac('client:' + c.nonce + ':' + c.deviceId);
      if (!c.deviceId || m.mac !== expect) {
        c.conn.send({ t: 'denied' }); setTimeout(() => c.conn.close(), 500); return;
      }
      c.authed = true;
      // Knowing the password is enough: new devices join automatically.
      let mem = this.members.find((x) => x.deviceId === c.deviceId);
      if (!mem) {
        mem = { deviceId: c.deviceId, name: c.name, pairedAt: Date.now() };
        this.members.push(mem);
        toast(`📲 ${c.name} joined the NAS`);
      }
      this.welcome(c, mem);
      return;
    }
    if (!c.authed) return;

    if (m.t === 'rename' && c.member) {
      c.name = String(m.name || '').slice(0, 40) || c.name;
      const mem = this.members.find((x) => x.deviceId === c.deviceId);
      if (mem) { mem.name = c.name; await this.saveMembers(); this.membersChanged(); }
      return;
    }
    if (m.t === 'appoint-decline') { c.appointed = false; toast(`${c.name} declined to become the NAS`); return; }
    if (m.reqId == null) return;

    let res;
    try { res = { t: 'res', reqId: m.reqId, ok: true, data: await this.rpc(c, m) }; }
    catch (e) { res = { t: 'res', reqId: m.reqId, ok: false, error: e.message || String(e) }; }
    if (c.conn.open) c.conn.send(res);
    if (m.t === 'handover' && res.ok) setTimeout(() => App.becomeMember('handover'), 600);
  }

  async rpc(c, m) {
    if (!c.member) throw new Error('This device is not signed in to the NAS');
    switch (m.t) {
      case 'list': return Store.list();
      case 'members': return this.memberList();
      case 'chunk': {
        const buf = await Store.readChunk(String(m.id), m.seq | 0);
        if (!buf) throw new Error('Missing data'); return buf;
      }
      case 'put-start': {
        const x = m.meta || {};
        if (!/^[0-9a-f]{16,64}$/.test(x.id)) throw new Error('Bad id');
        if (typeof x.thumb === 'string' && (!x.thumb.startsWith('data:image/') || x.thumb.length > 300000)) x.thumb = null;
        const meta = {
          id: x.id, name: String(x.name || 'file').slice(0, 200), type: String(x.type || 'application/octet-stream').slice(0, 100),
          size: Math.max(0, +x.size || 0), chunks: Math.max(1, x.chunks | 0), thumb: x.thumb || null,
          uploader: c.name, uploaderId: c.deviceId, date: Date.now(),
        };
        if (await DB.get('files', meta.id)) throw new Error('Duplicate id');
        await Store.begin(meta); c.uploads.add(meta.id); return true;
      }
      case 'put-chunk': {
        if (!c.uploads.has(m.id)) throw new Error('No such upload');
        let data = m.data;
        if (ArrayBuffer.isView(data)) data = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
        if (!(data instanceof ArrayBuffer)) throw new Error('Bad chunk');
        await Store.chunk(m.id, m.seq | 0, data); return true;
      }
      case 'put-end': {
        if (!c.uploads.has(m.id)) throw new Error('No such upload');
        const meta = await Store.finish(m.id); c.uploads.delete(m.id); this.changed(); return meta;
      }
      case 'put-abort': { if (c.uploads.delete(m.id)) await Store.remove(m.id); return true; }
      case 'delete': {
        const f = await DB.get('files', String(m.id));
        if (!f) return true;
        // Members may delete only their own uploads. The NAS device itself (incl. its other windows) may delete anything.
        if (f.uploaderId !== c.deviceId && c.deviceId !== ME.id) throw new Error('Only the person who uploaded this (or the NAS phone) can delete it');
        await Store.remove(f.id); this.changed(); return true;
      }
      case 'export': if (!c.appointed) throw new Error('Not appointed'); return { members: this.members };
      case 'handover': if (!c.appointed) throw new Error('Not appointed'); return true;
      default: throw new Error('Unknown request');
    }
  }

  welcome(c, mem) {
    c.member = true; mem.name = c.name; mem.lastSeen = Date.now();
    this.saveMembers();
    c.conn.send({ t: 'welcome', nasId: ME.id, nasName: ME.name });
    this.membersChanged();
  }
  /* Take a device off the list. Its uploads stay on the NAS. If it's connected it gets logged
   * out; logging in again with the password puts it straight back on the list. */
  async removeMember(deviceId) {
    if (deviceId === ME.id) return;
    const mem = this.members.find((m) => m.deviceId === deviceId);
    this.members = this.members.filter((m) => m.deviceId !== deviceId);
    await this.saveMembers();
    for (const c of [...this.conns]) {
      if (c.deviceId !== deviceId) continue;
      c.member = false;
      if (c.conn.open) c.conn.send({ t: 'removed' });
      setTimeout(() => { try { c.conn.close(); } catch {} this.drop(c); }, 500);
    }
    this.membersChanged();
    toast(`Removed “${mem?.name || 'device'}” — its files stay on the NAS`);
  }
  appoint(deviceId) {
    const c = this.connFor(deviceId);
    if (!c || !c.member) return toast('That device is offline');
    c.appointed = true;
    c.conn.send({ t: 'appoint', from: ME.name });
    toast(`Asked ${c.name} to become the NAS — confirm on that phone`);
  }
}

/* =========================================================================
 * NAS client — runs on every member device
 * ========================================================================= */
class NasClient {
  constructor() { this.status = 'connecting'; this.pending = new Map(); this.seq = 0; this.nasName = NasInfo.read()?.name || ''; }
  setStatus(s) { if (this.status !== s) { this.status = s; emit('status'); } }
  start() { this.open(); }
  open() {
    if (this.stopped) return;
    this.setStatus('connecting');
    const p = this.peer = new Peer(peerOpts());
    p.on('open', () => this.dial());
    p.on('disconnected', () => { if (!this.stopped) this.retry(2000); });
    p.on('error', (e) => {
      if (this.stopped) return;
      if (e.type === 'peer-unavailable') { this.setStatus('offline'); this.retry(5000); }
      else if (['network', 'server-error', 'socket-error', 'socket-closed', 'unavailable-id', 'browser-incompatible'].includes(e.type)) {
        this.setStatus(e.type === 'browser-incompatible' ? 'unsupported' : 'connecting');
        if (e.type !== 'browser-incompatible') this.retry(5000, true);
      } else console.warn('peer error', e.type, e);
    });
  }
  retry(ms, fresh) {
    clearTimeout(this.rt);
    this.rt = setTimeout(() => {
      if (this.stopped) return;
      const p = this.peer;
      if (fresh || !p || p.destroyed) { p?.destroy(); this.open(); }
      else if (p.disconnected) p.reconnect(); // 'open' fires again → dial()
      else this.dial();
    }, ms);
  }
  wake() { if (!this.conn || !this.conn.open) this.retry(0); }
  dial() {
    if (this.stopped || (this.conn && this.conn.open)) return;
    try { this.conn?.close(); } catch {}
    this.cnonce = randHex(16);
    const conn = this.conn = this.peer.connect(KEYS.nasId, {
      reliable: true, serialization: 'binary', metadata: { deviceId: ME.id, name: ME.name, cnonce: this.cnonce },
    });
    // The signalling server knows the NAS (otherwise 'peer-unavailable' fires within a second or two),
    // but no network path opened: this network blocks a direct link and no relay (TURN) got through.
    const t = setTimeout(() => { if (!conn.open && this.conn === conn) { conn.close(); this.setStatus('unreachable'); this.retry(5000); } }, 20000);
    let heard = Date.now(); let tick = Date.now();
    conn.on('open', () => {
      clearTimeout(t); this.setStatus('auth'); heard = tick = Date.now();
      // Safety net: if the NAS hasn't let us in within 10s (e.g. a message lost while it was
      // restarting), drop this link and dial again instead of waiting forever.
      clearTimeout(this.authT);
      this.authT = setTimeout(() => { if (this.conn === conn && this.status === 'auth') { try { conn.close(); } catch {} closed(); } }, 10000);
      // Heartbeat: notice within ~15s when the NAS vanishes without closing the link.
      clearInterval(this.hb);
      this.hb = setInterval(() => {
        const now = Date.now();
        if (now - tick > 12000) heard = now; // we were asleep (screen off), not the NAS: don't judge
        tick = now;
        if (now - heard > 15000) { try { conn.close(); } catch {} closed(); return; }
        if (conn.open) conn.send({ t: 'ping' });
      }, 5000);
    });
    conn.on('data', (m) => { heard = Date.now(); this.onData(m).catch((e) => console.warn(e)); });
    const closed = () => {
      clearTimeout(t);
      if (this.conn !== conn) return;
      clearInterval(this.hb); clearTimeout(this.authT);
      this.conn = null; this.failAll('Lost connection to the NAS');
      if (!this.stopped && this.status !== 'denied') { this.setStatus('offline'); this.retry(3000); }
    };
    conn.on('close', closed); conn.on('error', closed);
  }
  async onData(m) {
    if (!m || typeof m !== 'object') return;
    switch (m.t) {
      case 'challenge': {
        if (m.proof !== await hmac('nas:' + this.cnonce)) { this.setStatus('denied'); this.conn?.close(); return; }
        this.nonce = m.nonce;
        this.conn.send({ t: 'auth', mac: await hmac('client:' + m.nonce + ':' + ME.id) });
        return;
      }
      case 'denied': this.setStatus('denied'); return;
      case 'welcome': this.nasName = m.nasName; NasInfo.write(m.nasId, m.nasName); this.setStatus('ready'); emit('files'); emit('members'); return;
      case 'changed': emit('files'); return;
      case 'members-changed': emit('members'); return;
      case 'removed': App.lock(true); toast('This device was removed from the NAS. Log in again to rejoin.', 6000); return;
      case 'pong': return;
      case 'appoint': App.onAppoint(m); return;
      case 'res': {
        const p = this.pending.get(m.reqId);
        if (p) { this.pending.delete(m.reqId); m.ok ? p.res(m.data) : p.rej(new Error(m.error)); }
        return;
      }
    }
  }
  send(msg) { if (this.conn?.open) this.conn.send(msg); }
  rpc(t, args = {}) {
    return new Promise((res, rej) => {
      if (!this.conn?.open) return rej(new Error('Not connected to the NAS'));
      const reqId = ++this.seq;
      this.pending.set(reqId, { res, rej });
      this.conn.send({ ...args, t, reqId });
    });
  }
  failAll(msg) { for (const p of this.pending.values()) p.rej(new Error(msg)); this.pending.clear(); }
  stop() { this.stopped = true; clearTimeout(this.rt); clearInterval(this.hb); clearTimeout(this.authT); this.failAll('Stopped'); this.peer?.destroy(); }
}

/* =========================================================================
 * Api — same calls whether this device is the NAS (local) or a member (remote)
 * ========================================================================= */
let NODE = null;
const Api = {
  get local() { return NODE instanceof NasServer; },
  ready() { return !!NODE && (this.local || NODE.status === 'ready'); },
  list() { return this.local ? Store.list() : NODE.rpc('list'); },
  members() { return this.local ? Promise.resolve(NODE.memberList()) : NODE.rpc('members'); },
  async remove(id) {
    if (this.local) { await Store.remove(id); NODE.changed(); } else await NODE.rpc('delete', { id });
  },
  async upload(file, onProg) {
    const id = uid();
    const chunks = Math.max(1, Math.ceil(file.size / CHUNK));
    const thumb = await makeThumb(file).catch(() => null);
    const meta = { id, name: file.name || 'file', type: file.type || 'application/octet-stream', size: file.size, chunks, thumb };
    const local = this.local; const node = NODE;
    if (local) await Store.begin({ ...meta, uploader: ME.name, uploaderId: ME.id, date: Date.now() });
    else await node.rpc('put-start', { meta });
    let done = 0;
    try {
      await pool(chunks, WINDOW, async (seq) => {
        const buf = await file.slice(seq * CHUNK, Math.min(file.size, (seq + 1) * CHUNK)).arrayBuffer();
        if (local) await Store.chunk(id, seq, buf); else await node.rpc('put-chunk', { id, seq, data: buf });
        onProg(++done / chunks);
      });
      if (local) { await Store.finish(id); node.changed(); } else await node.rpc('put-end', { id });
    } catch (e) {
      if (local) Store.remove(id); else node.rpc('put-abort', { id }).catch(() => {});
      throw e;
    }
    return meta;
  },
  async download(meta, onProg) {
    const parts = new Array(meta.chunks); let done = 0;
    await pool(meta.chunks, WINDOW, async (seq) => {
      parts[seq] = this.local ? await Store.readChunk(meta.id, seq) : await NODE.rpc('chunk', { id: meta.id, seq });
      if (!parts[seq]) throw new Error('File data missing on the NAS');
      onProg(++done / meta.chunks);
    });
    return new Blob(parts, { type: meta.type });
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
  if (kind === 'other') return null;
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
function canShareFile(blob, name) {
  try { return !!navigator.canShare && navigator.canShare({ files: [new File([blob], name, { type: blob.type })] }); } catch { return false; }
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

/* Background mode: keeps the NAS running with the screen off.
 * Phones freeze web pages when the screen turns off, unless the page is playing media.
 * So we loop a near-silent audio track (±1 sample noise, which you can't hear). Android
 * Chrome then keeps the page, its network and its WebRTC links alive, and shows a media
 * notification. iOS gives web pages much less room: best-effort only. */
const KeepAlive = {
  audio: null, blocked: false,
  get want() { return LS.get('bg') === '1'; },
  set want(v) { LS.set('bg', v ? '1' : '0'); v ? this.resume(true) : this.stop(); },
  get active() { return !!this.audio && !this.audio.paused; },
  wavUrl() {
    const rate = 8000; const n = rate * 2; const buf = new ArrayBuffer(44 + n * 2); const v = new DataView(buf);
    const str = (o, t) => { for (let i = 0; i < t.length; i++) v.setUint8(o + i, t.charCodeAt(i)); };
    str(0, 'RIFF'); v.setUint32(4, 36 + n * 2, true); str(8, 'WAVEfmt '); v.setUint32(16, 16, true);
    v.setUint16(20, 1, true); v.setUint16(22, 1, true); v.setUint32(24, rate, true); v.setUint32(28, rate * 2, true);
    v.setUint16(32, 2, true); v.setUint16(34, 16, true); str(36, 'data'); v.setUint32(40, n * 2, true);
    for (let i = 0; i < n; i++) v.setInt16(44 + i * 2, Math.random() < 0.5 ? -1 : 1, true);
    return URL.createObjectURL(new Blob([buf], { type: 'audio/wav' }));
  },
  ensure() {
    if (this.audio) return this.audio;
    const a = this.audio = new Audio(this.wavUrl());
    a.loop = true; a.preload = 'auto'; a.setAttribute('playsinline', '');
    a.addEventListener('play', () => { this.blocked = false; this.session(); emit('bg'); });
    // A call or another app interrupted us: try to pick up again.
    a.addEventListener('pause', () => { emit('bg'); if (this.want && Api.local && !this.userPaused) setTimeout(() => this.resume(), 1500); });
    return a;
  },
  session() {
    if (!('mediaSession' in navigator)) return;
    try {
      navigator.mediaSession.metadata = new MediaMetadata({
        title: 'NAS is online', artist: CFG.APP_NAME + ' · serving files',
        artwork: [{ src: new URL('icons/icon-512.png', BASE).href, sizes: '512x512', type: 'image/png' }],
      });
      navigator.mediaSession.playbackState = 'playing';
      // Pausing from the notification / lock screen means "turn background mode off".
      for (const act of ['pause', 'stop']) navigator.mediaSession.setActionHandler(act, () => { this.want = false; toast('Background mode turned off'); });
    } catch {}
  },
  /* fromGesture: called inside a tap, so autoplay rules allow it. */
  async resume(fromGesture) {
    if (!this.want || !Api.local) return;
    const a = this.ensure();
    if (!a.paused) return;
    this.userPaused = false;
    try { await a.play(); this.blocked = false; }
    catch { this.blocked = true; if (fromGesture) toast('Couldn’t start background audio on this browser'); }
    emit('bg');
  },
  stop() {
    this.userPaused = true; this.blocked = false;
    if (this.audio) this.audio.pause();
    try { navigator.mediaSession.playbackState = 'none'; } catch {}
    emit('bg');
  },
};
// Autoplay is blocked until the user taps the page: retry on the first tap anywhere.
document.addEventListener('pointerdown', () => { if (KeepAlive.blocked) KeepAlive.resume(true); }, true);

/* Keep the NAS screen awake (iOS 16.4+ / Android Chrome) */
const Wake = {
  lock: null,
  get want() { return LS.get('wake') === '1'; },
  set want(v) { LS.set('wake', v ? '1' : '0'); this.apply(); },
  supported: 'wakeLock' in navigator,
  async apply() {
    if (this.want && Api.local && this.supported && document.visibilityState === 'visible') {
      if (!this.lock) {
        try {
          this.lock = await navigator.wakeLock.request('screen');
          this.lock.addEventListener('release', () => { this.lock = null; emit('wake'); });
        } catch { this.lock = null; }
      }
    } else if (this.lock) { try { await this.lock.release(); } catch {} this.lock = null; }
    emit('wake');
  },
};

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
for (const ev of ['status', 'files', 'members', 'queue', 'filter', 'wake', 'install', 'bg']) {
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
  if (!NODE) return ['Locked', ''];
  const s = NODE.status;
  if (Api.local) return ({
    starting: ['Starting NAS…', 'warn'], online: ['NAS online', 'ok'], reconnecting: ['Reconnecting…', 'warn'],
    conflict: ['NAS address in use', 'bad'], reclaiming: ['Reclaiming NAS address…', 'warn'],
  })[s] || [s, ''];
  return ({
    connecting: ['Connecting…', 'warn'], offline: ['NAS offline', 'bad'], unreachable: ['Can’t reach NAS', 'bad'], auth: ['Checking…', 'warn'],
    ready: ['Connected', 'ok'],
    denied: ['Password mismatch', 'bad'], unsupported: ['Browser unsupported', 'bad'],
  })[s] || [s, ''];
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
  const s = NODE?.status;
  const msg = {
    connecting: ['Connecting to the NAS…', 'Looking for the NAS phone.'],
    auth: ['Connecting to the NAS…', 'Checking the password.'],
    offline: NasInfo.configured
      ? [`The NAS${NODE?.nasName ? ` (“${NODE.nasName}”)` : ''} is offline`, 'Uploads will wait and resume automatically once the NAS phone is back online.']
      : ['No NAS set up yet', 'Pick one device to store the files: go to Settings → Use this device as NAS.'],
    unreachable: ['Can’t reach the NAS from this network', CFG.ICE_SERVERS
      ? 'The NAS is online, but neither a direct link nor the relay server got through. Try Wi-Fi, or check the TURN details in config.js.'
      : 'The NAS is online, but this network (often mobile data) blocks a direct phone-to-phone link. Use Wi-Fi for now. To make mobile data work, add a TURN relay server in config.js (see README). It keeps retrying.'],
    denied: ['Password mismatch', 'The NAS uses a different group password.'],
    unsupported: ['Browser not supported', 'Use Safari on iPhone or Chrome on Android.'],
  }[s] || ['Not connected', ''];
  if (s === 'connecting' || s === 'auth') {
    return Loader(msg[0], s === 'auth' ? 'Found the NAS phone — checking the password…' : 'Reaching the NAS phone over the internet…',
      'Still trying… The NAS phone needs the app open (or Background mode on) and an internet connection.');
  }
  return h('div', { class: 'card center' },
    h('div', { style: 'font-size:2.2rem' }, s === 'offline' ? (NasInfo.configured ? '📴' : '💾') : s === 'unreachable' ? '📶' : '⏳'),
    h('h2', {}, msg[0]), h('p', { class: 'muted' }, msg[1]),
    s === 'offline' && !NasInfo.configured ? h('button', { class: 'btn primary', onclick: () => go('settings') }, 'Open Settings') : null);
}

/* =========================================================================
 * Views
 * ========================================================================= */
/* Settings is for the NAS device only, or for anyone while no NAS has been set up yet. */
const canSettings = () => Api.local || !NasInfo.configured;

/* One NAS copy per device. On Android the installed app and Chrome tabs share storage, so
 * every copy thinks it's the NAS. A Web Lock picks one to serve; the others connect to it like
 * a member and take over automatically when it closes. */
const ServerLock = {
  NAME: 'bt-phone-nas-server', release: null, waiting: null,
  acquire(onLater) {
    if (!navigator.locks) return Promise.resolve(true);
    return new Promise((resolve) => {
      navigator.locks.request(this.NAME, { ifAvailable: true }, (lock) => {
        if (!lock) {
          resolve(false);
          this.waiting = new AbortController();
          navigator.locks.request(this.NAME, { signal: this.waiting.signal }, () => new Promise((r) => { this.waiting = null; this.release = r; onLater(); }))
            .catch(() => {}); // aborted
          return undefined;
        }
        resolve(true);
        return new Promise((r) => { this.release = r; });
      });
    });
  },
  drop() { this.waiting?.abort(); this.waiting = null; this.release?.(); this.release = null; },
};
on('status', () => {
  // e.g. a new device just joined an existing NAS: Settings closes for it.
  if (KEYS && currentRoute() === 'settings' && !canSettings()) go('upload');
});

function render() {
  SECS = [];
  const app = document.getElementById('app');
  if (!KEYS) { app.replaceChildren(LockView()); return; }
  let route = currentRoute();
  if (route === 'settings' && !canSettings()) { route = 'upload'; history.replaceState({}, '', new URL('upload/', BASE).href); }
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
      sec(['status'], () => NODE?.secondary ? h('div', { class: 'banner' },
        h('span', { style: 'font-size:1.5rem' }, '🪟'),
        h('div', { class: 'grow' }, h('strong', {}, 'The NAS is running in another window on this phone'),
          h('div', { class: 'small muted' }, 'This window is connected to it. Open the other one (the installed app or another tab) for NAS settings — or close it and this window takes over.'))) : null),
      sec(['bg', 'status'], BgBanner),
      ...[].concat(view()),
      sec(['status'], AddressFooter)),
    sec(['status'], () => [tab('upload', '⬆️', 'Upload'), tab('download', '🗂️', 'Download'), canSettings() ? tab('settings', '⚙️', 'Settings') : null], 'tabbar'),
  );
}

async function logout() {
  const nas = Api.local;
  const ok = await confirmBox('Log out?',
    nas ? 'This device is the NAS: while it’s logged out, nobody can upload or download. Your files stay saved on this device, and logging back in brings the NAS online again.'
        : 'You’ll need the group password to log in again.',
    'Log out', nas);
  if (!ok) return;
  history.replaceState({}, '', new URL('upload/', BASE).href); // land on Upload after the next login
  App.lock(true);
  toast('Logged out');
}

/* Short, comparable code for this group's NAS address. Same code on two phones = same NAS. */
const nasCode = () => (KEYS ? (KEYS.nasId.slice(6, 10) + '-' + KEYS.nasId.slice(-4)).toUpperCase() : '');
function AddressFooter() {
  const who = Api.local ? (NODE?.status === 'online' ? 'served by this device' : statusInfo()[0].toLowerCase())
    : NODE?.secondary ? 'served by another window on this device'
    : Api.ready() ? `served by “${NODE.nasName}”` : statusInfo()[0].toLowerCase();
  return h('p', { class: 'addr small muted' }, 'NAS address ', h('span', { class: 'mono' }, nasCode()), ' · ', who,
    h('br'), 'Every phone in your group should show this same code.',
    h('br'), `App version ${APP_VERSION}`, Update.newer ? ' · update available' : '');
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
    // Never reload the NAS by itself (it would drop members and stop Background mode) or mid-upload.
    if (queueRunning || Api.local || NODE?.secondary || sessionStorage.getItem('nas.updTried') === String(v)) return; // banner instead of reloading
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
      h('div', { class: 'small muted' }, Api.local ? 'Tap Update when nobody is uploading — the NAS is offline for a few seconds while it reloads.'
        : queueRunning ? 'It installs when your uploads finish, or tap Update now.' : 'Tap Update to load it.')),
    h('button', { class: 'btn sm primary', onclick: () => Update.apply() }, 'Update'));
}

function BgBanner() {
  if (!Api.local || !KeepAlive.want || KeepAlive.active) return null;
  return h('div', { class: 'banner' },
    h('span', { style: 'font-size:1.5rem' }, '🌙'),
    h('div', { class: 'grow' }, h('strong', {}, 'Background mode is paused'), h('div', { class: 'small muted' }, 'The NAS will go offline when the screen turns off.')),
    h('button', { class: 'btn sm primary', onclick: () => KeepAlive.resume(true) }, 'Resume'));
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
        const raw = await deriveRaw(pw.value);
        const keys = await keysFromRaw(raw);
        if (CFG.PASSWORD_VERIFIER && keys.verifier !== CFG.PASSWORD_VERIFIER) throw new Error('Wrong password');
        await App.unlocked(keys, remember.checked);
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
    !CFG.PASSWORD_VERIFIER ? h('p', { class: 'notice' }, '⚠️ No PASSWORD_VERIFIER set in config.js — any password unlocks (each password is its own group).') : null,
  );
  setTimeout(() => pw.focus(), 50);
  return h('div', { class: 'lock' }, form);
}

/* ---------- Upload ---------- */
const queue = []; let queueRunning = false;
function enqueue(files) {
  for (const f of files) queue.push({ id: uid(), file: f, state: 'waiting', progress: 0, error: '', preview: null });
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
        await Api.upload(item.file, (p) => { item.progress = p; if (item.bar) item.bar.style.width = (p * 100).toFixed(1) + '%'; if (item.pct) item.pct.textContent = Math.round(p * 100) + '%'; });
        item.state = 'done'; item.file = null; item.doneAt = Date.now();
      } catch (e) { item.state = 'error'; item.error = e.message; }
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
    q.state === 'error' ? h('button', { class: 'btn sm', onclick: () => { q.state = 'waiting'; q.progress = 0; emit('queue'); runQueue(); } }, 'Retry')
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
      const all = Api.local ? await Api.list() : await withTimeout(Api.list(), 60000).catch((e) => {
        throw new Error(e.message === 'timeout' ? 'The NAS phone didn’t answer in time. Tap ↻ to try again.' : e.message);
      });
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
        f.thumb ? h('img', { src: f.thumb, alt: f.name, loading: 'lazy' }) : h('div', { class: 'ph' }, iconOf(f.type)),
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
    }, 'sec', () => Loader('Loading files from the NAS phone…', 'Getting the file list and thumbnails.',
      'The NAS phone is slow to answer — it may be on a weak connection or asleep. Still trying…')),
  ];
}

function openFile(f) {
  let blob = null; let url = null;
  // Members: only their own uploads. NAS device (any window on it): everything.
  const canDelete = Api.local || f.uploaderId === ME.id || NasInfo.read()?.deviceId === ME.id;
  const preview = h('div', { class: 'preview' }, f.thumb ? h('img', { src: f.thumb, alt: '' }) : h('div', { class: 'ph' }, iconOf(f.type)));
  const ovPct = h('div', { class: 'pct' }, '0%'); const ovSub = h('div', { class: 'small' }, '');
  const overlay = h('div', { class: 'preview-loading' }, h('div', { class: 'spinner light' }), ovPct, ovSub);
  const loading = (on) => { if (on) preview.append(overlay); else overlay.remove(); };
  const bar = h('i'); const prog = h('div', { class: 'progress', style: 'display:none' }, bar);
  const actions = h('div', { class: 'btn-row' });
  const status = h('p', { class: 'small muted', style: 'text-align:center' });

  const showGet = () => actions.replaceChildren(
    h('button', { class: 'btn primary', onclick: fetchIt }, `⬇️ Get file (${fmtSize(f.size)})`));
  const showSave = () => {
    const btns = [];
    if (canShareFile(blob, f.name)) btns.push(h('button', { class: 'btn primary', onclick: () => shareBlob(blob, f.name) }, isIOS ? '📥 Save to Photos / Files' : '📤 Save / Share'));
    btns.push(h('button', { class: 'btn' + (btns.length ? '' : ' primary'), onclick: () => downloadBlob(blob, f.name) }, '💾 Download'));
    actions.replaceChildren(...btns);
    status.textContent = isIOS ? 'Tip: “Save Image” / “Save Video” puts it in your Photos.' : '';
  };
  async function fetchIt() {
    actions.replaceChildren(); prog.style.display = ''; ov.locked = true;
    const from = Api.local ? 'this phone' : 'the NAS phone';
    status.textContent = `Loading from ${from}…`; ovPct.textContent = '0%'; ovSub.textContent = `Loading from ${from}…`; loading(true);
    const slow = setTimeout(() => { if (ovPct.textContent === '0%') ovSub.textContent = 'Waiting for the NAS phone to respond…'; }, 6000);
    try {
      blob = await Api.download(f, (p) => {
        const pct = Math.round(p * 100) + '%';
        bar.style.width = (p * 100).toFixed(1) + '%'; ovPct.textContent = pct;
        ovSub.textContent = `${fmtSize(Math.min(f.size, p * f.size))} of ${fmtSize(f.size)}`;
        status.textContent = `Loading from ${from}… ${pct}`;
      });
      clearTimeout(slow); loading(false);
      url = URL.createObjectURL(blob);
      const k = kindOf(f.type);
      if (k === 'photo') preview.replaceChildren(h('img', { src: url, alt: f.name }));
      else if (k === 'video') preview.replaceChildren(h('video', { src: url, controls: true, playsInline: true, playsinline: true }));
      prog.style.display = 'none';
      showSave();
    } catch (e) { clearTimeout(slow); loading(false); status.textContent = '⚠️ ' + e.message; prog.style.display = 'none'; showGet(); }
    ov.locked = false;
  }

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
  ov.addEventListener('closed', () => { if (url) URL.revokeObjectURL(url); });
  showGet();
  if (f.size <= 15 * 1024 * 1024) fetchIt(); // small files: load right away
}

/* ---------- Settings ---------- */
let installPrompt = null;
addEventListener('beforeinstallprompt', (e) => { e.preventDefault(); installPrompt = e; emit('install'); });

function SettingsView() {
  return [
    sec(['status'], DeviceCard),
    sec(['members', 'status'], MembersCard),
    sec(['status', 'files', 'wake', 'bg'], StorageCard),
    sec(['files', 'members'], StorageLocationCard),
    sec(['install'], InstallCard),
    SecurityCard(),
  ];
}

function DeviceCard() {
  const name = h('input', { type: 'text', value: ME.name, maxlength: 40, 'aria-label': 'Device name' });
  return h('div', { class: 'card' },
    h('div', { class: 'row between' }, h('h2', {}, 'This device'), h('span', { class: 'badge' }, Api.local ? 'NAS storage' : 'Member')),
    h('div', { class: 'row' }, h('div', { class: 'grow' }, name),
      h('button', {
        class: 'btn', onclick: () => {
          ME.name = name.value;
          if (Api.local) { const m = NODE.members.find((x) => x.deviceId === ME.id); if (m) { m.name = ME.name; NODE.saveMembers(); NODE.membersChanged(); } }
          else NODE?.send({ t: 'rename', name: ME.name });
          toast('Name saved');
        },
      }, 'Save')),
    h('p', { class: 'small muted' }, 'Device ID ', h('span', { class: 'mono' }, ME.id.slice(0, 8)), ' · ', statusInfo()[0]));
}

async function shareLink() {
  const url = BASE;
  if (navigator.share) { try { await navigator.share({ title: CFG.APP_NAME, url }); return; } catch (e) { if (e.name === 'AbortError') return; } }
  try { await navigator.clipboard.writeText(url); toast('Link copied'); } catch { toast(url, 6000); }
}

async function MembersCard() {
  if (!Api.ready()) return null;
  const list = await Api.members();
  return h('div', { class: 'card' },
    h('div', { class: 'row between' }, h('h2', {}, 'Devices'), h('span', { class: 'small muted' }, `${list.filter((m) => m.online).length}/${list.length} online`)),
    h('p', { class: 'small muted' }, 'Anyone who opens the app and enters the group password joins automatically.'),
    h('button', { class: 'btn', onclick: shareLink }, '🔗 Share app link'),
    Api.local ? h('p', { class: 'small muted' }, 'Only this NAS can hand its role to another device: tap “Make NAS” next to an online device. That device must accept, then every file is copied to it.') : null,
    h('div', { class: 'list' }, list.map((m) => h('div', { class: 'li' },
      h('span', { class: 'dot ' + (m.online ? 'on' : '') }),
      h('div', { class: 'grow' },
        h('div', {}, h('strong', {}, m.name), m.deviceId === ME.id ? h('span', { class: 'muted' }, ' (this device)') : null, ' ', m.isNas ? h('span', { class: 'badge' }, 'NAS') : null),
        h('div', { class: 'small muted' }, m.online ? 'Online' : m.lastSeen ? 'Last seen ' + fmtDate(m.lastSeen) : 'Offline')),
      Api.local && !m.isNas ? h('div', { class: 'row', style: 'gap:6px;flex-wrap:nowrap' },
        m.online ? h('button', { class: 'btn sm', onclick: async () => {
          if (await confirmBox(`Make “${m.name}” the NAS?`, 'That device must accept. Then all files are copied to it and it takes over as the only NAS. Keep both devices open during the transfer.', 'Make NAS')) NODE.appoint(m.deviceId);
        } }, 'Make NAS') : null,
        h('button', { class: 'btn sm danger', onclick: async () => {
          if (await confirmBox(`Remove “${m.name}”?`, `It’s taken off this list${m.online ? ' and logged out' : ''}. Files it uploaded stay on the NAS. It can log in again with the group password and will reappear here.`, 'Remove', true)) NODE.removeMember(m.deviceId);
        } }, 'Remove')) : null))));
}

function BackgroundSetting() {
  const st = KeepAlive.active ? ['Active', 'ok'] : KeepAlive.want ? ['Paused', 'warn'] : ['Off', ''];
  const tips = isIOS
    ? [h('p', { class: 'notice' }, '⚠️ iPhone limits web apps heavily. Background mode may keep the NAS online for a while with the screen off, but iOS can still suspend it. For a NAS that’s always on, use an Android phone or keep this iPhone’s screen on (plugged in).')]
    : [h('p', { class: 'small muted' }, 'Plays an inaudible audio loop so the phone keeps this app running with the screen off. Needs only Wi-Fi or mobile data. A “NAS is online” notification shows while it runs; pausing it there turns background mode off.'),
       isAndroid ? h('details', {}, h('summary', {}, 'Android setup for best results'),
         h('ol', { class: 'small', style: 'margin:0;padding-left:20px;display:grid;gap:4px' },
           h('li', {}, 'Android Settings → Apps → Chrome → Battery → ', h('strong', {}, 'Unrestricted'), '.'),
           h('li', {}, 'If you installed the app, do the same for “Phone NAS” in the app list.'),
           h('li', {}, 'Keep the phone on a charger, and don’t swipe the app away from Recents.'),
           h('li', {}, 'Turning the screen off is fine; closing the app is not.'))) : null];
  return h('div', { style: 'display:grid;gap:8px' },
    h('label', { class: 'check' },
      h('input', { type: 'checkbox', checked: KeepAlive.want, onchange: (e) => { KeepAlive.want = e.target.checked; } }),
      h('span', { class: 'grow' }, h('strong', {}, 'Background mode'), ' — stay online with the screen off'),
      KeepAlive.want ? h('span', { class: 'pill ' + st[1] }, st[0]) : null),
    ...tips);
}

/* Where the NAS keeps files: the browser's IndexedDB, not a normal folder. */
function storageWhere() {
  const ua = navigator.userAgent;
  const host = `${location.protocol.replace(':', '')}_${location.hostname}_${location.port || 0}.indexeddb.leveldb`;
  const app = isStandalone() ? 'home-screen app' : 'browser tab';
  if (isIOS) return {
    browser: `Safari / WebKit on ${/iPad/.test(ua) ? 'iPad' : 'iPhone'} (${app})`,
    path: isStandalone()
      ? 'Inside this home-screen app’s own private data (separate from Safari)'
      : 'Inside Safari’s private website data → WebsiteData/IndexedDB',
  };
  const chromeLike = /Chrome|CriOS|Chromium|Edg/.test(ua) && !/SamsungBrowser|Firefox/.test(ua);
  if (isAndroid && chromeLike) return {
    browser: `Chrome on Android (${app}; the installed app shares Chrome’s storage)`,
    path: `/data/data/com.android.chrome/app_chrome/Default/IndexedDB/${host}`,
  };
  if (/Macintosh/.test(ua) && chromeLike) return { browser: 'Chrome on Mac', path: `~/Library/Application Support/Google/Chrome/Default/IndexedDB/${host}` };
  if (/Windows/.test(ua) && chromeLike) return { browser: 'Chrome on Windows', path: `%LOCALAPPDATA%\\Google\\Chrome\\User Data\\Default\\IndexedDB\\${host}` };
  return { browser: navigator.userAgentData?.brands?.map((b) => b.brand).find((b) => !/Not.?A.?Brand/i.test(b)) || 'This browser', path: 'Inside the browser’s private website data (IndexedDB)' };
}

async function StorageLocationCard() {
  if (!Api.local) return null;
  const [files, chunkCount, members] = [await Store.list(), await DB.count('chunks'), NODE.memberList()];
  const names = new Map(members.map((m) => [m.deviceId, m.name]));
  const where = storageWhere();
  const total = files.reduce((a, f) => a + f.size, 0);

  // Folder-style listing: one "folder" per uploader.
  const groups = new Map();
  for (const f of files) {
    const who = names.get(f.uploaderId) || f.uploader || 'Unknown';
    if (!groups.has(who)) groups.set(who, []);
    groups.get(who).push(f);
  }
  const rows = [h('div', { class: 'tree-row root' }, h('span', {}, '🗄️ bt-phone-nas/'), h('span', { class: 'muted' }, `${files.length} files · ${fmtSize(total)}`))];
  const g = [...groups.entries()];
  g.forEach(([who, list], gi) => {
    const lastG = gi === g.length - 1;
    rows.push(h('div', { class: 'tree-row' }, h('span', {}, (lastG ? '└─ ' : '├─ ') + '📁 ' + who + '/'),
      h('span', { class: 'muted' }, `${list.length} · ${fmtSize(list.reduce((a, f) => a + f.size, 0))}`)));
    list.forEach((f, i) => rows.push(h('div', { class: 'tree-row file' },
      h('span', {}, (lastG ? '   ' : '│  ') + (i === list.length - 1 ? '└─ ' : '├─ ') + iconOf(f.type) + ' ' + f.name),
      h('span', { class: 'muted' }, `${fmtSize(f.size)} · ${fmtDate(f.date)}`))));
  });

  const kv = (k, v) => h('div', { class: 'kv' }, h('span', { class: 'muted' }, k), h('span', {}, v));
  return h('div', { class: 'card' },
    h('h2', {}, 'Where files are stored'),
    h('p', { class: 'small muted' }, 'The NAS keeps uploads inside this browser’s built-in database (IndexedDB), not in a normal folder — so they don’t appear in Gallery, Photos or Files. To get a photo out, open it in Download and tap Save.'),
    h('div', { class: 'kvs' },
      kv('Device', ME.name),
      kv('Browser', where.browser),
      kv('Site', location.origin + new URL(BASE).pathname),
      kv('Database', 'bt-phone-nas'),
      kv('Tables', `files (${files.length} entries) · chunks (${chunkCount} × up to 64 KB)`),
      kv('On disk', h('span', { class: 'mono path' }, where.path))),
    h('p', { class: 'notice small' }, '⚠️ Clearing this browser’s site data (or uninstalling the browser/app) deletes everything stored here.'),
    files.length ? h('details', { class: 'tree' }, h('summary', {}, `Browse stored files (${files.length})`), h('div', { class: 'tree-list mono' }, rows))
      : h('p', { class: 'small muted' }, 'No files stored yet.'));
}

async function StorageCard() {
  const est = navigator.storage?.estimate ? await navigator.storage.estimate().catch(() => null) : null;
  const persisted = navigator.storage?.persisted ? await navigator.storage.persisted().catch(() => false) : false;
  const meter = est && est.quota ? h('div', {},
    h('div', { class: 'meter' }, h('i', { style: `width:${Math.min(100, (est.usage / est.quota) * 100).toFixed(1)}%` })),
    h('p', { class: 'small muted' }, `${fmtSize(est.usage)} used of ${fmtSize(est.quota)} available to this app`)) : null;

  if (Api.local) {
    const u = await Store.usage();
    return h('div', { class: 'card' },
      h('div', { class: 'row between' }, h('h2', {}, 'NAS storage'), statusPill()),
      h('p', {}, `This device is the NAS · ${u.count} files · ${fmtSize(u.bytes)}`),
      h('p', { class: 'small muted' }, 'NAS address ', h('strong', { class: 'mono' }, nasCode()), ' — every phone in the group shows this code at the bottom of the page. A phone with a different code is using a different password or an old config, so it’s in a separate group with its own NAS.'),
      meter,
      h('p', { class: 'small muted' }, persisted ? '🔒 Storage is persistent (won’t be auto-cleared).' : 'Storage may be cleared by the browser if space runs low. Installing to the home screen helps.'),
      BackgroundSetting(),
      Wake.supported ? h('label', { class: 'check' },
        h('input', { type: 'checkbox', checked: Wake.want, onchange: (e) => { Wake.want = e.target.checked; } }),
        h('span', {}, 'Keep screen awake while serving', Wake.lock ? h('span', { class: 'muted' }, ' (active)') : null, h('div', { class: 'small muted' }, 'The most reliable option, especially on iPhone.'))) : null,
      NODE.status === 'reclaiming' ? h('p', { class: 'notice' }, '⏳ The NAS network address is still held by an earlier session (for example the app was closed abruptly). It’s released within about a minute — retrying automatically every 5 seconds.') : null,
      NODE.status === 'conflict' ? h('div', { class: 'notice' }, '⚠️ The NAS network address is in use by another session. ',
        h('button', { class: 'btn sm', onclick: () => NODE.open(0) }, 'Retry')) : null,
      CFG.NAS_LOCKED ? h('p', { class: 'small muted' }, '🔐 NAS is locked in config.js: no other device can set itself up as NAS.') : h('div', { class: 'notice', style: 'display:grid;gap:8px' },
        h('strong', {}, '🔐 Last setup step: lock this NAS'),
        h('span', {}, 'Devices that have connected once already know this phone is the NAS. To stop a brand-new device from setting itself up as NAS while this phone is offline, add this line to config.js and push it to GitHub:'),
        h('pre', { class: 'code' }, 'NAS_LOCKED: true,'),
        h('button', { class: 'btn sm', onclick: () => navigator.clipboard?.writeText('NAS_LOCKED: true,').then(() => toast('Copied')) }, 'Copy')),
      h('p', { class: 'small muted' }, 'To move storage to another device, use “Make NAS” in the Devices list.'));
  }

  const s = NODE?.status;
  const local = await Store.usage();
  return h('div', { class: 'card' },
    h('h2', {}, 'NAS storage'),
    s === 'ready' ? h('p', {}, `Files are stored on “${NODE.nasName}”.`) : null,
    s !== 'ready' && NasInfo.configured ? h('p', {}, `The NAS${NODE?.nasName ? ` “${NODE.nasName}”` : ''} is offline right now.`) : null,
    NasInfo.configured ? h('p', { class: 'small muted' }, 'Only the NAS itself can hand the role to another device (Settings → Devices → Make NAS on the NAS).') : null,
    s === 'offline' && !NasInfo.configured ? [
      h('p', { class: 'muted small' }, 'No NAS has been set up for this group yet. Choose one device to store everyone’s files — ideally an Android phone that can stay plugged in. Only one device can ever be the NAS.'),
      h('button', { class: 'btn primary', onclick: async () => {
        if (await confirmBox('Use this device as the NAS?', 'Everyone’s uploads will be stored on this device. It needs the app open (Background mode helps) for others to connect. After this, only this device can hand the role to another.', 'Become NAS')) App.becomeNas({ setup: true });
      } }, '💾 Use this device as NAS'),
    ] : null,
    local.count ? h('div', { class: 'row between' },
      h('span', { class: 'small muted' }, `Old NAS data on this phone: ${local.count} files, ${fmtSize(local.bytes)}`),
      h('button', { class: 'btn sm danger', onclick: async () => {
        if (!(await confirmBox('Delete old NAS data?', 'Removes leftover files from when this phone was the NAS. The current NAS is not affected.', 'Delete', true))) return;
        for (const f of await Store.list()) await Store.remove(f.id);
        emit('files');
      } }, 'Clear')) : null,
    meter);
}

function InstallCard() {
  let body;
  if (isStandalone()) body = h('p', { class: 'notice' }, '✅ Running from the home screen.');
  else if (isIOS) body = h('p', { class: 'small' }, 'In Safari tap the Share button ', h('strong', {}, '⬆︎'), ', then ', h('strong', {}, 'Add to Home Screen'), '. Open the app from the new icon, then log in there (the home-screen app has its own storage).');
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
      h('summary', {}, 'Generate a new password verifier'),
      h('p', { class: 'small muted' }, 'Changing the password creates a new group: put the verifier in config.js, push to GitHub, then every phone logs in with the new password and joins again. The NAS keeps its files.'),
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
    h('p', { class: 'small muted' }, 'Files never pass through GitHub or any server: they move phone-to-phone over encrypted WebRTC, and only devices that know the password and were approved can connect.'));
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
  async unlocked(keys, remember) {
    await Ice.load(); // relay credentials first (max 5s; falls back to config.js)
    KEYS = keys;
    sessionStorage.setItem('nas.keys', keys.raw);
    LS.set('keys', remember ? keys.raw : null);
    if (typeof Peer === 'undefined') { toast('Networking library failed to load'); }
    let role = LS.get('role');
    // The NAS was reset (NAS_EPOCH changed in config.js) while this device was the NAS: step down.
    if (role === 'nas' && LS.get('nasInfo') && NasInfo.read()?.deviceId !== ME.id) role = 'member';
    if (role === 'nas') await this.becomeNas({ quiet: true }); else this.becomeMember(null, true);
    render();
  },
  async becomeNas({ claimRetries = 0, quiet = false, setup = false, haveLock = false } = {}) {
    if (setup && NasInfo.configured) { toast('A NAS is already set up for this group'); return; }
    NODE?.stop();
    LS.set('role', 'nas');
    if (!haveLock) {
      ServerLock.drop();
      const primary = await ServerLock.acquire(() => {
        // The other copy closed: this one takes over serving.
        if (KEYS && LS.get('role') === 'nas') { this.becomeNas({ quiet: true, haveLock: true }); toast('💾 This window is now serving the NAS'); }
        else ServerLock.drop();
      });
      if (!primary) {
        NODE = new NasClient(); NODE.secondary = true; NODE.start();
        Wake.apply(); KeepAlive.stop();
        ['status', 'files', 'members'].forEach(emit);
        return;
      }
    }
    NODE = new NasServer({
      claimRetries,
      onSetupConflict: setup ? () => { this.becomeMember(); toast('Another device has just become the NAS', 5000); } : null,
    });
    await NODE.start();
    navigator.storage?.persist?.().catch(() => {});
    Wake.apply();
    KeepAlive.resume();
    if (!quiet) { toast('💾 This device is now the NAS'); }
    ['status', 'files', 'members'].forEach(emit);
  },
  becomeMember(reason, quiet) {
    NODE?.stop(); ServerLock.drop();
    LS.set('role', 'member');
    NODE = new NasClient(); NODE.start();
    Wake.apply(); KeepAlive.stop();
    if (reason === 'handover') toast('Storage handed over — this device is now a member');
    if (!quiet) ['status', 'files', 'members'].forEach(emit);
  },
  lock(forget) {
    NODE?.stop(); NODE = null; KEYS = null; ServerLock.drop();
    sessionStorage.removeItem('nas.keys');
    if (forget) LS.set('keys', null);
    Wake.apply(); KeepAlive.stop(); render();
  },

  /* A member was asked to take over as NAS storage. */
  async onAppoint(m) {
    const client = NODE;
    let files;
    try { files = await client.rpc('list'); } catch (e) { toast('⚠️ ' + e.message); return; }
    const total = files.reduce((a, f) => a + f.size, 0);
    const ok = await confirmBox(`${m.from} wants this phone to become the NAS`,
      `${files.length} files (${fmtSize(total)}) will be copied here first. Keep both phones open with the screen on until it finishes.`, 'Become NAS');
    if (!ok) { client.send({ t: 'appoint-decline' }); return; }

    const est = navigator.storage?.estimate ? await navigator.storage.estimate().catch(() => null) : null;
    if (est && est.quota && est.quota - est.usage < total * 1.1) {
      toast('⚠️ Not enough free space on this phone'); client.send({ t: 'appoint-decline' }); return;
    }

    const bar = h('i'); const txt = h('p', { class: 'small muted' }, 'Preparing…');
    const ov = modal(() => [h('h2', {}, 'Becoming the NAS…'), h('div', { class: 'progress' }, bar), txt,
      h('p', { class: 'small muted' }, 'Don’t close the app or lock either phone.')]);
    ov.locked = true;
    try {
      // Drop stale files from an earlier stint as NAS so deleted files don't come back.
      const keep = new Set(files.map((f) => f.id));
      for (const f of await DB.all('files')) if (!keep.has(f.id)) await Store.remove(f.id);

      let copied = 0;
      for (const [i, f] of files.entries()) {
        const have = await DB.get('files', f.id);
        if (have?.complete) { copied += f.size; continue; }
        await Store.begin(f);
        await pool(f.chunks, WINDOW, async (seq) => {
          const buf = await client.rpc('chunk', { id: f.id, seq });
          await Store.chunk(f.id, seq, buf);
          copied += buf.byteLength;
          bar.style.width = (total ? (copied / total) * 100 : 100).toFixed(1) + '%';
          txt.textContent = `File ${i + 1} of ${files.length} · ${fmtSize(copied)} / ${fmtSize(total)}`;
        });
        await Store.finish(f.id);
      }
      const exp = await client.rpc('export');
      await DB.put('kv', exp.members, 'members');
      txt.textContent = 'Taking over…';
      await client.rpc('handover');
      await this.becomeNas({ claimRetries: 30, quiet: true });
      ov.close();
      toast('💾 This device is now the NAS');
      if (currentRoute() === 'settings') render();
    } catch (e) {
      ov.close();
      toast('⚠️ Takeover failed: ' + e.message, 6000);
      client.send({ t: 'appoint-decline' });
    }
  },
};

document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible') { NODE?.wake?.(); Wake.apply(); KeepAlive.resume(); Update.check(); }
});
setInterval(() => Update.check(), 5 * 60 * 1000);
addEventListener('online', () => NODE?.wake?.());

App.boot();
Update.check();
})();

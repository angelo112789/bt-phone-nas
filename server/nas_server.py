#!/usr/bin/env python3
"""
Phone NAS server: runs on an always-on Mac (or any laptop/PC with Python 3.8+).

Saves uploads as normal files in a folder (default ~/PhoneNAS/<uploader>/<file>), and
serves them to the Phone NAS web app over HTTP. Put it on the internet with
Tailscale Funnel (or Cloudflare Tunnel) so phones reach it from any network.

  python3 nas_server.py setup     # once: asks for the group password, prints the admin code
  python3 nas_server.py serve     # run the server (install.sh makes this start automatically)

Only the Python standard library is used.
"""
import argparse, base64, getpass, hashlib, hmac, json, os, re, secrets, shutil, sys, threading, time
import unicodedata
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote

VERSION = 1
CHUNK_MAX = 16 * 1024 * 1024          # largest chunk a client may send
ONLINE_SECS = 35                      # a device counts as online if seen this recently
DEFAULT_ROOT = os.path.expanduser('~/PhoneNAS')
DEFAULT_PORT = 8787


# --------------------------------------------------------------------------- storage
class Store:
    def __init__(self, root):
        self.root = os.path.abspath(os.path.expanduser(root))
        self.meta_dir = os.path.join(self.root, '.nas')
        self.thumbs = os.path.join(self.meta_dir, 'thumbs')
        self.parts = os.path.join(self.meta_dir, 'parts')
        for d in (self.root, self.meta_dir, self.thumbs, self.parts):
            os.makedirs(d, exist_ok=True)
        self.cfg_path = os.path.join(self.meta_dir, 'config.json')
        self.idx_path = os.path.join(self.meta_dir, 'index.json')
        self.lock = threading.RLock()
        self.cfg = self._load(self.cfg_path, {})
        self.idx = self._load(self.idx_path, {})
        for k, v in (('files', {}), ('members', {}), ('admins', []), ('removed', {}), ('uploads', {}), ('rev', 1)):
            self.idx.setdefault(k, v)
        self._dirty_seen = 0

    @staticmethod
    def _load(path, default):
        try:
            with open(path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except FileNotFoundError:
            return default

    @staticmethod
    def _save_json(path, data):
        tmp = path + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=1)
        os.replace(tmp, path)

    def save_cfg(self):
        with self.lock:
            self._save_json(self.cfg_path, self.cfg)

    def save(self, bump=True):
        with self.lock:
            if bump:
                self.idx['rev'] += 1
            self._save_json(self.idx_path, self.idx)

    # ---- members
    def seen(self, device_id, name):
        """Record a request from a device. Writes to disk at most every 30s per device."""
        if not device_id:
            return
        with self.lock:
            m = self.idx['members'].get(device_id)
            now = time.time()
            changed = m is None or (name and m.get('name') != name)
            if m is None:
                m = self.idx['members'][device_id] = {'name': name or 'Device', 'firstSeen': now}
            if name:
                m['name'] = name
            last = m.get('lastSeen', 0)
            m['lastSeen'] = now
            if changed:
                self.save()
            elif now - last > 30:
                self.save(bump=False)

    def is_admin(self, device_id):
        return bool(device_id) and device_id in self.idx['admins']

    # ---- files
    def files(self):
        with self.lock:
            gone = [i for i, f in self.idx['files'].items() if not os.path.isfile(self.abspath(f))]
            if gone:  # deleted in Finder: drop from the list
                for i in gone:
                    self.idx['files'].pop(i, None)
                self.save()
            return sorted(self.idx['files'].values(), key=lambda f: f.get('date', 0), reverse=True)

    def abspath(self, f):
        return os.path.join(self.root, f['path'])

    def used_bytes(self):
        return sum(f.get('size', 0) for f in self.idx['files'].values())


def clean_name(s, fallback='file', limit=120):
    s = unicodedata.normalize('NFC', str(s or ''))
    s = re.sub(r'[\x00-\x1f\x7f/\\:*?"<>|]+', '_', s).strip().strip('.')
    if not s:
        s = fallback
    if len(s) > limit:
        base, ext = os.path.splitext(s)
        s = base[: limit - len(ext)] + ext
    return s


def unique_path(folder, name):
    base, ext = os.path.splitext(name)
    cand, n = name, 2
    while os.path.exists(os.path.join(folder, cand)):
        cand = '%s (%d)%s' % (base, n, ext)
        n += 1
    return cand


# --------------------------------------------------------------------------- keys
def derive(password, group):
    """Same derivation as the web app (PBKDF2-SHA256, 210k, 96 bytes)."""
    raw = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), ('bt-phone-nas/v1/' + group).encode('utf-8'), 210000, 96)
    verifier = raw[:32].hex()
    token = hmac.new(raw[32:64], b'nas-api-v1', hashlib.sha256).hexdigest()
    return verifier, token


def token_hash(token):
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


# --------------------------------------------------------------------------- HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = 'PhoneNAS/%d' % VERSION
    protocol_version = 'HTTP/1.1'
    store = None  # set in serve()

    # quieter log: one line per request, no health-check spam
    def log_message(self, fmt, *args):
        if '/api/info' in (self.path or ''):
            return
        sys.stderr.write('%s %s\n' % (time.strftime('%H:%M:%S'), fmt % args))

    # ---- helpers
    def cors(self):
        origin = self.headers.get('Origin')
        allowed = self.store.cfg.get('allowed_origins') or []
        if origin and (origin in allowed or '*' in allowed or origin.startswith('http://localhost') or origin.startswith('http://127.0.0.1')):
            self.send_header('Access-Control-Allow-Origin', origin)
            self.send_header('Vary', 'Origin')
            self.send_header('Access-Control-Expose-Headers', 'Content-Length, Content-Range, Accept-Ranges')

    def drain(self):
        """Discard an unread request body so the connection stays usable (and the phone sees our answer)."""
        if getattr(self, '_body_done', False):
            return
        self._body_done = True
        n = int(self.headers.get('Content-Length') or 0)
        if n > CHUNK_MAX + 1024:
            self.close_connection = True
            return
        while n > 0:
            got = self.rfile.read(min(1 << 20, n))
            if not got:
                break
            n -= len(got)

    def send_json(self, code, obj):
        self.drain()
        body = json.dumps(obj, ensure_ascii=False).encode('utf-8')
        self.send_response(code)
        if self.close_connection:
            self.send_header('Connection', 'close')
        self.cors()
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)

    def err(self, code, msg):
        self.send_json(code, {'error': msg})

    def read_body(self, limit):
        n = int(self.headers.get('Content-Length') or 0)
        if n > limit:
            raise ValueError('Body too large')
        self._body_done = True
        data = b''
        while len(data) < n:
            chunk = self.rfile.read(min(1 << 20, n - len(data)))
            if not chunk:
                raise ValueError('Connection closed')
            data += chunk
        return data

    def json_body(self, limit=2 * 1024 * 1024):
        raw = self.read_body(limit)
        return json.loads(raw.decode('utf-8') or '{}')

    def auth(self, q):
        """Returns (ok, device_id). Token from Authorization header or ?k= (for <img>/<video> src)."""
        h = self.headers.get('Authorization') or ''
        tok = h[7:] if h.startswith('Bearer ') else (q.get('k') or [''])[0]
        want = self.store.cfg.get('token_hash')
        ok = bool(tok) and bool(want) and hmac.compare_digest(token_hash(tok), want)
        dev = (self.headers.get('X-Device-Id') or (q.get('d') or [''])[0])[:64]
        return ok, dev

    # ---- verbs
    def do_OPTIONS(self):
        self.send_response(204)
        self.cors()
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Authorization, Content-Type, X-Device-Id, X-Device-Name, Range')
        self.send_header('Access-Control-Max-Age', '86400')
        self.send_header('Content-Length', '0')
        self.end_headers()

    def do_GET(self):
        self.route('GET')

    def do_HEAD(self):
        self.route('HEAD')

    def do_POST(self):
        self.route('POST')

    def do_PUT(self):
        self.route('PUT')

    def do_DELETE(self):
        self.route('DELETE')

    def route(self, method):
        self._body_done = method in ('GET', 'HEAD', 'DELETE') and not self.headers.get('Content-Length')
        u = urlparse(self.path)
        q = parse_qs(u.query)
        parts = [p for p in u.path.split('/') if p]
        try:
            if parts == [] and method == 'GET':
                return self.send_json(200, {'app': 'phone-nas', 'version': VERSION})
            if not parts or parts[0] != 'api':
                return self.err(404, 'Not found')
            ok, dev = self.auth(q)
            if not ok:
                return self.err(401, 'Wrong password')
            st = self.store
            removed_at = st.idx['removed'].get(dev)
            if removed_at and parts[1:] != ['join']:
                return self.err(403, 'removed')
            name = self.headers.get('X-Device-Name')
            if name:
                try:
                    name = bytes(name, 'latin-1').decode('utf-8')  # headers arrive as latin-1
                except Exception:
                    pass
                name = clean_name(name, 'Device', 40)
            st.seen(dev, name)
            p = parts[1:]

            if p == ['info'] and method == 'GET':
                du = shutil.disk_usage(st.root)
                return self.send_json(200, {
                    'name': st.cfg.get('name') or 'Phone NAS', 'version': VERSION, 'rev': st.idx['rev'],
                    'folder': st.root, 'used': st.used_bytes(), 'count': len(st.idx['files']),
                    'diskFree': du.free, 'diskTotal': du.total, 'admin': st.is_admin(dev),
                })
            if p == ['join'] and method == 'POST':
                with st.lock:
                    if st.idx['removed'].pop(dev, None):
                        st.save()
                return self.send_json(200, {'ok': True})
            if p == ['admin'] and method == 'POST':
                body = self.json_body()
                code = str(body.get('code', '')).strip().upper().replace(' ', '')
                if not code or not hmac.compare_digest(code, st.cfg.get('admin_code', '')):
                    return self.err(403, 'Wrong admin code')
                with st.lock:
                    if dev not in st.idx['admins']:
                        st.idx['admins'].append(dev)
                        st.save()
                return self.send_json(200, {'admin': True})
            if p == ['files'] and method == 'GET':
                return self.send_json(200, [self.public(f) for f in st.files()])
            if len(p) >= 2 and p[0] == 'files':
                f = st.idx['files'].get(p[1])
                if not f:
                    return self.err(404, 'File not found')
                if len(p) == 2 and method in ('GET', 'HEAD'):
                    return self.send_file(st.abspath(f), f.get('type'), f['name'] if q.get('dl') else None, method == 'HEAD')
                if p[2:] == ['thumb'] and method == 'GET':
                    t = os.path.join(st.thumbs, f['id'] + '.jpg')
                    if not os.path.isfile(t):
                        return self.err(404, 'No thumbnail')
                    return self.send_file(t, 'image/jpeg', None, False, cache=True)
                if len(p) == 2 and method == 'DELETE':
                    if f.get('uploaderId') != dev and not st.is_admin(dev):
                        return self.err(403, 'Only the person who uploaded this (or an admin) can delete it')
                    with st.lock:
                        try:
                            os.remove(st.abspath(f))
                        except FileNotFoundError:
                            pass
                        try:
                            os.remove(os.path.join(st.thumbs, f['id'] + '.jpg'))
                        except FileNotFoundError:
                            pass
                        folder = os.path.dirname(st.abspath(f))
                        st.idx['files'].pop(f['id'], None)
                        st.save()
                        try:
                            if folder != st.root and not os.listdir(folder):
                                os.rmdir(folder)
                        except OSError:
                            pass
                    return self.send_json(200, {'ok': True})
            if p == ['members'] and method == 'GET':
                now = time.time()
                return self.send_json(200, [{
                    'deviceId': d, 'name': m.get('name'), 'lastSeen': int(m.get('lastSeen', 0) * 1000),
                    'online': now - m.get('lastSeen', 0) < ONLINE_SECS, 'admin': d in st.idx['admins'],
                } for d, m in sorted(st.idx['members'].items(), key=lambda kv: -kv[1].get('lastSeen', 0))])
            if len(p) == 2 and p[0] == 'members' and method == 'DELETE':
                if not st.is_admin(dev):
                    return self.err(403, 'Only an admin can remove devices')
                if p[1] == dev:
                    return self.err(400, 'You can’t remove yourself')
                with st.lock:
                    st.idx['members'].pop(p[1], None)
                    st.idx['removed'][p[1]] = time.time()
                    if p[1] in st.idx['admins']:
                        st.idx['admins'].remove(p[1])
                    st.save()
                return self.send_json(200, {'ok': True})
            if p == ['uploads'] and method == 'POST':
                return self.upload_start(dev)
            if len(p) == 2 and p[0] == 'uploads' and method == 'GET':
                u = st.idx['uploads'].get(p[1])
                if not u:
                    return self.err(404, 'No such upload')
                return self.send_json(200, {'id': p[1], 'have': u['have']})
            if len(p) == 3 and p[0] == 'uploads' and method == 'PUT':
                return self.upload_chunk(p[1], p[2], dev)
            if len(p) == 3 and p[0] == 'uploads' and p[2] == 'done' and method == 'POST':
                return self.upload_done(p[1], dev)
            if len(p) == 2 and p[0] == 'uploads' and method == 'DELETE':
                return self.upload_abort(p[1], dev)
            return self.err(404, 'Not found')
        except (BrokenPipeError, ConnectionResetError):
            pass
        except ValueError as e:
            try:
                self.err(400, str(e))
            except Exception:
                pass
        except Exception as e:  # keep serving
            sys.stderr.write('error: %r\n' % (e,))
            try:
                self.err(500, 'Server error: %s' % e)
            except Exception:
                pass

    @staticmethod
    def public(f):
        return {k: f.get(k) for k in ('id', 'name', 'type', 'size', 'date', 'uploader', 'uploaderId', 'hasThumb', 'path')}

    # ---- uploads
    def upload_start(self, dev):
        st = self.store
        b = self.json_body(4 * 1024 * 1024)
        size = int(b.get('size') or 0)
        chunk = int(b.get('chunkSize') or 0)
        if size < 0 or chunk <= 0 or chunk > CHUNK_MAX:
            raise ValueError('Bad size')
        chunks = max(1, -(-size // chunk))
        if shutil.disk_usage(st.root).free < size + 200 * 1024 * 1024:
            return self.err(507, 'Not enough free space on the NAS')
        orig = str(b.get('origId') or '')[:64]
        if orig:  # migration from the old phone NAS: skip files already copied
            for f in st.idx['files'].values():
                if f.get('origId') == orig:
                    return self.send_json(200, {'id': f['id'], 'exists': True})
        uid = secrets.token_hex(12)
        member = st.idx['members'].get(dev, {})
        u = {
            'name': clean_name(b.get('name')), 'type': str(b.get('type') or 'application/octet-stream')[:100],
            'size': size, 'chunk': chunk, 'chunks': chunks, 'have': [], 'started': time.time(),
            'uploaderId': str(b.get('uploaderId') or dev)[:64] if orig else dev,
            'uploader': clean_name(b.get('uploader') or member.get('name') or 'Device', 'Device', 40) if orig else clean_name(member.get('name') or 'Device', 'Device', 40),
            'date': int(b.get('date') or time.time() * 1000) if orig else int(time.time() * 1000),
            'origId': orig or None, 'by': dev,
        }
        thumb = b.get('thumb')
        if isinstance(thumb, str) and thumb.startswith('data:image/') and ',' in thumb:
            try:
                with open(os.path.join(st.parts, uid + '.thumb'), 'wb') as f:
                    f.write(base64.b64decode(thumb.split(',', 1)[1])[:2 * 1024 * 1024])
            except Exception:
                pass
        with open(os.path.join(st.parts, uid), 'wb') as f:
            if size:
                f.truncate(size)
        with st.lock:
            st.idx['uploads'][uid] = u
            st.save(bump=False)
        return self.send_json(200, {'id': uid, 'chunks': chunks})

    def upload_chunk(self, uid, seq, dev):
        st = self.store
        u = st.idx['uploads'].get(uid)
        if not u or u['by'] != dev:
            return self.err(404, 'No such upload')
        seq = int(seq)
        if seq < 0 or seq >= u['chunks']:
            raise ValueError('Bad chunk')
        expect = min(u['chunk'], u['size'] - seq * u['chunk'])
        data = self.read_body(CHUNK_MAX)
        if len(data) != max(0, expect):
            raise ValueError('Chunk size mismatch')
        with open(os.path.join(st.parts, uid), 'r+b') as f:
            f.seek(seq * u['chunk'])
            f.write(data)
        with st.lock:
            if seq not in u['have']:
                u['have'].append(seq)
            st.save(bump=False)
        return self.send_json(200, {'ok': True})

    def upload_done(self, uid, dev):
        st = self.store
        with st.lock:
            u = st.idx['uploads'].get(uid)
            if not u or u['by'] != dev:
                return self.err(404, 'No such upload')
            if len(set(u['have'])) != u['chunks'] and u['size'] > 0:
                return self.err(409, 'Upload incomplete')
            folder_name = clean_name(u['uploader'], 'Device', 40)
            folder = os.path.join(st.root, folder_name)
            os.makedirs(folder, exist_ok=True)
            name = unique_path(folder, u['name'])
            os.replace(os.path.join(st.parts, uid), os.path.join(folder, name))
            mtime = u['date'] / 1000.0
            try:
                os.utime(os.path.join(folder, name), (mtime, mtime))
            except OSError:
                pass
            has_thumb = False
            tp = os.path.join(st.parts, uid + '.thumb')
            if os.path.isfile(tp):
                os.replace(tp, os.path.join(st.thumbs, uid + '.jpg'))
                has_thumb = True
            f = {
                'id': uid, 'name': u['name'], 'type': u['type'], 'size': u['size'], 'date': u['date'],
                'uploader': u['uploader'], 'uploaderId': u['uploaderId'], 'path': os.path.join(folder_name, name),
                'hasThumb': has_thumb, 'origId': u.get('origId'),
            }
            st.idx['files'][uid] = f
            st.idx['uploads'].pop(uid, None)
            st.save()
        return self.send_json(200, self.public(f))

    def upload_abort(self, uid, dev):
        st = self.store
        with st.lock:
            u = st.idx['uploads'].get(uid)
            if u and u['by'] == dev:
                st.idx['uploads'].pop(uid, None)
                for ext in ('', '.thumb'):
                    try:
                        os.remove(os.path.join(st.parts, uid + ext))
                    except FileNotFoundError:
                        pass
                st.save(bump=False)
        return self.send_json(200, {'ok': True})

    # ---- file download with Range (video streaming)
    def send_file(self, path, ctype, dl_name, head, cache=False):
        try:
            size = os.path.getsize(path)
        except OSError:
            return self.err(404, 'File missing on the NAS')
        start, end = 0, size - 1
        rng = self.headers.get('Range')
        partial = False
        if rng and rng.startswith('bytes=') and size > 0:
            a, _, b = rng[6:].split(',')[0].partition('-')
            try:
                if a == '':
                    start = max(0, size - int(b))
                else:
                    start = int(a)
                    end = min(size - 1, int(b)) if b else size - 1
                partial = start <= end and start < size
            except ValueError:
                partial = False
            if not partial:
                self.send_response(416)
                self.cors()
                self.send_header('Content-Range', 'bytes */%d' % size)
                self.send_header('Content-Length', '0')
                self.end_headers()
                return
        length = end - start + 1 if size else 0
        self.send_response(206 if partial else 200)
        self.cors()
        self.send_header('Content-Type', ctype or 'application/octet-stream')
        self.send_header('Content-Length', str(length))
        self.send_header('Accept-Ranges', 'bytes')
        self.send_header('Cache-Control', 'private, max-age=31536000, immutable' if cache else 'private, no-cache')
        if partial:
            self.send_header('Content-Range', 'bytes %d-%d/%d' % (start, end, size))
        if dl_name:
            self.send_header('Content-Disposition', "attachment; filename*=UTF-8''" + quote(dl_name))
        self.end_headers()
        if head or not length:
            return
        with open(path, 'rb') as f:
            f.seek(start)
            left = length
            while left > 0:
                buf = f.read(min(256 * 1024, left))
                if not buf:
                    break
                self.wfile.write(buf)
                left -= len(buf)


# --------------------------------------------------------------------------- commands
def cmd_setup(a):
    st = Store(a.root)
    print('Phone NAS setup — files will be saved in:', st.root)
    group = a.group or input('Group name from config.js (GROUP_NAME) [family]: ').strip() or 'family'
    pw = a.password or getpass.getpass('Group password (the one everyone logs in with): ')
    print('Checking password (takes a few seconds)…')
    verifier, token = derive(pw, group)
    if a.verifier and a.verifier != verifier:
        print('✗ That password does not match PASSWORD_VERIFIER in config.js. Nothing was changed.')
        sys.exit(1)
    st.cfg['group'] = group
    st.cfg['verifier'] = verifier
    st.cfg['token_hash'] = token_hash(token)
    if a.origin:
        st.cfg['allowed_origins'] = [o.rstrip('/') for o in a.origin]
    st.cfg.setdefault('allowed_origins', [])
    if a.name:
        st.cfg['name'] = a.name
    st.cfg.setdefault('name', 'Phone NAS')
    if not st.cfg.get('admin_code') or a.new_admin_code:
        st.cfg['admin_code'] = secrets.token_hex(4).upper()
    st.save_cfg()
    st.save(bump=False)
    print()
    print('✓ Saved. PASSWORD_VERIFIER for config.js:', verifier)
    print('  Allowed website(s):', ', '.join(st.cfg['allowed_origins']) or '(none yet — run setup again with --origin https://<you>.github.io)')
    print('  Admin code:', st.cfg['admin_code'], ' (enter it in the app: Settings → Admin)')


def cmd_serve(a):
    st = Store(a.root)
    if not st.cfg.get('token_hash'):
        print('Run setup first:  python3 %s setup' % os.path.basename(__file__))
        sys.exit(1)
    # Forget half-finished uploads older than 2 days.
    with st.lock:
        old = [i for i, u in st.idx['uploads'].items() if time.time() - u.get('started', 0) > 2 * 86400]
        for i in old:
            st.idx['uploads'].pop(i, None)
            for ext in ('', '.thumb'):
                try:
                    os.remove(os.path.join(st.parts, i + ext))
                except FileNotFoundError:
                    pass
        if old:
            st.save(bump=False)
    Handler.store = st
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    srv.daemon_threads = True
    print('Phone NAS serving %s on http://%s:%d  (admin code %s)' % (st.root, a.host, a.port, st.cfg.get('admin_code')))
    sys.stdout.flush()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


def main():
    ap = argparse.ArgumentParser(description='Phone NAS server')
    ap.add_argument('--root', default=os.environ.get('PHONE_NAS_ROOT', DEFAULT_ROOT), help='folder for files (default ~/PhoneNAS)')
    sub = ap.add_subparsers(dest='cmd')
    s = sub.add_parser('setup', help='set the group password, allowed website and admin code')
    s.add_argument('--group')
    s.add_argument('--password')
    s.add_argument('--verifier', help='PASSWORD_VERIFIER from config.js, to double-check the password')
    s.add_argument('--origin', action='append', help='website allowed to use this NAS, e.g. https://you.github.io')
    s.add_argument('--name', help='name shown in the app')
    s.add_argument('--new-admin-code', action='store_true')
    r = sub.add_parser('serve', help='run the server')
    r.add_argument('--host', default='127.0.0.1')
    r.add_argument('--port', type=int, default=DEFAULT_PORT)
    a = ap.parse_args()
    if a.cmd == 'setup':
        cmd_setup(a)
    elif a.cmd == 'serve':
        cmd_serve(a)
    else:
        ap.print_help()


if __name__ == '__main__':
    main()

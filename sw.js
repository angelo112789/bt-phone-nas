/* Service worker: makes the home-screen app open instantly and work offline (UI shell only). */
const VERSION = 'phone-nas-v16';
const SHELL = [
  './', 'upload/', 'download/', 'settings/',
  'app.js', 'app.css', 'config.js', 'vendor/peerjs.min.js', 'manifest.webmanifest',
  'icons/icon-192.png', 'icons/icon-512.png', 'icons/apple-touch-icon.png',
];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(VERSION).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== VERSION).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

// Network first (so pushes to GitHub Pages show up right away), cache as offline fallback.
// 'no-cache' revalidates with GitHub instead of trusting the browser's 10-minute HTTP cache.
const fresh = (req) => { try { return fetch(req, { cache: req.cache === 'no-store' ? 'no-store' : 'no-cache' }); } catch { return fetch(req); } };
self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET' || new URL(req.url).origin !== self.location.origin) return;
  if (new URL(req.url).pathname.endsWith('/version.json')) return; // always straight from the network
  e.respondWith(
    fresh(req)
      .then((res) => {
        if (res.ok) {
          const copy = res.clone();
          caches.open(VERSION).then((c) => c.put(req, copy));
        }
        return res;
      })
      .catch(() =>
        caches.match(req, { ignoreSearch: true }).then((r) => r || (req.mode === 'navigate' ? caches.match('./') : undefined))
      )
  );
});

/* DinkyDB Studio Service Worker — Offline App Shell, Network-Only API & WebSockets */
const CACHE_NAME = 'dinkydb-ui-v1';

const SHELL_ASSETS = [
  '/',
  '/manifest.webmanifest',
  '/assets/styles/tokens.css',
  '/assets/styles/app.css',
  '/assets/icons/icon-192.svg',
  '/assets/icons/icon-512.svg',
  '/assets/icons/icon-maskable.svg',
  '/assets/js/app.js',
  '/assets/js/api.js',
  '/assets/js/state.js',
  '/assets/js/sidebar.js',
  '/assets/js/grid.js',
  '/assets/js/sql_editor.js',
  '/assets/js/designer.js',
  '/assets/js/users.js',
  '/assets/js/monitor.js',
  '/assets/js/import_export.js',
  '/assets/js/modals.js'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then((cache) => cache.addAll(SHELL_ASSETS))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(
        keys
          .filter((key) => key.startsWith('dinkydb-ui-') && key !== CACHE_NAME)
          .map((key) => caches.delete(key))
      ))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  // Strict network-only bypass for API and WebSocket routes: never cache DB data or auth state
  if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/ws/')) {
    return;
  }

  // Immutable font & icon assets: cache-first
  if (url.pathname.startsWith('/assets/fonts/') || url.pathname.startsWith('/assets/icons/')) {
    event.respondWith(
      caches.match(req).then((cached) => {
        if (cached) return cached;
        return fetch(req).then((res) => {
          if (res && res.ok) {
            const copy = res.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(req, copy));
          }
          return res;
        });
      })
    );
    return;
  }

  // Shell HTML/CSS/JS: network-first with ETag revalidation, offline cache fallback
  event.respondWith(
    fetch(req)
      .then((res) => {
        if (res && res.ok) {
          const copy = res.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(req, copy));
        }
        return res;
      })
      .catch(() => caches.match(req).then((cached) => cached || caches.match('/')))
  );
});

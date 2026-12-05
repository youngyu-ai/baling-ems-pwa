/* ==========================================================================
   巴陵接駁救護 V3.2 — Hardened Offline Service Worker
   Strict origin/response allowlist, zero opaque/error cache poisoning
   ========================================================================== */

const CACHE_NAME = 'baling-ems-pwa-v3.5.3';
const ALLOWED_FONT_HOSTS = new Set(['fonts.googleapis.com', 'fonts.gstatic.com']);
const APP_SHELL_RE = /(?:\/|\/index\.html|\/styles\.css|\/auth\.js|\/app\.js|\/manifest\.webmanifest)$/;

const CORE_ASSETS = [
  './',
  './index.html',
  './styles.css',
  './auth.js',
  './app.js',
  './manifest.webmanifest',
  './manifest.webmanifest?v=350',
  './icons/icon-192.png?v=350',
  './icons/icon-512.png?v=350',
  './icons/apple-touch-icon.png?v=350',
  './assets/qr/fuxing_qr_1.png',
  './assets/qr/fuxing_qr_2.png',
  './assets/qr/fuxing_qr_3.png',
  './assets/qr/fuxing_qr_4.png',
  './assets/qr/fuxing_qr_5.png',
  './assets/qr/baling_qr_1.png',
  './assets/qr/baling_qr_2.png',
  './assets/qr/baling_qr_3.png',
  './assets/qr/baling_qr_4.png',
  './assets/qr/baling_qr_5.png'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(CORE_ASSETS))
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(
        keys
          .filter((key) => key !== CACHE_NAME)
          .map((key) => caches.delete(key))
      )
    )
  );
  self.clients.claim();
});

self.addEventListener('fetch', (event) => {
  const { request } = event;
  if (request.method !== 'GET') return;

  let url;
  try {
    url = new URL(request.url);
  } catch (_) {
    return;
  }

  if (url.protocol !== 'https:' && url.protocol !== 'http:') return;

  // Never cache live routing API or revocation list
  if (url.hostname === 'router.project-osrm.org') {
    event.respondWith(
      fetch(request).catch(
        () =>
          new Response(JSON.stringify({ code: 'Offline' }), {
            headers: { 'Content-Type': 'application/json; charset=utf-8' },
            status: 503
          })
      )
    );
    return;
  }

  if (url.origin === self.location.origin && url.pathname.endsWith('/revoked.json')) {
    event.respondWith(
      fetch(request, { cache: 'no-store' }).catch(
        () =>
          new Response(JSON.stringify({ offline: true }), {
            headers: { 'Content-Type': 'application/json; charset=utf-8' },
            status: 503
          })
      )
    );
    return;
  }

  // Same-origin: Network-First for app shell (instant updates when online, full offline fallback)
  // Cache-First for static icons and QR PNGs
  if (url.origin === self.location.origin) {
    if (request.mode === 'navigate' || APP_SHELL_RE.test(url.pathname)) {
      event.respondWith(
        fetch(request)
          .then((response) => {
            if (response && response.status === 200 && response.type === 'basic') {
              const copy = response.clone();
              caches.open(CACHE_NAME).then((cache) => cache.put(request, copy));
            }
            return response;
          })
          .catch(() => caches.match(request).then((c) => c || caches.match('./index.html')))
      );
      return;
    }

    event.respondWith(
      caches.match(request).then(
        (cached) =>
          cached ||
          fetch(request)
            .then((response) => {
              if (response && response.status === 200 && response.type === 'basic') {
                const copy = response.clone();
                caches.open(CACHE_NAME).then((cache) => cache.put(request, copy));
              }
              return response;
            })
            .catch(() => cached)
      )
    );
    return;
  }

  // Explicitly allowlisted Google Fonts only (never cache arbitrary third-party hosts)
  if (ALLOWED_FONT_HOSTS.has(url.hostname)) {
    event.respondWith(
      caches.match(request).then(
        (cached) =>
          cached ||
          fetch(request)
            .then((response) => {
              if (response && response.status === 200) {
                const copy = response.clone();
                caches.open(CACHE_NAME).then((cache) => cache.put(request, copy));
              }
              return response;
            })
            .catch(() => cached)
      )
    );
  }
});

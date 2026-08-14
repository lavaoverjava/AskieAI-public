/**
 * Askie AI — service worker
 * Caches the app shell (this app's own files) for offline use and instant
 * repeat loads. The one remaining third-party CDN assets (marked, DOMPurify)
 * and every OpenRouter API call are deliberately left untouched: they're
 * either already long-cached and versioned by jsdelivr, or must never be
 * served from a stale cache (the API responses).
 */
const CACHE_NAME = 'askie-shell-v1';
const APP_SHELL = [
  './',
  'index.html',
  'app.js',
  'PatrickHand-Regular.woff2',
  'favicon/site.webmanifest',
  'favicon/favicon.svg',
  'favicon/favicon-96x96.png',
  'favicon/favicon.ico',
  'favicon/apple-touch-icon.png',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(APP_SHELL))
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(keys.filter((key) => key !== CACHE_NAME).map((key) => caches.delete(key)))
      )
  );
  self.clients.claim();
});

self.addEventListener('fetch', (event) => {
  const { request } = event;
  if (request.method !== 'GET' || new URL(request.url).origin !== self.location.origin) {
    return; // let cross-origin requests (fonts, CDN scripts, OpenRouter) pass through untouched
  }

  event.respondWith(
    caches.match(request).then((cached) => {
      const network = fetch(request)
        .then((response) => {
          if (response && response.ok) {
            const copy = response.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(request, copy));
          }
          return response;
        })
        .catch(() => cached);
      return cached || network;
    })
  );
});

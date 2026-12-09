/* 오프라인에서도 마지막으로 받은 화면을 열 수 있게 해 줍니다.
   화면·스크립트·데이터는 네트워크 우선(실패하면 캐시), 이미지는 캐시 우선. */
const CACHE = 'pickle-travel-desk-v8';
const ASSETS = [
  './',
  './index.html',
  './app.css',
  './app.js',
  './data.enc.json',
  './manifest.webmanifest',
  './assets/pickle-travel-desk.png',
  './assets/pickle-hero.jpg',
  './assets/pickle-avatar.png',
  './assets/icon-192.png',
  './assets/icon-512.png',
  './assets/icon-180.png',
  './assets/favicon.png'
];

const NETWORK_FIRST = /(\.html$|\/$|app\.js|app\.css|data\.enc\.json|manifest\.webmanifest)/;

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(CACHE).then((c) => c.addAll(ASSETS)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET' || new URL(req.url).origin !== location.origin) return;

  if (NETWORK_FIRST.test(new URL(req.url).pathname)) {
    event.respondWith(
      fetch(req, { cache: 'no-store' }).then((res) => {
        const copy = res.clone();
        caches.open(CACHE).then((c) => c.put(req, copy));
        return res;
      }).catch(() => caches.match(req))
    );
    return;
  }

  event.respondWith(
    caches.match(req).then((hit) => hit || fetch(req).then((res) => {
      const copy = res.clone();
      caches.open(CACHE).then((c) => c.put(req, copy));
      return res;
    }))
  );
});

/**
 * Lets the site open without a connection. It always asks the network first, so an update or a
 * security fix is never hidden behind an old copy. Account requests (api/) are never touched.
 */

const CACHE = "torn-note-__VERSION__";
const FILES = __FILES__;
const scope = new URL(self.registration.scope).pathname;

self.addEventListener("install", (event) => {
  self.skipWaiting();
  event.waitUntil(caches.open(CACHE).then((cache) => cache.addAll(FILES.map((f) => new Request(f, { cache: "reload" })))));
});

self.addEventListener("activate", (event) => {
  const old = (names) => names.filter((n) => n.startsWith("torn-note-") && n !== CACHE);
  event.waitUntil(caches.keys().then((names) => Promise.all(old(names).map((n) => caches.delete(n)))).then(() => self.clients.claim()));
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  const path = url.pathname.slice(scope.length);
  if (event.request.method !== "GET" || url.origin !== location.origin || !url.pathname.startsWith(scope)) return;
  if (path !== "" && !FILES.includes(path)) return;
  event.respondWith(
    fetch(event.request).catch(async () => (await caches.match(path || "index.html", { cacheName: CACHE })) ?? Response.error()),
  );
});

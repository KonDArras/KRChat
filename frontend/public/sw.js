// Classic service worker, no imports. Caches only the install-time precache; never API responses or blobs.
const CACHE = 'kc-shell-v2';
const SHELL = ['/offline.html', '/offline.css', '/manifest.webmanifest', '/icon-192.png', '/icon-512.png', '/icon-maskable-512.png'];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches
      .keys()
      .then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (e) => {
  if (e.request.mode !== 'navigate') return;
  e.respondWith(fetch(e.request).catch(() => caches.match('/offline.html')));
});

// Push carries no content (I9): the payload is ignored, the text is fixed.
self.addEventListener('push', (e) => {
  // A ring's push carries the constant {"t":"call"} (the browser decrypts it); anything else is "New message".
  let call = false;
  try {
    call = e.data?.text() === '{"t":"call"}';
  } catch {
    // no readable payload
  }
  e.waitUntil(
    Promise.all([
      self.registration.showNotification('KaraChat', {
        body: call ? 'Incoming call' : 'New message',
        tag: call ? 'kc-call' : 'kc',
      }),
      // An open app polls now. The message is a fixed string: nothing from the push goes to the page.
      self.clients.matchAll({ type: 'window' }).then((cs) => cs.forEach((c) => c.postMessage('kc-poll'))),
    ]),
  );
});

self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  e.waitUntil(
    self.clients.matchAll({ type: 'window' }).then((cs) => (cs.length ? cs[0].focus() : self.clients.openWindow('/'))),
  );
});

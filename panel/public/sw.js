// The panel before r8-fix31 (zashboard) installed a service worker that served a cached copy of
// the old panel. This one replaces it: on activation it clears every cache, unregisters itself
// and reloads the open pages, so they load the current panel from the network.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    for (const k of await caches.keys()) await caches.delete(k);
    await self.registration.unregister();
    for (const c of await self.clients.matchAll({ type: 'window' })) c.navigate(c.url);
  })());
});

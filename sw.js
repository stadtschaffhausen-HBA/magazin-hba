// Service Worker «Magazin HBA»: empfängt Push-Nachrichten und zeigt sie an.
// Keine Zwischenspeicherung der Seite, damit immer die neueste Version geladen wird.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));

// Push kommt vom Server: Nachricht anzeigen (iPhone verlangt, dass immer etwas angezeigt wird)
self.addEventListener('push', (e) => {
  let d = {};
  try { d = e.data ? e.data.json() : {}; } catch (x) { d = { titel: e.data && e.data.text() }; }
  const titel = d.titel || 'Magazin HBA';
  e.waitUntil(self.registration.showNotification(titel, {
    body: d.text || '',
    tag: d.msg || undefined,        // gleiche Meldung nicht doppelt
    icon: d.icon || 'icon-192.png',   // Push-Icon der Meldungsart (vom Admin gewählt)
    badge: d.badge || 'icon-192.png',
    data: { msg: d.msg || '' },
  }));
});

// Nachricht angetippt: App öffnen (oder nach vorne holen) und Meldung anzeigen
self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  const msg = (e.notification.data && e.notification.data.msg) || '';
  const ziel = new URL('./' + (msg ? '?msg=' + encodeURIComponent(msg) : ''), self.registration.scope).href;
  e.waitUntil((async () => {
    const fenster = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const f of fenster) {
      if (f.url.startsWith(self.registration.scope)) {
        await f.focus();
        f.postMessage({ typ: 'msg', msg });
        return;
      }
    }
    await self.clients.openWindow(ziel);
  })());
});

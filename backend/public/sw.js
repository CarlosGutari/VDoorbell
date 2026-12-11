/* Timbre Virtual - Web Push con diagnostico local temporal. */
/* No guarda texto, claves ni endpoints push: solo tiempos y categoria del aviso. */
const TV_DIAG_VERSION = 'push-audit-1';
const TV_DB_NAME = 'tv-push-audit-v1';

// Evita que una version nueva de sw.js quede esperando a que se cierren todas las pestañas.
self.addEventListener('install', event => {
  event.waitUntil(self.skipWaiting());
});
self.addEventListener('activate', event => {
  event.waitUntil(self.clients.claim());
});
self.addEventListener('message', event => {
  if (event.data?.type === 'TV_DIAG_PING' && event.ports?.[0]) {
    event.ports[0].postMessage({ version: TV_DIAG_VERSION });
  }
});
function openDiagDb() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(TV_DB_NAME, 1);
    request.onupgradeneeded = () => {
      if (!request.result.objectStoreNames.contains('events')) {
        request.result.createObjectStore('events', { keyPath: 'id' });
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}
async function saveDiag(record) {
  const db = await openDiagDb();
  try {
    await new Promise((resolve, reject) => {
      const tx = db.transaction('events', 'readwrite');
      tx.objectStore('events').put(record);
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error);
    });
  } finally { db.close(); }
}
self.addEventListener('push', event => {
  // Registrar al inicio del manejador, antes de llamar a IndexedDB o showNotification.
  const receivedAt = Date.now();
  let message = { title: 'Timbre virtual', body: 'Tienes una nueva llamada', url: '/admin.html', tag: 'timbre' };
  try { if (event.data) message = { ...message, ...event.data.json() }; } catch (_) {}
  const record = {
    id: `${receivedAt}-${Math.random().toString(36).slice(2, 10)}`,
    version: TV_DIAG_VERSION,
    source: message.source === 'chat' ? 'chat' : message.source === 'test' ? 'test' : 'unknown',
    tag: String(message.tag || '').slice(0, 100),
    sentAt: Number.isFinite(Number(message.sentAt)) ? Number(message.sentAt) : null,
    receivedAt,
    showCalledAt: Date.now(),
    showFinishedAt: null,
    showError: null,
  };
  // Lanzar la notificacion inmediatamente: el registro NO debe retrasar su visualizacion.
  const showTask = self.registration.showNotification(message.title, {
    body: message.body,
    tag: message.tag,
    data: { url: message.url || '/admin.html' },
  }).then(() => { record.showFinishedAt = Date.now(); }, error => {
    record.showFinishedAt = Date.now();
    record.showError = String(error);
    console.error('TV notification display error', error);
  });
  const initialWrite = saveDiag({ ...record }).catch(error => console.warn('TV audit initial write', error));
  event.waitUntil((async () => {
    await Promise.allSettled([showTask, initialWrite]);
    try { await saveDiag({ ...record }); }
    catch (error) { console.warn('TV audit final write', error); }
  })());
});
self.addEventListener('notificationclick', event => {
  event.notification.close();
  const url = new URL(event.notification.data?.url || '/admin.html', self.location.origin).href;
  event.waitUntil((async () => {
    const windows = await clients.matchAll({ type: 'window', includeUncontrolled: true });
    const target = new URL(url);
    for (const client of windows) {
      const current = new URL(client.url);
      if (current.pathname === target.pathname && (target.pathname !== '/index.html' || current.search === target.search) && 'focus' in client) {
        return client.focus();
      }
    }
    return clients.openWindow(url);
  })());
});

// PWA administrador: atencion de navegaciones sin cache offline.
// Esta ruta sigue solicitandose SIEMPRE al servidor (autenticacion y chats en vivo).
// El manejador fetch permite que Chrome detecte un service worker capaz de
// controlar la pagina, sin modificar push, notificaciones ni otras rutas.
self.addEventListener('fetch', event => {
  if (event.request.mode !== 'navigate') return;
  const target = new URL(event.request.url);
  if (target.origin !== self.location.origin || target.pathname !== '/admin.html') return;
  event.respondWith(fetch(event.request));
});

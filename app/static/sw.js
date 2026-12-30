// Keeps the shell openable offline. Live data is never cached: old health must not look current.
const CACHE = 'denops-{{BUILD}}'
const SHELL = ['/', '/manifest.webmanifest', '/static/style.css?v={{VERSION}}', '/static/app.js?v={{VERSION}}', '/static/icon.svg', '/static/icon-192.png', '/static/fonts/DM-Sans.ttf', '/static/fonts/Barlow-Condensed.ttf']
self.addEventListener('install', e => e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting())))
self.addEventListener('activate', e => e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim())))
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url)
  if (e.request.method !== 'GET' || u.origin !== location.origin || !(u.pathname === '/' || u.pathname.startsWith('/static/') || u.pathname === '/manifest.webmanifest')) return
  e.respondWith(fetch(e.request).then(r => { if (r.ok) { const copy = r.clone(); caches.open(CACHE).then(c => c.put(e.request, copy)) } return r }).catch(() => caches.match(e.request, { ignoreSearch: u.pathname === '/' })))
})
self.addEventListener('push', e => {
  const m = e.data ? e.data.json() : {}
  e.waitUntil(self.registration.showNotification(m.title || 'DenOps', { body: m.text || '', icon: '/static/icon-192.png', badge: '/static/icon-192.png', tag: m.link || 'denops', data: { link: m.link || '#overview' } }))
})
self.addEventListener('notificationclick', e => {
  e.notification.close()
  const url = '/' + (/^#[\w/:.-]+$/.test(e.notification.data.link) ? e.notification.data.link : '#overview')
  e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(cs => cs[0] ? cs[0].focus().then(c => c.navigate ? c.navigate(url) : self.clients.openWindow(url)) : self.clients.openWindow(url)))
})

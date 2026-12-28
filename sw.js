/* Link Guardian — sw.js
 * Caché offline del núcleo. Nunca intercepta la API de URLhaus.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
const CACHE = 'link-guardian-v3';   // ← sube versión para que el caché sirva lo nuevo
const NUCLEO = [
    './', './index.html', './styles.css',
    './js/loader.js',
    './js/analyzer.js', './js/sources.js', './js/crypto.js', './js/capsule.js', './js/app.js',
    './manifest.json', './icon.svg'
];

self.addEventListener('install', e => {
    e.waitUntil(caches.open(CACHE).then(c => c.addAll(NUCLEO)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', e => {
    e.waitUntil(
        caches.keys()
            .then(ks => Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k))))
            .then(() => self.clients.claim())
    );
});

self.addEventListener('fetch', e => {
    const u = new URL(e.request.url);
    if (e.request.method !== 'GET') return;                      // POST a URLhaus: pasa directo
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return; // blob:, etc.
    if (u.origin !== location.origin) return;                    // terceros: pasa directo
    e.respondWith(caches.match(e.request).then(r => r || fetch(e.request)));
});
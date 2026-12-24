/* Link Guardian — crypto.js
 * PBKDF2-SHA256 + AES-256-GCM con Web Crypto API (nativa, sin librerías).
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
window.LG = window.LG || {};

(function () {
    'use strict';

    LG.ITERACIONES = 310000;
    const enc = new TextEncoder();

    LG.aB64 = function (u8) {
        let s = '';
        for (let i = 0; i < u8.length; i += 0x8000)
            s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
        return btoa(s);
    };

    LG.deB64 = function (b) {
        const s = atob(b), u = new Uint8Array(s.length);
        for (let i = 0; i < s.length; i++) u[i] = s.charCodeAt(i);
        return u;
    };

    async function derivar(pin, salt, iter, uso) {
        const base = await crypto.subtle.importKey('raw', enc.encode(pin), 'PBKDF2', false, ['deriveKey']);
        return crypto.subtle.deriveKey(
            { name: 'PBKDF2', salt: salt, iterations: iter, hash: 'SHA-256' },
            base,
            { name: 'AES-GCM', length: 256 },
            false,
            [uso]
        );
    }

    // Cifra la URL y calcula un ID de cápsula (SHA-256 de salt+iv+texto cifrado)
    LG.cifrarURL = async function (url, pin) {
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const clave = await derivar(pin, salt, LG.ITERACIONES, 'encrypt');
        const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, clave, enc.encode(url)));

        const junto = new Uint8Array(salt.length + iv.length + ct.length);
        junto.set(salt, 0); junto.set(iv, 16); junto.set(ct, 28);
        const hash = await crypto.subtle.digest('SHA-256', junto);
        const hex = Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, '0')).join('').slice(0, 12).toUpperCase();

        return {
            payload: { s: LG.aB64(salt), i: LG.aB64(iv), c: LG.aB64(ct) },
            id: 'LG-' + hex.slice(0, 4) + '-' + hex.slice(4, 8) + '-' + hex.slice(8, 12)
        };
    };
})();
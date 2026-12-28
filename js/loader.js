/* Link Guardian — loader.js
 * El pastor del rebaño: un solo <script> en el HTML y él reúne
 * a los demás en orden, esperando a que el corral (DOM) esté listo.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
(function () {
    'use strict';

    // Evita doble pastoreo si el loader se incluye dos veces por error.
    if (window.__LG_PASTOR) return;
    window.__LG_PASTOR = true;

    // El orden importa: app.js depende de las tres anteriores.
    const REBANO = [
        'js/analyzer.js',
        'js/sources.js',
        'js/crypto.js',
        'js/capsule.js',
        'js/app.js'
    ];

    function cargar(src) {
        return new Promise((resolve, reject) => {
            const s = document.createElement('script');
            s.src = src;
            // CLAVE: los scripts insertados por DOM son async por defecto.
            // async=false descarga en paralelo pero EJECUTA en orden de inserción.
            s.async = false;
            s.onload = () => resolve(src);
            s.onerror = () => reject(new Error('No se pudo cargar «' + src + '»'));
            document.head.appendChild(s);
        });
    }

    function pastorear() {
        Promise.all(REBANO.map(cargar)).catch(e => {
            console.error('[pastor]', e);
            // Rebaño incompleto: avisar y bloquear la UI para no fallar a medias.
            const status = document.getElementById('status');
            if (status) {
                status.textContent = '⛔ ' + e.message + '. Revisa la conexión o recarga la página.';
                status.className = 'status error';
            }
            const analyze = document.getElementById('analyzeBtn');
            const generate = document.getElementById('generateBtn');
            if (analyze) { analyze.disabled = true; analyze.textContent = 'Rebaño incompleto — recarga'; }
            if (generate) generate.disabled = true;
        });
    }

    // El pastor no mete las ovejas hasta que el corral esté construido.
    // Así el loader funciona aunque lo muevas al <head> en el futuro.
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', pastorear, { once: true });
    } else {
        pastorear();
    }
})();
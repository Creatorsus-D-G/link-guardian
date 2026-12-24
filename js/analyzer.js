/* Link Guardian — analyzer.js
 * Heurísticas locales + consulta a URLhaus (abuse.ch).
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
window.LG = window.LG || {};

(function () {
    'use strict';

    const ACORTADORES = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly', 'rb.gy', 'ow.ly'];
    const TLDS_ABUSO = ['.tk', '.ml', '.ga', '.cf', '.gq', '.zip', '.mov'];

    // Capa 1: análisis local de la URL (100% offline)
    LG.analisisLocal = function (raw) {
        let u;
        try { u = new URL(raw); }
        catch (e) {
            return { bloqueada: true, avisos: [{ nivel: 'bad', texto: 'URL inválida: incluye el protocolo (https://…)' }] };
        }
        if (u.protocol !== 'http:' && u.protocol !== 'https:') {
            return { bloqueada: true, avisos: [{ nivel: 'bad', texto: 'Esquema «' + u.protocol + '» no permitido: solo http/https.' }] };
        }

        const avisos = [];
        if (u.protocol === 'https:') avisos.push({ nivel: 'ok', texto: 'Conexión cifrada (HTTPS)' });
        else avisos.push({ nivel: 'warn', texto: 'No usa HTTPS: el destino viaja sin cifrar' });

        if (/^\d{1,3}(\.\d{1,3}){3}$/.test(u.hostname))
            avisos.push({ nivel: 'warn', texto: 'Usa una IP directa en lugar de un dominio' });
        if (u.port && !['80', '443'].includes(u.port))
            avisos.push({ nivel: 'warn', texto: 'Puerto no estándar: ' + u.port });
        if (u.username || u.password)
            avisos.push({ nivel: 'bad', texto: 'Credenciales embebidas (usuario:clave@) — señal de engaño' });
        if (u.hostname.includes('xn--'))
            avisos.push({ nivel: 'warn', texto: 'Dominio punycode: puede imitar caracteres de otro alfabeto' });

        const tld = u.hostname.slice(u.hostname.lastIndexOf('.'));
        if (TLDS_ABUSO.includes(tld))
            avisos.push({ nivel: 'warn', texto: 'TLD «' + tld + '» con alta tasa de abuso' });
        if (ACORTADORES.includes(u.hostname))
            avisos.push({ nivel: 'info', texto: 'Es un acortador: el destino real queda oculto hasta abrirlo' });

        return { bloqueada: false, avisos };
    };

    // Capa 2: URLhaus. NUNCA devuelve "seguro" si falla la conexión.
    LG.consultarURLhaus = function (url, authKey) {
        const ctrl = new AbortController();
        const t = setTimeout(() => ctrl.abort(), 12000);
        const headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
        if (authKey) headers['Auth-Key'] = authKey;

        return fetch('https://urlhaus-api.abuse.ch/v1/url/', {
            method: 'POST',
            headers: headers,
            body: 'url=' + encodeURIComponent(url),
            signal: ctrl.signal
        })
        .then(function (r) {
            clearTimeout(t);
            if (r.status === 401 || r.status === 403)
                return { estado: 'falta_key', mensaje: 'URLhaus pide una Auth-Key gratuita (auth.abuse.ch). Pégala en «Configurar URLhaus» y reintenta.' };
            if (!r.ok)
                return { estado: 'sin_verificar', mensaje: 'URLhaus respondió HTTP ' + r.status + '.' };
            return r.json().then(function (d) {
                if (d.query_status === 'no_results')
                    return { estado: 'limpia', mensaje: 'Sin reportes de malware conocidos en URLhaus.', datos: d };
                if (d.query_status === 'ok')
                    return { estado: 'reportada', mensaje: 'REPORTADA: ' + (d.threat || 'malware') + (d.url_status ? ' · ' + d.url_status : '') + (d.date_added ? ' · ' + d.date_added : ''), datos: d };
                return { estado: 'sin_verificar', mensaje: 'Respuesta no concluyente (' + (d.query_status || 'desconocida') + ').', datos: d };
            });
        })
        .catch(function (e) {
            clearTimeout(t);
            return {
                estado: 'sin_verificar',
                mensaje: e.name === 'AbortError'
                    ? 'Tiempo de espera agotado (12 s) con URLhaus.'
                    : 'No se pudo contactar a URLhaus (red o bloqueo CORS).'
            };
        });
    };

    // Veredicto combinado: el error de conexión jamás produce "segura"
    LG.veredicto = function (local, uh) {
        if (local.bloqueada) return 'bloqueada';
        if (uh && uh.estado === 'reportada') return 'reportada';
        const conAvisos = local.avisos.some(a => a.nivel === 'warn' || a.nivel === 'bad');
        if (uh && uh.estado === 'limpia') return conAvisos ? 'precaucion' : 'segura';
        return conAvisos ? 'precaucion' : 'sin_verificar';
    };
})();
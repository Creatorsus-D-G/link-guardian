/* Link Guardian — sources.js (parcheado)
 * Rebaño de fuentes remotas: URLhaus + ThreatFox + SinkingYachts + PhishStats.
 * Todas en paralelo (Promise.allSettled). Regla de oro: si una fuente falla,
 * JAMÁS se declara "segura"; se marca sin_verificar o parcial.
 *
 * Parches sobre la versión B:
 *   1. El timeout cubre también la lectura del cuerpo (finally), no solo
 *      las cabeceras → un cuerpo colgado se aborta a los 12 s.
 *   2. Hostname sin "www." en ThreatFox y SinkingYachts.
 *   3. SinkingYachts tolera respuestas con comillas ("true"/"false").
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
window.LG = window.LG || {};

(function () {
    'use strict';

    const TIMEOUT = 12000;

    function conTimeout(ms) {
        const ctrl = new AbortController();
        const t = setTimeout(() => ctrl.abort(), ms);
        return { signal: ctrl.signal, listo: () => clearTimeout(t) };
    }

    function fallo(e, nombre) {
        return {
            estado: 'sin_verificar',
            mensaje: e.name === 'AbortError'
                ? nombre + ': tiempo de espera agotado (12 s).'
                : nombre + ': sin respuesta (red o CORS bloqueado).'
        };
    }

    // 1. URLhaus ya vive en analyzer.js: solo lo envolvemos, sin duplicar código.
    function urlhaus(url, opts) {
        return LG.consultarURLhaus(url, opts.authKey);
    }

    // 2. ThreatFox (abuse.ch): IOCs de malware. MISMA Auth-Key que URLhaus.
    async function threatfox(url, opts) {
        const dominio = new URL(url).hostname.replace(/^www\./, '');
        if (!opts.authKey) {
            return { estado: 'falta_key', mensaje: 'Necesita la misma Auth-Key de URLhaus (auth.abuse.ch).' };
        }
        const t = conTimeout(TIMEOUT);
        try {
            const r = await fetch('https://threatfox-api.abuse.ch/api/v1/', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Auth-Key': opts.authKey },
                body: JSON.stringify({ query: 'search_ioc', search_term: dominio }),
                signal: t.signal
            });
            if (r.status === 401 || r.status === 403)
                return { estado: 'falta_key', mensaje: 'Auth-Key rechazada por ThreatFox.' };
            if (!r.ok)
                return { estado: 'sin_verificar', mensaje: 'ThreatFox respondió HTTP ' + r.status + '.' };
            const d = await r.json();
            if (d.query_status === 'no_result' || d.query_status === 'no_results')
                return { estado: 'limpia', mensaje: 'Sin IOCs reportados para ' + dominio + '.', datos: d };
            if (d.query_status === 'ok' && Array.isArray(d.data) && d.data.length) {
                const i = d.data[0];
                return {
                    estado: 'reportada',
                    mensaje: 'IOC reportado: ' + (i.malware_printable || i.malware || 'malware') +
                        (i.threat_type ? ' · ' + i.threat_type : '') +
                        (i.first_seen ? ' · visto ' + i.first_seen : ''),
                    datos: d
                };
            }
            return { estado: 'sin_verificar', mensaje: 'Respuesta no concluyente (' + (d.query_status || '?') + ').', datos: d };
        } catch (e) {
            return fallo(e, 'ThreatFox');
        } finally {
            t.listo();
        }
    }

    // 3. SinkingYachts: phishing de Discord/gaming. Sin key, sin registro.
    async function sinking(url) {
        const dominio = new URL(url).hostname.replace(/^www\./, '');
        const t = conTimeout(TIMEOUT);
        try {
            const r = await fetch('https://phish.sinking.yachts/v2/check/' + encodeURIComponent(dominio), { signal: t.signal });
            if (r.status === 429)
                return { estado: 'sin_verificar', mensaje: 'SinkingYachts: límite de peticiones, reintenta luego.' };
            if (!r.ok)
                return { estado: 'sin_verificar', mensaje: 'SinkingYachts respondió HTTP ' + r.status + '.' };
            const txt = (await r.text()).trim().replace(/"/g, '').toLowerCase();
            if (txt === 'true')
                return { estado: 'reportada', mensaje: 'Dominio en la lista de phishing de Discord/gaming.' };
            if (txt === 'false')
                return { estado: 'limpia', mensaje: 'Dominio no está en su lista de phishing.' };
            return { estado: 'sin_verificar', mensaje: 'Respuesta inesperada de SinkingYachts.' };
        } catch (e) {
            return fallo(e, 'SinkingYachts');
        } finally {
            t.listo();
        }
    }

    // 4. PhishStats: phishing generalista. 50 consultas/día sin key.
    async function phishstats(url) {
        const t = conTimeout(TIMEOUT);
        const q = 'https://api.phishstats.info/api/phishing?_where=(url,eq,' + encodeURIComponent(url) + ')&_size=1';
        try {
            const r = await fetch(q, { signal: t.signal });
            if (r.status === 429)
                return { estado: 'sin_verificar', mensaje: 'PhishStats: cuota diaria agotada (50/día sin key).' };
            if (!r.ok)
                return { estado: 'sin_verificar', mensaje: 'PhishStats respondió HTTP ' + r.status + '.' };
            const d = await r.json();
            if (Array.isArray(d) && d.length) {
                const p = d[0];
                return { estado: 'reportada', mensaje: 'Phishing reportado · score ' + (p.score ?? '?') + (p.date ? ' · ' + p.date : ''), datos: d };
            }
            if (Array.isArray(d))
                return { estado: 'limpia', mensaje: 'Sin coincidencia exacta de esta URL.' };
            return { estado: 'sin_verificar', mensaje: 'Respuesta inesperada de PhishStats.' };
        } catch (e) {
            return fallo(e, 'PhishStats');
        } finally {
            t.listo();
        }
    }

    const FUENTES = [
        { id: 'urlhaus',    nombre: 'URLhaus',       fn: urlhaus },
        { id: 'threatfox',  nombre: 'ThreatFox',     fn: threatfox },
        { id: 'sinking',    nombre: 'SinkingYachts', fn: sinking },
        { id: 'phishstats', nombre: 'PhishStats',    fn: phishstats }
    ];
    LG.FUENTES = FUENTES.map(f => ({ id: f.id, nombre: f.nombre }));

    // El director de orquesta: todas en paralelo, ninguna tumba a las demás.
    LG.consultarFuentes = function (url, opts) {
        opts = opts || {};
        const activas = opts.activas || {};
        return Promise.allSettled(FUENTES.map(f => {
            if (activas[f.id] === false)
                return Promise.resolve({ estado: 'apagada', mensaje: 'Desactivada por ti.' });
            return Promise.resolve().then(() => f.fn(url, opts));
        })).then(res => res.map((r, i) => Object.assign(
            { id: FUENTES[i].id, nombre: FUENTES[i].nombre },
            r.status === 'fulfilled'
                ? r.value
                : { estado: 'sin_verificar', mensaje: 'Error interno: ' + (r.reason && r.reason.message || r.reason) }
        )));
    };

    // Veredicto global. Nunca fail-open:
    // reportada > avisos locales > todas limpias=segura > algunas limpias=parcial > nada=sin_verificar
    LG.veredictoGlobal = function (local, fuentes) {
        if (local.bloqueada) return 'bloqueada';
        if (fuentes.some(f => f.estado === 'reportada')) return 'reportada';
        if (local.avisos.some(a => a.nivel === 'warn' || a.nivel === 'bad')) return 'precaucion';
        const activas = fuentes.filter(f => f.estado !== 'apagada');
        if (activas.length && activas.every(f => f.estado === 'limpia')) return 'segura';
        if (activas.some(f => f.estado === 'limpia')) return 'parcial';
        return 'sin_verificar';
    };
})();
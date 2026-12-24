/* Link Guardian — capsule.js
 * Plantilla del archivo cifrado autónomo. Es el ÚNICO lugar donde se
 * incrusta JS en HTML, porque la cápsula debe ser un solo archivo.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
window.LG = window.LG || {};

(function () {
    'use strict';

    // Esta función se serializa con toString() y se inyecta en la cápsula.
    // Solo depende de M (metadatos) y P (payload), nunca de este archivo.
    function mainCapsula() {
        var $ = function (id) { return document.getElementById(id); };
        var intentos = 0, bloqueadoHasta = 0, reloj = null, cuentaAtras = null, urlDestino = null;

        $('metaLine').textContent = M.id + ' · generada ' + M.fecha;
        $('vlabel').textContent = 'Análisis al generar: ' + M.veredicto;

        function ub64(b) {
            var s = atob(b), u = new Uint8Array(s.length);
            for (var i = 0; i < s.length; i++) u[i] = s.charCodeAt(i);
            return u;
        }
        function fallar(msg) {
            $('error').textContent = msg;
            $('error').style.display = 'block';
            $('pin').value = '';
            var c = $('card');
            c.classList.remove('shake'); void c.offsetWidth; c.classList.add('shake');
        }
        function ticBloqueo() {
            var s = Math.ceil((bloqueadoHasta - Date.now()) / 1000);
            if (s <= 0) {
                clearInterval(reloj); reloj = null; intentos = 0;
                $('unlockBtn').disabled = false;
                $('unlockBtn').textContent = 'Desbloquear Destino';
                $('error').style.display = 'none';
                return;
            }
            $('unlockBtn').disabled = true;
            $('unlockBtn').textContent = 'Bloqueado · ' + s + ' s';
        }
        function ir() { if (urlDestino) window.location.replace(urlDestino); }

        function mostrarDestino(url, u) {
            urlDestino = url;
            $('gate').style.display = 'none';
            $('dest').style.display = 'block';
            $('dom').textContent = u.hostname;
            $('full').textContent = url;
            var restantes = 3;
            $('cnt').textContent = restantes;
            cuentaAtras = setInterval(function () {
                restantes--;
                if (restantes <= 0) { clearInterval(cuentaAtras); ir(); return; }
                $('cnt').textContent = restantes;
            }, 1000);
        }

        $('cancelBtn').addEventListener('click', function () {
            if (cuentaAtras) { clearInterval(cuentaAtras); cuentaAtras = null; }
            $('countdown').style.display = 'none';
            this.style.display = 'none';
            $('goBtn').style.display = 'block';
        });
        $('goBtn').addEventListener('click', ir);
        $('pin').addEventListener('input', function () { this.value = this.value.replace(/\D/g, '').slice(0, 4); });
        $('pin').addEventListener('keydown', function (e) { if (e.key === 'Enter') $('unlockBtn').click(); });

        $('unlockBtn').addEventListener('click', function () {
            if (Date.now() < bloqueadoHasta) return;
            var pin = $('pin').value;
            if (!/^\d{4}$/.test(pin)) { fallar('El PIN debe tener 4 dígitos.'); return; }
            var btn = this;
            btn.disabled = true; btn.textContent = 'Descifrando…';

            crypto.subtle.importKey('raw', new TextEncoder().encode(pin), 'PBKDF2', false, ['deriveKey'])
                .then(function (base) {
                    return crypto.subtle.deriveKey(
                        { name: 'PBKDF2', salt: ub64(P.s), iterations: M.iter, hash: 'SHA-256' },
                        base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
                })
                .then(function (clave) {
                    return crypto.subtle.decrypt({ name: 'AES-GCM', iv: ub64(P.i) }, clave, ub64(P.c));
                })
                .then(function (plano) {
                    var url = new TextDecoder().decode(plano);
                    var u = new URL(url);
                    if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('esquema');
                    mostrarDestino(url, u);
                })
                .catch(function () {
                    intentos++;
                    btn.disabled = false; btn.textContent = 'Desbloquear Destino';
                    if (intentos >= 5) {
                        bloqueadoHasta = Date.now() + 30000;
                        reloj = setInterval(ticBloqueo, 250); ticBloqueo();
                        fallar('5 intentos fallidos: bloqueo de 30 segundos.');
                    } else {
                        fallar('PIN incorrecto o archivo manipulado (' + intentos + '/5).');
                    }
                });
        });

        $('reportBtn').addEventListener('click', function () {
            var texto = 'Link Guardian — informe de cápsula\nID: ' + M.id +
                '\nGenerada: ' + M.fecha +
                '\nVeredicto al generar: ' + M.veredicto +
                '\nDestino: ' + (urlDestino || '(bloqueado, PIN no introducido)');
            var listo = function (ok) { $('reportBtn').textContent = ok ? 'Informe copiado ✓' : 'Copia manual: ' + M.id; };
            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(texto).then(function () { listo(true); }, function () { listo(false); });
            } else {
                var ta = document.createElement('textarea');
                ta.value = texto; ta.style.position = 'fixed'; ta.style.opacity = '0';
                document.body.appendChild(ta); ta.select();
                var ok = false; try { ok = document.execCommand('copy'); } catch (e) {}
                ta.remove(); listo(ok);
            }
        });
    }

    const CSS_CAPSULA = `
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%); color: #e0e0e0; min-height: 100vh; display: flex; justify-content: center; align-items: center; padding: 20px; }
        .caja-fuerte { background: rgba(255,255,255,.05); backdrop-filter: blur(10px); border-radius: 16px; padding: 36px 30px; max-width: 420px; width: 100%; text-align: center; border: 1px solid rgba(255,255,255,.1); }
        h2 { color: #00d4ff; margin-bottom: 14px; font-size: 1.3rem; }
        .sub { color: #888; font-size: .82rem; margin-bottom: 14px; }
        input { width: 100%; padding: 15px; background: rgba(0,0,0,.3); border: 1px solid rgba(255,255,255,.1); border-radius: 8px; color: #fff; font-size: 1.5rem; text-align: center; letter-spacing: 10px; margin: 14px 0; }
        input:focus { outline: none; border-color: #00d4ff; }
        button { width: 100%; padding: 14px; background: linear-gradient(135deg, #11998e 0%, #38ef7d 100%); border: none; border-radius: 8px; color: #fff; font-size: 1rem; font-weight: 600; cursor: pointer; }
        button:disabled { opacity: .5; cursor: not-allowed; }
        .ghost { background: rgba(255,255,255,.06); border: 1px solid rgba(255,255,255,.15); color: #aaa; font-size: .74rem; padding: 9px 12px; width: auto; margin-top: 10px; }
        a.ghost { display: inline-block; text-decoration: none; }
        .error { color: #ff4757; margin-top: 12px; display: none; font-size: .8rem; }
        #dest { display: none; }
        .dom { font-family: monospace; font-size: 1.15rem; color: #38ef7d; font-weight: 700; word-break: break-all; margin: 10px 0 6px; }
        .full { font-family: monospace; font-size: .7rem; color: #00d4ff; word-break: break-all; background: rgba(0,0,0,.3); border-radius: 8px; padding: 10px; margin-bottom: 12px; }
        .pie { margin-top: 22px; padding-top: 14px; border-top: 1px solid rgba(255,255,255,.08); font-size: .62rem; color: #666; font-family: monospace; }
        .pie-acciones { display: flex; gap: 8px; justify-content: center; flex-wrap: wrap; margin-top: 8px; }
        .shake { animation: sh .4s; }
        @keyframes sh { 20% { transform: translateX(-6px); } 40% { transform: translateX(6px); } 60% { transform: translateX(-4px); } 80% { transform: translateX(4px); } }
    `;

    LG.construirCapsula = function (meta, payload) {
        const js = 'var M=' + JSON.stringify(meta).replace(/</g, '\\u003c') +
                   ';\nvar P=' + JSON.stringify(payload) +
                   ';\n(' + mainCapsula.toString() + ')();';
        return [
            '<!DOCTYPE html>',
            '<html lang="es">',
            '<head>',
            '<meta charset="UTF-8">',
            '<meta name="viewport" content="width=device-width, initial-scale=1.0">',
            '<title>🔒 Enlace Cifrado</title>',
            '<style>' + CSS_CAPSULA + '</style>',
            '</head>',
            '<body>',
            '<div class="caja-fuerte" id="card">',
            '  <div id="gate">',
            '    <h2>🔒 Enlace Cifrado</h2>',
            '    <p class="sub">Ingresa el PIN de 4 dígitos que recibiste por otro canal.</p>',
            '    <input type="password" id="pin" maxlength="4" inputmode="numeric" autocomplete="off" placeholder="••••">',
            '    <button id="unlockBtn">Desbloquear Destino</button>',
            '    <p class="error" id="error"></p>',
            '  </div>',
            '  <div id="dest">',
            '    <h2>✅ Destino desbloqueado</h2>',
            '    <div class="dom" id="dom"></div>',
            '    <div class="full" id="full"></div>',
            '    <p class="sub" id="countdown">Redirigiendo en <b id="cnt">3</b> s…</p>',
            '    <button id="goBtn" style="display:none">Ir al destino</button>',
            '    <button id="cancelBtn" class="ghost">Cancelar redirección</button>',
            '  </div>',
            '  <div class="pie">',
            '    <span id="vlabel"></span><br><span id="metaLine"></span>',
            '    <div class="pie-acciones">',
            '      <button id="reportBtn" class="ghost">¿Archivo sospechoso? Copiar informe</button>',
            '      <a class="ghost" href="https://urlhaus.abuse.ch/submit/" target="_blank" rel="noopener">Reportar en URLhaus ↗</a>',
            '    </div>',
            '  </div>',
            '</div>',
            '<script>' + js + '<\/script>',
            '</body>',
            '</html>'
        ].join('\n');
    };
})();
/* Link Guardian — app.js
 * Interfaz y flujo: analizar → confirmar → cifrar → descargar.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
(function () {
    'use strict';

    const $ = id => document.getElementById(id);
    const urlInput = $('urlInput'), pinInput = $('pinInput');
    const analyzeBtn = $('analyzeBtn'), generateBtn = $('generateBtn');
    const analysisResult = $('analysisResult'), verdictBadge = $('verdictBadge');
    const uhMsg = $('uhMsg'), retryBtn = $('retryBtn'), localChecks = $('localChecks');
    const dangerBox = $('dangerBox'), dangerChk = $('dangerChk');
    const readyPanel = $('readyPanel'), fileName = $('fileName'), fileMeta = $('fileMeta');
    const statusEl = $('status'), uhKey = $('uhKey'), uhRemember = $('uhRemember');

    let analisis = null, blobUrl = null, nombreArchivo = '';

    const BADGES = {
        segura:        { clase: 'safe',    texto: '✓ SIN REPORTES CONOCIDOS' },
        precaucion:    { clase: 'warn',    texto: '⚠️ CON AVISOS' },
        sin_verificar: { clase: 'unknown', texto: '? SIN VERIFICAR' },
        reportada:     { clase: 'danger',  texto: '⛔ URL REPORTADA' },
        bloqueada:     { clase: 'danger',  texto: '⛔ BLOQUEADA' }
    };
    const ETIQUETAS = {
        segura: 'sin reportes conocidos', precaucion: 'con avisos locales',
        sin_verificar: 'SIN VERIFICAR en línea', reportada: 'REPORTADA como maliciosa',
        bloqueada: 'bloqueada'
    };

    function showStatus(msg, tipo) {
        statusEl.textContent = msg;
        statusEl.className = 'status ' + tipo;
        if (tipo === 'success') setTimeout(() => statusEl.classList.add('hidden'), 5000);
    }

    // --- Auth-Key de URLhaus (solo en este dispositivo) ---
    try {
        const k = localStorage.getItem('lg_uh_key');
        if (k) { uhKey.value = k; uhRemember.checked = true; }
    } catch (e) {}
    uhKey.addEventListener('input', () => { if (uhRemember.checked) try { localStorage.setItem('lg_uh_key', uhKey.value.trim()); } catch (e) {} });
    uhRemember.addEventListener('change', () => {
        try {
            if (uhRemember.checked) localStorage.setItem('lg_uh_key', uhKey.value.trim());
            else localStorage.removeItem('lg_uh_key');
        } catch (e) {}
    });

    // --- Validaciones y estado del botón generar ---
    const pinValido = () => /^\d{4}$/.test(pinInput.value);
    function actualizarBoton() {
        if (!analisis || analisis.veredicto === 'bloqueada') { generateBtn.disabled = true; return; }
        let ok = pinValido();
        if (analisis.veredicto === 'reportada') ok = ok && dangerChk.checked;
        generateBtn.disabled = !ok;
    }
    function invalidar() {
        analisis = null;
        analysisResult.classList.add('hidden');
        generateBtn.classList.add('hidden');
        readyPanel.classList.add('hidden');
        dangerBox.classList.add('hidden');
        dangerChk.checked = false;
    }
    urlInput.addEventListener('input', invalidar);
    pinInput.addEventListener('input', () => {
        pinInput.value = pinInput.value.replace(/\D/g, '').slice(0, 4);
        actualizarBoton();
    });
    dangerChk.addEventListener('change', actualizarBoton);

    // --- Análisis ---
    function pintarAnalisis() {
        const a = analisis, b = BADGES[a.veredicto];
        analysisResult.classList.remove('hidden');
        verdictBadge.className = 'badge ' + b.clase;
        verdictBadge.textContent = b.texto;
        uhMsg.textContent = a.uh ? a.uh.mensaje : 'No se consultó (URL bloqueada por esquema).';
        retryBtn.classList.toggle('hidden', !a.uh || a.uh.estado === 'limpia' || a.uh.estado === 'reportada');

        localChecks.innerHTML = '';
        const iconos = { ok: '✓', warn: '⚠️', bad: '✖', info: 'ℹ️' };
        a.local.avisos.forEach(av => {
            const li = document.createElement('li');
            li.className = av.nivel;
            li.textContent = iconos[av.nivel] + ' ' + av.texto;
            localChecks.appendChild(li);
        });

        dangerBox.classList.toggle('hidden', a.veredicto !== 'reportada');
        if (a.veredicto !== 'reportada') dangerChk.checked = false;

        if (a.veredicto === 'bloqueada') {
            generateBtn.classList.add('hidden');
            showStatus('Esta URL no puede cifrarse.', 'error');
        } else {
            generateBtn.classList.remove('hidden');
            actualizarBoton();
            if (a.veredicto === 'sin_verificar') showStatus('Sin verificación en línea: puedes generar, pero la cápsula dejará constancia de ello.', 'warning');
            else if (a.veredicto === 'reportada') showStatus('URL reportada: generación bloqueada salvo confirmación explícita.', 'error');
            else showStatus('Análisis completado', 'success');
        }
    }

    analyzeBtn.addEventListener('click', async () => {
        const raw = urlInput.value.trim();
        if (!raw) { showStatus('Por favor ingresa una URL', 'error'); return; }
        analyzeBtn.disabled = true;
        analyzeBtn.textContent = 'Analizando…';
        const local = LG.analisisLocal(raw);
        let uh = null;
        if (!local.bloqueada) {
            showStatus('Consultando URLhaus…', 'warning');
            uh = await LG.consultarURLhaus(raw, uhKey.value.trim());
        }
        analisis = { raw, local, uh, veredicto: LG.veredicto(local, uh), fecha: new Date() };
        pintarAnalisis();
        analyzeBtn.disabled = false;
        analyzeBtn.textContent = 'Analizar URL';
    });

    retryBtn.addEventListener('click', async () => {
        if (!analisis) return;
        retryBtn.disabled = true;
        uhMsg.textContent = 'Reintentando…';
        const uh = await LG.consultarURLhaus(analisis.raw, uhKey.value.trim());
        analisis.uh = uh;
        analisis.veredicto = LG.veredicto(analisis.local, uh);
        pintarAnalisis();
        retryBtn.disabled = false;
    });

    // --- Generación ---
    function descargar() {
        const a = document.createElement('a');
        a.href = blobUrl; a.download = nombreArchivo;
        document.body.appendChild(a); a.click(); a.remove();
    }

    generateBtn.addEventListener('click', async () => {
        if (!analisis || generateBtn.disabled) return;
        generateBtn.disabled = true;
        generateBtn.textContent = 'Cifrando…';
        try {
            showStatus('Derivando clave y cifrando (AES-256-GCM)…', 'warning');
            const { payload, id } = await LG.cifrarURL(analisis.raw, pinInput.value);
            const meta = {
                id: id,
                iter: LG.ITERACIONES,
                fecha: analisis.fecha.toLocaleString(),
                veredicto: ETIQUETAS[analisis.veredicto]
            };
            const html = LG.construirCapsula(meta, payload);

            // Capa 3: auto-auditoría del archivo generado antes de entregarlo
            const prohibidos = [/eval\s*\(/, /document\.write\s*\(/, /innerHTML\s*=/, /<script[^>]+src=/i];
            if (prohibidos.some(p => p.test(html)))
                throw new Error('la cápsula generada contiene patrones no permitidos');

            const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
            if (blobUrl) URL.revokeObjectURL(blobUrl);
            blobUrl = URL.createObjectURL(blob);
            nombreArchivo = 'capsula-' + id.slice(3, 7).toLowerCase() + '.html';

            fileName.textContent = nombreArchivo;
            fileMeta.textContent = (blob.size / 1024).toFixed(1) + ' KB · ID ' + id;
            readyPanel.classList.remove('hidden');
            descargar();
            showStatus('✓ Archivo generado y descargado', 'success');
        } catch (e) {
            showStatus('Error al generar: ' + e.message, 'error');
        } finally {
            generateBtn.textContent = 'Generar Archivo Cifrado';
            actualizarBoton();
        }
    });

    $('downloadBtn').addEventListener('click', descargar);
    $('testBtn').addEventListener('click', () => {
        const a = document.createElement('a');
        a.href = blobUrl; a.target = '_blank'; a.rel = 'noopener';
        document.body.appendChild(a); a.click(); a.remove();
    });
    $('newBtn').addEventListener('click', () => {
        urlInput.value = ''; pinInput.value = '';
        invalidar();
        urlInput.focus();
    });

    // --- PWA: solo bajo http/https (en file:// no hay Service Worker) ---
    if ('serviceWorker' in navigator && /^https?:$/.test(location.protocol)) {
        navigator.serviceWorker.register('sw.js').catch(() => {});
    }
})();
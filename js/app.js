/* Link Guardian — app.js (v2: multi-fuente)
 * Interfaz y flujo: analizar → confirmar → cifrar → descargar.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
(function () {
    'use strict';

    const $ = id => document.getElementById(id);
    const urlInput = $('urlInput'), pinInput = $('pinInput');
    const analyzeBtn = $('analyzeBtn'), generateBtn = $('generateBtn');
    const analysisResult = $('analysisResult'), verdictBadge = $('verdictBadge');
    const sourcesList = $('sourcesList'), retryBtn = $('retryBtn'), localChecks = $('localChecks');
    const dangerBox = $('dangerBox'), dangerChk = $('dangerChk');
    const readyPanel = $('readyPanel'), fileName = $('fileName'), fileMeta = $('fileMeta');
    const statusEl = $('status'), uhKey = $('uhKey'), uhRemember = $('uhRemember');
    const TOGGLES = {
        urlhaus: $('srcUrlhaus'), threatfox: $('srcThreatfox'),
        sinking: $('srcSinking'), phishstats: $('srcPhishstats')
    };

    let analisis = null, blobUrl = null, nombreArchivo = '';

    const BADGES = {
        segura:        { clase: 'safe',    texto: '✓ SIN REPORTES CONOCIDOS' },
        precaucion:    { clase: 'warn',    texto: '⚠️ CON AVISOS' },
        parcial:       { clase: 'info',    texto: '◐ VERIFICACIÓN PARCIAL' },
        sin_verificar: { clase: 'unknown', texto: '? SIN VERIFICAR' },
        reportada:     { clase: 'danger',  texto: '⛔ URL REPORTADA' },
        bloqueada:     { clase: 'danger',  texto: '⛔ BLOQUEADA' }
    };
    const ETIQUETAS = {
        segura: 'sin reportes conocidos',
        precaucion: 'con avisos locales',
        parcial: 'verificación parcial (algunas fuentes no respondieron)',
        sin_verificar: 'SIN VERIFICAR en línea',
        reportada: 'REPORTADA como maliciosa',
        bloqueada: 'bloqueada'
    };
    const CHIP = {
        limpia: ['limpia', 'LIMPIA'], reportada: ['reportada', 'REPORTADA'],
        sin_verificar: ['sin_verificar', 'SIN VERIF.'], falta_key: ['falta_key', 'FALTA KEY'],
        apagada: ['apagada', 'APAGADA']
    };
    const MSG = {
        segura: ['Análisis completado', 'success'],
        precaucion: ['Revisa los avisos locales antes de compartir', 'warning'],
        parcial: ['Verificación parcial: algunas fuentes no respondieron. Puedes generar; la cápsula lo indicará.', 'warning'],
        sin_verificar: ['Ninguna fuente pudo verificar. Puedes generar, pero la cápsula dejará constancia.', 'warning'],
        reportada: ['URL reportada: generación bloqueada salvo confirmación explícita.', 'error']
    };

    function showStatus(msg, tipo) {
        statusEl.textContent = msg;
        statusEl.className = 'status ' + tipo;
        if (tipo === 'success') setTimeout(() => statusEl.classList.add('hidden'), 5000);
    }

    // --- Auth-Key compartida (URLhaus + ThreatFox), solo en este dispositivo ---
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

    // --- Fuentes activas (persistidas) ---
    function activas() {
        const a = {};
        for (const k in TOGGLES) a[k] = TOGGLES[k].checked;
        return a;
    }
    try {
        const g = JSON.parse(localStorage.getItem('lg_sources') || '{}');
        for (const k in TOGGLES) if (typeof g[k] === 'boolean') TOGGLES[k].checked = g[k];
    } catch (e) {}
    for (const k in TOGGLES) TOGGLES[k].addEventListener('change', () => {
        try { localStorage.setItem('lg_sources', JSON.stringify(activas())); } catch (e) {}
        invalidar();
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

    // --- Análisis multi-fuente ---
    function pintarAnalisis() {
        const a = analisis, b = BADGES[a.veredicto];
        analysisResult.classList.remove('hidden');
        verdictBadge.className = 'badge ' + b.clase;
        verdictBadge.textContent = b.texto;

        sourcesList.innerHTML = '';
        a.fuentes.forEach(f => {
            const row = document.createElement('div');
            row.className = 'src-row';
            const c = CHIP[f.estado] || CHIP.sin_verificar;
            const chip = document.createElement('span');
            chip.className = 'src-chip ' + c[0];
            chip.textContent = c[1];
            const nom = document.createElement('span');
            nom.className = 'nombre';
            nom.textContent = f.nombre;
            const msg = document.createElement('span');
            msg.className = 'msg';
            msg.textContent = f.mensaje;
            row.append(chip, nom, msg);
            sourcesList.appendChild(row);
        });
        retryBtn.classList.toggle('hidden', !a.fuentes.some(f => f.estado === 'sin_verificar' || f.estado === 'falta_key'));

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
            const m = MSG[a.veredicto];
            showStatus(m[0], m[1]);
        }
    }

    analyzeBtn.addEventListener('click', async () => {
        const raw = urlInput.value.trim();
        if (!raw) { showStatus('Por favor ingresa una URL', 'error'); return; }
        analyzeBtn.disabled = true;
        analyzeBtn.textContent = 'Analizando…';
        const local = LG.analisisLocal(raw);
        let fuentes = [];
        if (!local.bloqueada) {
            showStatus('Consultando fuentes en paralelo…', 'warning');
            fuentes = await LG.consultarFuentes(raw, { authKey: uhKey.value.trim(), activas: activas() });
        }
        analisis = { raw, local, fuentes, veredicto: LG.veredictoGlobal(local, fuentes), fecha: new Date() };
        pintarAnalisis();
        analyzeBtn.disabled = false;
        analyzeBtn.textContent = 'Analizar URL';
    });

    // Reintenta SOLO las fallidas (no gasta cuota de las que ya respondieron)
    retryBtn.addEventListener('click', async () => {
        if (!analisis) return;
        retryBtn.disabled = true;
        retryBtn.textContent = 'Reintentando…';
        const fallidas = analisis.fuentes.filter(f => f.estado === 'sin_verificar' || f.estado === 'falta_key').map(f => f.id);
        const activasRetry = {};
        LG.FUENTES.forEach(f => activasRetry[f.id] = fallidas.includes(f.id));
        const nuevos = await LG.consultarFuentes(analisis.raw, { authKey: uhKey.value.trim(), activas: activasRetry });
        const porId = {};
        nuevos.forEach(n => porId[n.id] = n);
        analisis.fuentes = analisis.fuentes.map(f => activasRetry[f.id] ? porId[f.id] : f);
        analisis.veredicto = LG.veredictoGlobal(analisis.local, analisis.fuentes);
        pintarAnalisis();
        retryBtn.disabled = false;
        retryBtn.textContent = 'Reintentar fallidas';
    });

    // --- Generación (igual que v1) ---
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

            // Auto-auditoría del archivo generado antes de entregarlo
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

    // --- PWA: solo bajo http/https ---
    if ('serviceWorker' in navigator && /^https?:$/.test(location.protocol)) {
        navigator.serviceWorker.register('sw.js').catch(() => {});
    }
})();
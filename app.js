// Estado global
let urlAnalizada = null;
let analisisCompletado = false;

// Elementos del DOM
const urlInput = document.getElementById('urlInput');
const pinInput = document.getElementById('pinInput');
const analyzeBtn = document.getElementById('analyzeBtn');
const generateBtn = document.getElementById('generateBtn');
const analysisResult = document.getElementById('analysisResult');
const urlhausResult = document.getElementById('urlhausResult');
const status = document.getElementById('status');

// Función principal: Analizar URL con URLhaus
async function analizarURL(url) {
    try {
        showStatus('Analizando URL en URLhaus...', 'warning');
        
        // URLhaus API - No requiere API Key y permite CORS
        const response = await fetch('https://urlhaus-api.abuse.ch/v1/url/', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded'
            },
            body: `url=${encodeURIComponent(url)}`
        });
        
        const data = await response.json();
        
        if (data.query_status === 'no_results') {
            return {
                seguro: true,
                mensaje: 'URL no encontrada en base de datos de malware conocida',
                detalles: data
            };
        } else if (data.query_status === 'ok') {
            return {
                seguro: false,
                mensaje: '⚠️ URL reportada como maliciosa',
                detalles: data
            };
        } else {
            return {
                seguro: true,
                mensaje: 'No se pudo determinar el estado',
                detalles: data
            };
        }
    } catch (error) {
        console.error('Error al consultar URLhaus:', error);
        return {
            seguro: true,
            mensaje: 'Error de conexión con URLhaus',
            error: error.message
        };
    }
}

// Validaciones locales adicionales
function analisisLocal(url) {
    const advertencias = [];
    
    try {
        const urlObj = new URL(url);
        
        // Verificar HTTPS
        if (urlObj.protocol !== 'https:') {
            advertencias.push('⚠️ No usa HTTPS');
        }
        
        // Detectar IPs directas
        if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(urlObj.hostname)) {
            advertencias.push('⚠️ Usa IP directa en lugar de dominio');
        }
        
        // Detectar puertos no estándar
        if (urlObj.port && !['80', '443', ''].includes(urlObj.port)) {
            advertencias.push(`⚠️ Puerto no estándar: ${urlObj.port}`);
        }
        
    } catch (e) {
        advertencias.push('❌ URL inválida');
    }
    
    return advertencias;
}

// Event Listeners
analyzeBtn.addEventListener('click', async () => {
    const url = urlInput.value.trim();
    const pin = pinInput.value.trim();
    
    // Validaciones básicas
    if (!url) {
        showStatus('Por favor ingresa una URL', 'error');
        return;
    }
    
    if (!pin || pin.length !== 4 || !/^\d{4}$/.test(pin)) {
        showStatus('El PIN debe ser exactamente 4 dígitos numéricos', 'error');
        return;
    }
    
    // Deshabilitar botón durante análisis
    analyzeBtn.disabled = true;
    
    // Análisis local
    const advertenciasLocales = analisisLocal(url);
    
    // Análisis con URLhaus
    const resultadoURLhaus = await analizarURL(url);
    
    // Mostrar resultados
    analysisResult.classList.remove('hidden');
    
    let htmlResultado = '';
    
    // Badge de seguridad
    if (resultadoURLhaus.seguro && advertenciasLocales.length === 0) {
        htmlResultado += '<span class="safe-badge">✓ URL SEGURA</span><br><br>';
    } else {
        htmlResultado += '<span class="danger-badge">⚠️ PRECAUCIÓN</span><br><br>';
    }
    
    // Resultado de URLhaus
    htmlResultado += `<strong>URLhaus:</strong> ${resultadoURLhaus.mensaje}<br>`;
    
    // Advertencias locales
    if (advertenciasLocales.length > 0) {
        htmlResultado += '<br><strong>Advertencias locales:</strong><ul>';
        advertenciasLocales.forEach(adv => {
            htmlResultado += `<li>${adv}</li>`;
        });
        htmlResultado += '</ul>';
    }
    
    urlhausResult.innerHTML = htmlResultado;
    
    // Guardar estado
    urlAnalizada = url;
    analisisCompletado = true;
    
    // Mostrar botón de generar
    generateBtn.classList.remove('hidden');
    
    showStatus('Análisis completado', 'success');
    analyzeBtn.disabled = false;
});

generateBtn.addEventListener('click', async () => {
    if (!analisisCompletado || !urlAnalizada) {
        showStatus('Primero debes analizar la URL', 'error');
        return;
    }
    
    const pin = pinInput.value.trim();
    
    try {
        showStatus('Generando archivo cifrado...', 'warning');
        
        // Generar el HTML cifrado
        const htmlCifrado = await generarHTMLCifrado(urlAnalizada, pin);
        
        // Descargar el archivo
        descargarArchivo('enlace-seguro.html', htmlCifrado);
        
        showStatus('✓ Archivo generado y descargado', 'success');
        
        // Resetear estado
        setTimeout(() => {
            urlInput.value = '';
            pinInput.value = '';
            analysisResult.classList.add('hidden');
            generateBtn.classList.add('hidden');
            analisisCompletado = false;
            urlAnalizada = null;
        }, 3000);
        
    } catch (error) {
        showStatus('Error al generar archivo: ' + error.message, 'error');
    }
});

// Función para generar el HTML cifrado usando Web Crypto API
async function generarHTMLCifrado(url, pin) {
    // Convertir PIN a clave criptográfica
    const encoder = new TextEncoder();
    const keyMaterial = encoder.encode(pin);
    
    // Derivar clave usando PBKDF2
    const baseKey = await crypto.subtle.importKey(
        'raw',
        keyMaterial,
        { name: 'PBKDF2' },
        false,
        ['deriveBits', 'deriveKey']
    );
    
    const salt = crypto.getRandomValues(new Uint8Array(16));
    
    const key = await crypto.subtle.deriveKey(
        {
            name: 'PBKDF2',
            salt: salt,
            iterations: 100000,
            hash: 'SHA-256'
        },
        baseKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt']
    );
    
    // Cifrar la URL
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const encryptedData = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: iv },
        key,
        encoder.encode(url)
    );
    
    // Convertir a Base64 para almacenar en HTML
    const encryptedBase64 = btoa(String.fromCharCode(...new Uint8Array(encryptedData)));
    const ivBase64 = btoa(String.fromCharCode(...iv));
    const saltBase64 = btoa(String.fromCharCode(...salt));
    
    // Generar el HTML del archivo cifrado
    return `<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Enlace Cifrado</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
            color: #e0e0e0;
            min-height: 100vh;
            display: flex;
            justify-content: center;
            align-items: center;
            padding: 20px;
        }
        .caja-fuerte {
            background: rgba(255, 255, 255, 0.05);
            backdrop-filter: blur(10px);
            border-radius: 16px;
            padding: 40px;
            max-width: 400px;
            width: 100%;
            text-align: center;
            border: 1px solid rgba(255, 255, 255, 0.1);
        }
        h2 { color: #00d4ff; margin-bottom: 20px; }
        input {
            width: 100%;
            padding: 15px;
            background: rgba(0, 0, 0, 0.3);
            border: 1px solid rgba(255, 255, 255, 0.1);
            border-radius: 8px;
            color: #fff;
            font-size: 1.5rem;
            text-align: center;
            letter-spacing: 10px;
            margin: 20px 0;
        }
        button {
            width: 100%;
            padding: 15px;
            background: linear-gradient(135deg, #11998e 0%, #38ef7d 100%);
            border: none;
            border-radius: 8px;
            color: white;
            font-size: 1rem;
            font-weight: 600;
            cursor: pointer;
        }
        .error { color: #ff4757; margin-top: 15px; display: none; }
        .report-link {
            margin-top: 20px;
            font-size: 0.8rem;
            color: #888;
        }
        .report-link a { color: #00d4ff; }
    </style>
</head>
<body>
    <div class="caja-fuerte">
        <h2>🔒 Enlace Cifrado</h2>
        <p style="color: #888; margin-bottom: 20px;">Ingresa el PIN de 4 dígitos para acceder al destino</p>
        <input type="password" id="pin" maxlength="4" inputmode="numeric" placeholder="••••">
        <button onclick="desbloquear()">Desbloquear Destino</button>
        <p class="error" id="error">❌ PIN incorrecto o archivo manipulado</p>
        <div class="report-link">
            ¿Este archivo parece sospechoso? <a href="https://github.com/tu-usuario/link-guardian/issues/new?title=Reporte+de+archivo+sospechoso" target="_blank">Reportar</a>
        </div>
    </div>

    <script>
        const datosCifrados = '${encryptedBase64}';
        const iv = '${ivBase64}';
        const salt = '${saltBase64}';

        async function desbloquear() {
            const pin = document.getElementById('pin').value;
            const error = document.getElementById('error');
            
            if (pin.length !== 4 || !/^\\d{4}$/.test(pin)) {
                error.style.display = 'block';
                return;
            }
            
            try {
                const encoder = new TextEncoder();
                const keyMaterial = encoder.encode(pin);
                
                const baseKey = await crypto.subtle.importKey(
                    'raw',
                    keyMaterial,
                    { name: 'PBKDF2' },
                    false,
                    ['deriveBits', 'deriveKey']
                );
                
                const saltArray = Uint8Array.from(atob(salt), c => c.charCodeAt(0));
                
                const key = await crypto.subtle.deriveKey(
                    {
                        name: 'PBKDF2',
                        salt: saltArray,
                        iterations: 100000,
                        hash: 'SHA-256'
                    },
                    baseKey,
                    { name: 'AES-GCM', length: 256 },
                    false,
                    ['decrypt']
                );
                
                const ivArray = Uint8Array.from(atob(iv), c => c.charCodeAt(0));
                const encryptedArray = Uint8Array.from(atob(datosCifrados), c => c.charCodeAt(0));
                
                const decrypted = await crypto.subtle.decrypt(
                    { name: 'AES-GCM', iv: ivArray },
                    key,
                    encryptedArray
                );
                
                const url = new TextDecoder().decode(decrypted);
                window.location.href = url;
                
            } catch (e) {
                error.style.display = 'block';
                document.getElementById('pin').value = '';
            }
        }
    </script>
</body>
</html>`;
}

// Función para descargar el archivo
function descargarArchivo(nombre, contenido) {
    const blob = new Blob([contenido], { type: 'text/html' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = nombre;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

// Función para mostrar mensajes de estado
function showStatus(mensaje, tipo) {
    status.textContent = mensaje;
    status.className = `status ${tipo}`;
    status.style.display = 'block';
    
    if (tipo === 'success') {
        setTimeout(() => {
            status.style.display = 'none';
        }, 5000);
    }
}

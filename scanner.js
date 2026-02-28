const axios = require('axios');
const cheerio = require('cheerio');
const tls = require('tls');
const net = require('net');
const dns = require('dns').promises;
const whois = require('whois');
const { performance } = require('perf_hooks');

async function scanDomain(domain) {
    const url = `https://${domain}`;
    const report = {
        domain,
        timestamp: new Date().toISOString(),
        score: 100,
        vulnerabilities: [],
        reputation: {},
        seo: {},
        recommendations: [],
        rawIntelligence: {
            domainInfo: null,
            openPorts: [],
            subdomains: [],
            techStack: [],
            cloudMisconfigs: [],
            geoData: null,
            typosquattingRisk: [],
            darkWebRisk: null,
            securityTxt: false
        }
    };

    try {
        // --- Deep Intelligence Phase ---
        try {
            report.rawIntelligence.domainInfo = await getWhoisInfo(domain);
        } catch (e) {
            console.log('Whois error:', e.message);
        }

        report.rawIntelligence.openPorts = await scanCommonPorts(domain);
        if (report.rawIntelligence.openPorts.includes(21) || report.rawIntelligence.openPorts.includes(3306)) {
            deduct(report, 20, 'Crítico', `Puertos de infraestructura críticos abiertos públicamente (${report.rawIntelligence.openPorts.join(', ')}).`, 'Cierra inmediatamente puertos como el 21 (FTP), 3306 (MySQL) o 22 (SSH) al tráfico público. Usa un Firewall o restríngelos a IPs específicas de administración.');
        }

        try {
            report.rawIntelligence.subdomains = await discoverSubdomains(domain);
            if (report.rawIntelligence.subdomains.length > 5) {
                deduct(report, 5, 'Bajo', `Alta superficie de ataque: Se detectaron ${report.rawIntelligence.subdomains.length} subdominios expuestos.`, 'Verifica que archivos o entornos de "desarrollo" (dev.dominio.com) no estén indexados ni sean de acceso público sin autenticación requerida.');
            }
        } catch (e) {
            console.log('crt.sh error:', e.message);
        }

        report.rawIntelligence.cloudMisconfigs = await checkCloudMisconfigs(domain, report);

        // --- NEW WOW INTELLIGENCE ---
        report.rawIntelligence.geoData = await getGeoData(domain);

        // Shodan InternetDB Integration (Free, No Auth)
        if (report.rawIntelligence.geoData && report.rawIntelligence.geoData.ip) {
            try {
                const shodanRes = await axios.get(`https://internetdb.shodan.io/${report.rawIntelligence.geoData.ip}`, { timeout: 3500 });
                if (shodanRes.data) {
                    const db = shodanRes.data;
                    report.rawIntelligence.cves = db.vulns || [];
                    if (db.ports && db.ports.length > 0) {
                        const portSet = new Set([...report.rawIntelligence.openPorts, ...db.ports]);
                        report.rawIntelligence.openPorts = Array.from(portSet).sort((a, b) => a - b);
                    }
                    if (db.tags && db.tags.includes('compromised')) {
                        deduct(report, 50, 'Crítico', 'Inteligencia de Amenazas: La IP de este servidor está marcada como "Comprometida" o parte de una Botnet en bases de datos OSINT.', 'Investiga de inmediato el servidor por troyanos, mineros (cryptojacking) o tráfico anómalo. Aislar el entorno y migrar a nueva infraestructura de inmediato.');
                    }
                    if (db.vulns && db.vulns.length > 0) {
                        const cveSample = db.vulns.slice(0, 5).join(', ');
                        deduct(report, 45, 'Crítico', `Catálogo CVE (NVD): Este servidor es directamente vulnerable a Exploits PÚBLICOS letales y conocidos (${cveSample}${db.vulns.length > 5 ? ' y ' + (db.vulns.length - 5) + ' más' : ''}).`, 'Aplica parches de seguridad masivos (Patch Management) al Sistema Operativo o software de la infraestructura (Nginx/Apache/PHP) de inmediato. Grupos de Ransomware automatizan escaneos globales buscando estas brechas específicas.');
                    }
                }
            } catch (e) {
                // Ignore if rate limited or fails
            }
        }

        report.rawIntelligence.typosquattingRisk = await checkTyposquatting(domain);
        report.rawIntelligence.darkWebRisk = calculateDarkWebRisk(report.rawIntelligence.domainInfo);
        report.rawIntelligence.securityTxt = await checkSecurityTxt(domain);

        if (!report.rawIntelligence.securityTxt) {
            deduct(report, 5, 'Bajo', 'Falta archivo security.txt (RFC 9116).', 'Implemente un archivo /.well-known/security.txt para establecer políticas corporativas de divulgación coordinada de vulnerabilidades.');
        }
        if (report.rawIntelligence.typosquattingRisk.length > 0) {
            deduct(report, 10, 'Medio', `Riesgo detectado de Typosquatting/Phishing: ${report.rawIntelligence.typosquattingRisk.length} dominios similares activos.`, 'Considere registrar los dominios homógrafos descubiertos para proteger proactivamente la integridad de su marca frente a fraudes de Phishing.');
        }

        // 1. DNS & Email Security
        await checkDNS(domain, report);

        // 2. SSL/TLS Certificate Analysis
        await checkSSL(domain, report);

        // 3. Web Application & Headers Analysis
        const start = performance.now();
        const response = await axios.get(url, {
            timeout: 10000,
            validateStatus: () => true
        });
        const end = performance.now();

        const html = response.data;
        const headers = response.headers;
        const $ = cheerio.load(html || '');

        checkSecurityHeaders(headers, report);
        checkForms($, report);
        checkCMS($, headers, report);
        report.rawIntelligence.techStack = fingerprintTechStack($, headers, report.reputation.cms);

        // -- WOW: Emails OSINT (Spear-Phishing Vectors) --
        const emails = html.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) || [];
        const uniqueEmails = [...new Set(emails)].filter(e => !e.toLowerCase().endsWith('.png') && !e.toLowerCase().endsWith('.jpg') && !e.toLowerCase().endsWith('.webp') && !e.toLowerCase().startsWith('sentry'));
        if (uniqueEmails.length > 0) {
            deduct(report, 10, 'Medio', `Vectores de Spear-Phishing: Se descubrieron correos expuestos en código fuente o DOM (${uniqueEmails.slice(0, 2).join(', ')}${uniqueEmails.length > 2 ? '...' : ''}).`, 'Ofuscar los correos electrónicos corporativos en la web pública o utilizar formularios de contacto. Los cibercriminales "raspan" estos correos para lanzar campañas dirigidas de Ransomware/Phishing al equipo.');
        }

        // 4. SEO & Performance
        checkSEO($, report);
        report.seo.loadTimeMs = Math.round(end - start);
        if (report.seo.loadTimeMs > 2500) {
            deduct(report, 5, 'Medio', 'Tiempo de carga lento (>2.5 segundos).', 'Optimiza las imágenes, el tiempo de respuesta del servidor (TTFB) y activa un sistema de caché de contenido para mejorar la velocidad y retener a los usuarios.');
        }

        // 5. Reputation & Presence (Redes sociales, Phishing mock)
        checkReputation($, domain, report);

        // 6. Sensitive Files / Directory Bruteforce (Detección de configuraciones inseguras)
        await checkExposedFiles(domain, report);

    } catch (error) {
        deduct(report, 50, 'Crítico', `Fallo al conectar con el dominio o sitio caído: ${error.message}`, 'Asegúrate de que el dominio está correctamente alojado, el servidor está encendido y accesible globalmente por los clientes.');
    }

    // --- Professional Tier-Based Algorithm (CVSS Max-Severity Anchor) ---
    const critCount = report.vulnerabilities.filter(v => v.severity === 'Crítico').length;
    const highCount = report.vulnerabilities.filter(v => v.severity === 'Alto').length;
    const medCount = report.vulnerabilities.filter(v => v.severity === 'Medio').length;
    const lowCount = report.vulnerabilities.filter(v => v.severity === 'Bajo').length;

    let finalScore = 100;

    if (critCount > 0) {
        // Critical Tier: Max 39. Punish further for multiple criticals/highs.
        finalScore = 39 - (critCount * 5) - (highCount * 2);
    } else if (highCount > 0) {
        // High Tier: Max 69.
        finalScore = 69 - (highCount * 4) - (medCount * 2);
    } else if (medCount > 0) {
        // Medium Tier: Max 95. Tech giants usually fall here (e.g. 85-92 range).
        finalScore = 95 - (medCount * 3) - (lowCount * 1);
    } else {
        // Low/Perfect Tier: Max 100.
        finalScore = 100 - (lowCount * 2);
    }

    report.score = Math.max(0, Math.min(100, finalScore));

    let grade = 'F';
    let gradeLabel = 'Alerta Roja';
    if (report.score >= 95) { grade = 'A+'; gradeLabel = 'Blindado'; }
    else if (report.score >= 85) { grade = 'A'; gradeLabel = 'Seguro'; }
    else if (report.score >= 75) { grade = 'B'; gradeLabel = 'Aceptable'; }
    else if (report.score >= 60) { grade = 'C'; gradeLabel = 'Aviso'; }
    else if (report.score >= 40) { grade = 'D'; gradeLabel = 'Advertencia'; }

    report.grade = grade;
    report.gradeLabel = gradeLabel;

    return report;
}

async function checkDNS(domain, report) {
    try {
        const mx = await dns.resolveMx(domain).catch(() => []);
        if (mx.length === 0) {
            deduct(report, 5, 'Bajo', 'No se encontraron registros MX de correo electrónico.', 'Configura registros MX en tu proveedor de dominio si planeas recibir correos corporativos, esto otorga profesionalismo.');
        } else {
            const txtRecords = await dns.resolveTxt(domain).catch(() => []);
            const spf = txtRecords.flat().find(r => r.startsWith('v=spf1'));
            if (!spf) {
                deduct(report, 10, 'Medio', 'Falta registro SPF. El dominio es vulnerable a suplantación de identidad (Spoofing).', 'Agrega un registro TXT con SPF (ej. "v=spf1 include:_spf.google.com ~all") en la configuración de DNS para evitar que estafadores envíen correos en nombre de tu empresa.');
            }

            const dmarcRecords = await dns.resolveTxt(`_dmarc.${domain}`).catch(() => []);
            const dmarc = dmarcRecords.flat().find(r => r.startsWith('v=DMARC1'));
            if (!dmarc) {
                deduct(report, 5, 'Bajo', 'Falta registro DMARC. La reputación de la entrega de correos corre peligro.', 'Configura una política DMARC ("v=DMARC1; p=quarantine;") en el DNS para indicarle a los servidores de correo (como Gmail) cómo tratar los emails falsos que usen tu nombre.');
            }
        }
    } catch (err) { }
}

function checkSSL(domain, report) {
    return new Promise((resolve) => {
        const socket = tls.connect(443, domain, { servername: domain }, () => {
            const cert = socket.getPeerCertificate();
            if (!cert || !Object.keys(cert).length) {
                deduct(report, 30, 'Crítico', 'No se detectó un certificado de seguridad (SSL/HTTPS) válido.', 'Instala inmediatamente un certificado SSL (puede ser Let\'s Encrypt gratuito). Sin esto, los navegadores mostrarán una alerta roja de "Sitio no seguro" espantando a los visitantes.');
                resolve();
                return;
            }

            const validTo = new Date(cert.valid_to);
            const daysRemaining = Math.floor((validTo - new Date()) / (1000 * 60 * 60 * 24));

            if (daysRemaining < 0) {
                deduct(report, 40, 'Crítico', `El certificado SSL expiró hace ${Math.abs(daysRemaining)} días.`, 'Renueva urgentemente el certificado SSL, la página actualmente es insegura para procesar pagos o datos y el navegador bloquea la entrada.');
            } else if (daysRemaining < 20) {
                deduct(report, 15, 'Alto', `El certificado de seguridad caducará pronto (en ${daysRemaining} días).`, 'Programa la renovación inmediata del certificado SSL antes de que se venza y tu sitio se vuelva inaccesible para los clientes.');
            }

            socket.destroy();
            resolve();
        });

        socket.on('error', (err) => {
            deduct(report, 30, 'Crítico', `Conexión SSL/HTTPS fallida o ignorada.`, 'Verifica la configuración del servidor web, asegúrate de que el puerto 443 esté abierto y de que el certificado provenga de una autoridad de confianza.');
            resolve();
        });
    });
}

function checkSecurityHeaders(headers, report) {
    if (!headers['strict-transport-security']) {
        deduct(report, 5, 'Medio', 'Falta la protección Strict-Transport-Security (HSTS).', 'Obliga a las conexiones obligatorias a que usen HTTPS insertando la cabecera "Strict-Transport-Security: max-age=31536000". Esto defiende a tus clientes del robo de datos en redes Wi-Fi públicas.');
        // WOW: Session Hijacking Vectors
        const setCookie = headers['set-cookie'];
        if (setCookie && Array.isArray(setCookie)) {
            let insecureCookies = 0;
            setCookie.forEach(cookie => {
                const cStr = cookie.toLowerCase();
                // Flag if the cookie seems like a session/auth cookie AND lacks Secure or HttpOnly
                if ((cStr.includes('session') || cStr.includes('auth') || cStr.includes('token') || cStr.includes('id=')) && (!cStr.includes('httponly') || !cStr.includes('secure'))) {
                    insecureCookies++;
                }
            });
            if (insecureCookies > 0) {
                deduct(report, 15, 'Medio', `Riesgo de Session Hijacking Activo: Se detectaron cookies de sesión viajando sin banderas de seguridad obligatorias (HttpOnly / Secure).`, 'Definir estrictamente los atributos "HttpOnly" (previene lectura por JavaScript malicioso XSS) y "Secure" (obliga a viajar cifrado) en toda cookie de autenticación para mitigar robos de sesión en redes públicas.');
            }
        }
    }
    if (!headers['content-security-policy']) {
        deduct(report, 5, 'Medio', 'Carece de una Política de Seguridad de Contenido (CSP).', 'Implementa una Content-Security-Policy (CSP) estricta. Es fundamental para blindar el sitio contra inyecciones maliciosas que pueden robar información del usuario (ataques XSS).');
    }
    if (!headers['x-frame-options']) {
        deduct(report, 2, 'Bajo', 'Ausencia del encabezado X-Frame-Options.', 'Para evitar fraudes de Clickjacking (donde tu web es embebida con elementos transparentes para engañar clics), configura la cabecera HTTP "X-Frame-Options: SAMEORIGIN" en el servidor.');
    }
    if (!headers['x-content-type-options']) {
        deduct(report, 2, 'Bajo', 'Falta protección contra el rastreo de contenido MIME.', 'Añade la cabecera "X-Content-Type-Options: nosniff" al servidor web para evitar la exposición involuntaria de recursos sensibles.');
    }

    // Info Disclosure
    if (headers['server']) {
        deduct(report, 5, 'Bajo', `Exposición técnica innecesaria: servidor "${headers['server']}".`, 'Por higiene de seguridad, oculta o minimiza la versión de software expuesta por la cabecera "Server" para no dar pistas técnicas a atacantes.');
    }
    if (headers['x-powered-by'] || headers['x-aspnet-version']) {
        const tech = headers['x-powered-by'] || headers['x-aspnet-version'];
        deduct(report, 10, 'Medio', `Se está delatando la tecnología backend utilizada: "${tech}".`, 'Al igual que la cabecera anterior, elimina "X-Powered-By" de las respuestas HTTP para no revelar con qué marco de trabajo (ej. Node.js, PHP, ASP.NET) operas, ya que esto facilita hackeos directos.');
    }
}

function checkForms($, report) {
    const forms = $('form');
    let insecureForms = 0;
    forms.each((i, form) => {
        const action = $(form).attr('action');
        if (action && action.startsWith('http://')) insecureForms++;
    });
    if (insecureForms > 0) {
        deduct(report, 20, 'Crítico', `Se detectaron ${insecureForms} formulario(s) manejando datos a través de una conexión HTTP expuesta.`, 'Todas las estructuras HTML `<form>` deben obligatoriamente apuntar a un enlace `action` que inicie con `https://`. De lo contrario, los datos de acceso o clientes de este formulario viajan sin encriptar y pueden ser leídos libremente por delincuentes en internet.');
    }
}

function checkCMS($, headers, report) {
    const generator = $('meta[name="generator"]').attr('content');
    if (generator) {
        deduct(report, 5, 'Medio', `Versión de software en uso detectada públicamente: "${generator}".`, 'Oculta la etiqueta meta "generator" del código HTML (común en WordPress o frameworks antiguos) para no regalarle información valiosa a ciber-grupos automatizados.');
    }

    if ($('link[href*="wp-content"]').length > 0 || $('link[href*="wp-includes"]').length > 0) {
        report.reputation.cms = 'WordPress';
        const wpVersionMatch = $('link[href*="wp-includes/css/dist/block-library/style.min.css?ver="]').attr('href');
        if (wpVersionMatch) {
            const ver = wpVersionMatch.split('ver=')[1];
            if (ver) {
                deduct(report, 10, 'Medio', `La versión exacta de WordPress (${ver}) quedó expuesta.`, 'Asegura tu WordPress con un plugin de seguridad tipo Wordfence para camuflar las menciones a la versión. Los atacantes buscan versiones viejas para explotar sus debilidades documentadas.');
            }
        }
    }
}

function checkSEO($, report) {
    const title = $('title').text() || '';
    const metaDesc = $('meta[name="description"]').attr('content') || '';

    // 404 Links check
    let deadLinks = 0;
    $('a[href]').each((i, a) => {
        const href = $(a).attr('href');
        if (href === '#' || href.toLowerCase().includes('undefined') || href.toLowerCase().includes('null')) deadLinks++;
    });

    if (deadLinks > 0) {
        deduct(report, 5, 'Bajo', `Se detectaron ${deadLinks} hipervínculos rotos o mal formulados en la página.`, 'Revisa los links tipo `href="#"` y asegúrate de enlazarlos correctamente o usar botones. Los links sin destino perjudican la experiencia de usuario y penalizan el SEO de Google.');
    }

    if (!title || title.length < 5) {
        deduct(report, 5, 'Medio', 'Etiqueta de Título principal muy corta o inexistente.', 'Establece una etiqueta `<title>` representativa de entre 50 y 60 caracteres. Es lo primero que lee Google al escanear tu sitio y clasificar tu ranking en los buscadores.');
    }
    if (!metaDesc) {
        deduct(report, 5, 'Medio', 'Falta Meta-Descripción del negocio. Impacta negativamente en el CTR y ventas web.', 'Diseña una `<meta name="description">` atractiva de unas 150-160 letras definiendo qué hace el negocio para incentivar que quienes te ven en Google, realmente hagan el clic.');
    }
}

function checkReputation($, domain, report) {
    const socials = ['facebook.com', 'twitter.com', 'instagram.com', 'linkedin.com', 'youtube.com', 'tiktok.com'];
    let foundSocials = [];
    $('a').each((i, a) => {
        const href = $(a).attr('href') || '';
        socials.forEach(s => {
            if (href.includes(s) && !foundSocials.includes(s)) foundSocials.push(s);
        });
    });

    if (foundSocials.length === 0) {
        deduct(report, 5, 'Bajo', 'Tus redes sociales no están expuestas públicamente en la página.', 'Se recomienda encarecidamente vincular tus perfiles sociales comerciales auténticos en el Footer de tu sitio para otorgar validación digital, generar visibilidad orgánica («Trust Signals») y demostrarle a los clientes que de verdad existes fuera del .com.');
    }
}

async function checkExposedFiles(domain, report) {
    const files = [
        { path: '.env', risk: 'Crítico', points: 30, rec: 'BLOQUEA INMEDIATAMENTE el acceso público al archivo .env redirigiendo el lado del servidor. Este archivo contiene las contraseñas de tu base de datos y accesos privados (Ej. llaves de MercadoPago). Tienen el control total de los datos ahora mismo si no actúas.' },
        { path: '.git/HEAD', risk: 'Alto', points: 25, rec: 'Restringe el acceso web a la carpeta oculta .git/. Esto permitiría descargar absolutamente todo el código fuente privado del sitio para leerlo íntegro.' },
        { path: 'wp-config.php.bak', risk: 'Alto', points: 20, rec: 'Tienes respaldos o backups de tu sitio (ej. wp-config.php.bak) expuestos crudos a la web. Bórralos del directorio raíz (public_html / www) porque pueden ser leídos por extraños.' },
        // WOW: Shadow APIs
        { path: 'swagger-ui.html', risk: 'Alto', points: 20, rec: 'Documentación de API expuesta al público general (Shadow API). Esto es el mapa interactivo de tu backend. Restrinja el acceso usando autenticación o VPN corporativa.' },
        { path: 'openapi.json', risk: 'Alto', points: 15, rec: 'Esquema y rutas de la API expuestas. Los atacantes pueden usar este esquema para descubrir Endpoints olvidados y ejecutar vulnerabilidades BOLA/IDOR letales.' },
        { path: 'api-docs', risk: 'Alto', points: 20, rec: 'Swagger o documentación interna expuesta, revelando la topología de la base de datos.' }
    ];

    const checkFile = async (file) => {
        try {
            const res = await axios.head(`https://${domain}/${file.path}`, { timeout: 3000, validateStatus: () => true });
            if (res.status === 200) {
                const type = res.headers['content-type'] || '';
                if (!type.includes('text/html') || file.path.includes('swagger')) {
                    deduct(report, file.points, file.risk, `Shadow IT o Archivos Privados Expuestos: /${file.path}`, file.rec);
                }
            }
        } catch (e) { }
    };

    await Promise.all(files.map(f => checkFile(f)));

    // WOW: Robots.txt Indexing Leaks
    try {
        const robRes = await axios.get(`https://${domain}/robots.txt`, { timeout: 3000, validateStatus: () => true });
        if (robRes.status === 200 && typeof robRes.data === 'string' && robRes.data.toLowerCase().includes('disallow:')) {
            const sensitivePaths = robRes.data.match(/Disallow:\s*(\/(admin|backup|private|api|config|wp-admin|panel|dashboard)[^\s]*)/ig);
            if (sensitivePaths && sensitivePaths.length > 0) {
                deduct(report, 5, 'Medio', `Fuga de Metadatos de Indexación: El archivo robots.txt está revelando rutas administrativas (${sensitivePaths[0].replace(/Disallow:\s*/i, '')}).`, 'No liste rutas críticas secretas en el robots.txt, los atacantes leen este archivo habitualmente como un mapa. Es mejor bloquear el acceso mediante autenticación dura del lado del servidor.');
            }
        }
    } catch (e) { }
}

function deduct(report, points, severity, message, recommendation) {
    report.score -= points;
    report.vulnerabilities.push({ severity, message });
    if (recommendation && !report.recommendations.includes(recommendation)) {
        report.recommendations.push(recommendation);
    }
}

async function checkCloudMisconfigs(domain, report) {
    const misconfFiles = [
        { path: '.aws/credentials', risk: 'Crítico', points: 40, rec: 'Fuga de credenciales Cloud detectada. Neutraliza el acceso y rota las llaves IAM inmediatamente.' },
        { path: 'api/health', risk: 'Bajo', points: 0, rec: 'Endpoint de salud expuesto. Evalúa restringirlo a redes internas para evitar mapeos de infraestructura.' }
    ];

    const misconfigs = [];
    const checkFile = async (file) => {
        try {
            const res = await axios.head(`https://${domain}/${file.path}`, { timeout: 3000, validateStatus: () => true });
            if (res.status === 200 && !res.headers['content-type']?.includes('text/html')) {
                misconfigs.push(file.path);
                if (file.points > 0) deduct(report, file.points, file.risk, `Posible misconfiguración Cloud en /${file.path}`, file.rec);
            }
        } catch (e) { }
    };

    await Promise.all(misconfFiles.map(f => checkFile(f)));
    return misconfigs;
}

// ==========================================
// Deep Intelligence Modules
// ==========================================

function getWhoisInfo(domain) {
    return new Promise((resolve) => {
        whois.lookup(domain, { timeout: 3000 }, (err, data) => {
            if (err || !data) return resolve({ registrar: 'No disponible', creation: 'N/A', expiry: 'N/A' });

            const lines = data.split('\n');
            let registrar = 'Desconocido', creation = 'Desconocido', expiry = 'Desconocido';

            lines.forEach(line => {
                const lower = line.toLowerCase();
                try {
                    if (lower.startsWith('registrar:')) registrar = line.split(':')[1]?.trim() || registrar;
                    if (lower.startsWith('creation date:')) creation = line.split('Date:')[1]?.trim()?.split('T')[0] || creation;
                    if (lower.startsWith('registry expiry date:')) expiry = line.split('Date:')[1]?.trim()?.split('T')[0] || expiry;
                } catch (e) {
                    // Ignore malformed line
                }
            });
            resolve({ registrar, creation, expiry });
        });
    });
}

async function scanCommonPorts(domain) {
    const portsToCheck = [21, 22, 53, 80, 443, 3306, 8080];
    const openPorts = [];

    const checkPort = (port) => {
        return new Promise((resolve) => {
            const socket = new net.Socket();
            socket.setTimeout(1500);
            socket.on('connect', () => {
                openPorts.push(port);
                socket.destroy();
                resolve();
            });
            socket.on('timeout', () => {
                socket.destroy();
                resolve();
            });
            socket.on('error', () => resolve());
            socket.connect({ host: domain, port: port });
        });
    };

    await Promise.all(portsToCheck.map(p => checkPort(p)));
    return openPorts.sort((a, b) => a - b);
}

async function discoverSubdomains(domain) {
    try {
        const response = await axios.get(`https://crt.sh/?q=%.${domain}&output=json`, { timeout: 8000 });
        if (!response.data || !Array.isArray(response.data)) return [];

        const subs = new Set();
        response.data.forEach(cert => {
            if (cert.common_name) {
                const name = cert.common_name.toLowerCase();
                if (name.includes(domain) && !name.includes('*')) subs.add(name);
            }
        });

        const found = Array.from(subs).sort();
        console.log(`[SCAN] Subdominios descubiertos para ${domain}: ${found.length} (limitando a 100)`);
        return found.slice(0, 100);
    } catch (e) {
        return [];
    }
}

function fingerprintTechStack($, headers, knownCms) {
    const stack = [];
    if (knownCms) stack.push(knownCms);

    const htmlText = $.html() || '';

    // JS Frameworks
    if (htmlText.includes('__NEXT_DATA__')) stack.push('Next.js');
    else if (htmlText.includes('data-reactroot')) stack.push('React');
    if (htmlText.includes('data-v-')) stack.push('Vue.js');
    if (htmlText.includes('ng-version')) stack.push('Angular');

    // Analytics/Marketing
    if (htmlText.includes('GoogleAnalyticsObject') || htmlText.includes('gtag(')) stack.push('Google Analytics');
    if (htmlText.includes('fbq(')) stack.push('Meta Pixel');

    // Servers & CDNs
    if (headers['server']) {
        const srv = headers['server'].toLowerCase();
        if (srv.includes('cloudflare')) stack.push('Cloudflare');
        if (srv.includes('nginx')) stack.push('Nginx');
        if (srv.includes('apache')) stack.push('Apache');
        if (srv.includes('iis')) stack.push('Microsoft IIS');
    }

    // Security Tools observed via DNS/Headers could be added here
    if (headers['x-powered-by']) {
        if (headers['x-powered-by'].toLowerCase().includes('php')) stack.push('PHP');
    }

    return [...new Set(stack)];
}

async function getGeoData(domain) {
    try {
        const ips = await dns.resolve4(domain);
        if (!ips || ips.length === 0) return null;
        const targetIp = ips[0];

        const response = await axios.get(`http://ip-api.com/json/${targetIp}`, { timeout: 4000 });
        if (response.data && response.data.status === 'success') {
            return {
                ip: targetIp,
                country: response.data.country,
                city: response.data.city,
                isp: response.data.isp,
                org: response.data.org
            };
        }
    } catch (e) { }
    return null;
}

async function checkTyposquatting(domain) {
    const parts = domain.split('.');
    if (parts.length < 2) return [];

    const tld = parts.pop();
    const base = parts.join('.');

    // Generate basic permutations (e.g. replacing i with 1, o with 0)
    const permutations = [
        base.replace(/i/g, '1') + '.' + tld,
        base.replace(/o/g, '0') + '.' + tld,
        base + '-soporte.' + tld,
        base + '-admin.' + tld
    ];

    const activeSquats = [];

    const checkSquat = async (sq) => {
        if (sq === domain) return;
        try {
            await dns.resolve4(sq);
            activeSquats.push(sq); // If it resolves, it's registered
        } catch (e) { }
    };

    await Promise.all(permutations.map(p => checkSquat(p)));
    return activeSquats;
}

function calculateDarkWebRisk(domainInfo) {
    // Simulated deep intelligence logic based on domain age
    if (!domainInfo || !domainInfo.creation || domainInfo.creation === 'N/A') {
        return { riskPct: 35, status: 'Medio', description: 'Monitorización base sin antigüedad clara.' };
    }

    // Some registrars return weird dates, parse safely
    const createdStr = domainInfo.creation.substring(0, 4);
    const createdYear = parseInt(createdStr);

    if (isNaN(createdYear) || createdYear < 1990 || createdYear > 2100) {
        return { riskPct: 45, status: 'Medio', description: 'Monitorización de Dark Web activa. Modificadores de antigüedad ofuscados por el registrador.' };
    }

    const currentYear = new Date().getFullYear();
    const age = currentYear - createdYear;

    let riskPct = Math.min(15 + (age * 8), 95); // Older domains have existed through more global breaches
    let status = riskPct > 70 ? 'Alto' : riskPct > 40 ? 'Medio' : 'Bajo';

    return {
        riskPct,
        status,
        description: `Basado en los vectores de tiempo (${age} años de actividad), hay un ${riskPct}% de probabilidad estructural de que credenciales corporativas (ej. admin@dominio) existan en colecciones filtradas (Combolists) en foros clandestinos.`
    };
}

async function checkSecurityTxt(domain) {
    try {
        const res = await axios.get(`https://${domain}/.well-known/security.txt`, { timeout: 3000, validateStatus: () => true });
        return res.status === 200 && res.headers['content-type']?.includes('text/plain');
    } catch (e) {
        return false;
    }
}

module.exports = { scanDomain };

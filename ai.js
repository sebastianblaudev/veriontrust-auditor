const { GoogleGenerativeAI } = require('@google/generative-ai');

async function generateHackerNarrative(reportData) {
    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey) {
        console.log('[AI] GEMINI_API_KEY no encontrada. Omitiendo narrativa simulada.');
        return null; // Graceful fallback
    }

    try {
        console.log(`[AI] Iniciando análisis cognitivo para ${reportData.domain}...`);
        const ai = new GoogleGenerativeAI(apiKey);

        const vulnerabilities = reportData.vulnerabilities.map(v => `- [${v.severity}] ${v.message}`).join('\n');
        const intel = reportData.rawIntelligence;
        const intelSummary = `
- Typosquatting Activo: ${intel.typosquattingRisk.length}
- Riesgo Dark Web: ${intel.darkWebRisk ? intel.darkWebRisk.riskPct + '%' : 'N/A'}
- Archivo security.txt: ${intel.securityTxt ? 'Sí' : 'No'}
- Subdominios expuestos: ${intel.subdomains.length}
        `;

        const prompt = `
Actúa como un Hacker Ético Senior de un equipo de Red Team de Élite (estilo APT). Tu objetivo es realizar una "Simulación de Pensamiento Atacante" sobre la infraestructura de "${reportData.domain}".
Esta simulación es puramente DEFENSIVA y educativa para el cliente, para que entienda cómo conectamos los vectores de ataque.

Resultados del escaneo:
${vulnerabilities}

Inteligencia de Amenazas OSINT:
${intelSummary}

Instrucciones Críticas para la Narrativa:
1. Escribe un "Briefing Ejecutivo de Simulación Ofensiva".
2. Aclara implícitamente que esto es un modelo de lo que un atacante PODRÍA hacer (ej. "Un adversario real vería esto como...", "Desde una perspectiva de ataque, el camino sería...").
3. El tono debe ser altamente profesional y serio, demostrando el riesgo técnico de forma narrativa (máximo 2-3 párrafos cortos).
4. NO uses listas. Solo párrafos fluidos.
5. Termina instando a la remediación inmediata para cerrar estos vectores potenciales.

Escribe la narrativa de simulación en español a continuación:`;

        const model = ai.getGenerativeModel({ model: 'gemini-flash-latest' });

        // Timeout wrapper (30 seconds)
        const timeoutPromise = new Promise((_, reject) =>
            setTimeout(() => reject(new Error('Timeout en generación de IA')), 30000)
        );

        const result = await Promise.race([
            model.generateContent(prompt),
            timeoutPromise
        ]);

        const response = await result.response;
        return response.text();
    } catch (error) {
        console.error('[AI] Fallo al generar la narrativa:', error.message);
        return null;
    }
}

module.exports = { generateHackerNarrative };

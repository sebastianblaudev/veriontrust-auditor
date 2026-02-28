const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
require('dotenv').config();
const { scanDomain } = require('./scanner');
const { generatePDFReport } = require('./pdfGenerator');
const { generateHackerNarrative } = require('./ai');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());
app.use(express.static('public'));

app.use('/reports', express.static(path.join(__dirname, 'reports')));

// Serve agent panel at /panel
app.use('/panel', express.static(path.join(__dirname, '../agent-panel')));
app.get('/panel', (req, res) => res.sendFile(path.join(__dirname, '../agent-panel/index.html')));

const reportsDir = path.join(__dirname, 'reports');
if (!fs.existsSync(reportsDir)) fs.mkdirSync(reportsDir);

// =========================================
// POST/GET /api/scan — Main scan endpoint
// =========================================
app.get('/api/scan', async (req, res) => {
    const { domain } = req.query;

    if (!domain) {
        return res.status(400).json({ error: 'Domain is required' });
    }

    // Basic sanitize
    const cleanDomain = domain.replace(/^https?:\/\//, '').replace(/\/$/, '').trim();

    try {
        const reportData = await scanDomain(cleanDomain);

        const fileName = `${cleanDomain.replace(/[^a-z0-9]/gi, '_')}_audit_report.pdf`;
        const outputPath = path.join(reportsDir, fileName);

        // -- AI NARRATIVE INJECTION --
        console.log(`[SERVER] Solicitando narrativa de IA para ${cleanDomain}...`);
        const aiNarrative = await generateHackerNarrative(reportData);
        if (aiNarrative) {
            console.log(`[SERVER] Narrativa de IA recibida (${aiNarrative.length} chars)`);
            reportData.aiNarrative = aiNarrative;
        } else {
            console.log(`[SERVER] No se recibió narrativa de IA (fallback)`);
        }

        console.log(`[SERVER] Generando PDF Report...`);
        await generatePDFReport(reportData, outputPath);
        console.log(`[SERVER] PDF generado con éxito: ${fileName}`);

        res.json({
            success: true,
            data: reportData,
            pdfUrl: `/reports/${fileName}`
        });

    } catch (error) {
        console.error(`[ERROR] Fallo en el escaneo de ${domain}:`, error.message);
        res.status(500).json({ error: error.message });
    }
});



app.listen(PORT, () => {
    console.log(`[INFO] Server running on http://localhost:${PORT}`);
    console.log(`[INFO] Gemini AI: ${process.env.GEMINI_API_KEY ? '✓ Enabled' : '✗ Disabled (set GEMINI_API_KEY in .env)'}`);
});

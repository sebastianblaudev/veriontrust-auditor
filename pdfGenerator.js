const PDFDocument = require('pdfkit');
const fs = require('fs');

async function generatePDFReport(reportData, outputPath) {
    return new Promise((resolve, reject) => {
        const stream = fs.createWriteStream(outputPath);

        try {
            const doc = new PDFDocument({ margin: 0, size: 'A4', bufferPages: true });
            doc.pipe(stream);

            // Styling Constants
            const colors = {
                primary: '#0f172a',    // Dark navy
                secondary: '#334155',  // Slate
                accent: '#3b82f6',     // Blue
                text: '#1e293b',       // Dark Gray
                textMuted: '#64748b',  // Light Gray
                critical: '#ef4444',   // Red
                high: '#f97316',       // Orange
                medium: '#eab308',     // Yellow
                low: '#3b82f6',        // Blue
                info: '#8b5cf6',       // Purple
                surface: '#f8fafc',
                border: '#e2e8f0'
            };

            const pageW = doc.page.width;
            const pageH = doc.page.height;
            const mX = 50;

            // Fonts
            const fontRegular = 'Helvetica';
            const fontBold = 'Helvetica-Bold';

            // Helper Functions
            const addHeaderFooter = (pageTitle) => {
                doc.rect(0, 0, pageW, 10).fill(colors.primary);
                if (pageTitle) {
                    doc.fillColor(colors.textMuted).font(fontRegular).fontSize(8)
                        .text(`VERIONTRUST SECURITY LABS | ${pageTitle.toUpperCase()}`, mX, 30, { align: 'left' });
                }
                const bottomEdge = pageH - 40;
                doc.moveTo(mX, bottomEdge - 5).lineTo(pageW - mX, bottomEdge - 5).lineWidth(0.5).strokeColor(colors.border).stroke();
                doc.fillColor(colors.textMuted).font(fontRegular).fontSize(8)
                    .text(`Reporte de Auditoría de Seguridad & Superficie de Ataque | ${reportData.domain} - ${new Date(reportData.timestamp).getFullYear()}`, mX, bottomEdge, { align: 'left' });
            };

            const drawBadge = (severity, x, y, width = 60) => {
                let color = colors.info;
                if (severity === 'Crítico') color = colors.critical;
                if (severity === 'Alto') color = colors.high;
                if (severity === 'Medio') color = colors.medium;
                if (severity === 'Bajo') color = colors.low;

                doc.roundedRect(x, y, width, 18, 3).fill(color);
                doc.fillColor('#FFFFFF').font(fontBold).fontSize(9).text(severity.toUpperCase(), x, y + 5, { width: width, align: 'center' });
            };

            // --- PAGE 1: COVER ---
            doc.rect(0, 0, pageW, pageH).fill(colors.primary);
            doc.fillColor('#FFFFFF').font(fontBold).fontSize(28).text('VERIONTRUST', mX, 150);
            doc.fillColor(colors.accent).font(fontRegular).fontSize(14).text('SECURITY LABS', mX, 185);
            doc.fillColor('#FFFFFF').font(fontBold).fontSize(42).text('Reporte de Auditoría de Seguridad', mX, 350, { width: pageW - 100 });
            doc.fillColor(colors.textMuted).font(fontRegular).fontSize(20).text(`Para: ${reportData.domain}`, mX, 450);
            const dateStr = new Date(reportData.timestamp).toLocaleDateString('es-CL', { day: 'numeric', month: 'long', year: 'numeric' });
            doc.fillColor('#FFFFFF').font(fontRegular).fontSize(12).text(`Fecha: ${dateStr}`, mX, pageH - 100);
            doc.fillColor('#FFFFFF').text('Generado por Inteligencia Empresarial Veriontrust', mX, pageH - 80);

            // --- PAGE 2: EXECUTIVE SUMMARY ---
            doc.addPage();
            addHeaderFooter('Resumen Ejecutivo');
            doc.y = 80;
            doc.fillColor(colors.primary).font(fontBold).fontSize(24).text('1. Resumen Ejecutivo', mX);
            doc.moveDown(0.5);
            doc.fillColor(colors.secondary).font(fontBold).fontSize(14).text('1.1 Declaración de Confidencialidad', mX);
            doc.moveDown(0.5);
            doc.fillColor(colors.text).font(fontRegular).fontSize(10).text(
                `Este documento es propiedad exclusiva de ${reportData.domain} y Veriontrust. Contiene información privada y confidencial sobre la superficie de ataque y la explotabilidad de la infraestructura objetivo. La duplicación o redistribución requiere consentimiento expreso.`,
                mX, doc.y, { lineGap: 4, width: pageW - 100, align: 'justify' }
            );

            doc.moveDown(1.5);
            doc.fillColor(colors.secondary).font(fontBold).fontSize(14).text('1.2 Descripción General del Reporte', mX);
            doc.moveDown(0.5);
            doc.fillColor(colors.text).font(fontRegular).fontSize(10).text(
                `El ${dateStr}, Veriontrust ejecutó una prueba de penetración automatizada y sin agentes, junto con un análisis de infraestructura dirigido a ${reportData.domain}. El objetivo principal fue descubrir vectores de ataque críticos, malas configuraciones en la nube y vulnerabilidades de superficie externa.`,
                mX, doc.y, { lineGap: 4, width: pageW - 100, align: 'justify' }
            );

            doc.moveDown(1.5);
            doc.fillColor(colors.secondary).font(fontBold).fontSize(14).text('1.3 Puntaje de Seguridad e Impacto en el Negocio', mX);
            doc.moveDown(1);
            const scoreColor = reportData.score > 80 ? colors.low : reportData.score > 50 ? colors.medium : colors.critical;
            doc.roundedRect(mX, doc.y, 120, 80, 5).fill(colors.surface);
            doc.roundedRect(mX, doc.y, 120, 80, 5).lineWidth(1).strokeColor(colors.border).stroke();
            doc.fillColor(colors.secondary).font(fontBold).fontSize(10).text('SCORE DE SEGURIDAD', mX, doc.y + 15, { width: 120, align: 'center' });
            doc.fillColor(scoreColor).font(fontBold).fontSize(32).text(`${reportData.score}`, mX, doc.y + 35, { width: 120, align: 'center' });

            doc.fillColor(colors.text).font(fontRegular).fontSize(10).text(
                `Un puntaje de seguridad unificado de ${reportData.score}/100 indica la resiliencia actual contra ataques externos. Hallazgos críticos degradan significativamente este score. Se recomienda el monitoreo continuo de la superficie para asegurar que nuevas configuraciones no introduzcan vectores de ataque.`,
                mX + 140, doc.y - 80, { width: pageW - mX - 190, lineGap: 4 }
            );

            // --- PAGE 3: FINDINGS ---
            doc.addPage();
            addHeaderFooter('Métricas de Vulnerabilidad');
            doc.y = 80;
            doc.fillColor(colors.primary).font(fontBold).fontSize(24).text('2. Hallazgos Detectados', mX);
            doc.moveDown(0.5);
            doc.fillColor(colors.secondary).font(fontBold).fontSize(14).text('2.1 Distribución de Vulnerabilidades', mX);
            doc.moveDown(1);

            const counts = { 'Crítico': 0, 'Alto': 0, 'Medio': 0, 'Bajo': 0 };
            reportData.vulnerabilities.forEach(v => counts[v.severity]++);

            const drawBar = (label, count, maxVal, color, startY) => {
                const barW = 300;
                const w = maxVal === 0 ? 0 : (count / maxVal) * barW;
                doc.fillColor(colors.text).font(fontBold).fontSize(10).text(label, mX, startY);
                doc.fillColor(colors.text).font(fontRegular).fontSize(10).text(count.toString(), mX + 50, startY);
                if (w > 0) doc.rect(mX + 70, startY, w, 12).fill(color);
            };

            let maxCount = Math.max(...Object.values(counts), 1);
            let bY = doc.y;
            drawBar('Crítico', counts['Crítico'], maxCount, colors.critical, bY);
            drawBar('Alto', counts['Alto'], maxCount, colors.high, bY + 25);
            drawBar('Medio', counts['Medio'], maxCount, colors.medium, bY + 50);
            drawBar('Bajo', counts['Bajo'], maxCount, colors.low, bY + 75);

            doc.y = bY + 120;
            doc.fillColor(colors.secondary).font(fontBold).fontSize(14).text('2.2 Tabla Principal de Hallazgos', mX);
            doc.moveDown(1);

            let tY = doc.y;
            doc.rect(mX, tY, pageW - 100, 25).fill(colors.primary);
            doc.fillColor('#FFFFFF').font(fontBold).fontSize(10).text('ID', mX + 10, tY + 8);
            doc.text('Título de la Vulnerabilidad', mX + 80, tY + 8);
            doc.text('Severidad', pageW - mX - 80, tY + 8);
            tY += 25;

            reportData.vulnerabilities.forEach((vuln, i) => {
                if (tY > pageH - 100) { doc.addPage(); addHeaderFooter('Métricas de Vulnerabilidad'); tY = 80; }
                if (i % 2 === 0) doc.rect(mX, tY, pageW - 100, 35).fill(colors.surface);
                doc.fillColor(colors.textMuted).font(fontRegular).fontSize(9).text(`VT-26-${(i + 1).toString().padStart(3, '0')}`, mX + 10, tY + 12);
                let title = vuln.message;
                if (title.length > 70) title = title.substring(0, 70) + '...';
                doc.fillColor(colors.text).text(title, mX + 80, tY + 12, { width: 330 });
                drawBadge(vuln.severity, pageW - mX - 80, tY + 8, 70);
                tY += 35;
            });

            // --- PAGE 4: DETAILED FINDINGS ---
            doc.addPage();
            addHeaderFooter('Detalle de Hallazgos');
            doc.y = 80;
            doc.fillColor(colors.secondary).font(fontBold).fontSize(14).text('2.3 Detalle de Vulnerabilidades', mX);
            doc.moveDown(1);

            reportData.vulnerabilities.forEach((vuln, i) => {
                if (doc.y > pageH - 200) { doc.addPage(); addHeaderFooter('Detalle de Hallazgos'); doc.y = 80; }
                doc.rect(mX, doc.y, pageW - 100, 2).fill(colors.border);
                doc.y += 15;
                doc.fillColor(colors.primary).font(fontBold).fontSize(12).text(`VT-26-${(i + 1).toString().padStart(3, '0')} | ${vuln.severity}`, mX);
                drawBadge(vuln.severity, pageW - mX - 70, doc.y - 12, 60);
                doc.moveDown(1);
                doc.fillColor(colors.textMuted).font(fontBold).fontSize(9).text('Descripción:', mX);
                doc.moveDown(0.2);
                doc.fillColor(colors.text).font(fontRegular).fontSize(10).text(vuln.message, mX, doc.y, { width: pageW - 100 });
                doc.moveDown(1.5);
            });

            // --- PAGE 5: INTELLIGENCE ---
            if (reportData.rawIntelligence) {
                doc.addPage();
                addHeaderFooter('Inteligencia Sin Agentes');
                doc.y = 80;
                doc.fillColor(colors.primary).font(fontBold).fontSize(24).text('3. Telemetría OSINT', mX);
                doc.moveDown(1);
                const intel = reportData.rawIntelligence;
                doc.fillColor(colors.text).font(fontRegular).fontSize(10).text(`Registrador: ${intel.domainInfo?.registrar || 'No detectado'}`, mX);
                doc.text(`Subdominios Descubiertos: ${intel.subdomains?.length || 0}`, mX);
                doc.text(`Puertos Públicos Expuestos: ${intel.openPorts?.join(', ') || 'Ninguno detectado'}`, mX);
                doc.moveDown(1);
                doc.text(`Ubicación de Servidores: ${intel.geoData ? intel.geoData.city + ', ' + intel.geoData.country : 'Protegida por WAF/CDN'}`, mX);
            }

            // --- PAGE 6: AI NARRATIVE ---
            if (reportData.aiNarrative) {
                doc.addPage();
                addHeaderFooter('Análisis de Simulación Ofensiva');
                doc.y = 80;

                doc.fillColor(colors.critical).font(fontBold).fontSize(22).text('4. Simulación de Razonamiento Adversario', mX);
                doc.moveDown(0.5);
                doc.fillColor(colors.text).font(fontBold).fontSize(10).text('NOTA DE SEGURIDAD PARA EL CLIENTE:', mX);
                doc.font(fontRegular).fontSize(9).fillColor(colors.text).text('Este informe no es una amenaza real de Veriontrust. Es una simulación técnica que utiliza IA para modelar cómo un atacante real podría pensar y conectar los vectores de ataque descubiertos. El objetivo es proporcionar una perspectiva realista del riesgo para facilitar la remediación prioritaria.', mX, doc.y, { width: pageW - 100, align: 'justify' });
                doc.moveDown(1.5);

                const narrativeText = reportData.aiNarrative.trim();
                const textWidth = pageW - 140;
                const textOptions = { width: textWidth, align: 'left', lineGap: 5 };
                const textHeight = doc.heightOfString(narrativeText, textOptions);
                const boxHeight = textHeight + 80;

                const startY = doc.y;

                // Background box with more padding
                doc.roundedRect(mX, startY, pageW - 100, boxHeight, 4).fillOpacity(0.95).fill('#1a1a1a');
                doc.fillOpacity(1.0);
                doc.roundedRect(mX, startY, pageW - 100, boxHeight, 4).strokeColor(colors.critical).lineWidth(1.5).stroke();

                // Terminal Header
                doc.rect(mX, startY, pageW - 100, 28).fill(colors.critical);
                doc.fillColor('#FFFFFF').font(fontBold).fontSize(10).text('SIMULACIÓN DE PENSAMIENTO DE ATAQUE (RED TEAM)', mX + 15, startY + 10);

                doc.y = startY + 45;
                doc.font(fontRegular).fontSize(10.5).fillColor('#FFFFFF');
                doc.text(narrativeText, mX + 20, doc.y, textOptions);
            }

            // Attach listeners BEFORE doc.end()
            doc.on('error', (err) => {
                console.error(`[PDF] Error en Document: ${err.message}`);
                reject(err);
            });

            stream.on('finish', () => {
                console.log(`[PDF] Stream finalizado con éxito: ${outputPath}`);
                resolve(outputPath);
            });

            stream.on('error', (err) => {
                console.error(`[PDF] Error en Stream: ${err.message}`);
                reject(err);
            });

            // Finalize
            const range = doc.bufferedPageRange();
            for (let i = range.start; i < range.start + range.count; i++) {
                doc.switchToPage(i);
                doc.fillColor(colors.textMuted).font(fontRegular).fontSize(8)
                    .text(`Página ${i + 1} de ${range.count}`, pageW - mX - 60, pageH - 40, { width: 60, align: 'right' });
            }

            doc.end();

        } catch (error) {
            console.error(`[PDF] Error crítico en generación: ${error.message}`);
            reject(error);
        }
    });
}

module.exports = { generatePDFReport };

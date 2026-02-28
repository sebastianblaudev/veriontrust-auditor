require('dotenv').config();
const { scanDomain } = require('./scanner');
const { generatePDFReport } = require('./pdfGenerator');
const { generateHackerNarrative } = require('./ai');

async function runTest() {
    try {
        console.log("Starting scan on example.com...");
        const report = await scanDomain('example.com');

        console.log("Generating AI Narrative...");
        const narrative = await generateHackerNarrative(report);
        if (narrative) {
            report.aiNarrative = narrative;
            console.log("AI Narrative generated successfully.");
        }

        console.log("Generating PDF...");
        await generatePDFReport(report, 'demo_report.pdf');
        console.log("PDF generated successfully at demo_report.pdf");
    } catch (e) {
        console.error("Error:", e);
    }
}

runTest();

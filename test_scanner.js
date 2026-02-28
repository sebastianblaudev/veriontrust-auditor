const { scanDomain } = require('./scanner.js');

async function runTests() {
    const domains = ['www.google.com', 'microsoft.com', 'apple.com'];

    for (const domain of domains) {
        console.log(`\n--- Scanning ${domain} ---`);
        try {
            const report = await scanDomain(domain);
            console.log(`Score: ${report.score}/100 | Grade: ${report.grade} (${report.gradeLabel})`);
            console.log(`Criticals: ${report.vulnerabilities.filter(v => v.severity === 'Crítico').length}`);
            console.log(`Highs: ${report.vulnerabilities.filter(v => v.severity === 'Alto').length}`);
            console.log(`Mediums: ${report.vulnerabilities.filter(v => v.severity === 'Medio').length}`);
            console.log(`Lows: ${report.vulnerabilities.filter(v => v.severity === 'Bajo').length}`);
            console.log('Vulnerabilities:');
            report.vulnerabilities.forEach(v => console.log(`  [${v.severity}] (-score) ${v.message}`));
        } catch (e) {
            console.error('Scan failed:', e.message);
        }
    }
}

runTests();

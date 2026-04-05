import { execSync, spawn } from 'child_process';
import axios from 'axios';
import { DiscoveryEngine } from '../modules/discovery/crawler';
import { VulnerabilityScanner } from '../modules/scanner/scannerRegistry';
import { scoreFindings } from '../modules/scanner/confidence/confidenceScorer';

const DVWA_PORT = 8888;
const DVWA_URL  = `http://localhost:${DVWA_PORT}`;

const DVWA_KNOWN_VULNS = [
  { type: 'xss',            location: '/vulnerabilities/xss_r/',    param: 'name',     severity: 'high' },
  { type: 'xss',            location: '/vulnerabilities/xss_s/',    param: 'txtName',  severity: 'critical' },
  { type: 'sqli',           location: '/vulnerabilities/sqli/',     param: 'id',       severity: 'critical' },
  { type: 'sqli',           location: '/vulnerabilities/sqli_blind/', param: 'id',     severity: 'critical' },
  { type: 'path-traversal', location: '/vulnerabilities/fi/',       param: 'page',     severity: 'critical' },
  { type: 'ssrf',           location: '/vulnerabilities/ssrf/',     param: 'url',      severity: 'critical' },
  { type: 'open-redirect',  location: '/vulnerabilities/open_redirect/', param: 'url', severity: 'medium' },
  { type: 'insecure-cookie', location: '/',                         param: 'cookie',   severity: 'medium' },
];

interface AccuracyReport {
  totalKnown:     number;
  truePositives:  number;   // correctly found
  falseNegatives: number;   // missed
  falsePositives: number;   // found but shouldn't be there
  precision:      number;   // TP / (TP + FP)
  recall:         number;   // TP / (TP + FN)
  f1Score:        number;   // harmonic mean of precision & recall
  byType:         Record<string, { found: boolean; confidence?: number }>;
  scanDuration:   number;   // ms
  recommendations: string[];
}

async function isDvwaRunning(): Promise<boolean> {
  try {
    const res = await axios.get(`${DVWA_URL}/login.php`, { timeout: 3000, validateStatus: () => true });
    return res.status === 200;
  } catch {
    return false;
  }
}

async function startDvwa(): Promise<boolean> {
  console.log('🐳 DVWA Docker container ishga tushirilmoqda...');
  try {
    execSync(
      `docker run -d --name dvwa-test -p ${DVWA_PORT}:80 vulnerables/web-dvwa`,
      { stdio: 'pipe' }
    );
    // Wait for startup
    for (let i = 0; i < 30; i++) {
      await new Promise(r => setTimeout(r, 2000));
      if (await isDvwaRunning()) {
        console.log('✅ DVWA ishga tushdi');
        return true;
      }
      process.stdout.write('.');
    }
    return false;
  } catch (err: any) {
    if (err.message?.includes('already in use') || err.message?.includes('Conflict')) {
      // Container already exists
      try {
        execSync(`docker start dvwa-test`, { stdio: 'pipe' });
        await new Promise(r => setTimeout(r, 3000));
        return await isDvwaRunning();
      } catch {
        return await isDvwaRunning();
      }
    }
    console.error('Docker xato:', err.message);
    return false;
  }
}

async function stopDvwa(): Promise<void> {
  try {
    execSync('docker stop dvwa-test && docker rm dvwa-test', { stdio: 'pipe' });
    console.log('🛑 DVWA to\'xtatildi');
  } catch { /* ignore */ }
}

async function loginDvwa(): Promise<Record<string, string>> {
  // Default DVWA credentials: admin/password
  const loginRes = await axios.post(
    `${DVWA_URL}/login.php`,
    'username=admin&password=password&Login=Login',
    {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      maxRedirects: 0,
      validateStatus: s => s < 400,
    }
  );
  const cookies = loginRes.headers['set-cookie']?.join('; ') ?? '';
  return { Cookie: cookies };
}

async function setDvwaSecurityLow(authHeaders: Record<string, string>): Promise<void> {
  await axios.post(
    `${DVWA_URL}/security.php`,
    'security=low&seclev_submit=Submit',
    { headers: { ...authHeaders, 'Content-Type': 'application/x-www-form-urlencoded' }, validateStatus: () => true }
  );
}

export async function runAccuracyTest(options: {
  startDocker?: boolean;
  stopAfter?:   boolean;
  verbose?:     boolean;
} = {}): Promise<AccuracyReport> {
  const { startDocker = true, stopAfter = true, verbose = true } = options;

  console.log('\n🔬 DVWA Aniqlik Testi boshlanmoqda...\n');

  // Start DVWA
  if (startDocker) {
    const running = await isDvwaRunning();
    if (!running) {
      const started = await startDvwa();
      if (!started) {
        throw new Error('DVWA ishga tushmadi. Docker o\'rnatilganini tekshiring: docker --version');
      }
    } else {
      console.log('ℹ️  DVWA allaqachon ishlamoqda');
    }
  }

  // Login and set security to Low
  const authHeaders = await loginDvwa();
  await setDvwaSecurityLow(authHeaders);
  console.log('✅ DVWA ga login qilindi (security: low)\n');

  const t0 = Date.now();

  // Run scanner
  console.log('🔍 Skan boshlanmoqda...');
  const surface = await DiscoveryEngine.run(DVWA_URL, { maxDepth: 3, maxPages: 30 });

  const rawFindings = await VulnerabilityScanner.runAll(
    surface.pages,
    'dvwa-test',
    undefined, // all scanners
    { headers: authHeaders, scanId: 'dvwa-test' }
  );

  const findings = scoreFindings(rawFindings);
  const duration = Date.now() - t0;

  if (verbose) {
    console.log(`\n📊 Topilmalar: ${findings.length} ta (${(duration / 1000).toFixed(1)}s)\n`);
    findings.forEach(f => {
      const icon = f.confidenceLevel === 'CONFIRMED' ? '✅' :
        f.confidenceLevel === 'HIGH' ? '🟡' : '⚪';
      console.log(`  ${icon} [${f.confidenceLevel}] ${f.type} — ${f.title.slice(0, 60)}`);
    });
    console.log();
  }

  // Calculate accuracy
  const byType: Record<string, { found: boolean; confidence?: number }> = {};
  let truePositives = 0;

  for (const known of DVWA_KNOWN_VULNS) {
    const matched = findings.find(f =>
      f.type === known.type ||
      (known.type === 'xss' && ['xss', 'stored-xss'].includes(f.type)) ||
      (known.type === 'sqli' && f.type === 'sqli')
    );

    const found = !!matched;
    byType[`${known.type}@${known.location}`] = {
      found,
      confidence: matched?.confidence,
    };

    if (found) truePositives++;
  }

  const totalKnown     = DVWA_KNOWN_VULNS.length;
  const falseNegatives = totalKnown - truePositives;

  // False positives: findings not in known list
  const falsePositives = findings.filter(f => {
    const infoTypes = ['hidden-endpoints', 'tech-specific', 'misconfigured-headers', 'insecure-cookie'];
    if (infoTypes.includes(f.type)) return false; // these are expected
    return !DVWA_KNOWN_VULNS.some(k =>
      k.type === f.type ||
      (k.type === 'xss' && ['xss', 'stored-xss'].includes(f.type))
    );
  }).length;

  const precision = truePositives / (truePositives + falsePositives) || 0;
  const recall    = truePositives / totalKnown || 0;
  const f1Score   = precision + recall > 0
    ? 2 * (precision * recall) / (precision + recall)
    : 0;

  const recommendations: string[] = [];
  if (recall < 0.5) recommendations.push('Ko\'p zaifliklar o\'tkazib yuborilmoqda — payload lerni kuchaytiring');
  if (precision < 0.7) recommendations.push('False positive ko\'p — confirmation logikasini qattiqlashtiring');
  if (!byType[`sqli@/vulnerabilities/sqli/`]?.found) recommendations.push('SQLi error-based ishlamayapti');
  if (!byType[`xss@/vulnerabilities/xss_r/`]?.found) recommendations.push('Reflected XSS ishlamayapti');
  if (!byType[`path-traversal@/vulnerabilities/fi/`]?.found) recommendations.push('Path traversal ishlamayapti');

  const report: AccuracyReport = {
    totalKnown, truePositives, falseNegatives, falsePositives,
    precision: Math.round(precision * 100) / 100,
    recall:    Math.round(recall * 100) / 100,
    f1Score:   Math.round(f1Score * 100) / 100,
    byType, scanDuration: duration, recommendations,
  };

  // Print report
  console.log('═══════════════════════════════════════');
  console.log('       DVWA ANIQLIK HISOBOTI');
  console.log('═══════════════════════════════════════');
  console.log(`Jami ma'lum zaifliklar:  ${totalKnown}`);
  console.log(`Topilgan (TP):           ${truePositives} ✅`);
  console.log(`O'tkazib yuborilgan (FN):${falseNegatives} ❌`);
  console.log(`Noto'g'ri topilgan (FP): ${falsePositives} ⚠️`);
  console.log('───────────────────────────────────────');
  console.log(`Precision:  ${(precision * 100).toFixed(1)}%`);
  console.log(`Recall:     ${(recall * 100).toFixed(1)}%`);
  console.log(`F1 Score:   ${(f1Score * 100).toFixed(1)}%`);
  console.log(`Vaqt:       ${(duration / 1000).toFixed(1)}s`);
  console.log('───────────────────────────────────────');
  console.log('Har bir zaiflik:');
  for (const [loc, result] of Object.entries(byType)) {
    const icon = result.found ? '✅' : '❌';
    const conf = result.confidence ? ` (${result.confidence}%)` : '';
    console.log(`  ${icon} ${loc}${conf}`);
  }
  if (recommendations.length > 0) {
    console.log('───────────────────────────────────────');
    console.log('Tavsiyalar:');
    recommendations.forEach(r => console.log(`  → ${r}`));
  }
  console.log('═══════════════════════════════════════\n');

  if (stopAfter) await stopDvwa();

  return report;
}

// Run if called directly
if (require.main === module) {
  runAccuracyTest({ startDocker: true, stopAfter: true, verbose: true })
    .then(r => {
      process.exit(r.f1Score > 0.5 ? 0 : 1);
    })
    .catch(err => {
      console.error('Test xatosi:', err.message);
      process.exit(1);
    });
}

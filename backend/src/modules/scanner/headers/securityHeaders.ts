/**
 * securityHeaders.ts — Security Headers Scanner (Grouped + Fix Instructions)
 *
 * Yaxshilanishlar:
 *  1. Barcha header muammolari BITTA grouped finding — takrorlanish yo'q
 *  2. Har header uchun aniq nginx/Express/Apache fix kodi
 *  3. CSP zaif qiymat bo'lsa ham tekshiriladi
 *  4. HSTS muddati yetarlicha kattami — tekshiriladi
 *  5. Site-level: faqat / (root) URL da ishlaydi
 */

import axios from 'axios';
import { DiscoveredPage } from '../../discovery/crawler';
import { CreateVulnerabilityInput } from '../../../db/models/vulnerability';
import { Scanner } from '../scannerRegistry';
import { getRandomUserAgent } from '../scannerUtils';

interface HeaderIssue {
  header:      string;
  severity:    'critical' | 'high' | 'medium' | 'low';
  problem:     string;
  impact:      string;
  fix_nginx:   string;
  fix_express: string;
  fix_apache?: string;
  cvss:        number;
  cwe:         string;
}

function checkHeaders(h: Record<string, string>): HeaderIssue[] {
  const issues: HeaderIssue[] = [];
  const get = (name: string) => h[name.toLowerCase()] ?? '';

  // 1. Content-Security-Policy
  const csp = get('content-security-policy');
  if (!csp) {
    issues.push({
      header: 'Content-Security-Policy', severity: 'high',
      problem: 'CSP header yo\'q — sahifada ixtiyoriy skript ishga tushishi mumkin',
      impact:  'XSS hujumlar to\'liq kuch bilan ishlaydi. Hujumchi foydalanuvchi brauzerida o\'z kodini bajarishi mumkin.',
      fix_nginx:   `add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none';" always;`,
      fix_express: `app.use(helmet.contentSecurityPolicy({ directives: { defaultSrc: ["'self'"], scriptSrc: ["'self'"], frameAncestors: ["'none'"] } }));`,
      fix_apache:  `Header always set Content-Security-Policy "default-src 'self'; frame-ancestors 'none';"`,
      cvss: 6.1, cwe: 'CWE-693',
    });
  } else if (csp.includes("'unsafe-inline'") && csp.includes('script-src')) {
    issues.push({
      header: 'Content-Security-Policy (zaif)', severity: 'medium',
      problem: "CSP bor lekin script-src 'unsafe-inline' — inline skriptlar bajarilishi mumkin",
      impact:  'XSS hujumlar hali ham ishlashi mumkin — CSP himoyasi kuchsiz.',
      fix_nginx:   `add_header Content-Security-Policy "script-src 'self' 'nonce-RANDOM';" always;`,
      fix_express: `const nonce = crypto.randomBytes(16).toString('base64');\nres.setHeader('Content-Security-Policy', \`script-src 'self' 'nonce-\${nonce}'\`);`,
      cvss: 4.3, cwe: 'CWE-693',
    });
  }

  // 2. Strict-Transport-Security
  const hsts = get('strict-transport-security');
  if (!hsts) {
    issues.push({
      header: 'Strict-Transport-Security (HSTS)', severity: 'high',
      problem: 'HSTS header yo\'q — HTTP ga downgrade hujumi mumkin',
      impact:  'MITM hujumchi foydalanuvchini HTTP versiyaga yo\'naltirishi, trafikni o\'qishi va o\'zgartirishi mumkin.',
      fix_nginx:   `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;`,
      fix_express: `app.use(helmet.hsts({ maxAge: 31536000, includeSubDomains: true, preload: true }));`,
      fix_apache:  `Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"`,
      cvss: 6.5, cwe: 'CWE-319',
    });
  } else {
    const maxAge = parseInt(hsts.match(/max-age=(\d+)/)?.[1] ?? '0', 10);
    if (maxAge < 15552000) {
      issues.push({
        header: 'Strict-Transport-Security (qisqa)', severity: 'low',
        problem: `HSTS max-age=${maxAge} — 6 oydan (15552000s) kam`,
        impact:  'Qisqa HSTS muddati hujumchiga HTTP downgrade qilish imkonini beradi.',
        fix_nginx:   `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;`,
        fix_express: `app.use(helmet.hsts({ maxAge: 31536000, includeSubDomains: true }));`,
        cvss: 3.1, cwe: 'CWE-319',
      });
    }
  }

  // 3. X-Frame-Options
  const xfo = get('x-frame-options');
  if (!xfo && !csp.includes('frame-ancestors')) {
    issues.push({
      header: 'X-Frame-Options', severity: 'medium',
      problem: 'X-Frame-Options yo\'q — sahifa iframe ichida ko\'rsatilishi mumkin',
      impact:  'Clickjacking: foydalanuvchi ko\'rinmas iframe orqali noxohish harakatlarni bajaradi.',
      fix_nginx:   `add_header X-Frame-Options "DENY" always;`,
      fix_express: `app.use(helmet.frameguard({ action: 'deny' }));`,
      fix_apache:  `Header always set X-Frame-Options "DENY"`,
      cvss: 4.3, cwe: 'CWE-1021',
    });
  }

  // 4. X-Content-Type-Options
  const xcto = get('x-content-type-options');
  if (!xcto || xcto.trim() !== 'nosniff') {
    issues.push({
      header: 'X-Content-Type-Options', severity: 'medium',
      problem: xcto ? `X-Content-Type-Options: "${xcto}" — to'g'ri qiymat "nosniff" bo'lishi kerak` : 'X-Content-Type-Options header yo\'q',
      impact:  'MIME sniffing: brauzer HTML faylni skript sifatida bajarishi mumkin.',
      fix_nginx:   `add_header X-Content-Type-Options "nosniff" always;`,
      fix_express: `app.use(helmet.noSniff());`,
      fix_apache:  `Header always set X-Content-Type-Options "nosniff"`,
      cvss: 4.0, cwe: 'CWE-693',
    });
  }

  // 5. Referrer-Policy
  const rp = get('referrer-policy');
  const badRp = ['unsafe-url', 'no-referrer-when-downgrade', ''];
  if (!rp || badRp.includes(rp.toLowerCase().trim())) {
    issues.push({
      header: 'Referrer-Policy', severity: 'low',
      problem: rp ? `Referrer-Policy: "${rp}" — to'liq URL tashqi saytlarga ketishi mumkin` : 'Referrer-Policy yo\'q',
      impact:  'Foydalanuvchi URL\'lari (session tokenlar, shaxsiy ma\'lumotlar) tashqi saytlarga referrer headerida ketadi.',
      fix_nginx:   `add_header Referrer-Policy "strict-origin-when-cross-origin" always;`,
      fix_express: `app.use(helmet.referrerPolicy({ policy: 'strict-origin-when-cross-origin' }));`,
      fix_apache:  `Header always set Referrer-Policy "strict-origin-when-cross-origin"`,
      cvss: 3.1, cwe: 'CWE-116',
    });
  }

  // 6. Permissions-Policy
  const pp = get('permissions-policy');
  if (!pp) {
    issues.push({
      header: 'Permissions-Policy', severity: 'low',
      problem: 'Permissions-Policy header yo\'q — brauzer imkoniyatlari cheklanmagan',
      impact:  'XSS orqali kamera, mikrofon, geolokatsiya kabi brauzer imkoniyatlarini boshqarish mumkin.',
      fix_nginx:   `add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=(), usb=()" always;`,
      fix_express: `res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');`,
      cvss: 2.5, cwe: 'CWE-693',
    });
  }

  // 7. Server version leakage
  const server = get('server');
  if (server && /\/[\d.]+/.test(server)) {
    issues.push({
      header: 'Server (version oshkor)', severity: 'low',
      problem: `Server: "${server}" — server versiyasi oshkor`,
      impact:  'Hujumchi versiyaga xos CVE zaifliklarni nishonga oladi.',
      fix_nginx:   `server_tokens off;`,
      fix_express: `app.disable('x-powered-by');\nres.removeHeader('Server');`,
      fix_apache:  `ServerTokens Prod\nServerSignature Off`,
      cvss: 3.0, cwe: 'CWE-200',
    });
  }

  // 8. X-Powered-By leakage
  const xpb = get('x-powered-by');
  if (xpb) {
    issues.push({
      header: 'X-Powered-By (texnologiya oshkor)', severity: 'low',
      problem: `X-Powered-By: "${xpb}" — texnologiya stack oshkor`,
      impact:  'Hujumchi texnologiyaga xos zaifliklarni nishonga oladi.',
      fix_nginx:   `proxy_hide_header X-Powered-By;`,
      fix_express: `app.disable('x-powered-by');`,
      fix_apache:  `Header unset X-Powered-By`,
      cvss: 3.0, cwe: 'CWE-200',
    });
  }

  return issues;
}

export const securityHeadersScanner: Scanner = {
  name: 'security-headers',

  async run(page: DiscoveredPage): Promise<CreateVulnerabilityInput[]> {
    // Site-level: faqat root URL — takrorlanishning oldini olish
    try {
      const parsed = new URL(page.url);
      if (parsed.pathname !== '/' && parsed.pathname !== '') return [];
    } catch { return []; }

    let headers: Record<string, string> = {};
    try {
      const res = await axios.get(page.url, {
        timeout: 8_000, validateStatus: () => true,
        headers: { 'User-Agent': getRandomUserAgent() },
      });
      headers = res.headers as Record<string, string>;
    } catch {
      headers = page.headers ?? {};
    }

    const normalized: Record<string, string> = {};
    Object.entries(headers).forEach(([k, v]) => { normalized[k.toLowerCase()] = String(v); });

    const issues = checkHeaders(normalized);
    if (issues.length === 0) return [];

    const bySev = (s: string) => issues.filter(i => i.severity === s);
    const overallSeverity =
      bySev('critical').length > 0 ? 'critical' :
      bySev('high').length     > 0 ? 'high'     :
      bySev('medium').length   > 0 ? 'medium'   : 'low';

    return [{
      scanId: '', type: 'misconfigured-headers',
      severity: overallSeverity,
      title: `Security Headers — ${issues.length} ta muammo (${bySev('high').length} yuqori, ${bySev('medium').length} o'rta, ${bySev('low').length} past)`,
      rawEvidence: {
        url: page.url,
        totalIssues: issues.length,
        breakdown: { high: bySev('high').length, medium: bySev('medium').length, low: bySev('low').length },
        issues: issues.map(i => ({
          header: i.header, severity: i.severity,
          problem: i.problem, impact: i.impact,
          cvss: i.cvss, cwe: i.cwe,
          fix: { nginx: i.fix_nginx, express: i.fix_express, apache: i.fix_apache },
        })),
        presentHeaders: Object.keys(normalized).filter(k =>
          ['content-security-policy','strict-transport-security','x-frame-options',
           'x-content-type-options','referrer-policy','permissions-policy'].includes(k)
        ),
        detectionMethod: 'header-check',
        quickFix_nginx: `# Barcha muhim header'lar — nginx server {} blokiga:\nadd_header Content-Security-Policy "default-src 'self'; script-src 'self'; frame-ancestors 'none';" always;\nadd_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;\nadd_header X-Frame-Options "DENY" always;\nadd_header X-Content-Type-Options "nosniff" always;\nadd_header Referrer-Policy "strict-origin-when-cross-origin" always;\nadd_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;\nserver_tokens off;`,
        quickFix_express: `import helmet from 'helmet';\napp.use(helmet({\n  contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], scriptSrc: ["'self'"], frameAncestors: ["'none'"] }},\n  hsts: { maxAge: 31536000, includeSubDomains: true, preload: true },\n  frameguard: { action: 'deny' },\n  noSniff: true,\n  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },\n}));`,
      },
      cvssScore: Math.max(...issues.map(i => i.cvss)),
      cweId: 'CWE-693',
    }];
  },
};
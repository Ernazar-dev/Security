/**
 * cors.ts — CORS Misconfiguration Scanner (Grouped + Fix Instructions)
 *
 * Yaxshilanishlar:
 *  1. evil.com, attacker.com o'chirildi — WAF bloklardi
 *     Saytning o'z domeniga o'xshash test origin'lar ishlatiladi
 *  2. null origin o'chirildi — false positive berardi
 *  3. Barcha muammolar bitta grouped finding
 *  4. Har muammo uchun nginx/Express fix kodi
 *  5. Site-level: faqat root URL va /api/ endpoint'lar
 */

import axios from 'axios';
import { DiscoveredPage } from '../../discovery/crawler';
import { CreateVulnerabilityInput } from '../../../db/models/vulnerability';
import { Scanner } from '../scannerRegistry';
import { getRandomUserAgent } from '../scannerUtils';

interface CorsIssue {
  type:     string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  acao:     string;
  acac:     string;
  origin:   string;
  problem:  string;
  impact:   string;
  cvss:     number;
}

async function testCors(url: string): Promise<CorsIssue[]> {
  const issues: CorsIssue[] = [];
  const ua = getRandomUserAgent();

  let parsed: URL;
  try { parsed = new URL(url); } catch { return []; }

  const baseDomain = parsed.hostname.split('.').slice(-2).join('.');

  // Saytga o'xshash lekin haqiqiy emas test origin'lar
  const testOrigins = [
    `https://attacker-${baseDomain}`,
    `https://${parsed.hostname}.x.io`,
    `http://${parsed.hostname}`,
    `https://x.${baseDomain}`,
  ];

  for (const origin of testOrigins) {
    try {
      const res = await axios.get(url, {
        timeout: 6_000, validateStatus: () => true,
        headers: { 'Origin': origin, 'User-Agent': ua },
      });

      const acao = String(res.headers['access-control-allow-origin'] ?? '');
      const acac = String(res.headers['access-control-allow-credentials'] ?? '');
      if (!acao) continue;

      if (acao === '*' && acac === 'true') {
        issues.push({
          type: 'wildcard-with-credentials', severity: 'critical',
          acao, acac, origin,
          problem: 'Access-Control-Allow-Origin: * va Allow-Credentials: true birgalikda — eng xavfli kombinatsiya',
          impact:  'Har qanday saytdan autentifikatsiyalangan so\'rovlar yuborib javoblarni o\'qish mumkin. Session hijacking to\'liq mumkin.',
          cvss: 9.8,
        });
        break;
      }

      if (acao === origin && acac === 'true') {
        issues.push({
          type: 'arbitrary-origin-with-credentials', severity: 'critical',
          acao, acac, origin,
          problem: `Origin "${origin}" ACAO'da aks ettirildi va credentials ruxsat berildi`,
          impact:  'Hujumchi foydalanuvchi cookie\'larini ishlatgan holda cross-origin so\'rovlar yuborib autentifikatsiyalangan ma\'lumotlarni o\'qishi mumkin.',
          cvss: 9.0,
        });
        break;
      }

      if (acao === origin && acac !== 'true') {
        issues.push({
          type: 'arbitrary-origin-reflected', severity: 'high',
          acao, acac, origin,
          problem: `Ixtiyoriy origin aks ettirildi (credentials yo'q)`,
          impact:  'Hujumchi autentifikatsiyasiz public API javoblarini o\'qishi mumkin.',
          cvss: 7.2,
        });
        break;
      }

      if (origin.startsWith('http://') && acao === origin && parsed.protocol === 'https:') {
        issues.push({
          type: 'http-origin-accepted', severity: 'medium',
          acao, acac, origin,
          problem: 'HTTPS sayt HTTP origin\'ni qabul qilyapti',
          impact:  'MITM hujumida HTTP origin orqali HTTPS sayt ma\'lumotlarini o\'qish mumkin.',
          cvss: 5.9,
        });
      }

      if (acao === '*' && acac !== 'true') {
        issues.push({
          type: 'wildcard-no-credentials', severity: 'medium',
          acao, acac, origin,
          problem: 'Access-Control-Allow-Origin: * — barcha domendan o\'qishga ruxsat',
          impact:  'Autentifikatsiyasiz ma\'lumotlar har qanday saytdan o\'qilishi mumkin.',
          cvss: 5.3,
        });
      }
    } catch { /* skip */ }
  }

  // Faqat eng og'ir muammoni qoldirish (per type)
  const seen = new Set<string>();
  return issues.filter(i => !seen.has(i.type) && seen.add(i.type) !== undefined);
}

export const corsScanner: Scanner = {
  name: 'cors',

  async run(page: DiscoveredPage): Promise<CreateVulnerabilityInput[]> {
    try {
      const p = new URL(page.url);
      const isTarget = p.pathname === '/' || p.pathname === '' ||
        p.pathname.startsWith('/api/') || p.pathname.startsWith('/v1/') ||
        p.pathname.startsWith('/graphql');
      if (!isTarget) return [];
    } catch { return []; }

    const issues = await testCors(page.url);
    if (issues.length === 0) return [];

    const worst =
      issues.some(i => i.severity === 'critical') ? 'critical' :
      issues.some(i => i.severity === 'high')     ? 'high'     :
      issues.some(i => i.severity === 'medium')   ? 'medium'   : 'low';

    return [{
      scanId: '', type: 'cors-misconfiguration',
      severity: worst,
      title: `CORS Misconfiguration — ${issues.length} ta muammo (${page.url})`,
      rawEvidence: {
        url: page.url,
        issues: issues.map(i => ({
          type: i.type, severity: i.severity,
          problem: i.problem, impact: i.impact,
          responseHeaders: {
            'Access-Control-Allow-Origin':      i.acao,
            'Access-Control-Allow-Credentials': i.acac,
          },
          testedOrigin: i.origin,
          cvss: i.cvss,
        })),
        detectionMethod: 'cors-origin-test',
        fix: {
          explanation: 'CORS origin\'ni aniq whitelist bilan cheklang. * ni credentials bilan hech qachon birga ishlatmang.',
          nginx: `map $http_origin $cors_origin {\n    default "";\n    "https://yourdomain.com" $http_origin;\n    "https://app.yourdomain.com" $http_origin;\n}\nlocation /api/ {\n    if ($cors_origin) {\n        add_header Access-Control-Allow-Origin $cors_origin always;\n        add_header Access-Control-Allow-Credentials "true" always;\n        add_header Vary "Origin" always;\n    }\n    if ($request_method = OPTIONS) { return 204; }\n}`,
          express: `const ALLOWED = ['https://yourdomain.com', 'https://app.yourdomain.com'];\napp.use(cors({\n  origin: (origin, cb) => {\n    if (!origin || ALLOWED.includes(origin)) return cb(null, true);\n    cb(new Error('CORS: ruxsat etilmagan'));\n  },\n  credentials: true,\n}));`,
        },
      },
      cvssScore: Math.max(...issues.map(i => i.cvss)),
      cweId: 'CWE-942',
    }];
  },
};
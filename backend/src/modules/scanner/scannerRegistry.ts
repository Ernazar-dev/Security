import { DiscoveredPage } from '../discovery/crawler';
import { CreateVulnerabilityInput } from '../../db/models/vulnerability';
import { scanLogger } from '../../config/logger';
import { reflectedXssScanner }    from './xss/reflectedXSS';
import { storedXssScanner }       from './xss/storedXSS';
import { securityHeadersScanner } from './headers/securityHeaders';
import { cookieFlagsScanner }     from './cookies/cookieFlags';
import { sqlInjectionScanner }    from './injection/sqlInjection';
import { corsScanner }            from './headers/cors';
import { openRedirectScanner }    from './redirect/openRedirect';
import { sensitiveDataScanner }   from './sensitive/sensitiveData';
import { jsBundleScanner }        from './js/jsBundleScanner';
import { idorScanner }            from './idor/idorScanner';
import { rateLimitScanner }       from './auth/rateLimitScanner';
import { ssrfScanner }            from './ssrf/ssrfScanner';
import { xxeScanner }             from './xxe/xxeScanner';
import { pathTraversalScanner }   from './traversal/pathTraversalScanner';
import { graphqlScanner }         from './graphql/graphqlScanner';
import { prototypePollutionScanner } from './injection/prototypePollution';
import { businessLogicScanner }    from './logic/businessLogicScanner';
import { subdomainTakeoverScanner } from './dns/subdomainTakeover';
import { requestSmugglingScanner } from './http/requestSmuggling';
import { jwtScanner }             from './jwt/jwtScanner';
import { sstiScanner }            from './ssti/sstiScanner';

export interface Scanner {
  name: string;
  run(page: DiscoveredPage, authConfig?: Record<string, any>): Promise<CreateVulnerabilityInput[]>;
}

// Grouped by speed: fast → medium → slow → oob (out-of-band)
const SCANNERS: Scanner[] = [
  // Fast — header/cookie inspection, no payloads
  securityHeadersScanner,
  cookieFlagsScanner,
  corsScanner,

  // Medium — single requests, quick analysis
  sensitiveDataScanner,
  jsBundleScanner,
  rateLimitScanner,
  idorScanner,

  // Slow — multiple payload attempts
  reflectedXssScanner,
  sqlInjectionScanner,
  openRedirectScanner,
  pathTraversalScanner,

  // Additional scanners — GraphQL, JWT, SSTI, Prototype Pollution
  graphqlScanner,
  prototypePollutionScanner,
  businessLogicScanner,
  subdomainTakeoverScanner,
  requestSmugglingScanner,
  jwtScanner,
  sstiScanner,

  // OOB — requires callback server, waits for async callbacks
  ssrfScanner,
  storedXssScanner,
  xxeScanner,
];

const FAST_NAMES = new Set(['security-headers','cookie-flags','cors','sensitive-data','graphql','subdomain-takeover']);
const OOB_NAMES  = new Set(['ssrf','stored-xss','xxe']);

export class VulnerabilityScanner {

  static async runAll(
    pages: DiscoveredPage[],
    scanId: string,
    enabledScanners?: string[],
    authConfig?: Record<string, any>
  ): Promise<CreateVulnerabilityInput[]> {
    const scanners = enabledScanners
      ? SCANNERS.filter(s => enabledScanners.includes(s.name))
      : SCANNERS;

    const fastScanners = scanners.filter(s => FAST_NAMES.has(s.name));
    const medSlowScan  = scanners.filter(s => !FAST_NAMES.has(s.name) && !OOB_NAMES.has(s.name));
    const oobScanners  = scanners.filter(s => OOB_NAMES.has(s.name));

    const allFindings: CreateVulnerabilityInput[] = [];

    // Sahifalarni 3 tadan parallel skan qilish — 3x tezroq, aniqlik bir xil
    const PAGE_CONCURRENCY = 3;

    async function scanPage(page: DiscoveredPage): Promise<CreateVulnerabilityInput[]> {
      const pageFindings: CreateVulnerabilityInput[] = [];

      // 1. Fast scanners — parallel
      const fastResults = await Promise.allSettled(
        fastScanners.map(s =>
          s.run(page, authConfig)
            .then(f => {
              if (f.length > 0) scanLogger.info({ scanner: s.name, url: page.url, count: f.length }, 'Findings');
              return f.map(x => ({ ...x, scanId }));
            })
            .catch(err => { scanLogger.error({ scanner: s.name, err }, 'Error'); return [] as CreateVulnerabilityInput[]; })
        )
      );
      for (const r of fastResults) {
        if (r.status === 'fulfilled') pageFindings.push(...r.value);
      }

      // 2. Medium/slow scanners — sequential per page
      for (const s of medSlowScan) {
        try {
          const findings = await s.run(page, authConfig);
          if (findings.length > 0) {
            scanLogger.info({ scanner: s.name, url: page.url, count: findings.length }, 'Findings');
            pageFindings.push(...findings.map(f => ({ ...f, scanId })));
          }
        } catch (err) {
          scanLogger.error({ scanner: s.name, url: page.url, err }, 'Scanner error');
        }
      }

      // 3. OOB scanners — sequential
      for (const s of oobScanners) {
        try {
          const findings = await s.run(page, authConfig);
          if (findings.length > 0) {
            scanLogger.info({ scanner: s.name, url: page.url, count: findings.length }, 'OOB findings');
            pageFindings.push(...findings.map(f => ({ ...f, scanId })));
          }
        } catch (err) {
          scanLogger.error({ scanner: s.name, url: page.url, err }, 'OOB scanner error');
        }
      }

      return pageFindings;
    }

    // Process pages in batches of PAGE_CONCURRENCY
    // Passive scanners (headers, cookies) — faqat birinchi 3 sahifada
    // Chunki ular butun sayt uchun bir xil natija beradi
    // SITE-LEVEL scanners — butun sayt uchun 1 marta, birinchi sahifada
    // security-headers, cors, request-smuggling — sahifaga bog'liq emas, host uchun bir xil
    // sensitive-data, cookie-flags — har sahifada ishlaydi (kontentga bog'liq)
    const SITE_LEVEL_SCANNERS = new Set(['security-headers', 'cors', 'request-smuggling']);
    const PASSIVE_SCANNERS    = new Set(['security-headers', 'cookie-flags', 'cors', 'sensitive-data', 'request-smuggling']);
    let siteLevelDone = false;

    for (let i = 0; i < pages.length; i += PAGE_CONCURRENCY) {
      const batch = pages.slice(i, i + PAGE_CONCURRENCY);
      const batchResults = await Promise.all(batch.map(async (p) => {
        if (siteLevelDone) {
          // Site-level scannerlar o'tkazib yuboriladi — faqat birinchi sahifada ishlaydi
          const activeScanners = fastScanners.filter(s => !SITE_LEVEL_SCANNERS.has(s.name));
          const pageFindings: CreateVulnerabilityInput[] = [];
          const results = await Promise.allSettled(
            activeScanners.map(s => s.run(p, authConfig)
              .then(f => f.map(x => ({ ...x, scanId })))
              .catch(() => [] as CreateVulnerabilityInput[]))
          );
          for (const r of results) if (r.status === 'fulfilled') pageFindings.push(...r.value);
          for (const s of medSlowScan) {
            try { pageFindings.push(...(await s.run(p, authConfig)).map(f => ({ ...f, scanId }))); } catch {}
          }
          for (const s of oobScanners) {
            try { pageFindings.push(...(await s.run(p, authConfig)).map(f => ({ ...f, scanId }))); } catch {}
          }
          return pageFindings;
        }
        return scanPage(p);
      }));
      for (const results of batchResults) allFindings.push(...results);
      if (i === 0) siteLevelDone = true; // Birinchi batch dan keyin site-level off
    }

    scanLogger.info({ total: allFindings.length, pages: pages.length }, 'All scanners complete');
    return allFindings;
  }
}
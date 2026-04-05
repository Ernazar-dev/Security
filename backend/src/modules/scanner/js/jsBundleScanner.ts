import axios from 'axios';
import { DiscoveredPage } from '../../discovery/crawler';
import { CreateVulnerabilityInput } from '../../../db/models/vulnerability';
import { Scanner } from '../scannerRegistry';
import { scanLogger } from '../../../config/logger';

// ── JS file detection patterns ────────────────────────────────────────────────
const JS_LINK_PATTERNS = [
  /src=["']([^"']*\.js(?:\?[^"']*)?)['"]/gi,
  /href=["']([^"']*\.js(?:\?[^"']*)?)['"]/gi,
  /<script[^>]+src=["']([^"']+)['"]/gi,
];

// ── API endpoint extraction ───────────────────────────────────────────────────
const ENDPOINT_PATTERNS = [
  // fetch/axios calls
  /(?:fetch|axios\.(?:get|post|put|delete|patch))\s*\(\s*["'`]([/][^"'`\s]{2,80})["'`]/gi,
  // string URLs starting with /api /v1 /v2 etc
  /["'`](\/(?:api|v\d|graphql|rest|service|endpoint|auth|user|admin)[^"'`\s]{0,60})["'`]/gi,
  // Router definitions
  /(?:router|Route)\s*\.\s*(?:get|post|put|delete)\s*\(\s*["'`]([^"'`]+)["'`]/gi,
  // Express-style path params
  /path:\s*["'`]([/][^"'`\s]{2,60})["'`]/gi,
];

// ── Secret patterns in JS ─────────────────────────────────────────────────────
const JS_SECRET_PATTERNS = [
  {
    name: 'Hardcoded API Key',
    re: /(?:apiKey|api_key|API_KEY)\s*[:=]\s*["'`]([A-Za-z0-9_\-]{20,64})["'`]/gi,
    severity: 'high' as const, cvss: 7.5, cwe: 'CWE-312',
  },
  {
  name: 'Hardcoded Secret / Password',
  re: /(?:secret|password|passwd|pwd|pass)\s*[:=]\s*["'`](?!\$\{)(?!(?:null|undefined|false|true|''|""|``|your[_-]|enter[_-]|change[_-]|example|placeholder|xxx|yyy|zzz|test|demo|sample)[\s"'`]?)([^"'`\s]{10,})["'`]/gi,
  severity: 'critical' as const, cvss: 9.1, cwe: 'CWE-259',
},
  {
    name: 'JWT Token in JS',
    re: /["'`](eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})["'`]/g,
    severity: 'high' as const, cvss: 7.5, cwe: 'CWE-312',
  },
  {
    name: 'AWS Key in JS',
    re: /AKIA[0-9A-Z]{16}/g,
    severity: 'critical' as const, cvss: 9.8, cwe: 'CWE-312',
  },
  {
    name: 'Private internal URL',
    re: /["'`](https?:\/\/(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)[^"'`\s]*)["'`]/gi,
    severity: 'medium' as const, cvss: 5.3, cwe: 'CWE-200',
  },
  {
  name: 'Default/Weak Credentials in Code',
  re: /(?:username|user|login)\s*[:=]\s*["'`](admin|root|superuser)["'`]\s*[,;]/gi,
  severity: 'low' as const, cvss: 3.1, cwe: 'CWE-259',
},
];

async function fetchJs(url: string): Promise<string | null> {
  try {
    const res = await axios.get(url, {
      timeout: 10_000,
      validateStatus: () => true,
      headers: {
        'User-Agent': 'SecurityCopilot-Scanner/1.0',
        'Accept': 'application/javascript, text/javascript, */*',
      },
      transformResponse: [(d) => d],
      maxContentLength: 5 * 1024 * 1024, // 5MB max
    });
    if (res.status !== 200) return null;
    const ct = res.headers['content-type'] ?? '';
    if (!ct.includes('javascript') && !ct.includes('text') && !url.endsWith('.js')) return null;
    return String(res.data ?? '');
  } catch {
    return null;
  }
}

function extractJsUrls(html: string, baseUrl: string): string[] {
  const urls: string[] = [];
  const base = new URL(baseUrl);

  for (const pattern of JS_LINK_PATTERNS) {
    const matches = Array.from(html.matchAll(pattern));
    for (const m of matches) {
      const src = m[1];
      if (!src) continue;
      try {
        const full = new URL(src, base).toString();
        // Same origin only
        if (new URL(full).hostname === base.hostname) {
          urls.push(full);
        }
      } catch { /* skip */ }
    }
  }

  return [...new Set(urls)].slice(0, 30); // max 30 JS files
}

function extractEndpoints(js: string): string[] {
  const endpoints = new Set<string>();
  for (const pattern of ENDPOINT_PATTERNS) {
    const matches = Array.from(js.matchAll(pattern));
    for (const m of matches) {
      const ep = m[1]?.trim();
      if (!ep || ep.length < 3) continue;
      // Filter out common false positives
      if (/\.(png|jpg|gif|css|ico|woff|svg)/.test(ep)) continue;
      if (ep.includes('{{') || ep.includes('${')) continue;
      endpoints.add(ep);
    }
  }
  return [...endpoints].slice(0, 100);
}

export const jsBundleScanner: Scanner = {
  name: 'js-bundle',

  async run(page: DiscoveredPage): Promise<CreateVulnerabilityInput[]> {
    const findings: CreateVulnerabilityInput[] = [];

    // Extract JS file URLs from page HTML
    const rawHtml = await fetchJs(page.url);
    if (!rawHtml) return findings;

    const jsUrls = extractJsUrls(rawHtml, page.url);
    if (jsUrls.length === 0) return findings;

    scanLogger.debug({ url: page.url, jsFiles: jsUrls.length }, 'Scanning JS files');

    const allEndpoints: string[] = [];

    for (const jsUrl of jsUrls) {
      const js = await fetchJs(jsUrl);
      if (!js) continue;

      // ── 1. Extract hidden API endpoints ──────────────────────────────────
      const endpoints = extractEndpoints(js);
      allEndpoints.push(...endpoints);

      // ── 2. Scan for secrets ───────────────────────────────────────────────
      for (const pattern of JS_SECRET_PATTERNS) {
        const matches = Array.from(js.matchAll(new RegExp(pattern.re.source, pattern.re.flags)));
        if (matches.length === 0) continue;

        // Deduplicate and sanitize (don't expose actual secret in finding)
        const samples = [...new Set(matches.map(m => {
          const val = m[1] ?? m[0];
          // Mask the actual value — show only type + length
          return `[${val.length} chars: ${val.slice(0, 4)}...]`;
        }))].slice(0, 3);

        findings.push({
          scanId: '',
          type: 'secret-in-js',
          severity: pattern.severity,
          title: `${pattern.name} found in ${jsUrl.split('/').pop()}`,
          rawEvidence: {
            jsFile: jsUrl,
            secretType: pattern.name,
            matchCount: matches.length,
            maskedSamples: samples,
          },
          cvssScore: pattern.cvss,
          cweId: pattern.cwe,
        });
      }
    }

    // ── 3. Report discovered hidden endpoints ─────────────────────────────
    const uniqueEndpoints = [...new Set(allEndpoints)];
    if (uniqueEndpoints.length > 0) {
      findings.push({
        scanId: '',
        type: 'hidden-endpoints',
        severity: 'info',
        title: `${uniqueEndpoints.length} hidden API endpoints found in JS bundles`,
        rawEvidence: {
          sourceUrl: page.url,
          jsFilesScanned: jsUrls.length,
          endpoints: uniqueEndpoints,
          note: 'These endpoints were not crawled — they may contain additional vulnerabilities',
        },
        cvssScore: 2.0,
        cweId: 'CWE-200',
      });
    }

    return findings;
  },
};

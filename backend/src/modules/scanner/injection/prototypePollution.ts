/**
 * Prototype Pollution Scanner
 *
 * JavaScript Object.prototype ifloslanishi.
 * Muvaffaqiyatli hujum:
 *   - Server tomonida: DoS, xususiyat o'g'irlash, RCE (ba'zi hollarda)
 *   - Client tomonida: XSS, auth bypass, UI manipulation
 *
 * Aniqlash usullari:
 * 1. Query param orqali: ?__proto__[polluted]=true → response da "polluted":true ko'rinsa
 * 2. JSON body orqali: {"__proto__":{"polluted":true}}
 * 3. constructor.prototype orqali
 * 4. Obyekt nesting orqali: a[b][c] = value
 *
 * O'zbek saytlarda tarqalish:
 * Ko'pchilik saytlar lodash, jquery, express-qs eski versiyalarini
 * ishlatadi — bular Prototype Pollution ga moyil.
 */

import axios from 'axios';
import { DiscoveredPage } from '../../discovery/crawler';
import { CreateVulnerabilityInput } from '../../../db/models/vulnerability';
import { Scanner } from '../scannerRegistry';
import { logScannerError } from '../scannerUtils';

// Unique marker — sahifada ko'rinsa pollution muvaffaqiyatli
const POLL_MARKER = `sc_pp_${Date.now().toString(36)}`;

interface PollutionProbe {
  name:        string;
  buildParams: (marker: string) => Record<string, string>;
  buildBody?:  (marker: string) => object;
  method:      'GET' | 'POST';
}

const PROBES: PollutionProbe[] = [
  // __proto__ query param
  {
    name:        '__proto__ query',
    method:      'GET',
    buildParams: (m) => ({ [`__proto__[${m}]`]: 'true' }),
  },
  // constructor.prototype query
  {
    name:        'constructor.prototype query',
    method:      'GET',
    buildParams: (m) => ({ [`constructor[prototype][${m}]`]: 'true' }),
  },
  // Nested object: a[__proto__][b]
  {
    name:        'nested __proto__',
    method:      'GET',
    buildParams: (m) => ({ [`a[__proto__][${m}]`]: 'true' }),
  },
  // JSON body pollution
  {
    name:        'JSON body __proto__',
    method:      'POST',
    buildParams: () => ({}),
    buildBody:   (m) => ({
      '__proto__': { [m]: 'polluted' },
      'data':      'test',
    }),
  },
  // JSON body constructor
  {
    name:        'JSON body constructor',
    method:      'POST',
    buildParams: () => ({}),
    buildBody:   (m) => ({
      'constructor': { 'prototype': { [m]: 'polluted' } },
      'data':        'test',
    }),
  },
];

async function fetchResponse(
  url: string,
  method: 'GET' | 'POST',
  params: Record<string, string>,
  body?: object,
  timeout = 8000
): Promise<{ body: string; status: number } | null> {
  try {
    if (method === 'GET') {
      const u = new URL(url);
      Object.entries(params).forEach(([k, v]) => u.searchParams.set(k, v));
      const res = await axios.get(u.toString(), {
        timeout,
        validateStatus: () => true,
        headers: { 'User-Agent': 'SecurityCopilot-Scanner/1.0' },
        transformResponse: [(d) => d],
      });
      return { body: String(res.data ?? ''), status: res.status };
    } else {
      const res = await axios.post(url, body, {
        timeout,
        validateStatus: () => true,
        headers: {
          'Content-Type': 'application/json',
          'User-Agent':   'SecurityCopilot-Scanner/1.0',
        },
        transformResponse: [(d) => d],
      });
      return { body: String(res.data ?? ''), status: res.status };
    }
  } catch (err) {
    logScannerError('prototype-pollution', url, method, err);
    return null;
  }
}

function detectPollution(responseBody: string, marker: string): boolean {
  // 1. To'g'ridan marker qaytarilsa
  if (responseBody.includes(`"${marker}"`)) return true;
  if (responseBody.includes(`"${marker}":true`)) return true;
  if (responseBody.includes(`"${marker}":"polluted"`)) return true;

  // 2. JSON response'da marker key sifatida
  try {
    const json = JSON.parse(responseBody);
    if (json && typeof json === 'object') {
      // Chuqur qidiruv
      const str = JSON.stringify(json);
      if (str.includes(marker)) return true;
    }
  } catch {}

  return false;
}

export const prototypePollutionScanner: Scanner = {
  name: 'prototype-pollution',

  async run(page: DiscoveredPage): Promise<CreateVulnerabilityInput[]> {
    const findings: CreateVulnerabilityInput[] = [];
    const confirmed = new Set<string>();

    // Faqat API endpoint'larni sinash (JSON response'li)
    const testUrls: Array<{ url: string; isApi: boolean }> = [
      { url: page.url, isApi: false },
      // Network so'rovlardan API endpoint'lar
      ...page.networkRequests
        .filter(r => r.url.includes('/api/') || r.responseHeaders['content-type']?.includes('json'))
        .slice(0, 5)
        .map(r => ({ url: r.url.split('?')[0], isApi: true })),
    ];

    for (const { url, isApi } of testUrls) {
      if (confirmed.has(url)) continue;

      for (const probe of PROBES) {
        // POST probe'lar faqat API endpoint'larda
        if (probe.method === 'POST' && !isApi) continue;

        const marker   = `${POLL_MARKER}_${Math.random().toString(36).slice(2, 6)}`;
        const params   = probe.buildParams(marker);
        const body     = probe.buildBody?.(marker);

        const res = await fetchResponse(url, probe.method, params, body);
        if (!res) continue;

        if (detectPollution(res.body, marker)) {
          confirmed.add(url);
          findings.push({
            scanId: '',
            type:   'prototype-pollution',
            severity: isApi ? 'high' : 'medium',
            title: `Prototype Pollution — ${probe.name} (${new URL(url).pathname})`,
            rawEvidence: {
              url,
              probe:    probe.name,
              method:   probe.method,
              marker,
              params:   Object.keys(params),
              isApiEndpoint: isApi,
              detectionMethod: 'marker-reflection',
              impact: isApi
                ? 'Server tomonida Object.prototype ifloslanishi — xususiyat o\'g\'irlash, DoS yoki RCE mumkin'
                : 'Client tomonida pollution — XSS yoki auth bypass mumkin',
            },
            cvssScore: isApi ? 7.5 : 6.5,
            cweId:     'CWE-1321',
          });
          break; // Bu URL uchun yetarli
        }
      }
    }

    return findings;
  },
};

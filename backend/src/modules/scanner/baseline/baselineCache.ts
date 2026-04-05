/**
 * Baseline Cache — Dynamic Content False Positive Eliminator
 *
 * Muammo:
 *   Saytda reklama, vaqt, random kontent bor → har so'rovda boshqa response
 *   SQLi boolean test: lengthDiff > 200 → aslida dinamik kontent sabab
 *   XSS test: boshqa marker ham ko'rinishi mumkin
 *
 * Yechim:
 *   3-5 marta baseline olish → statistik tahlil
 *   → o'rtacha, standart og\'ish, min/max hisoblash
 *   → payload test faqat 3-sigma chegarasidan tashqari bo'lsa topilgan
 */

import axios from 'axios';
import { scanLogger } from '../../../config/logger';

export interface BaselineStats {
  url:           string;
  samples:       number;
  avgLength:     number;
  medianLength:  number;
  stdDev:        number;
  minLength:     number;
  maxLength:     number;
  avgMs:         number;
  // Dynamic threshold — 3-sigma + 5% buffer
  lengthThreshold: number;
  timeThreshold:   number;
  // Stable content fingerprint (parts that don't change)
  stableTokens:  Set<string>;
  dynamicRate:   number;   // 0-1, how dynamic the page is
}

// Cache: url → stats
const cache = new Map<string, BaselineStats>();
const CACHE_TTL = 5 * 60 * 1000; // 5 daqiqa
const cacheTimes = new Map<string, number>();

function stddev(values: number[]): number {
  const avg = values.reduce((a, b) => a + b, 0) / values.length;
  return Math.sqrt(values.reduce((sum, v) => sum + Math.pow(v - avg, 2), 0) / values.length);
}

function median(sorted: number[]): number {
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0
    ? (sorted[mid - 1] + sorted[mid]) / 2
    : sorted[mid];
}

// Extract stable tokens (words that appear in ALL samples)
function extractStableTokens(bodies: string[]): Set<string> {
  if (bodies.length === 0) return new Set();

  // Tokenize first sample
  const tokens = bodies[0].match(/\b\w{4,20}\b/g) ?? [];
  const stable = new Set<string>();

  for (const token of tokens) {
    if (bodies.every(b => b.includes(token))) {
      stable.add(token);
    }
  }
  return stable;
}

export async function getBaseline(
  url: string,
  sampleCount = 2,
  authHeaders?: Record<string, string>
): Promise<BaselineStats> {
  // Return cached if fresh
  const cached = cache.get(url);
  const cacheTime = cacheTimes.get(url) ?? 0;
  if (cached && Date.now() - cacheTime < CACHE_TTL) {
    return cached;
  }

  const bodies: string[] = [];
  const lengths: number[] = [];
  const times: number[] = [];

  for (let i = 0; i < sampleCount; i++) {
    try {
      const t0 = Date.now();
      const res = await axios.get(url, {
        timeout: 10_000,
        validateStatus: () => true,
        headers: {
          'User-Agent': 'Mozilla/5.0 (compatible; SecurityCopilot/1.0)',
          ...(authHeaders ?? {}),
        },
        transformResponse: [(d) => d],
      });
      const elapsed = Date.now() - t0;
      const body = String(res.data ?? '');

      bodies.push(body);
      lengths.push(body.length);
      times.push(elapsed);

      // Small delay between samples
      if (i < sampleCount - 1) {
        await new Promise(r => setTimeout(r, 250));
      }
    } catch (err) {
      scanLogger.debug({ url, err }, 'Baseline sample failed');
    }
  }

  if (lengths.length === 0) {
    // Could not get baseline — return permissive defaults
    return {
      url, samples: 0,
      avgLength: 0, medianLength: 0,
      stdDev: 9999, minLength: 0, maxLength: 99999,
      avgMs: 0, lengthThreshold: 500, timeThreshold: 2000,
      stableTokens: new Set(), dynamicRate: 1,
    };
  }

  lengths.sort((a, b) => a - b);
  times.sort((a, b) => a - b);

  const avgLength    = lengths.reduce((a, b) => a + b, 0) / lengths.length;
  const medianLength = median(lengths);
  const sd           = stddev(lengths);
  const avgMs        = times.reduce((a, b) => a + b, 0) / times.length;
  const sdMs         = stddev(times);

  // Dynamic rate: how much does the content change between requests?
  const dynamicRate = sd / (avgLength || 1);

  // 3-sigma threshold — if response length deviates more than this, it's significant
  // Min threshold: 200 chars (avoid noise from tiny pages)
  // Buffer: 5% of page size for pages with lots of dynamic content
  const lengthThreshold = Math.max(200, sd * 3 + avgLength * 0.05);

  // Time threshold: baseline avg + 3σ + 500ms buffer
  const timeThreshold = avgMs + sdMs * 3 + 500;

  const stableTokens = extractStableTokens(bodies);

  const stats: BaselineStats = {
    url, samples: lengths.length,
    avgLength, medianLength,
    stdDev: sd,
    minLength: lengths[0],
    maxLength: lengths[lengths.length - 1],
    avgMs, lengthThreshold, timeThreshold,
    stableTokens, dynamicRate,
  };

  cache.set(url, stats);
  cacheTimes.set(url, Date.now());

  scanLogger.debug({
    url,
    avgLength: Math.round(avgLength),
    stdDev: Math.round(sd),
    dynamicRate: dynamicRate.toFixed(3),
    threshold: Math.round(lengthThreshold),
  }, 'Baseline computed');

  return stats;
}

// Check if a response is significantly different from baseline
export function isSignificantDiff(
  baseline: BaselineStats,
  testLength: number,
  testMs?: number
): { significant: boolean; reason: string; sigma: number } {
  const diff = Math.abs(testLength - baseline.medianLength);
  const sigma = baseline.stdDev > 0 ? diff / baseline.stdDev : diff / 1;

  if (diff > baseline.lengthThreshold) {
    return {
      significant: true,
      reason: `Length diff ${diff} > threshold ${Math.round(baseline.lengthThreshold)} (${sigma.toFixed(1)}σ)`,
      sigma,
    };
  }

  if (testMs !== undefined && testMs > baseline.timeThreshold) {
    return {
      significant: true,
      reason: `Response time ${testMs}ms > threshold ${Math.round(baseline.timeThreshold)}ms`,
      sigma,
    };
  }

  return { significant: false, reason: 'Within normal variance', sigma };
}

// Check if stable tokens are present (content integrity check)
export function hasStableContent(baseline: BaselineStats, testBody: string): boolean {
  if (baseline.stableTokens.size === 0) return true; // no tokens to check
  const required = Math.floor(baseline.stableTokens.size * 0.7); // 70% must match
  let found = 0;
  for (const token of baseline.stableTokens) {
    if (testBody.includes(token)) found++;
  }
  return found >= required;
}

export function clearBaselineCache(): void {
  cache.clear();
  cacheTimes.clear();
}

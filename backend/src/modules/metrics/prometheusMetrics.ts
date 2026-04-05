/**
 * Prometheus Metrics
 *
 * Kuzatiladigan metrikalar:
 *   - Scan davomiyligi (histogram) — qancha vaqt ketmoqda?
 *   - Scanner xato darajasi (counter) — qaysi scanner muammo?
 *   - Topilgan zaifliklar (counter) — qaysi tur ko'p?
 *   - AI token sarfi (counter) — qancha API xarajat?
 *   - Aktiv WebSocket ulanishlari (gauge)
 *   - Queue chuqurligi (gauge) — navbatda nechta scan?
 *   - HTTP request latency (histogram)
 *
 * Grafana dashboard uchun asosiy so'rovlar:
 *   - rate(scan_duration_seconds_count[5m]) — skan tezligi
 *   - rate(scanner_errors_total[5m]) — xato darajasi
 *   - sum(ai_tokens_total) by (model) — AI xarajat modeli
 */

import { Registry, Counter, Histogram, Gauge, collectDefaultMetrics } from 'prom-client';

// Yagona registry
export const register = new Registry();
register.setDefaultLabels({ app: 'security-copilot' });

// Node.js default metrikalar (CPU, memory, event loop)
collectDefaultMetrics({ register });

// ─── Scan metrikalar ──────────────────────────────────────────────────────────

export const scanDuration = new Histogram({
  name:    'scan_duration_seconds',
  help:    'Skan davomiyligi soniyalarda',
  labelNames: ['status', 'target_type'],
  buckets: [30, 60, 120, 300, 600, 1200, 1800], // 30s dan 30 minutgacha
  registers: [register],
});

export const scansTotal = new Counter({
  name:    'scans_total',
  help:    'Jami skanlar soni',
  labelNames: ['status', 'ai_mode'],
  registers: [register],
});

export const vulnsFound = new Counter({
  name:    'vulnerabilities_found_total',
  help:    'Topilgan zaifliklar',
  labelNames: ['type', 'severity'],
  registers: [register],
});

// ─── Scanner metrikalar ───────────────────────────────────────────────────────

export const scannerDuration = new Histogram({
  name:    'scanner_duration_seconds',
  help:    'Har bir scanner davomiyligi',
  labelNames: ['scanner', 'status'],
  buckets: [0.1, 0.5, 1, 2, 5, 10, 30],
  registers: [register],
});

export const scannerErrors = new Counter({
  name:    'scanner_errors_total',
  help:    'Scanner xatolari',
  labelNames: ['scanner', 'error_type'],
  registers: [register],
});

export const scannerFindings = new Counter({
  name:    'scanner_findings_total',
  help:    'Har bir scanner tomonidan topilgan zaifliklar',
  labelNames: ['scanner', 'severity'],
  registers: [register],
});

// ─── AI metrikalar ────────────────────────────────────────────────────────────

export const aiTokensTotal = new Counter({
  name:    'ai_tokens_total',
  help:    'AI API sarflangan tokenlar',
  labelNames: ['model', 'type'],  // type: input | output
  registers: [register],
});

export const aiRequestDuration = new Histogram({
  name:    'ai_request_duration_seconds',
  help:    'AI API so\'rov davomiyligi',
  labelNames: ['model', 'status'],
  buckets: [0.5, 1, 2, 5, 10, 30],
  registers: [register],
});

export const aiCacheHits = new Counter({
  name:    'ai_cache_hits_total',
  help:    'AI cache hit soni (API chaqiruvi tejalgan)',
  registers: [register],
});

// ─── WebSocket metrikalar ─────────────────────────────────────────────────────

export const wsConnections = new Gauge({
  name:    'websocket_connections_active',
  help:    'Hozir aktiv WebSocket ulanishlar',
  registers: [register],
});

// ─── Queue metrikalar ─────────────────────────────────────────────────────────

export const queueDepth = new Gauge({
  name:    'queue_depth',
  help:    'Navbatdagi joblar soni',
  labelNames: ['queue'],
  registers: [register],
});

export const queueWaitTime = new Histogram({
  name:    'queue_wait_seconds',
  help:    'Job navbatda kutgan vaqt',
  labelNames: ['queue'],
  buckets: [1, 5, 10, 30, 60, 300],
  registers: [register],
});

// ─── HTTP metrikalar ──────────────────────────────────────────────────────────

export const httpRequestDuration = new Histogram({
  name:    'http_request_duration_seconds',
  help:    'HTTP so\'rov davomiyligi',
  labelNames: ['method', 'route', 'status_code'],
  buckets: [0.01, 0.05, 0.1, 0.3, 0.5, 1, 2, 5],
  registers: [register],
});

export const httpRequestsTotal = new Counter({
  name:    'http_requests_total',
  help:    'Jami HTTP so\'rovlar',
  labelNames: ['method', 'route', 'status_code'],
  registers: [register],
});

// ─── Express middleware ───────────────────────────────────────────────────────

import { Request, Response, NextFunction } from 'express';

export function metricsMiddleware(req: Request, res: Response, next: NextFunction): void {
  const start = Date.now();

  res.on('finish', () => {
    const duration = (Date.now() - start) / 1000;
    const route    = req.route?.path ?? req.path ?? 'unknown';
    const labels   = {
      method:      req.method,
      route:       route.replace(/\/[0-9a-f-]{36}/g, '/:id'), // UUID'larni normalize
      status_code: String(res.statusCode),
    };

    httpRequestDuration.observe(labels, duration);
    httpRequestsTotal.inc(labels);
  });

  next();
}

// ─── Yordamchi funksiyalar ────────────────────────────────────────────────────

/**
 * Scan tugaganda chaqirish
 */
export function recordScanComplete(
  durationMs: number,
  status: 'done' | 'failed',
  targetType: string,
  aiMode: string,
  vulnCounts: Record<string, number>
): void {
  scanDuration.observe(
    { status, target_type: targetType },
    durationMs / 1000
  );
  scansTotal.inc({ status, ai_mode: aiMode });

  // Zaiflik counter'larini yangilash
  for (const [severity, count] of Object.entries(vulnCounts)) {
    if (count > 0) {
      vulnsFound.inc({ type: 'total', severity }, count);
    }
  }
}

/**
 * AI tahlil tugaganda chaqirish
 */
export function recordAiUsage(
  model: string,
  inputTokens: number,
  outputTokens: number,
  durationMs: number,
  fromCache: boolean
): void {
  if (fromCache) {
    aiCacheHits.inc();
    return;
  }

  aiTokensTotal.inc({ model, type: 'input' },  inputTokens);
  aiTokensTotal.inc({ model, type: 'output' }, outputTokens);
  aiRequestDuration.observe({ model, status: 'success' }, durationMs / 1000);
}

/**
 * Scanner xatosi chaqirish
 */
export function recordScannerError(scannerName: string, errorType: string): void {
  scannerErrors.inc({ scanner: scannerName, error_type: errorType });
}

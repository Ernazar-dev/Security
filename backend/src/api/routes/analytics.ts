/**
 * Analytics Routes — Dashboard statistika va tendensiya
 *
 * GET /api/analytics/overview     — umumiy ko'rinish
 * GET /api/analytics/trend        — scan tendensiya (grafik uchun)
 * GET /api/analytics/domains      — domenlar bo'yicha statistika
 * GET /api/analytics/vuln-types   — zaiflik turlari tahlili
 * GET /api/analytics/weekly       — haftalik statistika
 */

import { Router, Request, Response, NextFunction } from 'express';
import { z } from 'zod';
import { requireAuth } from '../middleware/auth';
import { query } from '../../db/client';

const router = Router();
router.use(requireAuth);

// ─── GET /api/analytics/overview ─────────────────────────────────────────────
router.get('/overview', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const [statsRows, recentRows, trendRows] = await Promise.all([
      // Umumiy statistika
      query<any>(`
        SELECT
          COUNT(*)                                    AS total_scans,
          COUNT(*) FILTER (WHERE created_at > now() - interval '7 days') AS scans_this_week,
          SUM(total_vulns)                            AS total_vulns_found,
          SUM(critical_count)                         AS total_critical,
          AVG(risk_score)::INTEGER                    AS avg_risk_score,
          COUNT(DISTINCT regexp_replace(
            regexp_replace(target_url, '^https?://', ''),
            '/.*$', ''
          ))                                          AS unique_domains
        FROM user_scan_stats
        WHERE user_id = $1`,
        [req.userId!]
      ),

      // Oxirgi 5 ta scan
      query<any>(`
        SELECT scan_id, target_url, created_at, risk_score,
               critical_count, high_count, total_vulns
        FROM user_scan_stats
        WHERE user_id = $1
        ORDER BY created_at DESC
        LIMIT 5`,
        [req.userId!]
      ),

      // O'tgan 30 kun vs oldingi 30 kun trend
      query<any>(`
        SELECT
          SUM(CASE WHEN created_at > now() - interval '30 days'
            THEN total_vulns ELSE 0 END) AS recent_vulns,
          SUM(CASE WHEN created_at BETWEEN now() - interval '60 days'
            AND now() - interval '30 days'
            THEN total_vulns ELSE 0 END) AS prev_vulns,
          AVG(CASE WHEN created_at > now() - interval '30 days'
            THEN risk_score END)::INTEGER AS recent_avg_risk,
          AVG(CASE WHEN created_at BETWEEN now() - interval '60 days'
            AND now() - interval '30 days'
            THEN risk_score END)::INTEGER AS prev_avg_risk
        FROM user_scan_stats
        WHERE user_id = $1`,
        [req.userId!]
      ),
    ]);

    const stats = statsRows[0] ?? {};
    const trend = trendRows[0] ?? {};

    res.json({
      overview: {
        totalScans:    parseInt(stats.total_scans ?? '0'),
        scansThisWeek: parseInt(stats.scans_this_week ?? '0'),
        totalVulns:    parseInt(stats.total_vulns_found ?? '0'),
        totalCritical: parseInt(stats.total_critical ?? '0'),
        avgRiskScore:  stats.avg_risk_score ?? 0,
        uniqueDomains: parseInt(stats.unique_domains ?? '0'),
      },
      trend: {
        vulnsChange: trend.prev_vulns > 0
          ? Math.round(((trend.recent_vulns - trend.prev_vulns) / trend.prev_vulns) * 100)
          : 0,
        riskChange: (trend.recent_avg_risk ?? 0) - (trend.prev_avg_risk ?? 0),
        improving:  (trend.recent_avg_risk ?? 0) < (trend.prev_avg_risk ?? 0),
      },
      recentScans: recentRows,
    });
  } catch (err) { next(err); }
});

// ─── GET /api/analytics/trend ─────────────────────────────────────────────────
router.get('/trend', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { days = '90', domain } = z.object({
      days:   z.string().optional(),
      domain: z.string().optional(),
    }).parse(req.query);

    const daysInt = Math.min(parseInt(days, 10) || 90, 365);

    let sql = `
      SELECT
        scan_id,
        target_url,
        created_at,
        risk_score,
        critical_count,
        high_count,
        medium_count,
        low_count,
        total_vulns,
        duration_seconds
      FROM user_scan_stats
      WHERE user_id = $1
        AND created_at > now() - interval '${daysInt} days'`;

    const params: any[] = [req.userId!];

    if (domain) {
      sql += ` AND target_url ILIKE $2`;
      params.push(`%${domain}%`);
    }

    sql += ' ORDER BY created_at ASC';

    const rows = await query<any>(sql, params);

    res.json({ points: rows, days: daysInt });
  } catch (err) { next(err); }
});

// ─── GET /api/analytics/domains ──────────────────────────────────────────────
router.get('/domains', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const rows = await query<any>(`
      SELECT
        domain,
        COUNT(*)                          AS scan_count,
        MAX(created_at)                   AS last_scan,
        AVG(risk_score)::INTEGER          AS avg_risk_score,
        MIN(risk_score)                   AS best_risk_score,
        MAX(risk_score)                   AS worst_risk_score,
        SUM(critical_count)               AS total_critical,
        SUM(total_vulns)                  AS total_vulns,
        -- Eng yangi scan risk score
        (ARRAY_AGG(risk_score ORDER BY created_at DESC))[1] AS latest_risk_score,
        -- Tendensiya: yangi vs eski
        (ARRAY_AGG(risk_score ORDER BY created_at DESC))[1] -
        (ARRAY_AGG(risk_score ORDER BY created_at ASC))[1]  AS risk_improvement
      FROM domain_security_trend
      WHERE user_id = $1 AND domain IS NOT NULL AND domain != ''
      GROUP BY domain
      ORDER BY total_critical DESC, avg_risk_score DESC
      LIMIT 20`,
      [req.userId!]
    );

    res.json({ domains: rows });
  } catch (err) { next(err); }
});

// ─── GET /api/analytics/vuln-types ───────────────────────────────────────────
router.get('/vuln-types', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const rows = await query<any>(`
      SELECT vuln_type, severity, occurrences, avg_cvss, last_seen
      FROM top_vulnerability_types
      WHERE user_id = $1
      ORDER BY occurrences DESC
      LIMIT 15`,
      [req.userId!]
    );

    // Severity bo'yicha guruhlash
    const bySeverity = rows.reduce((acc: any, r: any) => {
      acc[r.severity] = (acc[r.severity] || 0) + r.occurrences;
      return acc;
    }, {});

    // Tur bo'yicha top 10
    const byType = rows.reduce((acc: any, r: any) => {
      const existing = acc.find((a: any) => a.type === r.vuln_type);
      if (existing) existing.count += r.occurrences;
      else acc.push({ type: r.vuln_type, count: r.occurrences, maxCvss: r.avg_cvss });
      return acc;
    }, []).sort((a: any, b: any) => b.count - a.count).slice(0, 10);

    res.json({ bySeverity, byType, raw: rows });
  } catch (err) { next(err); }
});

// ─── GET /api/analytics/weekly ───────────────────────────────────────────────
router.get('/weekly', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const rows = await query<any>(`
      SELECT
        week_start,
        scans_count,
        total_vulns_found,
        critical_found,
        avg_risk_score,
        avg_duration_seconds
      FROM weekly_scan_stats
      WHERE user_id = $1
        AND week_start > now() - interval '12 weeks'
      ORDER BY week_start DESC`,
      [req.userId!]
    );

    res.json({ weeks: rows });
  } catch (err) { next(err); }
});

export default router;

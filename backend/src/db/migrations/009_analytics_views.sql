-- Migration 009: Scan tendensiya va statistika view'lari
-- Dashboard uchun optimallashtirilgan so'rovlar

-- ─── 1. Foydalanuvchi scan statistikasi ──────────────────────────────────────
CREATE OR REPLACE VIEW user_scan_stats AS
SELECT
  s.user_id,
  s.id                                              AS scan_id,
  s.target_url,
  s.created_at,
  s.status,
  s.completed_at,
  EXTRACT(EPOCH FROM (s.completed_at - s.started_at))::INTEGER AS duration_seconds,
  COALESCE(r.risk_score, 0)                         AS risk_score,
  COALESCE((r.vuln_counts->>'critical')::int, 0)   AS critical_count,
  COALESCE((r.vuln_counts->>'high')::int, 0)       AS high_count,
  COALESCE((r.vuln_counts->>'medium')::int, 0)     AS medium_count,
  COALESCE((r.vuln_counts->>'low')::int, 0)        AS low_count,
  COALESCE((r.vuln_counts->>'info')::int, 0)       AS info_count,
  COALESCE(
    (r.vuln_counts->>'critical')::int +
    (r.vuln_counts->>'high')::int +
    (r.vuln_counts->>'medium')::int +
    (r.vuln_counts->>'low')::int, 0
  )                                                 AS total_vulns
FROM scans s
LEFT JOIN reports r ON r.scan_id = s.id
WHERE s.status = 'done';

-- ─── 2. Domen xavfsizlik tendensiyasi ────────────────────────────────────────
-- Bir domendagi skanlar vaqt o'tishi bilan qanday o'zgargan?
CREATE OR REPLACE VIEW domain_security_trend AS
SELECT
  user_id,
  -- Domenni URL'dan ajratib olish
  regexp_replace(
    regexp_replace(target_url, '^https?://', ''),
    '/.*$', ''
  )                                          AS domain,
  scan_id,
  created_at,
  risk_score,
  critical_count,
  high_count,
  total_vulns,
  -- Oldingi skan bilan farq
  LAG(risk_score) OVER (
    PARTITION BY user_id,
                 regexp_replace(regexp_replace(target_url, '^https?://', ''), '/.*$', '')
    ORDER BY created_at
  )                                          AS prev_risk_score,
  LAG(total_vulns) OVER (
    PARTITION BY user_id,
                 regexp_replace(regexp_replace(target_url, '^https?://', ''), '/.*$', '')
    ORDER BY created_at
  )                                          AS prev_total_vulns,
  ROW_NUMBER() OVER (
    PARTITION BY user_id,
                 regexp_replace(regexp_replace(target_url, '^https?://', ''), '/.*$', '')
    ORDER BY created_at DESC
  )                                          AS recency_rank  -- 1 = eng yangi
FROM user_scan_stats;

-- ─── 3. Haftalik statistika ───────────────────────────────────────────────────
CREATE OR REPLACE VIEW weekly_scan_stats AS
SELECT
  user_id,
  date_trunc('week', created_at)     AS week_start,
  COUNT(*)                           AS scans_count,
  SUM(total_vulns)                   AS total_vulns_found,
  SUM(critical_count)                AS critical_found,
  AVG(risk_score)::INTEGER           AS avg_risk_score,
  AVG(duration_seconds)::INTEGER     AS avg_duration_seconds
FROM user_scan_stats
GROUP BY user_id, date_trunc('week', created_at)
ORDER BY user_id, week_start DESC;

-- ─── 4. Eng ko'p topilgan zaiflik turlari ────────────────────────────────────
CREATE OR REPLACE VIEW top_vulnerability_types AS
SELECT
  s.user_id,
  v.type                             AS vuln_type,
  v.severity,
  COUNT(*)                           AS occurrences,
  AVG(v.cvss_score)::NUMERIC(4,1)   AS avg_cvss,
  MAX(s.created_at)                  AS last_seen
FROM vulnerabilities v
JOIN scans s ON s.id = v.scan_id
WHERE v.false_positive = false
GROUP BY s.user_id, v.type, v.severity
ORDER BY s.user_id, occurrences DESC;

-- ─── Index'lar view'lar uchun ─────────────────────────────────────────────────
CREATE INDEX IF NOT EXISTS idx_scans_user_status_created
  ON scans(user_id, status, created_at DESC)
  WHERE status = 'done';

CREATE INDEX IF NOT EXISTS idx_vulns_scan_type
  ON vulnerabilities(scan_id, type, severity)
  WHERE false_positive = false;

COMMENT ON VIEW user_scan_stats        IS 'Foydalanuvchi scan statistikasi — dashboard uchun';
COMMENT ON VIEW domain_security_trend  IS 'Domen xavfsizlik tendensiyasi — tarix bilan taqqoslash';
COMMENT ON VIEW weekly_scan_stats      IS 'Haftalik yigma statistika';
COMMENT ON VIEW top_vulnerability_types IS 'Eng kop topilgan zaiflik turlari';
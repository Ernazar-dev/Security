/**
 * sqlInjection.ts — SQL Injection Scanner
 *
 * Tuzatilgan:
 *  - POST body parametrlari ham tekshiriladi (avval faqat GET)
 *  - JSON body parametrlari tekshiriladi
 *  - Time-based: faqat 1 emas, DB turiga qarab to'g'ri payload tanlanadi
 *  - getRandomUserAgent() ishlatiladi
 *  - "Database error" va "Hibernate" patterns false positive berardi — aniqlashtrildi
 */

import axios from "axios";
import { getBaseline, isSignificantDiff } from "../baseline/baselineCache";
import { DiscoveredPage } from "../../discovery/crawler";
import { CreateVulnerabilityInput } from "../../../db/models/vulnerability";
import { Scanner } from "../scannerRegistry";
import { getRandomUserAgent } from "../scannerUtils";

const ERROR_PAYLOADS = ["'", '"', "\\", "');", '");', "1'1", '1"1'];

const BOOLEAN_PAIRS = [
  ["1 AND 1=1", "1 AND 1=2"],
  ["' AND '1'='1", "' AND '1'='2"],
  ["1 OR 1=1", "1 OR 1=2"],
];

const TIME_PAYLOADS = [
  { payload: "1; SELECT SLEEP(3)--", db: "mysql", delayMs: 3000 },
  { payload: "1' AND SLEEP(3)--", db: "mysql", delayMs: 3000 },
  { payload: "1; SELECT pg_sleep(3)--", db: "pgsql", delayMs: 3000 },
  {
    payload: "1' AND (SELECT 1 FROM pg_sleep(3))--",
    db: "pgsql",
    delayMs: 3000,
  },
  { payload: "1; WAITFOR DELAY '0:0:3'--", db: "mssql", delayMs: 3000 },
  { payload: "1' WAITFOR DELAY '0:0:3'--", db: "mssql", delayMs: 3000 },
];

const SQL_ERROR_PATTERNS = [
  { re: /SQL syntax.*MySQL/i, db: "MySQL" },
  { re: /Warning.*mysql_fetch/i, db: "MySQL" },
  { re: /MySQLSyntaxErrorException/i, db: "MySQL" },
  { re: /You have an error in your SQL syntax/i, db: "MySQL" },
  { re: /com\.mysql\.jdbc/i, db: "MySQL" },
  { re: /mysql_num_rows/i, db: "MySQL" },
  { re: /supplied argument is not a valid MySQL/i, db: "MySQL" },
  { re: /ORA-\d{5}/i, db: "Oracle" },
  { re: /Oracle.*Driver/i, db: "Oracle" },
  { re: /PostgreSQL.*ERROR/i, db: "PostgreSQL" },
  { re: /ERROR:\s+syntax error at or near/i, db: "PostgreSQL" },
  { re: /Npgsql\./i, db: "PostgreSQL" },
  { re: /Microsoft SQL Native Client/i, db: "MSSQL" },
  { re: /Unclosed quotation mark after the character string/i, db: "MSSQL" },
  { re: /\[Microsoft\]\[ODBC/i, db: "MSSQL" },
  { re: /Incorrect syntax near/i, db: "MSSQL" },
  { re: /SQLSTATE\[/i, db: "Generic" },
  { re: /SQLiteException/i, db: "SQLite" },
  { re: /sqlite3\.OperationalError/i, db: "SQLite" },
  // PHP — O'zbek saytlarda keng tarqalgan
  { re: /Warning.*mysqli?_/i, db: "MySQL/PHP" },
  { re: /mysqli_fetch/i, db: "MySQL/PHP" },
  { re: /mysql_result/i, db: "MySQL/PHP" },
  { re: /Call to.*mysql.*failed/i, db: "MySQL/PHP" },
  // Aniq xabarlar — "Database error" yoki "Hibernate" kabi umumiy pattern'lar
  // false positive berishi mumkin, shuning uchun O'chirildi
  { re: /SQL command not properly ended/i, db: "Oracle" },
  { re: /quoted string not properly terminated/i, db: "Oracle" },
];

function detectSqlError(body: string): { error: string; db: string } | null {
  for (const { re, db } of SQL_ERROR_PATTERNS) {
    const m = body.match(re);
    if (m) return { error: m[0], db };
  }
  return null;
}

async function fetchBody(
  url: string,
  method: "GET" | "POST" = "GET",
  data?: Record<string, string>,
  isJson = false,
  timeout = 10_000,
): Promise<{ body: string; ms: number }> {
  const t0 = Date.now();
  const ua = getRandomUserAgent();

  let response;
  if (method === "GET") {
    response = await axios.get(url, {
      timeout,
      validateStatus: () => true,
      headers: { "User-Agent": ua },
      transformResponse: [(d) => d],
    });
  } else if (isJson) {
    response = await axios.post(url, data, {
      timeout,
      validateStatus: () => true,
      headers: { "User-Agent": ua, "Content-Type": "application/json" },
      transformResponse: [(d) => d],
    });
  } else {
    response = await axios.post(
      url,
      new URLSearchParams(data ?? {}).toString(),
      {
        timeout,
        validateStatus: () => true,
        headers: {
          "User-Agent": ua,
          "Content-Type": "application/x-www-form-urlencoded",
        },
        transformResponse: [(d) => d],
      },
    );
  }

  return { body: String(response.data ?? ""), ms: Date.now() - t0 };
}

export const sqlInjectionScanner: Scanner = {
  name: "sql-injection",

  async run(page: DiscoveredPage): Promise<CreateVulnerabilityInput[]> {
    const findings: CreateVulnerabilityInput[] = [];
    const confirmed = new Set<string>();

    // GET query params + POST body params ikkalasini tekshiramiz
    const queryParams = page.params.filter((p) => p.source === "query");
    const bodyParams = page.params.filter((p) => p.source === "body");
    const allParams = [...queryParams, ...bodyParams];

    if (allParams.length === 0) return findings;

    let baselineStats: import("../baseline/baselineCache").BaselineStats;
    try {
      baselineStats = await getBaseline(page.url, 3);
    } catch {
      return findings;
    }

    const baseline = {
      medianLength: baselineStats.medianLength,
      dynamicThreshold: baselineStats.lengthThreshold,
      ms: baselineStats.avgMs,
    };

    for (const param of allParams) {
      if (confirmed.has(param.name)) continue;

      const isPost = param.source === "body";
      const isJson =
        page.headers["content-type"]?.includes("application/json") ?? false;

      function buildUrl(payload: string): string {
        if (isPost) return page.url;
        const u = new URL(page.url);
        u.searchParams.set(param.name, payload);
        return u.toString();
      }

      function buildPostData(payload: string): Record<string, string> {
        const base: Record<string, string> = {};
        bodyParams.forEach((p) => {
          base[p.name] = p.value ?? "";
        });
        base[param.name] = payload;
        return base;
      }

      // ── 1. Error-based ────────────────────────────────────────────────────
      for (const payload of ERROR_PAYLOADS) {
        try {
          const url = buildUrl(payload);
          const data = isPost ? buildPostData(payload) : undefined;
          const { body } = await fetchBody(
            url,
            isPost ? "POST" : "GET",
            data,
            isJson,
          );
          const hit = detectSqlError(body);

          if (hit) {
            confirmed.add(param.name);
            findings.push({
              scanId: "",
              type: "sqli",
              severity: "critical",
              title: `SQL injection (error-based) in "${param.name}" [${hit.db}] via ${isPost ? "POST" : "GET"}`,
              rawEvidence: {
                url: page.url,
                parameter: param.name,
                method: isPost ? "POST" : "GET",
                payload,
                dbDetected: hit.db,
                sqlErrorSnippet: hit.error,
                detectionMethod: "error-based",
              },
              cvssScore: 9.3,
              cweId: "CWE-89",
            });
            break;
          }
        } catch {
          /* skip */
        }
      }

      if (confirmed.has(param.name)) continue;

      // ── 2. Boolean-based ──────────────────────────────────────────────────
      for (const [truePayload, falsePayload] of BOOLEAN_PAIRS) {
        try {
          const [trueRes, falseRes] = await Promise.all([
            fetchBody(
              buildUrl(truePayload),
              isPost ? "POST" : "GET",
              isPost ? buildPostData(truePayload) : undefined,
              isJson,
            ),
            fetchBody(
              buildUrl(falsePayload),
              isPost ? "POST" : "GET",
              isPost ? buildPostData(falsePayload) : undefined,
              isJson,
            ),
          ]);

          const diff = Math.abs(trueRes.body.length - falseRes.body.length);
          const trueCheck = isSignificantDiff(
            baselineStats,
            trueRes.body.length,
          );
          const falseCheck = isSignificantDiff(
            baselineStats,
            falseRes.body.length,
          );

          if (
            !trueCheck.significant &&
            falseCheck.significant &&
            falseCheck.sigma >= 3 &&
            diff > baseline.dynamicThreshold
          ) {
            confirmed.add(param.name);
            findings.push({
              scanId: "",
              type: "sqli",
              severity: "critical",
              title: `SQL injection (boolean-based) in "${param.name}" via ${isPost ? "POST" : "GET"}`,
              rawEvidence: {
                url: page.url,
                parameter: param.name,
                method: isPost ? "POST" : "GET",
                truePayload,
                falsePayload,
                baselineLength: baseline.medianLength,
                trueLength: trueRes.body.length,
                falseLength: falseRes.body.length,
                responseDiff: diff,
                detectionMethod: "boolean-based",
              },
              cvssScore: 8.8,
              cweId: "CWE-89",
            });
            break;
          }
        } catch {
          /* skip */
        }
      }

      if (confirmed.has(param.name)) continue;

      // ── 3. Time-based — barcha DB turlari (avval faqat birinchi 1 ta edi) ─
      for (const { payload, db, delayMs } of TIME_PAYLOADS) {
        try {
          const url = buildUrl(payload);
          const data = isPost ? buildPostData(payload) : undefined;
          const { ms } = await fetchBody(
            url,
            isPost ? "POST" : "GET",
            data,
            isJson,
            delayMs + 5_000,
          );

          if (ms >= delayMs * 0.8 && baseline.ms < delayMs * 0.5) {
            confirmed.add(param.name);
            findings.push({
              scanId: "",
              type: "sqli",
              severity: "critical",
              title: `SQL injection (time-based) in "${param.name}" [${db}] via ${isPost ? "POST" : "GET"}`,
              rawEvidence: {
                url: page.url,
                parameter: param.name,
                method: isPost ? "POST" : "GET",
                payload,
                dbHint: db,
                baselineMs: baseline.ms,
                delayedMs: ms,
                expectedDelayMs: delayMs,
                detectionMethod: "time-based",
              },
              cvssScore: 9.1,
              cweId: "CWE-89",
            });
            break;
          }
        } catch {
          /* skip */
        }
      }
    }

    return findings;
  },
};

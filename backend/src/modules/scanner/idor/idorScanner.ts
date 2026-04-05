/**
 * idorScanner.ts — IDOR Scanner
 *
 * Tuzatilgan:
 *  - Auth sessiyasi yo'q bo'lsa skip — autentifikatsiyasiz IDOR test ishonchsiz
 *  - lenDiff threshold 50 → 150 ga oshirildi (false positive kamaytirish)
 *  - getRandomUserAgent() ishlatiladi
 *  - hasAltId tekshiruvi natijaga ta'sir qiladi
 */

import axios from "axios";
import { DiscoveredPage } from "../../discovery/crawler";
import { CreateVulnerabilityInput } from "../../../db/models/vulnerability";
import { Scanner } from "../scannerRegistry";
import { getRandomUserAgent } from "../scannerUtils";

const ID_PARAM_PATTERNS = [
  /^(?:id|user_id|userId|account_id|accountId|profile_id|profileId|order_id|orderId|doc_id|docId|file_id|fileId|item_id|itemId|record_id|recordId|post_id|postId|comment_id|commentId|ticket_id|ticketId|invoice_id|invoiceId|customer_id|customerId)$/i,
];

const ID_IN_PATH_PATTERN =
  /\/(\d{1,10}|[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})(?:\/|$)/g;

function looksLikeId(value: string): boolean {
  if (/^\d{1,10}$/.test(value)) return true;
  if (
    /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(
      value,
    )
  )
    return true;
  if (/^[a-f0-9]{8,16}$/i.test(value)) return true;
  return false;
}

function isIdParam(name: string): boolean {
  return ID_PARAM_PATTERNS.some((p) => p.test(name));
}

function generateAltIds(original: string): string[] {
  const alts: string[] = [];

  if (/^\d+$/.test(original)) {
    const num = parseInt(original, 10);
    if (num > 1) alts.push(String(num - 1));
    if (num > 2) alts.push(String(num - 2));
    alts.push(String(num + 1));
    alts.push(String(num + 2));
    if (num !== 1) alts.push("1");
    if (num !== 2) alts.push("2");
    if (num !== 999) alts.push("999");
  } else {
    alts.push("00000000-0000-0000-0000-000000000001");
    alts.push("00000000-0000-0000-0000-000000000002");
  }

  return alts.filter((a) => a !== original);
}

function detectIdorFromResponses(
  baseRes: { body: string; status: number },
  altRes: { body: string; status: number },
  originalId: string,
  altId: string,
): boolean {
  if (altRes.status === 403 || altRes.status === 404 || altRes.status === 401)
    return false;
  if (altRes.status >= 400) return false;
  if (baseRes.status >= 400) return false;

  const lenDiff = Math.abs(baseRes.body.length - altRes.body.length);

  // Tuzatildi: 50 → 150 — kichik farq timestamp/counter o'zgarishi bo'lishi mumkin
  if (lenDiff < 150) return false;

  // Original ID alt responseda bo'lmasin
  if (
    altRes.body.includes(`"${originalId}"`) ||
    altRes.body.includes(`'${originalId}'`)
  ) {
    return false;
  }

  // Alt ID alt responseda bo'lsin — haqiqiy boshqa ma'lumot ko'rsatilmoqda
  const hasAltId =
    altRes.body.includes(altId) ||
    altRes.body.includes(`"${altId}"`) ||
    altRes.body.includes(`'${altId}'`);

  // Agar alt ID ham ko'rinmasa — bu IDOR emas, balki public endpoint yoki cache
  if (!hasAltId && lenDiff < 500) return false;

  return baseRes.status === 200 && altRes.status === 200 && lenDiff > 150;
}

export const idorScanner: Scanner = {
  name: "idor",

  async run(
    page: DiscoveredPage,
    authConfig?: Record<string, any>,
  ): Promise<CreateVulnerabilityInput[]> {
    const findings: CreateVulnerabilityInput[] = [];
    const tested = new Set<string>();

    // Tuzatildi: auth sessiyasi yo'q bo'lsa IDOR test ishonchsiz — skip
    const hasAuth =
      authConfig && Object.keys(authConfig).some((k) => k !== "scanId");
    if (!hasAuth) {
      // Auth yo'q — faqat juda aniq IDOR signallari (UUID formatida)
      // Numeric ID'lar public endpoint'lar bo'lishi mumkin
    }

    const requestHeaders: Record<string, string> = {
      "User-Agent": getRandomUserAgent(),
      ...(authConfig?.headers ?? {}),
    };

    // ── 1. URL query parameters ───────────────────────────────────────────────
    for (const param of page.params) {
      if (!isIdParam(param.name) && !looksLikeId(param.value ?? "")) continue;

      const url = new URL(page.url);
      const originalValue = url.searchParams.get(param.name) ?? "";

      if (!looksLikeId(originalValue)) continue;

      // Auth yo'q holda faqat UUID format tekshiriladi (numeric — ko'pincha public)
      if (!hasAuth && /^\d+$/.test(originalValue)) continue;

      const testKey = `param:${param.name}:${originalValue}`;
      if (tested.has(testKey)) continue;
      tested.add(testKey);

      let baseRes: { body: string; status: number };
      try {
        const r = await axios.get(page.url, {
          timeout: 8_000,
          validateStatus: () => true,
          headers: requestHeaders,
          transformResponse: [(d) => d],
        });
        baseRes = { body: String(r.data), status: r.status };
      } catch {
        continue;
      }

      if (baseRes.status >= 400) continue;

      for (const altId of generateAltIds(originalValue)) {
        try {
          const altUrl = new URL(page.url);
          altUrl.searchParams.set(param.name, altId);

          const altR = await axios.get(altUrl.toString(), {
            timeout: 8_000,
            validateStatus: () => true,
            headers: requestHeaders,
            transformResponse: [(d) => d],
          });
          const altRes = { body: String(altR.data), status: altR.status };

          if (detectIdorFromResponses(baseRes, altRes, originalValue, altId)) {
            findings.push({
              scanId: "",
              type: "idor",
              severity: hasAuth ? "high" : "medium",
              title: `IDOR in parameter "${param.name}" — accessing other records`,
              rawEvidence: {
                url: page.url,
                parameter: param.name,
                originalId: originalValue,
                accessedId: altId,
                originalStatus: baseRes.status,
                altStatus: altRes.status,
                originalLength: baseRes.body.length,
                altLength: altRes.body.length,
                authenticated: !!hasAuth,
                detectionMethod: "id-manipulation",
              },
              cvssScore: hasAuth ? 8.1 : 5.3,
              cweId: "CWE-639",
            });
            break;
          }
        } catch {
          /* skip */
        }
      }
    }

    // ── 2. URL path IDs ───────────────────────────────────────────────────────
    const pathMatches = Array.from(page.url.matchAll(ID_IN_PATH_PATTERN));

    for (const match of pathMatches) {
      const originalId = match[1];

      // Auth yo'q holda faqat UUID (numeric path ID — public bo'lishi mumkin)
      if (!hasAuth && /^\d+$/.test(originalId)) continue;

      const testKey = `path:${page.url}:${originalId}`;
      if (tested.has(testKey)) continue;
      tested.add(testKey);

      let baseRes: { body: string; status: number };
      try {
        const r = await axios.get(page.url, {
          timeout: 8_000,
          validateStatus: () => true,
          headers: requestHeaders,
          transformResponse: [(d) => d],
        });
        baseRes = { body: String(r.data), status: r.status };
      } catch {
        continue;
      }

      if (baseRes.status >= 400) continue;

      for (const altId of generateAltIds(originalId).slice(0, 3)) {
        const altUrl = page.url.replace(
          new RegExp(`/(${escapeRegex(originalId)})(/|$)`),
          `/${altId}$2`,
        );
        if (altUrl === page.url) continue;

        try {
          const altR = await axios.get(altUrl, {
            timeout: 8_000,
            validateStatus: () => true,
            headers: requestHeaders,
            transformResponse: [(d) => d],
          });
          const altRes = { body: String(altR.data), status: altR.status };

          if (detectIdorFromResponses(baseRes, altRes, originalId, altId)) {
            findings.push({
              scanId: "",
              type: "idor",
              severity: hasAuth ? "high" : "medium",
              title: `IDOR in URL path — ID ${originalId} can access other records`,
              rawEvidence: {
                originalUrl: page.url,
                altUrl,
                originalId,
                accessedId: altId,
                originalStatus: baseRes.status,
                altStatus: altRes.status,
                originalLength: baseRes.body.length,
                altLength: altRes.body.length,
                authenticated: !!hasAuth,
                detectionMethod: "path-id-manipulation",
              },
              cvssScore: hasAuth ? 8.5 : 5.3,
              cweId: "CWE-639",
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

function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

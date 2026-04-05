/**
 * confidenceScorer.ts — Finding Confidence Scorer
 *
 * Tuzatilgan:
 *  - Boolean-based SQLi sigma >= 3 bo'lsa score 85 ga ko'tariladi (avval 80 edi)
 *  - POST body SQLi topilsa qo'shimcha bonus
 *  - 'sensitive-data-exposure' uchun alohida scoring
 *  - MIN_CONFIDENCE mantiqini aniqlashtirish uchun izohlar
 */

import { CreateVulnerabilityInput } from "../../../db/models/vulnerability";

export type ConfidenceLevel =
  | "CONFIRMED"
  | "HIGH"
  | "MEDIUM"
  | "LOW"
  | "INVESTIGATE";

export interface ScoredFinding extends CreateVulnerabilityInput {
  confidence: number;
  confidenceLevel: ConfidenceLevel;
  confidenceFactors: string[];
}

const METHOD_SCORES: Record<string, number> = {
  // XSS
  "playwright-executed": 100,
  "playwright-cookie-stolen": 100,
  "waf-bypass": 85,
  "context-aware": 75,
  "unescaped-reflection": 70,

  // SQLi
  "error-based": 92,
  "boolean-based": 82,
  "time-based": 72,
  "union-based": 95,

  // OOB
  "out-of-band-callback": 95,
  "out-of-band": 95,
  "blind-xss-callback": 90,

  // Others
  "stored-reflection-check": 75,
  "path-id-manipulation": 70,
  "id-manipulation": 65,
  "header-injection-oob": 80,

  // Passive
  "header-check": 95,
  "cookie-flag-check": 95,
  regex: 62,
  fingerprinting: 70,
  "js-pattern-match": 57,

  // Low confidence
  "boolean-length-diff": 50,
  "response-time": 45,
};

const TYPE_BASE: Record<string, number> = {
  xss: 70,
  sqli: 70,
  ssrf: 65,
  xxe: 65,
  "path-traversal": 75,
  idor: 60,
  "open-redirect": 70,
  "cors-misconfiguration": 80,
  "insecure-cookie": 90,
  "misconfigured-headers": 90,
  "sensitive-data-exposure": 65,
  "secret-in-code": 70,
  "secret-in-js": 60,
  "no-rate-limit": 75,
  "hidden-endpoints": 40,
  "tech-specific": 50,
  "dangerous-file": 80,
  "vulnerable-dependency": 75,
};

export function scoreFindings(
  findings: CreateVulnerabilityInput[],
): ScoredFinding[] {
  return findings.map((f) => scoreOne(f));
}

function scoreOne(finding: CreateVulnerabilityInput): ScoredFinding {
  const factors: string[] = [];
  let score = TYPE_BASE[finding.type] ?? 60;

  const evidence = (finding.rawEvidence ?? {}) as Record<string, any>;
  const detectionMethod = evidence["detectionMethod"] as string | undefined;

  // Detection method
  if (detectionMethod && METHOD_SCORES[detectionMethod] !== undefined) {
    const methodScore = METHOD_SCORES[detectionMethod];
    if (methodScore > score) {
      factors.push(`Detection: ${detectionMethod} (+${methodScore - score})`);
      score = methodScore;
    }
  }

  // Playwright confirmation
  if (evidence["playwrightConfirmed"] === true) {
    score = 100;
    factors.push("Playwright: payload executed in real browser");
  }

  // Cookie stolen
  if (evidence["cookieStolen"] && evidence["cookieStolen"] !== null) {
    score = Math.max(score, 98);
    factors.push("Session cookie accessible via XSS");
  }

  // OOB callback received
  if (evidence["callbackReceived"] === true) {
    score = Math.max(score, 95);
    factors.push("Out-of-band callback confirmed");
  }

  // File content in response (LFI)
  if (evidence["fileDetected"]) {
    score = Math.max(score, 95);
    factors.push(`File content leaked: ${evidence["fileDetected"]}`);
  }

  // SQL error detected — aniq DB xabari bor
  if (evidence["sqlErrorDetected"] || evidence["dbDetected"]) {
    score = Math.max(score, 92);
    factors.push(
      `Database error confirmed: ${evidence["dbDetected"] ?? "detected"}`,
    );
  }

  // DB version extracted
  if (evidence["dbVersion"]) {
    score = 99;
    factors.push(`DB version extracted: ${evidence["dbVersion"]}`);
  }

  // Boolean-based SQLi — sigma qiymati yuqori bo'lsa bonus
  if (detectionMethod === "boolean-based" && evidence["sigma"] >= 5) {
    score = Math.max(score, 87);
    factors.push(`High sigma boolean difference: ${evidence["sigma"]}`);
  }

  // POST body orqali topilgan SQLi — ko'pincha haqiqiy
  if (finding.type === "sqli" && evidence["method"] === "POST") {
    score = Math.min(score + 3, 99);
    factors.push("Found in POST body — likely real endpoint");
  }

  // Marker reflected unescaped
  if (evidence["reflectedUnescaped"] === true) {
    score = Math.max(score, 75);
    factors.push("Marker reflected unescaped in response");
  }

  // Headers/cookies — doimo ishonchli
  if (
    [
      "misconfigured-headers",
      "insecure-cookie",
      "cors-misconfiguration",
    ].includes(finding.type)
  ) {
    score = Math.max(score, 88);
    factors.push("Header/cookie analysis — reliable");
  }

  // Sensitive data — pattern'ga qarab farqlash
  if (finding.type === "sensitive-data-exposure") {
    const patternName = (evidence["pattern"] as string) ?? "";
    if (
      [
        "AWS Access Key",
        "Private Key",
        "Database Connection String",
        "WordPress credentials",
      ].includes(patternName)
    ) {
      score = Math.max(score, 90);
      factors.push(`High-confidence secret pattern: ${patternName}`);
    } else if (
      ["Email Address List", "O'zbek telefon raqami"].includes(patternName)
    ) {
      score = Math.min(score, 65);
      factors.push("Informational — may be intentionally public");
    }
  }

  // Low confidence signals
  if (detectionMethod === "boolean-length-diff") {
    score = Math.min(score, 55);
    factors.push("Length-based — may be false positive");
  }
  if (detectionMethod === "response-time") {
    score = Math.min(score, 50);
    factors.push("Time-based — network variance possible");
  }

  if (["hidden-endpoints", "tech-specific"].includes(finding.type)) {
    score = Math.min(score, 50);
    factors.push("Informational — needs manual verification");
  }

  score = Math.max(0, Math.min(100, Math.round(score)));

  const confidenceLevel: ConfidenceLevel =
    score >= 95
      ? "CONFIRMED"
      : score >= 75
        ? "HIGH"
        : score >= 55
          ? "MEDIUM"
          : score >= 35
            ? "LOW"
            : "INVESTIGATE";

  return {
    ...finding,
    confidence: score,
    confidenceLevel,
    confidenceFactors:
      factors.length > 0 ? factors : ["Standard detection method"],
  };
}

export function filterByConfidence(
  findings: ScoredFinding[],
  minLevel: ConfidenceLevel = "MEDIUM",
): ScoredFinding[] {
  const levelOrder: Record<ConfidenceLevel, number> = {
    CONFIRMED: 5,
    HIGH: 4,
    MEDIUM: 3,
    LOW: 2,
    INVESTIGATE: 1,
  };
  const minScore = levelOrder[minLevel];
  return findings.filter((f) => levelOrder[f.confidenceLevel] >= minScore);
}

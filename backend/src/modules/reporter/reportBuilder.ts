import Anthropic from '@anthropic-ai/sdk';
import { query } from '../../db/client';
import { VulnerabilityModel } from '../../db/models/vulnerability';
import { ScanModel } from '../../db/models/scan';
import { UserModel } from '../../db/models/user';
import { env } from '../../config/env';
import { aiLogger } from '../../config/logger';
import { v4 as uuidv4 } from 'uuid';
import { ReportStorage } from '../storage/storageService';

export interface Report {
  id:                string;
  scan_id:           string;
  executive_summary: string;
  risk_score:        number;
  vuln_counts:       Record<string, number>;
  created_at:        Date;
}

function getClient(userApiKey?: string | null, aiMode?: string | null): Anthropic {
  if (aiMode === 'premium') return new Anthropic({ apiKey: env.ANTHROPIC_API_KEY });
  if (userApiKey?.startsWith('sk-ant-')) return new Anthropic({ apiKey: userApiKey });
  return new Anthropic({ apiKey: env.ANTHROPIC_API_KEY });
}

export class ReportBuilder {

  static async generate(scanId: string): Promise<Report> {
    aiLogger.info({ scanId }, 'Generating report');

    const [scan, vulnerabilities, counts] = await Promise.all([
      ScanModel.findById(scanId),
      VulnerabilityModel.findByScan(scanId),
      VulnerabilityModel.countBySeverity(scanId),
    ]);

    if (!scan) throw new Error(`Scan ${scanId} not found`);

    // Get user's API key if available
    const [userApiKey, userRecord] = await Promise.all([
      scan.user_id ? UserModel.getAnthropicKey(scan.user_id).catch(() => null) : Promise.resolve(null),
      scan.user_id ? UserModel.findById(scan.user_id).catch(() => null) : Promise.resolve(null),
    ]);
    const aiMode = userRecord?.ai_mode ?? 'free';

    // free rejimda AI summary yo'q — fallback ishlatamiz
    if (aiMode === 'free') {
      const counts = await VulnerabilityModel.countBySeverity(scanId);
      const riskScore = calculateRiskScore(counts);
      const summary = buildFallbackSummary(
        scan.target_url ?? scan.target_repo ?? 'target', counts, riskScore
      );
      const rows = await query<Report>(
        `INSERT INTO reports (id, scan_id, executive_summary, risk_score, vuln_counts)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (scan_id) DO UPDATE SET
           executive_summary = EXCLUDED.executive_summary,
           risk_score        = EXCLUDED.risk_score,
           vuln_counts       = EXCLUDED.vuln_counts
         RETURNING *`,
        [uuidv4(), scanId, summary, riskScore, JSON.stringify(counts)]
      );
      return rows[0];
    }

    const riskScore = calculateRiskScore(counts);

    // Generate summary — fallback if API unavailable
    let summary: string;
    try {
      summary = await generateExecutiveSummary(
        scan, vulnerabilities, counts, riskScore, userApiKey, aiMode
      );
    } catch {
      summary = buildFallbackSummary(
        scan.target_url ?? scan.target_repo ?? 'target',
        counts, riskScore
      );
    }

    const rows = await query<Report>(
      `INSERT INTO reports (id, scan_id, executive_summary, risk_score, vuln_counts)
       VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (scan_id) DO UPDATE SET
         executive_summary = EXCLUDED.executive_summary,
         risk_score        = EXCLUDED.risk_score,
         vuln_counts       = EXCLUDED.vuln_counts
       RETURNING *`,
      [uuidv4(), scanId, summary, riskScore, JSON.stringify(counts)]
    );

    aiLogger.info({ scanId, riskScore }, 'Report generated');
    return rows[0];
  }
}

function calculateRiskScore(counts: Record<string, number>): number {
  const score =
    (counts.critical ?? 0) * 40 +
    (counts.high     ?? 0) * 20 +
    (counts.medium   ?? 0) * 10 +
    (counts.low      ?? 0) *  5;
  return Math.min(100, score);
}

function buildFallbackSummary(
  target: string,
  counts: Record<string, number>,
  riskScore: number
): string {
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  if (total === 0) {
    return `${target} skanida zaifliklar topilmadi. Risk ball: ${riskScore}/100.`;
  }
  const parts: string[] = [];
  if (counts.critical) parts.push(`${counts.critical} ta kritik`);
  if (counts.high)     parts.push(`${counts.high} ta yuqori`);
  if (counts.medium)   parts.push(`${counts.medium} ta o'rtacha`);
  if (counts.low)      parts.push(`${counts.low} ta past`);

  return `${target} skanida jami ${total} ta zaiflik topildi: ${parts.join(', ')}. `
    + `Umumiy risk ball: ${riskScore}/100. `
    + `${riskScore >= 70 ? 'Kritik muammolar zudlik bilan hal qilinishi kerak.' : riskScore >= 40 ? 'Topilgan zaifliklarni imkon qadar tezroq tuzating.' : 'Zaifliklar rejali tarzda tuzatilishi tavsiya etiladi.'}`;
}

async function generateExecutiveSummary(
  scan: any,
  vulnerabilities: any[],
  counts: Record<string, number>,
  riskScore: number,
  userApiKey?: string | null,
  aiMode?: string | null
): Promise<string> {
  const total = Object.values(counts).reduce((a, b) => a + b, 0);

  if (total === 0) {
    return buildFallbackSummary(scan.target_url ?? scan.target_repo ?? 'target', counts, riskScore);
  }

  const client = getClient(userApiKey, aiMode);

  const response = await client.messages.create({
    model:      'claude-haiku-4-5-20251001', // Hisobot uchun Haiku yetarli va tez
    max_tokens: 300,
    messages: [{
      role: 'user',
      content: `Security scan executive summary (3 sentences max, plain language):

Target: ${scan.target_url ?? scan.target_repo}
Risk Score: ${riskScore}/100
Findings: Critical:${counts.critical??0} High:${counts.high??0} Medium:${counts.medium??0} Low:${counts.low??0}
Top issues: ${vulnerabilities.slice(0, 3).map(v => v.type).join(', ')}

Write for a business owner. Be direct about risk and what to fix first.`,
    }],
  });

  return (response.content
    .filter((b: any) => b.type === 'text')
    .map((b: any) => b.text)
    .join('') || buildFallbackSummary(scan.target_url ?? scan.target_repo ?? 'target', counts, riskScore));
}

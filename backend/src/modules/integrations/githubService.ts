/**
 * GitHub Issues Integration Service
 *
 * Zaifliklarni GitHub Issue'ga aylantirish.
 * Developer workflow'ga tabiiy integratsiya:
 *   - Label: security, severity:critical
 *   - Assignee sozlanishi mumkin
 *   - Markdown formatlash
 *   - Issue yopilsa vulnerability "fixed" belgilanadi (webhook orqali)
 */

import { Vulnerability } from '../../db/models/vulnerability';
import { logger } from '../../config/logger';

export interface GitHubConfig {
  owner:    string;   // github username yoki org
  repo:     string;   // repository nomi
  token:    string;   // Personal Access Token (decrypt qilingan)
  labels?:  string[];
  assignee?: string;
}

export interface GitHubIssue {
  number: number;
  url:    string;
  id:     number;
}

const SEVERITY_EMOJI: Record<string, string> = {
  critical: '🔴',
  high:     '🟠',
  medium:   '🟡',
  low:      '🔵',
  info:     '⚪',
};

function buildMarkdown(vuln: Vulnerability): string {
  const emoji = SEVERITY_EMOJI[vuln.severity] ?? '⚪';

  let md = `## ${emoji} ${vuln.type.toUpperCase()} — ${vuln.severity.toUpperCase()}\n\n`;
  md += `| Maydon | Qiymat |\n|--------|--------|\n`;
  md += `| **CVSS** | ${vuln.cvss_score ?? 'N/A'} |\n`;
  md += `| **CWE** | ${vuln.cwe_id ?? 'N/A'} |\n`;
  md += `| **Skan ID** | \`${vuln.scan_id}\` |\n\n`;

  if (vuln.analysis?.explanation) {
    md += `### Zaiflik haqida\n${vuln.analysis.explanation}\n\n`;
  }

  if (vuln.analysis?.root_cause) {
    md += `### Asosiy sabab\n${vuln.analysis.root_cause}\n\n`;
  }

  if (vuln.analysis?.real_world_impact) {
    md += `### Haqiqiy xavf\n> ${vuln.analysis.real_world_impact}\n\n`;
  }

  if (vuln.analysis?.remediation_plan) {
    md += `### Tuzatish yo'li\n${vuln.analysis.remediation_plan}\n\n`;
  }

  // Evidence
  md += `### Dalil (Evidence)\n\`\`\`json\n${JSON.stringify(vuln.raw_evidence, null, 2).slice(0, 1500)}\n\`\`\`\n\n`;

  // Kod fixi
  if (vuln.analysis?.code_fix) {
    const fix = vuln.analysis.code_fix;
    md += `### Kod tuzatishi\n\n`;
    md += `**Muammo:**\n\`\`\`${fix.language}\n${fix.before}\n\`\`\`\n\n`;
    md += `**Yechim:**\n\`\`\`${fix.language}\n${fix.after}\n\`\`\`\n\n`;
    md += `> ${fix.explanation}\n\n`;
  }

  md += `---\n*AI Security Copilot tomonidan avtomatik yaratildi*`;
  return md;
}

function buildLabels(vuln: Vulnerability, extraLabels: string[] = []): string[] {
  const labels = [
    'security',
    'scanner-auto',
    `severity:${vuln.severity}`,
  ];

  // Zaiflik turiga label
  const typeLabel = vuln.type.replace(/[^a-z0-9-]/gi, '-').toLowerCase();
  labels.push(`type:${typeLabel}`);

  return [...new Set([...labels, ...extraLabels])];
}

export class GitHubService {
  private baseUrl = 'https://api.github.com';
  private headers: Record<string, string>;

  constructor(private config: GitHubConfig) {
    this.headers = {
      'Authorization': `Bearer ${config.token}`,
      'Accept':        'application/vnd.github.v3+json',
      'Content-Type':  'application/json',
      'X-GitHub-Api-Version': '2022-11-28',
    };
  }

  // Ulanishni tekshirish
  async testConnection(): Promise<{ ok: boolean; user?: string; repoName?: string; error?: string }> {
    try {
      const [userRes, repoRes] = await Promise.all([
        fetch(`${this.baseUrl}/user`, { headers: this.headers }),
        fetch(`${this.baseUrl}/repos/${this.config.owner}/${this.config.repo}`, { headers: this.headers }),
      ]);

      if (!userRes.ok) return { ok: false, error: 'Token noto\'g\'ri yoki muddati o\'tgan' };
      if (!repoRes.ok) return { ok: false, error: `Repo topilmadi: ${this.config.owner}/${this.config.repo}` };

      const userData = await userRes.json() as any;
      const repoData = await repoRes.json() as any;

      return {
        ok:       true,
        user:     userData.login,
        repoName: repoData.full_name,
      };
    } catch (err: any) {
      return { ok: false, error: err.message };
    }
  }

  // Labels yaratish (mavjud bo'lmasa)
  async ensureLabels(labels: string[]): Promise<void> {
    const existingRes  = await fetch(
      `${this.baseUrl}/repos/${this.config.owner}/${this.config.repo}/labels?per_page=100`,
      { headers: this.headers }
    );
    const existingData = await existingRes.json() as any[];
    const existingSet  = new Set(existingData.map((l: any) => l.name));

    const colorMap: Record<string, string> = {
      'security':            'e11d48',
      'scanner-auto':        '8b5cf6',
      'severity:critical':   'dc2626',
      'severity:high':       'ea580c',
      'severity:medium':     'ca8a04',
      'severity:low':        '2563eb',
      'severity:info':       '6b7280',
    };

    for (const label of labels) {
      if (existingSet.has(label)) continue;
      await fetch(
        `${this.baseUrl}/repos/${this.config.owner}/${this.config.repo}/labels`,
        {
          method:  'POST',
          headers: this.headers,
          body:    JSON.stringify({
            name:  label,
            color: colorMap[label] ?? '6b7280',
          }),
        }
      ).catch(() => {}); // Label yaratish xatosi asosiy oqimni to'xtatmasin
    }
  }

  // Zaiflikdan GitHub Issue yaratish
  async createIssue(vuln: Vulnerability): Promise<GitHubIssue> {
    const labels = buildLabels(vuln, this.config.labels);

    // Labels ta'minlash
    await this.ensureLabels(labels);

    const issueData: Record<string, any> = {
      title:  `[Security] ${vuln.title}`.slice(0, 255),
      body:   buildMarkdown(vuln),
      labels,
    };

    if (this.config.assignee) {
      issueData.assignees = [this.config.assignee];
    }

    const res  = await fetch(
      `${this.baseUrl}/repos/${this.config.owner}/${this.config.repo}/issues`,
      { method: 'POST', headers: this.headers, body: JSON.stringify(issueData) }
    );
    const data = await res.json() as any;

    if (!res.ok) {
      throw new Error(`GitHub Issue yaratishda xato: ${data.message ?? 'Noma\'lum xato'}`);
    }

    logger.info({ issueNumber: data.number, vulnId: vuln.id }, 'GitHub Issue yaratildi');

    return {
      number: data.number,
      url:    data.html_url,
      id:     data.id,
    };
  }

  // Issue yopish (zaiflik tuzatilganda)
  async closeIssue(issueNumber: number, comment?: string): Promise<void> {
    if (comment) {
      await fetch(
        `${this.baseUrl}/repos/${this.config.owner}/${this.config.repo}/issues/${issueNumber}/comments`,
        { method: 'POST', headers: this.headers, body: JSON.stringify({ body: comment }) }
      );
    }

    await fetch(
      `${this.baseUrl}/repos/${this.config.owner}/${this.config.repo}/issues/${issueNumber}`,
      { method: 'PATCH', headers: this.headers, body: JSON.stringify({ state: 'closed' }) }
    );
  }
}

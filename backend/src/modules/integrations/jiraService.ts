/**
 * Jira Integration Service
 *
 * Zaifliklarni Jira ticket'ga aylantirish.
 * Severity → Priority mapping:
 *   critical → Highest
 *   high     → High
 *   medium   → Medium
 *   low      → Low
 *   info     → Lowest
 *
 * Ticket tarkibi:
 *   - Sarlavha: [SC] XSS topildi — login sahifasi
 *   - Tavsif: AI tushuntirish + evidence
 *   - Label: security, scanner-auto, severity-critical
 *   - Prioritet: severity ga mos
 */

import { Vulnerability } from '../../db/models/vulnerability';
import { logger } from '../../config/logger';

export interface JiraConfig {
  host:       string;   // https://company.atlassian.net
  email:      string;
  token:      string;   // API token (decrypt qilingan)
  projectKey: string;   // PROJ
  issueType:  string;   // Bug, Task, Story
}

export interface JiraIssue {
  key:  string;   // PROJ-123
  url:  string;
  id:   string;
}

const SEVERITY_TO_PRIORITY: Record<string, string> = {
  critical: 'Highest',
  high:     'High',
  medium:   'Medium',
  low:      'Low',
  info:     'Lowest',
};

const SEVERITY_TO_LABEL: Record<string, string> = {
  critical: 'severity-critical',
  high:     'severity-high',
  medium:   'severity-medium',
  low:      'severity-low',
  info:     'severity-info',
};

function buildDescription(vuln: Vulnerability): object {
  // Jira Atlassian Document Format (ADF)
  const sections: any[] = [];

  const addHeading = (text: string, level = 3) => sections.push({
    type: 'heading',
    attrs: { level },
    content: [{ type: 'text', text }],
  });

  const addParagraph = (text: string) => sections.push({
    type: 'paragraph',
    content: [{ type: 'text', text }],
  });

  const addCode = (text: string) => sections.push({
    type: 'codeBlock',
    attrs: { language: 'text' },
    content: [{ type: 'text', text }],
  });

  // Asosiy ma'lumot
  addHeading('Zaiflik haqida', 2);
  addParagraph(`Tur: ${vuln.type.toUpperCase()} | Jiddiylik: ${vuln.severity.toUpperCase()} | CVSS: ${vuln.cvss_score ?? 'N/A'} | CWE: ${vuln.cwe_id ?? 'N/A'}`);

  // AI tahlil
  if (vuln.analysis?.explanation) {
    addHeading('AI Tushuntirish');
    addParagraph(vuln.analysis.explanation);
  }

  if (vuln.analysis?.root_cause) {
    addHeading('Asosiy sabab');
    addParagraph(vuln.analysis.root_cause);
  }

  if (vuln.analysis?.real_world_impact) {
    addHeading('Haqiqiy xavf');
    addParagraph(vuln.analysis.real_world_impact);
  }

  if (vuln.analysis?.remediation_plan) {
    addHeading('Tuzatish yo\'li');
    addParagraph(vuln.analysis.remediation_plan);
  }

  // Evidence
  addHeading('Dalil (Evidence)');
  addCode(JSON.stringify(vuln.raw_evidence, null, 2).slice(0, 2000));

  // Kod fixi
  if (vuln.analysis?.code_fix) {
    const fix = vuln.analysis.code_fix;
    addHeading(`Kod tuzatishi (${fix.language})`);
    addParagraph('Muammo:');
    addCode(fix.before);
    addParagraph('Yechim:');
    addCode(fix.after);
    addParagraph(fix.explanation);
  }

  addHeading('Manbaa');
  addParagraph(`AI Security Copilot tomonidan avtomatik topildi. Scan ID: ${vuln.scan_id}`);

  return {
    type:    'doc',
    version: 1,
    content: sections,
  };
}

export class JiraService {
  private baseUrl: string;
  private headers: Record<string, string>;

  constructor(private config: JiraConfig) {
    this.baseUrl = `${config.host.replace(/\/$/, '')}/rest/api/3`;
    const credentials = Buffer.from(`${config.email}:${config.token}`).toString('base64');
    this.headers = {
      'Authorization': `Basic ${credentials}`,
      'Content-Type':  'application/json',
      'Accept':        'application/json',
    };
  }

  // Ulanishni tekshirish
  async testConnection(): Promise<{ ok: boolean; user?: string; error?: string }> {
    try {
      const res  = await fetch(`${this.baseUrl}/myself`, { headers: this.headers });
      const data = await res.json() as any;
      if (res.ok) {
        return { ok: true, user: data.displayName ?? data.emailAddress };
      }
      return { ok: false, error: data.errorMessages?.[0] ?? 'Ulanish xatosi' };
    } catch (err: any) {
      return { ok: false, error: err.message };
    }
  }

  // Loyihani tekshirish
  async getProject(): Promise<{ ok: boolean; name?: string; error?: string }> {
    try {
      const res  = await fetch(`${this.baseUrl}/project/${this.config.projectKey}`, { headers: this.headers });
      const data = await res.json() as any;
      if (res.ok) return { ok: true, name: data.name };
      return { ok: false, error: `Loyiha topilmadi: ${this.config.projectKey}` };
    } catch (err: any) {
      return { ok: false, error: err.message };
    }
  }

  // Zaiflikdan Jira ticket yaratish
  async createIssue(vuln: Vulnerability, scanUrl?: string): Promise<JiraIssue> {
    const priority = SEVERITY_TO_PRIORITY[vuln.severity] ?? 'Medium';
    const label    = SEVERITY_TO_LABEL[vuln.severity] ?? 'severity-medium';

    const issueData = {
      fields: {
        project:     { key: this.config.projectKey },
        summary:     `[SC] ${vuln.title}`.slice(0, 255),
        issuetype:   { name: this.config.issueType || 'Bug' },
        priority:    { name: priority },
        description: buildDescription(vuln),
        labels:      ['security', 'scanner-auto', label],
      },
    };

    const res  = await fetch(`${this.baseUrl}/issue`, {
      method:  'POST',
      headers: this.headers,
      body:    JSON.stringify(issueData),
    });
    const data = await res.json() as any;

    if (!res.ok) {
      const errMsg = data.errors
        ? Object.values(data.errors).join(', ')
        : (data.errorMessages?.[0] ?? 'Jira xatosi');
      throw new Error(`Jira ticket yaratishda xato: ${errMsg}`);
    }

    logger.info({ issueKey: data.key, vulnId: vuln.id }, 'Jira ticket yaratildi');

    return {
      key: data.key,
      url: `${this.config.host}/browse/${data.key}`,
      id:  data.id,
    };
  }

  // Ticket holatini yangilash
  async updateIssueStatus(issueKey: string, status: 'in_progress' | 'resolved' | 'closed'): Promise<void> {
    // Transitions olish
    const transRes  = await fetch(`${this.baseUrl}/issue/${issueKey}/transitions`, { headers: this.headers });
    const transData = await transRes.json() as any;

    const targetName: Record<string, string[]> = {
      in_progress: ['In Progress', 'In Development', 'Doing'],
      resolved:    ['Resolved', 'Done', 'Fixed'],
      closed:      ['Closed', 'Done', 'Complete'],
    };

    const transition = transData.transitions?.find((t: any) =>
      targetName[status]?.some(n => t.name.toLowerCase().includes(n.toLowerCase()))
    );

    if (!transition) return;

    await fetch(`${this.baseUrl}/issue/${issueKey}/transitions`, {
      method:  'POST',
      headers: this.headers,
      body:    JSON.stringify({ transition: { id: transition.id } }),
    });
  }
}

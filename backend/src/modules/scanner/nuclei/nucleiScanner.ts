/**
 * Nuclei Scanner Integration
 * ProjectDiscovery Nuclei engine orqali 8000+ template bilan skan
 */

import { execFile } from 'child_process';
import { promisify } from 'util';
import * as fs from 'fs';
import * as path from 'path';
import { scanLogger } from '../../../config/logger';
import { CreateVulnerabilityInput } from '../../../db/models/vulnerability';

const execFileAsync = promisify(execFile);

// Nuclei JSON output formati
interface NucleiResult {
  template:      string;
  'template-id': string;
  info: {
    name:        string;
    severity:    'critical' | 'high' | 'medium' | 'low' | 'info' | 'unknown';
    description?: string;
    tags?:       string[];
    reference?:  string[];
    metadata?: {
      cvss_score?: number;
      cve_id?:     string;
      cwe_id?:     string;
    };
  };
  type:          string;
  host:          string;
  matched_at:    string;
  extracted_results?: string[];
  request?:      string;
  response?:     string;
  'curl-command'?: string;
  timestamp:     string;
}

// Severity mapping
const SEVERITY_MAP: Record<string, CreateVulnerabilityInput['severity']> = {
  critical: 'critical',
  high:     'high',
  medium:   'medium',
  low:      'low',
  info:     'info',
  unknown:  'info',
};

// Nuclei binary yo'li
function getNucleiBinary(): string {
  const candidates = [
    '/usr/local/bin/nuclei',
    '/usr/bin/nuclei',
    process.env.NUCLEI_BIN ?? '',
  ];
  return candidates.find(p => p && fs.existsSync(p)) ?? 'nuclei';
}

// Templates yo'li
function getTemplatesPath(): string {
  return process.env.NUCLEI_TEMPLATES_PATH
    ?? path.join(process.env.HOME ?? '/root', 'nuclei-templates');
}

export interface NucleiScanOptions {
  severity?:   ('critical' | 'high' | 'medium' | 'low' | 'info')[];
  tags?:       string[];
  templates?:  string[];   // Muayyan template papkalar
  timeout?:    number;     // Sekund
  rateLimit?:  number;     // Sekund da nechta so'rov
  scanId:      string;
}

export class NucleiScanner {

  static isAvailable(): boolean {
    try {
      const binary = getNucleiBinary();
      return fs.existsSync(binary) || binary === 'nuclei';
    } catch {
      return false;
    }
  }

  static async scan(
    targetUrl: string,
    options: NucleiScanOptions
  ): Promise<CreateVulnerabilityInput[]> {

    const binary = getNucleiBinary();
    const templatesPath = getTemplatesPath();

    // Default sozlamalar
    const severity   = options.severity ?? ['critical', 'high', 'medium'];
    const timeout    = options.timeout  ?? 120;
    const rateLimit  = options.rateLimit ?? 50;

    // Nuclei argumentlari
    const args: string[] = [
      '-u',          targetUrl,
      '-j',                        // JSON output
      '-silent',                   // faqat natijalar
      '-no-color',
      '-timeout',    String(timeout),
      '-rate-limit', String(rateLimit),
      '-severity',   severity.join(','),
      '-stats-json',
    ];

    // Templates papka
    if (options.templates?.length) {
      for (const t of options.templates) {
        args.push('-t', path.join(templatesPath, t));
      }
    } else {
      args.push('-ud', templatesPath);
    }

    // Muayyan tags
    if (options.tags?.length) {
      args.push('-tags', options.tags.join(','));
    }

    scanLogger.info({
      scanId:   options.scanId,
      target:   targetUrl,
      severity,
      binary,
    }, 'Nuclei scan starting');

    let stdout = '';
    try {
      const result = await execFileAsync(binary, args, {
        timeout: (timeout + 30) * 1000,
        maxBuffer: 50 * 1024 * 1024, // 50MB
        env: {
          ...process.env,
          HOME: process.env.HOME ?? '/app',
        },
      });
      stdout = result.stdout;
    } catch (err: any) {
      // Nuclei xato kodini check qilamiz
      // exit code 0 = natija yo'q, 1 = natija bor, 2+ = haqiqiy xato
      if (err.code === 1 || err.code === 0) {
        stdout = err.stdout ?? '';
      } else if (err.code === 'ENOENT') {
        scanLogger.warn({ scanId: options.scanId }, 'Nuclei binary topilmadi — o\'tkazib yuborildi');
        return [];
      } else {
        scanLogger.error({ scanId: options.scanId, err: err.message }, 'Nuclei scan failed');
        return [];
      }
    }

    // JSON natijalarni parse qilamiz
    const findings: CreateVulnerabilityInput[] = [];
    const lines = stdout.split('\n').filter(l => l.trim().startsWith('{'));

    for (const line of lines) {
      try {
        const r: NucleiResult = JSON.parse(line);

        // Stats liniyalarini o'tkazib yuboramiz
        if (!r.info?.name) continue;

        const severity = SEVERITY_MAP[r.info.severity] ?? 'info';
        const meta     = r.info.metadata ?? {};

        findings.push({
          scanId:    options.scanId,
          type:      `nuclei-${r.type ?? r['template-id']}`,
          severity,
          title:     r.info.name,
          cvssScore: meta.cvss_score ?? cvssFromSeverity(severity),
          cweId:     meta.cwe_id ?? cweFromType(r.type),
          rawEvidence: {
            nucleiTemplateId:  r['template-id'],
            nucleiTemplateName: r.info.name,
            matchedAt:         r.matched_at,
            host:              r.host,
            description:       r.info.description,
            tags:              r.info.tags,
            extractedResults:  r.extracted_results,
            request:           r.request?.slice(0, 500),
            response:          r.response?.slice(0, 500),
            curlCommand:       r['curl-command'],
            cveId:             meta.cve_id,
            reference:         r.info.reference,
            detectionMethod:   'nuclei-template',
            confidence:        85,
            confidenceLevel:   'HIGH',
          },
        });
      } catch { /* skip malformed JSON */ }
    }

    scanLogger.info({
      scanId:   options.scanId,
      target:   targetUrl,
      found:    findings.length,
    }, 'Nuclei scan complete');

    return findings;
  }
}

function cvssFromSeverity(s: string): number {
  return { critical: 9.5, high: 7.5, medium: 5.0, low: 3.0, info: 1.0 }[s] ?? 5.0;
}

function cweFromType(type: string): string {
  const map: Record<string, string> = {
    'http':    'CWE-200',
    'dns':     'CWE-200',
    'file':    'CWE-200',
    'ssl':     'CWE-295',
    'tcp':     'CWE-200',
    'network': 'CWE-200',
  };
  return map[type] ?? 'CWE-200';
}

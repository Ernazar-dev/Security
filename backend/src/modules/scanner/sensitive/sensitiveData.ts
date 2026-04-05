/**
 * sensitiveData.ts — Sensitive Data Exposure Scanner
 *
 * Tuzatilgan:
 *  - Password in Source: bo'sh qiymat, null, placeholder'lar istisno qilindi
 *  - phpMyAdmin pattern o'chirildi (false positive — zaiflik emas)
 *  - Email: ko'proq false positive filtri
 *  - Telefon: severity low ga tushirildi (public saytlarda normal)
 *  - getRandomUserAgent() ishlatiladi
 */

import axios from 'axios';
import { DiscoveredPage } from '../../discovery/crawler';
import { CreateVulnerabilityInput } from '../../../db/models/vulnerability';
import { Scanner } from '../scannerRegistry';
import { getRandomUserAgent } from '../scannerUtils';

interface DataPattern {
  name: string;
  pattern: RegExp;
  severity: 'critical' | 'high' | 'medium' | 'low';
  cvssScore: number;
  cweId: string;
  description: string;
}

const SENSITIVE_PATTERNS: DataPattern[] = [
  {
    name: 'AWS Access Key',
    pattern: /AKIA[0-9A-Z]{16}/g,
    severity: 'critical', cvssScore: 9.8, cweId: 'CWE-312',
    description: 'AWS Access Key ID exposed in page source',
  },
  {
    name: 'Private Key',
    pattern: /-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----/g,
    severity: 'critical', cvssScore: 9.8, cweId: 'CWE-312',
    description: 'Private cryptographic key exposed in page source',
  },
  {
    name: 'API Key / Token',
    pattern: /(?:api[_-]?key|apikey|api[_-]?token|access[_-]?token|auth[_-]?token)\s*[:=]\s*["']([A-Za-z0-9_\-]{20,64})["']/gi,
    severity: 'high', cvssScore: 7.5, cweId: 'CWE-312',
    description: 'API key or token exposed in HTML/JavaScript source',
  },
  {
    name: 'JWT Token',
    pattern: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
    severity: 'high', cvssScore: 7.5, cweId: 'CWE-312',
    description: 'JWT token exposed in page source — may contain user data',
  },
  {
    name: 'Database Connection String',
    pattern: /(?:mongodb|postgresql|mysql|redis):\/\/[^\s"'<>]+/gi,
    severity: 'critical', cvssScore: 9.1, cweId: 'CWE-312',
    description: 'Database connection string with credentials exposed',
  },
  {
    name: 'Email Address List',
    pattern: /\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Z|a-z]{2,}\b/g,
    severity: 'low', cvssScore: 3.7, cweId: 'CWE-200',
    description: 'Email addresses exposed in page source',
  },
  {
    name: 'Internal IP Address',
    pattern: /\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b/g,
    severity: 'medium', cvssScore: 5.3, cweId: 'CWE-200',
    description: 'Internal IP addresses exposed in page source',
  },
  // O'zbek/MDH saytlarga xos
  {
    name: "O'zbek shaxsiy ID (JSHSHIR)",
    // Aniqlashtrildi: faqat 1-4 bilan boshlanadi, old/keyinda raqam bo'lmasin
    pattern: /(?<!\d)[1-4]\d{13}(?!\d)/g,
    severity: 'high', cvssScore: 7.5, cweId: 'CWE-312',
    description: "O'zbek shaxsiy identifikatsiya raqami (14 raqam) oshkor bo'lgan",
  },
  {
    name: "Pasport seriyasi (O'zbekiston)",
    // Aniqlashtrildi: faqat haqiqiy O'zbek pasport seriyalari
    pattern: /\b(AA|AB|AC|AD|AE|AF|BA|BB|BC|BD|CA|CB|DA|DB|EA|EB|FA|FB|GA|GB|HA|HB)\d{7}\b/g,
    severity: 'high', cvssScore: 7.5, cweId: 'CWE-312',
    description: "O'zbek pasport seriya va raqami oshkor bo'lgan",
  },
  {
    name: "O'zbek telefon raqami",
    pattern: /\+998\s?\(?\d{2}\)?\s?\d{3}\s?\d{2}\s?\d{2}/g,
    // Tushirildi medium → low: public saytlarda telefon ko'rsatish normaldir
    severity: 'low', cvssScore: 2.7, cweId: 'CWE-200',
    description: "Shaxsiy telefon raqamlari oshkor bo'lgan",
  },
  {
    name: 'WordPress credentials',
    pattern: /define\s*\(\s*['"]DB_PASSWORD['"]\s*,\s*['"][^'"]{3,}['"]/g,
    severity: 'critical', cvssScore: 9.8, cweId: 'CWE-312',
    description: "WordPress database paroli manba kodda oshkor",
  },
  {
    name: 'Telegram Bot Token',
    pattern: /\d{8,10}:[A-Za-z0-9_-]{35}/g,
    severity: 'high', cvssScore: 7.5, cweId: 'CWE-312',
    description: "Telegram bot token oshkor bo'lgan",
  },
  {
    // Tuzatilgan: bo'sh, null, undefined, placeholder qiymatlar istisno qilindi
    name: 'Password in Source',
    pattern: /(?:password|passwd|pwd)\s*[:=]\s*["'](?!\$\{)(?!(?:null|undefined|false|true|''|""|your[_\-]|enter[_\-]|change[_\-]|example|placeholder|xxx|test|demo|sample|\s*)[^"']*$)([^"'\s]{8,})["']/gi,
    severity: 'critical', cvssScore: 9.1, cweId: 'CWE-312',
    description: 'Password hardcoded in page source or JavaScript',
  },
];

// Email false positive filtri — kengaytirildi
const EMAIL_FALSE_POSITIVE = [
  'example.com', 'example.', 'test@', '@sentry', 'noreply',
  'support@', 'info@', '@w3.org', '@schema.org', '@jquery',
  '@unpkg', '@cdn', 'no-reply', '@webpack', '@babel',
  '.png', '.jpg', '.svg', '.gif', '.webp',
];

function truncate(s: string, max = 120): string {
  return s.length > max ? s.slice(0, max) + '...' : s;
}

export const sensitiveDataScanner: Scanner = {
  name: 'sensitive-data',

  async run(page: DiscoveredPage): Promise<CreateVulnerabilityInput[]> {
    const findings: CreateVulnerabilityInput[] = [];

    let body = '';
    try {
      const response = await axios.get(page.url, {
        timeout: 10_000,
        validateStatus: () => true,
        headers: { 'User-Agent': getRandomUserAgent() },
        transformResponse: [(data) => data],
      });
      body = response.data ?? '';
    } catch {
      return findings;
    }

    if (!body || typeof body !== 'string') return findings;

    for (const pattern of SENSITIVE_PATTERNS) {
      const matches = Array.from(
        body.matchAll(new RegExp(pattern.pattern.source, pattern.pattern.flags))
      );
      if (matches.length === 0) continue;

      const unique = [...new Set(matches.map(m => m[0]))].slice(0, 5);

      // Email false positive filtri
      if (pattern.name === 'Email Address List') {
        const realEmails = unique.filter(e => {
          const lower = e.toLowerCase();
          if (EMAIL_FALSE_POSITIVE.some(fp => lower.includes(fp))) return false;
          if (!e.split('@')[1]?.includes('.')) return false; // domain bo'lmasa o'tkazib yubor
          return true;
        });
        if (realEmails.length === 0) continue;
      }

      // Password pattern qo'shimcha filtri
      if (pattern.name === 'Password in Source') {
        const realPasswords = unique.filter(match => {
          const lower = match.toLowerCase();
          // Template literal, placeholder, obvious fake'lar
          if (lower.includes('${') || lower.includes('{{')) return false;
          if (['password', 'passwd', 'pwd', '****', 'xxxx'].some(v => lower.includes(v))) return false;
          return true;
        });
        if (realPasswords.length === 0) continue;
      }

      findings.push({
        scanId: '',
        type: 'sensitive-data-exposure',
        severity: pattern.severity,
        title: `${pattern.name} exposed in page source`,
        rawEvidence: {
          url: page.url,
          pattern: pattern.name,
          description: pattern.description,
          matchCount: matches.length,
          samples: unique.map(m => truncate(m)),
          detectionMethod: 'regex',
        },
        cvssScore: pattern.cvssScore,
        cweId: pattern.cweId,
      });
    }

    return findings;
  },
};
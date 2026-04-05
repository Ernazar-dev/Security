/**
 * SSTI Scanner — Server Side Template Injection
 *
 * O'zbek va MDH saytlarda keng tarqalgan template engine'lar:
 * - PHP: Twig, Smarty, Blade
 * - Python: Jinja2, Mako, Tornado
 * - Java: FreeMarker, Thymeleaf, Velocity
 * - Node.js: Pug, Nunjucks, Handlebars, EJS
 *
 * Aniqlash usuli:
 * Matematika ifodalarini yuborib, server hisoblasa → SSTI mavjud
 * Misol: {{7*7}} → 49 qaytarsa → Jinja2/Twig zaif
 */

import axios from 'axios';
import { DiscoveredPage } from '../../discovery/crawler';
import { CreateVulnerabilityInput } from '../../../db/models/vulnerability';
import { Scanner } from '../scannerRegistry';
import { logScannerError } from '../scannerUtils';

interface SstiProbe {
  payload:  string;
  expected: string;      // sahifada topilishi kerak bo'lgan natija
  engine:   string;
  severity: 'critical' | 'high';
  cvss:     number;
}

// Har bir payload unikal marker bilan — false positive kamayadi
const PROBES: SstiProbe[] = [
  // Jinja2 / Twig — {{7*7}} = 49
  { payload: '{{7*7}}',          expected: '49',      engine: 'Jinja2/Twig',    severity: 'critical', cvss: 9.8 },
  // Jinja2 — filter
  { payload: '{{7*"7"}}',        expected: '7777777', engine: 'Jinja2',         severity: 'critical', cvss: 9.8 },
  // Twig — string multiplication
  { payload: '{{"7"*7}}',        expected: '49',      engine: 'Twig',           severity: 'critical', cvss: 9.8 },
  // Smarty — {math}
  { payload: '{7*7}',            expected: '49',      engine: 'Smarty',         severity: 'critical', cvss: 9.8 },
  // FreeMarker
  { payload: '${7*7}',           expected: '49',      engine: 'FreeMarker',     severity: 'critical', cvss: 9.8 },
  // Pug / Jade
  { payload: '#{7*7}',           expected: '49',      engine: 'Pug',            severity: 'critical', cvss: 9.8 },
  // Velocity
  { payload: '#set($x=7*7)$x',   expected: '49',      engine: 'Velocity',       severity: 'critical', cvss: 9.8 },
  // Mako
  { payload: '${7*7}',           expected: '49',      engine: 'Mako',           severity: 'critical', cvss: 9.8 },
  // EJS
  { payload: '<%= 7*7 %>',       expected: '49',      engine: 'EJS',            severity: 'critical', cvss: 9.8 },
  // Handlebars — cheklangan, lekin prototype pollution mumkin
  { payload: '{{#with "s" as |string|}}{{string.split.bind.call}}{{/with}}',
    expected: 'function', engine: 'Handlebars', severity: 'high', cvss: 8.1 },
];

async function fetchWithPayload(
  url: string,
  paramName: string,
  payload: string,
  timeout = 8000
): Promise<string | null> {
  try {
    const u = new URL(url);
    u.searchParams.set(paramName, payload);
    const res = await axios.get(u.toString(), {
      timeout,
      validateStatus: () => true,
      headers: { 'User-Agent': 'SecurityCopilot-Scanner/1.0' },
      transformResponse: [(d) => d],
    });
    return String(res.data ?? '');
  } catch (err) {
    logScannerError('ssti', url, paramName, err);
    return null;
  }
}

async function postWithPayload(
  url: string,
  inputName: string,
  payload: string,
  otherInputs: Record<string, string>,
  timeout = 8000
): Promise<string | null> {
  try {
    const data = new URLSearchParams({ ...otherInputs, [inputName]: payload });
    const res = await axios.post(url, data.toString(), {
      timeout,
      validateStatus: () => true,
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'User-Agent':   'SecurityCopilot-Scanner/1.0',
      },
      transformResponse: [(d) => d],
    });
    return String(res.data ?? '');
  } catch (err) {
    logScannerError('ssti', url, inputName, err);
    return null;
  }
}

export const sstiScanner: Scanner = {
  name: 'ssti',

  async run(page: DiscoveredPage, authConfig?: Record<string, any>): Promise<CreateVulnerabilityInput[]> {
    const findings: CreateVulnerabilityInput[] = [];
    const confirmed = new Set<string>(); // param/input kombinatsiyasi

    // ── 1. Query parametrlarini sinash ────────────────────────────────────────
    const textParams = page.params.filter(p =>
      p.source === 'query' &&
      !['id', 'page', 'limit', 'offset', 'sort', 'order'].includes(p.name.toLowerCase())
    );

    for (const param of textParams) {
      if (confirmed.has(`q:${param.name}`)) continue;

      for (const probe of PROBES) {
        const body = await fetchWithPayload(page.url, param.name, probe.payload);
        if (body && body.includes(probe.expected)) {
          confirmed.add(`q:${param.name}`);
          findings.push({
            scanId: '',
            type: 'ssti',
            severity: probe.severity,
            title: `SSTI (${probe.engine}) — "${param.name}" parametrida topildi`,
            rawEvidence: {
              url:        page.url,
              parameter:  param.name,
              payload:    probe.payload,
              expected:   probe.expected,
              engine:     probe.engine,
              source:     'query',
              detectionMethod: 'math-evaluation',
              impact: 'Attacker server da ixtiyoriy kod ishlatishi, fayl o\'qishi va RCE ga o\'tishi mumkin',
            },
            cvssScore: probe.cvss,
            cweId: 'CWE-94',
          });
          break;
        }
      }
    }

    // ── 2. Form input'larini sinash ───────────────────────────────────────────
    for (const form of page.forms) {
      const skipTypes = new Set(['password', 'hidden', 'file', 'submit', 'button', 'email', 'number', 'tel']);
      const textInputs = form.inputs.filter(i => !skipTypes.has(i.type));

      for (const input of textInputs) {
        const key = `f:${form.action}:${input.name}`;
        if (confirmed.has(key)) continue;

        // Boshqa input'lar uchun default qiymatlar
        const defaults: Record<string, string> = {};
        form.inputs.forEach(i => {
          if (i.name !== input.name) {
            defaults[i.name] = i.type === 'email' ? 'test@test.com' :
                               i.type === 'number' ? '1' : 'test';
          }
        });

        for (const probe of PROBES.slice(0, 5)) { // Form uchun faqat birinchi 5 probe
          const body = await postWithPayload(form.action, input.name, probe.payload, defaults);
          if (body && body.includes(probe.expected)) {
            confirmed.add(key);
            findings.push({
              scanId: '',
              type: 'ssti',
              severity: probe.severity,
              title: `SSTI (${probe.engine}) — "${input.name}" form field'ida topildi`,
              rawEvidence: {
                formUrl:   form.action,
                inputName: input.name,
                payload:   probe.payload,
                expected:  probe.expected,
                engine:    probe.engine,
                source:    'form',
                detectionMethod: 'math-evaluation',
                impact: 'Server da ixtiyoriy template kodi bajarilishi mumkin (RCE xavfi)',
              },
              cvssScore: probe.cvss,
              cweId: 'CWE-94',
            });
            break;
          }
        }
      }
    }

    return findings;
  },
};

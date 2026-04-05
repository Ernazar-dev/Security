/**
 * Business Logic Scanner
 *
 * O'zbek e-commerce va veb-saytlarda keng tarqalgan mantiqiy zaifliklar:
 *
 * 1. Narx manipulyatsiyasi  — salbiy miqdor, nol narx, float overflow
 * 2. Race condition         — parallel so'rovlar bilan bir resursni ikki qayta olish
 * 3. Limit bypass           — kunlik limit, kupon bir necha marta
 * 4. Workflow bypass        — to'lov o'tkazib yuborish, tasdiqlash oldini olish
 * 5. Mass assignment        — server tomonida saqlanmasligi kerak bo'lgan fieldlar
 */

import axios from 'axios';
import { DiscoveredPage } from '../../discovery/crawler';
import { CreateVulnerabilityInput } from '../../../db/models/vulnerability';
import { Scanner } from '../scannerRegistry';
import { logScannerError } from '../scannerUtils';

// E-commerce bilan bog'liq URL pattern'lari
const ECOMMERCE_PATTERNS = {
  cart:     /\/(cart|basket|savat|korzina|bag)/i,
  order:    /\/(order|checkout|buy|xarid|zakazat)/i,
  payment:  /\/(payment|pay|to['\u02BC]lov|oplata)/i,
  coupon:   /\/(coupon|promo|discount|chegirma)/i,
  quantity: /quantity|miqdor|kolichestvo|qty|amount/i,
  price:    /price|narx|tsena|cost/i,
};

// API endpoint parametrlari
const PRICE_PARAMS  = ['price', 'amount', 'total', 'cost', 'narx', 'summa'];
const QTY_PARAMS    = ['quantity', 'qty', 'count', 'miqdor', 'kolichestvo', 'amount'];
const COUPON_PARAMS = ['coupon', 'promo', 'code', 'discount', 'voucher'];

interface TestResult {
  vulnerable: boolean;
  evidence:   Record<string, any>;
}

// ── 1. Narx manipulyatsiyasi ──────────────────────────────────────────────────

async function testPriceManipulation(
  page: DiscoveredPage,
  authConfig?: Record<string, any>
): Promise<CreateVulnerabilityInput[]> {
  const findings: CreateVulnerabilityInput[] = [];

  // Narx yoki miqdor parametrlarini topish
  const priceParams = page.params.filter(p =>
    PRICE_PARAMS.some(k => p.name.toLowerCase().includes(k)) ||
    QTY_PARAMS.some(k => p.name.toLowerCase().includes(k))
  );

  for (const param of priceParams) {
    const tests = [
      { value: '-1',      desc: 'Salbiy miqdor' },
      { value: '0',       desc: 'Nol miqdor' },
      { value: '0.001',   desc: 'Juda kichik float' },
      { value: '9999999', desc: 'Katta miqdor overflow' },
    ];

    for (const test of tests) {
      try {
        const u = new URL(page.url);
        u.searchParams.set(param.name, test.value);

        const headers = { ...(authConfig?.headers ?? {}), 'User-Agent': 'SecurityCopilot/1.0' };
        const res = await axios.get(u.toString(), {
          headers, timeout: 8000, validateStatus: () => true,
          transformResponse: [(d) => d],
        });

        const body = String(res.data ?? '');

        // Muvaffaqiyatli response va biz yuborgan qiymat qabul qilingan
        if (res.status < 400) {
          // JSON response'da manipulyatsiya qilingan qiymat qaytsa
          let accepted = false;
          try {
            const json = JSON.parse(body);
            const bodyStr = JSON.stringify(json);
            if (
              bodyStr.includes(`"${test.value}"`) ||
              bodyStr.includes(`:${test.value}`) ||
              (test.value === '-1' && bodyStr.includes('-'))
            ) {
              accepted = true;
            }
          } catch {}

          if (accepted && test.value === '-1') {
            findings.push({
              scanId: '',
              type:   'business-logic-price',
              severity: 'high',
              title:  `Narx manipulyatsiyasi — "${param.name}" parametrida salbiy qiymat qabul qilindi`,
              rawEvidence: {
                url:       u.toString(),
                parameter: param.name,
                testValue: test.value,
                testDesc:  test.desc,
                status:    res.status,
                detectionMethod: 'negative-value-acceptance',
                impact: 'Attacker salbiy miqdor bilan buyurtma bersa, pul qaytarishga sabab bo\'lishi mumkin',
              },
              cvssScore: 7.5,
              cweId:    'CWE-840',
            });
          }
        }
      } catch (err) {
        logScannerError('business-logic', page.url, `price:${param.name}`, err);
      }
    }
  }

  return findings;
}

// ── 2. Race Condition ─────────────────────────────────────────────────────────

async function testRaceCondition(
  page: DiscoveredPage,
  authConfig?: Record<string, any>
): Promise<CreateVulnerabilityInput[]> {
  const findings: CreateVulnerabilityInput[] = [];

  // Kupon yoki limit bilan bog'liq endpoint'lar
  const isCouponPage = COUPON_PARAMS.some(k =>
    page.params.some(p => p.name.toLowerCase().includes(k)) ||
    page.url.toLowerCase().includes(k)
  );

  if (!isCouponPage) return findings;

  try {
    const headers = { ...(authConfig?.headers ?? {}), 'User-Agent': 'SecurityCopilot/1.0' };

    // 10 ta parallel so'rov yuborish
    const CONCURRENT = 10;
    const responses = await Promise.allSettled(
      Array.from({ length: CONCURRENT }, () =>
        axios.get(page.url, {
          headers, timeout: 5000, validateStatus: () => true,
          transformResponse: [(d) => d],
        })
      )
    );

    const successes = responses.filter(
      r => r.status === 'fulfilled' && r.value.status >= 200 && r.value.status < 300
    );

    // Agar 2 dan ortiq muvaffaqiyatli response bo'lsa — race condition mumkin
    if (successes.length >= 2) {
      findings.push({
        scanId: '',
        type:   'business-logic-race',
        severity: 'medium',
        title:  `Race Condition xavfi — ${CONCURRENT} parallel so'rovdan ${successes.length} muvaffaqiyatli`,
        rawEvidence: {
          url:          page.url,
          concurrent:   CONCURRENT,
          successes:    successes.length,
          detectionMethod: 'parallel-requests',
          impact: 'Parallel so\'rovlar bilan kupon bir necha marta yoki limit aylanib o\'tish mumkin',
          note:   'Qo\'lda tasdiqlash tavsiya etiladi — false positive bo\'lishi mumkin',
        },
        cvssScore: 6.5,
        cweId:    'CWE-362',
      });
    }
  } catch (err) {
    logScannerError('business-logic', page.url, 'race-condition', err);
  }

  return findings;
}

// ── 3. Mass Assignment ────────────────────────────────────────────────────────

async function testMassAssignment(
  page: DiscoveredPage,
  authConfig?: Record<string, any>
): Promise<CreateVulnerabilityInput[]> {
  const findings: CreateVulnerabilityInput[] = [];

  // POST formalarini tekshirish
  for (const form of page.forms) {
    if (form.method.toUpperCase() !== 'POST') continue;

    // Xavfli fieldlar — server qabul qilmasligi kerak
    const dangerousFields = [
      { name: 'is_admin',   value: 'true' },
      { name: 'role',       value: 'admin' },
      { name: 'admin',      value: '1' },
      { name: 'price',      value: '0' },
      { name: 'verified',   value: 'true' },
      { name: 'balance',    value: '9999999' },
      { name: 'discount',   value: '100' },
      { name: 'is_premium', value: 'true' },
      { name: 'user_id',    value: '1' },
    ];

    for (const field of dangerousFields) {
      // Bu field allaqachon formada bormi?
      if (form.inputs.some(i => i.name === field.name)) continue;

      try {
        const formData: Record<string, string> = {};
        form.inputs.forEach(i => {
          formData[i.name] = i.type === 'email' ? 'test@test.com' :
                             i.type === 'number' ? '1' : 'test';
        });
        formData[field.name] = field.value; // Qo'shimcha field

        const headers = {
          'Content-Type':  'application/x-www-form-urlencoded',
          'User-Agent':    'SecurityCopilot/1.0',
          ...(authConfig?.headers ?? {}),
        };

        const res = await axios.post(form.action, new URLSearchParams(formData).toString(), {
          headers, timeout: 8000, validateStatus: () => true,
          transformResponse: [(d) => d],
        });

        const body = String(res.data ?? '');

        // Field qabul qilingani belgisi
        if (res.status < 400 && (
          body.includes(`"${field.name}":true`) ||
          body.includes(`"${field.name}":"${field.value}"`) ||
          body.includes(`${field.name}=${field.value}`)
        )) {
          findings.push({
            scanId: '',
            type:   'business-logic-mass-assignment',
            severity: 'high',
            title:  `Mass Assignment — "${field.name}" field server tomonida qabul qilindi`,
            rawEvidence: {
              formUrl:   form.action,
              fieldName: field.name,
              fieldValue: field.value,
              detectionMethod: 'extra-field-injection',
              impact: `Foydalanuvchi o'zi "${field.name}" qiymatini belgilab, imtiyozlarini oshirishi mumkin`,
            },
            cvssScore: 8.1,
            cweId:    'CWE-915',
          });
          break;
        }
      } catch (err) {
        logScannerError('business-logic', form.action, `mass-assign:${field.name}`, err);
      }
    }
  }

  return findings;
}

// ── 4. Limit Bypass — HTTP metod almashtirish ─────────────────────────────────

async function testMethodBypass(
  page: DiscoveredPage
): Promise<CreateVulnerabilityInput[]> {
  const findings: CreateVulnerabilityInput[] = [];

  // DELETE/PUT endpoint'lari GET bilan ishlasa — limit bypass
  for (const req of page.networkRequests) {
    if (!['DELETE', 'PUT', 'PATCH'].includes(req.method)) continue;
    if (!req.url.includes('/api/')) continue;

    try {
      const getRes = await axios.get(req.url, {
        headers: { 'User-Agent': 'SecurityCopilot/1.0', ...req.requestHeaders },
        timeout: 6000, validateStatus: () => true,
      });

      // Agar GET ham ishlasa — bu muammo (CSRF va method override xavfi)
      if (getRes.status >= 200 && getRes.status < 300) {
        findings.push({
          scanId: '',
          type:   'business-logic-method-bypass',
          severity: 'medium',
          title:  `HTTP Metod bypass — ${req.method} endpoint GET bilan ham ishlaydi`,
          rawEvidence: {
            url:            req.url,
            expectedMethod: req.method,
            testMethod:     'GET',
            testStatus:     getRes.status,
            detectionMethod: 'method-override',
            impact: 'CSRF hujumlari uchun foydalanilishi yoki rate limit aylanib o\'tilishi mumkin',
          },
          cvssScore: 5.3,
          cweId:    'CWE-650',
        });
      }
    } catch (err) {
      logScannerError('business-logic', req.url, 'method-bypass', err);
    }
  }

  return findings;
}

// ─── Main Scanner ─────────────────────────────────────────────────────────────

export const businessLogicScanner: Scanner = {
  name: 'business-logic',

  async run(page: DiscoveredPage, authConfig?: Record<string, any>): Promise<CreateVulnerabilityInput[]> {
    const findings: CreateVulnerabilityInput[] = [];

    const [priceFindings, raceFindings, massFindings, methodFindings] = await Promise.allSettled([
      testPriceManipulation(page, authConfig),
      testRaceCondition(page, authConfig),
      testMassAssignment(page, authConfig),
      testMethodBypass(page),
    ]);

    for (const result of [priceFindings, raceFindings, massFindings, methodFindings]) {
      if (result.status === 'fulfilled') findings.push(...result.value);
    }

    return findings;
  },
};

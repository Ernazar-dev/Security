/**
 * reasoner.ts — AI Vulnerability Analyzer
 *
 * Tuzatilgan:
 *  1. Cache key: scan_id::type::severity → vuln.id (har zaiflik ALOHIDA AI tahlil)
 *     Avval: bir scanda 3 ta XSS high bo'lsa, 2 tasi cache'dan bir xil javob olardi
 *     Endi: har zaiflik o'z URL, parametr va evidencesi bilan tahlil qilinadi
 *  2. Prompt: evidence'dan URL, parametr, payload ko'rsatiladi — aniqroq tahlil
 *  3. max_tokens: 1200 → 1800 — echim kodi to'liq chiqadi
 *  4. Fallback matnlar O'zbek tilida yaxshilandi
 */

import Anthropic from '@anthropic-ai/sdk';
import { Vulnerability } from '../../db/models/vulnerability';
import { env } from '../../config/env';
import { aiLogger } from '../../config/logger';

const platformClient = new Anthropic({ apiKey: env.ANTHROPIC_API_KEY });

function getClient(userApiKey?: string | null, aiMode?: string | null): Anthropic {
  if (aiMode === 'premium') return platformClient;
  if (userApiKey?.startsWith('sk-ant-')) return new Anthropic({ apiKey: userApiKey });
  return platformClient;
}

function pickModel(severity: string): string {
  if (severity === 'critical' || severity === 'high') return 'claude-sonnet-4-6';
  return 'claude-haiku-4-5-20251001';
}

// Cache: vuln.id bo'yicha — har zaiflik ALOHIDA natija
// Avval scan_id::type::severity edi — bir xil turdagi barcha zaifliklar
// bir xil javob olardi (false cache hit)
const analysisCache = new Map<string, ReasoningResult>();

export interface ReasoningResult {
  model_used:        string;
  explanation:       string;
  root_cause:        string;
  real_world_impact: string;
  remediation_plan:  string;
  code_fix:          { language: string; before: string; after: string; explanation: string } | null;
  confidence:        number;
  tokens_used:       number;
  cached:            boolean;
  key_source:        'user' | 'platform' | 'fallback';
}

export class AIReasoner {

  static async analyze(
    vuln: Vulnerability,
    userApiKey?: string | null,
    aiMode?: string | null
  ): Promise<ReasoningResult> {

    // TUZATILDI: vuln.id — har zaiflik o'ziga xos natija oladi
    // Avval: scan_id::type::severity — bir xil turdagi zaifliklar bir xil javob olardi
    const cacheKey = `vuln::${vuln.id}`;
    const cached = analysisCache.get(cacheKey);
    if (cached) {
      aiLogger.debug({ vulnId: vuln.id, cacheKey }, 'AI analysis cache hit');
      return { ...cached, cached: true };
    }

    const model = pickModel(vuln.severity);
    aiLogger.info({ vulnId: vuln.id, type: vuln.type, model }, 'Analyzing');

    const prompt = buildCombinedPrompt(vuln);

    let response: any;
    try {
      const client = getClient(userApiKey, aiMode);
      response = await client.messages.create({
        model,
        max_tokens: 1800, // 1200 → 1800: kod fix to'liq chiqsin
        system: SYSTEM_PROMPT,
        messages: [{ role: 'user', content: prompt }],
      });
    } catch (apiErr: any) {
      const errMsg = apiErr?.message ?? String(apiErr);
      aiLogger.warn({ vulnId: vuln.id, err: errMsg }, 'AI API unavailable — returning fallback');
      return { ...buildFallback(vuln, errMsg), key_source: 'fallback' as const };
    }

    const text = response.content
      .filter((b: any) => b.type === 'text')
      .map((b: any) => b.text)
      .join('');

    let parsed: any = {};
    try {
      const m = text.match(/```json\s*([\s\S]+?)\s*```/) || text.match(/(\{[\s\S]+\})/);
      parsed = JSON.parse(m?.[1] ?? text);
    } catch {
      aiLogger.warn({ vulnId: vuln.id }, 'JSON parse failed, using raw text');
      parsed = { explanation: text };
    }

    const tokensUsed = (response.usage?.input_tokens ?? 0) + (response.usage?.output_tokens ?? 0);

    const result: ReasoningResult = {
      model_used:        model,
      explanation:       parsed.explanation       ?? '',
      root_cause:        parsed.root_cause        ?? '',
      real_world_impact: parsed.real_world_impact ?? '',
      remediation_plan:  parsed.remediation_plan  ?? '',
      code_fix:          parsed.code_fix          ?? null,
      confidence:        parsed.confidence        ?? 0.85,
      tokens_used:       tokensUsed,
      cached:            false,
      key_source:        (userApiKey ? 'user' : 'platform') as 'user' | 'platform',
    };

    if (result.explanation) {
      analysisCache.set(cacheKey, result);
      setTimeout(() => analysisCache.delete(cacheKey), 30 * 60 * 1000);
    }

    aiLogger.info({ vulnId: vuln.id, tokensUsed, model, cached: false }, 'Analysis complete');
    return result;
  }

  static async analyzeBatch(
    vulns: Vulnerability[],
    concurrency = 5,
    onProgress?: (done: number, total: number) => void,
    userApiKey?: string | null,
    aiMode?: string | null
  ): Promise<Map<string, ReasoningResult>> {
    const results = new Map<string, ReasoningResult>();
    let done = 0;

    for (let i = 0; i < vulns.length; i += concurrency) {
      const batch = vulns.slice(i, i + concurrency);

      const batchResults = await Promise.allSettled(
        batch.map(v =>
          AIReasoner.analyze(v, userApiKey, aiMode).then(r => ({ id: v.id, result: r }))
        )
      );

      for (const res of batchResults) {
        if (res.status === 'fulfilled') {
          results.set(res.value.id, res.value.result);
        }
        done++;
        onProgress?.(done, vulns.length);
      }
    }

    return results;
  }
}

// ─── Prompt builder ───────────────────────────────────────────────────────────

function buildCombinedPrompt(vuln: Vulnerability): string {
  const fixableTypes = [
    'xss', 'stored-xss', 'sqli', 'insecure-cookie', 'cors-misconfiguration',
    'ssrf', 'xxe', 'path-traversal', 'open-redirect', 'no-rate-limit',
    'cmd-injection', 'ssti', 'prototype-pollution', 'hardcoded-secret',
  ];
  const needsFix = fixableTypes.includes(vuln.type);

  // Evidence'dan muhim ma'lumotlarni chiqarib olish
  const ev = (vuln.raw_evidence ?? {}) as Record<string, any>;
  const contextParts: string[] = [];

  if (ev.url)            contextParts.push(`URL: ${ev.url}`);
  if (ev.parameter)      contextParts.push(`Parameter: ${ev.parameter}`);
  if (ev.payload)        contextParts.push(`Payload: ${ev.payload}`);
  if (ev.context)        contextParts.push(`Context: ${ev.context}`);
  if (ev.dbDetected)     contextParts.push(`Database: ${ev.dbDetected}`);
  if (ev.sqlErrorSnippet)contextParts.push(`SQL Error: ${ev.sqlErrorSnippet}`);
  if (ev.fileDetected)   contextParts.push(`File leaked: ${ev.fileDetected}`);
  if (ev.header)         contextParts.push(`Header: ${ev.header}`);
  if (ev.cookieName)     contextParts.push(`Cookie: ${ev.cookieName}`);
  if (ev.detectionMethod)contextParts.push(`Detection: ${ev.detectionMethod}`);
  if (ev.impact)         contextParts.push(`Impact detail: ${ev.impact}`);

  // Qolgan evidence'ni ham qo'shamiz (limit bilan)
  const usedKeys = new Set(['url','parameter','payload','context','dbDetected',
    'sqlErrorSnippet','fileDetected','header','cookieName','detectionMethod','impact']);
  const remaining = Object.entries(ev)
    .filter(([k]) => !usedKeys.has(k))
    .map(([k, v]) => `${k}: ${JSON.stringify(v)}`)
    .join(', ')
    .slice(0, 300);
  if (remaining) contextParts.push(`Other: ${remaining}`);

  const contextStr = contextParts.join('\n');

  // Til tanlash — O'zbek yoki Ingliz
  // AI O'zbekcha tushunadi, lekin kod fixlar inglizcha yaxshiroq

  return `Security vulnerability found. Provide detailed analysis and ${needsFix ? 'working code fix' : 'remediation steps'}.

=== VULNERABILITY ===
Type: ${vuln.type}
Severity: ${vuln.severity}
CWE: ${vuln.cwe_id ?? 'unknown'}
CVSS: ${vuln.cvss_score ?? 'unknown'}
Title: ${vuln.title}

=== EVIDENCE ===
${contextStr || JSON.stringify(ev, null, 1).slice(0, 500)}

=== REQUIRED OUTPUT ===
Respond ONLY with this JSON (no extra text, no markdown outside JSON):
{
  "explanation": "2-3 sentences in Uzbek: exactly what happened, where the vulnerability is, and why it is dangerous",
  "root_cause": "The specific code pattern or missing validation that caused this vulnerability",
  "real_world_impact": "Concrete attacker actions: what data can be stolen, what systems can be accessed, what damage can be done",
  "remediation_plan": "5 specific numbered steps to fix this vulnerability",${needsFix ? `
  "code_fix": {
    "language": "javascript",
    "before": "// exact vulnerable code pattern\\nconst result = db.query('SELECT * FROM users WHERE id = ' + userId);",
    "after": "// fixed code with explanation\\nconst result = db.query('SELECT * FROM users WHERE id = $1', [userId]);",
    "explanation": "Why this fix works and what it prevents"
  },` : `
  "code_fix": null,`}
  "confidence": 0.92
}`.trim();
}

const SYSTEM_PROMPT = `You are a senior application security engineer specializing in web application security.
Your job is to analyze vulnerabilities found by automated scanners and provide clear, actionable explanations for developers.

Rules:
- Explanation must be in Uzbek language (2-3 sentences, clear and specific)
- Root cause must identify the exact code pattern, not generic statements
- Real world impact must be concrete (what data, what damage, not "attacker can exploit")
- Remediation must have numbered steps, specific to the vulnerability type
- Code fix must show real vulnerable pattern and its fix (not pseudocode)
- Respond ONLY with valid JSON — no text before or after the JSON object`;

// ─── Fallback (AI API ishlamasa) ──────────────────────────────────────────────

function buildFallback(vuln: Vulnerability, reason: string): ReasoningResult {
  const ev = (vuln.raw_evidence ?? {}) as Record<string, any>;
  const param = ev.parameter ? `"${ev.parameter}" parametrida` : '';
  const url   = ev.url ? `${ev.url} URL'da` : '';
  const loc   = [param, url].filter(Boolean).join(', ');

  const DETAILS: Record<string, {
    exp: string; cause: string; impact: string; fix: string;
    code_fix: ReasoningResult['code_fix'];
  }> = {
    'xss': {
      exp:    `${loc || 'Sahifada'} XSS (Cross-Site Scripting) zaiflik aniqlandi. Foydalanuvchi kiritgan ma'lumot HTML ga escape qilinmay qo'shilmoqda.`,
      cause:  'Foydalanuvchi inputi HTML encode qilinmay to\'g\'ridan-to\'g\'ri sahifaga chiqarilmoqda.',
      impact: 'Hujumchi sahifada ixtiyoriy JavaScript kodi ishga tushirib, foydalanuvchi cookie va session tokenini o\'g\'irlashi mumkin.',
      fix:    '1. Barcha user inputni HTML encode qiling\n2. Content-Security-Policy header qo\'shing\n3. DOMPurify kutubxonasini ishlating\n4. innerHTML o\'rniga textContent ishlating\n5. Framework\'ning built-in escaping mexanizmidan foydalaning',
      code_fix: {
        language: 'javascript',
        before: '// Zaif kod\nelement.innerHTML = userInput;',
        after:  '// To\'g\'ri kod\nimport DOMPurify from \'dompurify\';\nelement.innerHTML = DOMPurify.sanitize(userInput);\n// Yoki:\nelement.textContent = userInput; // HTML render kerak bo\'lmasa',
        explanation: 'DOMPurify XSS payloadlarni olib tashlaydi. textContent esa HTML render qilmaydi.',
      },
    },
    'sqli': {
      exp:    `${loc || 'So\'rov parametrida'} SQL Injection zaiflik aniqlandi. Foydalanuvchi kiritgan ma'lumot SQL so'roviga to'g'ridan-to'g'ri qo'shilmoqda.`,
      cause:  'Parameterized query ishlatilmayapti — user input SQL string bilan birlashtirilyapti.',
      impact: 'Hujumchi butun ma\'lumotlar bazasini o\'qishi, o\'zgartirishi yoki o\'chirishi mumkin. Admin hisobi yaratish ham mumkin.',
      fix:    '1. Parameterized query (prepared statement) ishlating\n2. ORM ishlatayotgan bo\'lsangiz raw query ishlatmang\n3. Input validation qo\'shing\n4. DB foydalanuvchisi minimal huquqlarda bo\'lsin\n5. WAF qo\'shing',
      code_fix: {
        language: 'javascript',
        before: '// Zaif kod\nconst result = await db.query(`SELECT * FROM users WHERE id = ${userId}`);',
        after:  '// To\'g\'ri kod — parameterized query\nconst result = await db.query(\'SELECT * FROM users WHERE id = $1\', [userId]);\n// yoki Knex:\nconst result = await db(\'users\').where({ id: userId });',
        explanation: 'Parameterized query\'da user input SQL\'dan ajratilgan — hech qanday SQL kodi sifatida bajarilmaydi.',
      },
    },
    'cors-misconfiguration': {
      exp:    `CORS noto\'g\'ri sozlangan — ${loc || 'bu endpoint'}ga ixtiyoriy origin'dan so\'rov yuborish mumkin.`,
      cause:  'Access-Control-Allow-Origin: * yoki ixtiyoriy origin\'ni reflect qilish sozlangan.',
      impact: 'Boshqa saytdan foydalanuvchi nomidan authenticated so\'rovlar yuborish va javoblarni o\'qish mumkin.',
      fix:    '1. CORS origin\'ni aniq whitelist bilan cheklang\n2. Wildcard (*) bilan credentials: true birga ishlatmang\n3. Faqat kerakli methodlarga ruxsat bering\n4. Preflight so\'rovlarni to\'g\'ri qaytaring\n5. Har environment uchun alohida CORS config',
      code_fix: {
        language: 'javascript',
        before: '// Zaif\nres.setHeader(\'Access-Control-Allow-Origin\', \'*\');\nres.setHeader(\'Access-Control-Allow-Credentials\', \'true\');',
        after:  '// To\'g\'ri\nconst ALLOWED = [\'https://yoursite.com\', \'https://admin.yoursite.com\'];\nconst origin = req.headers.origin;\nif (ALLOWED.includes(origin)) {\n  res.setHeader(\'Access-Control-Allow-Origin\', origin);\n  res.setHeader(\'Access-Control-Allow-Credentials\', \'true\');\n}',
        explanation: 'Faqat whitelist\'dagi origin\'larga ruxsat beriladi. Wildcard bilan credentials birga ishlatilmaydi.',
      },
    },
    'insecure-cookie': {
      exp:    `Session cookie xavfsizlik flaglarsiz sozlangan. ${ev.cookieName ? `"${ev.cookieName}" cookie` : 'Cookie'} HttpOnly/Secure/SameSite flaglari yetishmayapti.`,
      cause:  'Set-Cookie headerida muhim xavfsizlik atributlari ko\'rsatilmagan.',
      impact: 'XSS zaiflik bo\'lsa cookie JavaScript orqali o\'g\'irlanishi, HTTP orqali MITM hujumida ushlash mumkin.',
      fix:    '1. HttpOnly flag qo\'shing — JS dan himoya\n2. Secure flag qo\'shing — faqat HTTPS\n3. SameSite=Strict qo\'shing — CSRF himoya\n4. Cookie muddatini qisqartiring\n5. Session ID\'ni login\'da yangilang',
      code_fix: {
        language: 'javascript',
        before: '// Zaif\nres.cookie(\'session\', token);',
        after:  '// To\'g\'ri\nres.cookie(\'session\', token, {\n  httpOnly: true,   // JS dan yashirin\n  secure:   true,   // Faqat HTTPS\n  sameSite: \'strict\', // CSRF himoya\n  maxAge:   3600000,  // 1 soat\n  path:     \'/\',\n});',
        explanation: 'HttpOnly JS dan, Secure MITM\'dan, SameSite CSRF\'dan himoya qiladi.',
      },
    },
    'ssrf': {
      exp:    `${loc || 'URL parametrida'} SSRF (Server-Side Request Forgery) zaiflik aniqlandi. Server user berilgan URL\'ga so\'rov yubormoqda.`,
      cause:  'Foydalanuvchi kiritgan URL tekshirilmay server tomonidan so\'rov yuborishda ishlatilmoqda.',
      impact: 'Hujumchi ichki tarmoq, cloud metadata (169.254.169.254), DB va boshqa internal servislarni scan qilishi mumkin.',
      fix:    '1. Faqat whitelist\'dagi domenlar/IP\'larga ruxsat bering\n2. Private IP ranglarini bloklang (10.x, 192.168.x, 172.16-31.x)\n3. DNS rebinding\'ga qarshi DNS lookup natijasini tekshiring\n4. Redirect\'larni cheiklang\n5. DNS lookup keyin IP ni qayta tekshiring',
      code_fix: {
        language: 'javascript',
        before: '// Zaif\nconst response = await axios.get(req.query.url);',
        after:  '// To\'g\'ri — URL xavfsizligini tekshirish\nimport { assertSafeUrl } from \'../utils/urlSafetyCheck\';\nawait assertSafeUrl(req.query.url); // private IP bloklash\nconst response = await axios.get(req.query.url, {\n  maxRedirects: 2,\n  timeout: 5000,\n});',
        explanation: 'assertSafeUrl private IP rangelari va localhost\'ni bloklaydi.',
      },
    },
    'path-traversal': {
      exp:    `${loc || 'Fayl yo\'li parametrida'} Path Traversal zaiflik aniqlandi. Foydalanuvchi '../' ketma-ketligi orqali ruxsatsiz fayllarga kirishga urinmoqda.`,
      cause:  'Fayl yo\'li user input\'dan olinib, saralash va normalize qilinmay ishlatilmoqda.',
      impact: '/etc/passwd, application config, private key, .env fayllari o\'qilishi mumkin.',
      fix:    '1. path.basename() bilan faqat fayl nomini oling\n2. Ruxsat etilgan directory\'ni aniqlang va tekshiring\n3. path.resolve() bilan absolut yo\'lni solishtiring\n4. Whitelist asosida fayllarni cheklang\n5. Fayl kengaytmasini tekshiring',
      code_fix: {
        language: 'javascript',
        before: '// Zaif\nconst file = fs.readFileSync(\'/uploads/\' + req.params.filename);',
        after:  '// To\'g\'ri\nimport path from \'path\';\nconst BASE_DIR = \'/uploads\';\nconst filename  = path.basename(req.params.filename); // traversal olib tashlash\nconst fullPath  = path.resolve(BASE_DIR, filename);\n// Base directory\'dan chiqmaganligini tekshirish\nif (!fullPath.startsWith(BASE_DIR + path.sep)) {\n  throw new Error(\'Invalid file path\');\n}\nconst file = fs.readFileSync(fullPath);',
        explanation: 'path.basename() traversal ketma-ketliklarini olib tashlaydi. path.resolve() bilan base directory cheki tekshiriladi.',
      },
    },
    'open-redirect': {
      exp:    `${loc || 'Redirect parametrida'} Open Redirect zaiflik aniqlandi. Foydalanuvchi ixtiyoriy URL ga redirect qilinmoqda.`,
      cause:  'Redirect URL foydalanuvchi input\'idan olinib, validatsiya qilinmayapti.',
      impact: 'Phishing hujumlar uchun ishlatish mumkin — foydalanuvchilar haqiqiy sayt URL\'idan boshlab soxta saytga yuboriladi.',
      fix:    '1. Faqat relative URL\'larga redirect qiling\n2. Whitelist domenlar ro\'yxati yarating\n3. URL\'ni parse qilib domain solishtiring\n4. Default redirect URL belgilang\n5. External redirect\'larni log qiling',
      code_fix: {
        language: 'javascript',
        before: '// Zaif\nres.redirect(req.query.returnUrl);',
        after:  '// To\'g\'ri — faqat relative URL\nconst returnUrl = req.query.returnUrl;\n// Relative URL tekshirish\nif (returnUrl && returnUrl.startsWith(\'/\') && !returnUrl.startsWith(\'//\')) {\n  res.redirect(returnUrl);\n} else {\n  res.redirect(\'/dashboard\'); // xavfsiz default\n}',
        explanation: 'Faqat \'/\' bilan boshlanadigan (lekin \'//\' emas) relative URL\'lar qabul qilinadi.',
      },
    },
    'misconfigured-headers': {
      exp:    (ev.header ? `"${ev.header}" HTTP xavfsizlik header'i` : "Muhim xavfsizlik header'lari") + " yetishmayapti.",
      cause:  'Server response header\'larida xavfsizlik konfiguratsiyasi to\'liq emas.',
      impact: 'XSS, clickjacking, MITM, MIME sniffing kabi hujumlarga moyillik oshadi.',
      fix:    '1. Content-Security-Policy qo\'shing\n2. Strict-Transport-Security (HSTS) qo\'shing\n3. X-Frame-Options: DENY qo\'shing\n4. X-Content-Type-Options: nosniff qo\'shing\n5. Helmet.js middleware ishlating (Express uchun)',
      code_fix: {
        language: 'javascript',
        before: '// Header\'lar yo\'q\napp.use(express.json());',
        after:  '// Helmet bilan barcha xavfsizlik header\'lari\nimport helmet from \'helmet\';\napp.use(helmet({\n  contentSecurityPolicy: {\n    directives: {\n      defaultSrc: ["\'self\'"],\n      scriptSrc:  ["\'self\'"],\n    },\n  },\n  hsts: { maxAge: 31536000, includeSubDomains: true },\n  frameguard: { action: \'deny\' },\n  noSniff: true,\n}));',
        explanation: 'Helmet.js Express uchun barcha muhim security header\'larni bir joyda sozlaydi.',
      },
    },
    'no-rate-limit': {
      exp:    (loc || "Login/API endpoint'da") + " rate limiting (so'rovlar cheklovi) yo'q. Hujumchi cheksiz urinish qilishi mumkin.",
      cause:  'Endpoint\'da IP yoki token asosida so\'rovlar soni cheklanmagan.',
      impact: 'Brute-force parol taxmin qilish, credential stuffing, DDoS hujumlarini amalga oshirish mumkin.',
      fix:    '1. express-rate-limit middleware qo\'shing\n2. Login uchun 5-10 urinish, keyinchalik blok\n3. IP va username asosida alohida track qiling\n4. Progressiv delay qo\'shing\n5. CAPTCHA qo\'shing (ko\'p urinishdan keyin)',
      code_fix: {
        language: 'javascript',
        before: '// Rate limit yo\'q\nrouter.post(\'/login\', async (req, res) => { ... });',
        after:  '// Rate limiting qo\'shildi\nimport rateLimit from \'express-rate-limit\';\nconst loginLimit = rateLimit({\n  windowMs: 15 * 60 * 1000, // 15 daqiqa\n  max:      10,              // max 10 ta urinish\n  message:  { error: \'Juda ko\\\'p urinish. 15 daqiqa kuting.\' },\n  skipSuccessfulRequests: true,\n});\nrouter.post(\'/login\', loginLimit, async (req, res) => { ... });',
        explanation: '15 daqiqada 10 ta urinish — brute-force samarali bloklanadi.',
      },
    },
    'idor': {
      exp:    `${loc || 'ID parametrida'} IDOR (Insecure Direct Object Reference) zaiflik aniqlandi. Boshqa foydalanuvchining ma'lumotlariga kirish mumkin.`,
      cause:  'Object ID bo\'yicha ma\'lumot olishda foydalanuvchi ownership tekshirilmayapti.',
      impact: 'Boshqa foydalanuvchining shaxsiy ma\'lumotlari, buyurtmalari, fayllari ko\'rish yoki o\'zgartirish mumkin.',
      fix:    '1. Har so\'rovda user_id ni token\'dan oling, input\'dan emas\n2. DB so\'roviga WHERE user_id = ? filtri qo\'shing\n3. Resource ownership middleware yarating\n4. UUID ishlatish numeric ID o\'rniga\n5. Har kirish audloglarda qayd qilinsin',
      code_fix: {
        language: 'javascript',
        before: '// Zaif — ID to\'g\'ridan-to\'g\'ri ishlatilmoqda\nconst order = await Order.findById(req.params.id);',
        after:  '// To\'g\'ri — foydalanuvchi ownership tekshiriladi\nconst order = await Order.findOne({\n  _id:    req.params.id,\n  userId: req.userId, // JWT token\'dan\n});\nif (!order) throw new AppError(404, \'Buyurtma topilmadi\');',
        explanation: 'WHERE user_id = req.userId sharti boshqa foydalanuvchining ma\'lumotiga kirishni to\'sadi.',
      },
    },
  };

  const key = Object.keys(DETAILS).find(k => vuln.type.includes(k)) ?? '';
  const d = DETAILS[key];

  if (d) {
    return {
      model_used:        'fallback',
      explanation:       d.exp,
      root_cause:        d.cause,
      real_world_impact: d.impact,
      remediation_plan:  d.fix,
      code_fix:          d.code_fix,
      confidence:        0.75,
      tokens_used:       0,
      cached:            false,
      key_source:        'fallback' as const,
    };
  }

  // Generic fallback
  return {
    model_used:        'fallback',
    explanation:       `${vuln.title} — ${vuln.severity} darajali zaiflik aniqlandi (CVSS: ${vuln.cvss_score ?? '?'}).`,
    root_cause:        `${vuln.type} kategoriyasidagi xavfsizlik muammosi.`,
    real_world_impact: `${vuln.severity === 'critical' ? 'To\'liq tizim buzilishi' : vuln.severity === 'high' ? 'Muhim ma\'lumotlar o\'g\'irlanishi' : 'Cheklangan ta\'sir'} mumkin.`,
    remediation_plan:  `CWE-${vuln.cwe_id ?? '?'} uchun OWASP remediation guide'ga qarang: owasp.org/Top10`,
    code_fix:          null,
    confidence:        0.6,
    tokens_used:       0,
    cached:            false,
    key_source:        'fallback' as const,
  };
}
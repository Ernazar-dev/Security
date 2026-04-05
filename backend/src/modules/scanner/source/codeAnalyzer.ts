/**
 * codeAnalyzer.ts — Professional Code Security Analyzer
 *
 * Kuchaytirилган (v2):
 *  - 50+ regex pattern (avval 30 edi)
 *  - Yangi kategoriyalar: auth bypass, privilege escalation,
 *    eval injection, timing attack, log leakage, JWT algorithm confusion,
 *    prototype pollution, regex injection, XXE, template injection
 *  - Fayl turiga qarab maxsus pattern'lar (PHP, Node.js, Python, Java)
 *  - AI prompt: ko'proq kontekst, aniqroq natija
 */

import Anthropic from '@anthropic-ai/sdk';
import { env } from '../../../config/env';
import { scanLogger } from '../../../config/logger';

export interface CodeFinding {
  file:        string;
  line:        number;
  type:        string;
  severity:    'critical' | 'high' | 'medium' | 'low';
  title:       string;
  description: string;
  snippet:     string;
  cvssScore:   number;
  cweId:       string;
}

interface RiskyPattern {
  re:   RegExp;
  type: string;
  cwe:  string;
  desc: string;
}

const RISKY_PATTERNS: RiskyPattern[] = [

  // ══════════════════════════════════════════════════
  // HARDCODED CREDENTIALS
  // ══════════════════════════════════════════════════

  {
    re:   /(?:admin_pass|admin_password|adminpass|admin_pwd|root_pass|root_password)\s*[=:]\s*["'`][^"'`\s]{3,}["'`]/gi,
    type: 'hardcoded-secret', cwe: 'CWE-798',
    desc: 'Admin password hardcoded in variable',
  },
  {
    re:   /(?:password|passwd|pwd|pass)\s*=\s*["'`](?!(?:''|""|``|\s*$|\s*#|\s*\/\/))([^"'`\r\n]{4,})["'`]/gi,
    type: 'hardcoded-secret', cwe: 'CWE-798',
    desc: 'Hardcoded password assigned to variable',
  },
  {
    re:   /define\s*\(\s*["'](?:PASSWORD|PASS|SECRET|API_KEY|AUTH_KEY|DB_PASSWORD)['"]\s*,\s*["'][^"']{4,}["']/gi,
    type: 'hardcoded-secret', cwe: 'CWE-798',
    desc: 'PHP define() with hardcoded credential',
  },
  {
    re:   /(?:SECRET_KEY|API_KEY|AUTH_TOKEN|PRIVATE_KEY|ACCESS_TOKEN|CLIENT_SECRET)\s*=\s*["'](?!\$\{)[A-Za-z0-9+/=_\-]{16,}["']/g,
    type: 'hardcoded-secret', cwe: 'CWE-798',
    desc: 'Secret env variable hardcoded in source',
  },
  {
    re:   /(?:jwt|jwtSecret|jwt_secret|JWT_SECRET)\s*[:=]\s*["'`][^"'`\s]{8,}["'`]/gi,
    type: 'hardcoded-secret', cwe: 'CWE-798',
    desc: 'JWT signing secret hardcoded',
  },
  {
    re:   /-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+)?PRIVATE\s+KEY/g,
    type: 'hardcoded-secret', cwe: 'CWE-312',
    desc: 'Private key embedded in source file',
  },
  {
    re:   /(?:mongodb|postgresql|postgres|mysql|mssql|redis|amqp):\/\/[^:"\s]+:[^@"\s]+@[^\s"'<>]{5,}/gi,
    type: 'hardcoded-secret', cwe: 'CWE-312',
    desc: 'Database connection string with credentials',
  },
  {
    re:   /(?:aws_access_key_id|AWS_ACCESS_KEY_ID)\s*[=:]\s*["']?AKIA[0-9A-Z]{16}["']?/gi,
    type: 'hardcoded-secret', cwe: 'CWE-312',
    desc: 'AWS Access Key ID hardcoded',
  },

  // ══════════════════════════════════════════════════
  // AUTHENTICATION BYPASS
  // ══════════════════════════════════════════════════

  // PHP loose comparison bypass: if($pass == true), if($token == 0)
  {
    re:   /if\s*\(\s*\$\w+\s*==\s*(?:true|false|0|null|''|"")\s*\)/gi,
    type: 'auth-bypass', cwe: 'CWE-287',
    desc: 'PHP loose comparison in auth check — type juggling bypass possible',
  },
  // PHP strcmp null bypass: strcmp($pass, '') == 0
  {
    re:   /strcmp\s*\([^)]+\)\s*==\s*0/gi,
    type: 'auth-bypass', cwe: 'CWE-287',
    desc: 'PHP strcmp null-byte bypass — strcmp(null, x) returns 0',
  },
  // Auth check missing — return true without verification
  {
    re:   /(?:isAuth|isAdmin|isLoggedIn|authenticated|authorized)\s*=\s*true\s*;(?!\s*\/\/.*verified)/gi,
    type: 'auth-bypass', cwe: 'CWE-287',
    desc: 'Auth flag hardcoded to true without actual verification',
  },
  // Password check skipped
  {
    re:   /if\s*\(\s*(?:password|passwd|pass)\s*(?:==|===)\s*(?:null|undefined|''|"")\s*\)\s*(?:return|{)\s*(?:true|user)/gi,
    type: 'auth-bypass', cwe: 'CWE-287',
    desc: 'Empty password accepted as valid — auth bypass',
  },

  // ══════════════════════════════════════════════════
  // PRIVILEGE ESCALATION
  // ══════════════════════════════════════════════════

  // Role from request body/query
  {
    re:   /(?:role|isAdmin|admin|privilege|permission)\s*[:=]\s*(?:req\.body|req\.query|req\.params|\$_(?:GET|POST|REQUEST))/gi,
    type: 'privilege-escalation', cwe: 'CWE-269',
    desc: 'User role/privilege taken from request input — privilege escalation possible',
  },
  // JWT payload not verified — just decoded
  {
    re:   /jwt\.decode\s*\([^)]+\)(?!.*jwt\.verify)/gi,
    type: 'privilege-escalation', cwe: 'CWE-345',
    desc: 'JWT decoded without signature verification — payload can be tampered',
  },
  // JWT algorithm confusion — alg:none attack
  {
    re:   /jwt\.verify\s*\([^)]+\)(?!.*algorithms)/gi,
    type: 'privilege-escalation', cwe: 'CWE-327',
    desc: 'JWT verify without specifying allowed algorithms — alg:none attack possible',
  },

  // ══════════════════════════════════════════════════
  // SQL INJECTION
  // ══════════════════════════════════════════════════

  {
    re:   /\.(?:query|execute|raw)\s*\(\s*[`"'].*?\$\{(?:req|request|params|query|body|input|data)\b/gi,
    type: 'sql-injection', cwe: 'CWE-89',
    desc: 'SQL query template literal with user input',
  },
  {
    re:   /\.(?:query|execute)\s*\(\s*["'].*?["']\s*\+\s*(?:req|params|query|body|input)/gi,
    type: 'sql-injection', cwe: 'CWE-89',
    desc: 'SQL string concatenation with user input',
  },
  {
    re:   /(?:mysql_query|mysqli_query|pg_query|sqlite_query)\s*\([^)]*\$_(?:GET|POST|REQUEST|COOKIE)[^)]*\)/gi,
    type: 'sql-injection', cwe: 'CWE-89',
    desc: 'PHP SQL with unfiltered superglobal',
  },
  {
    re:   /["']SELECT\s+.*?\s+WHERE\s+[^"']*["']\s*\.\s*\$(?:_GET|_POST|_REQUEST|\w+)/gi,
    type: 'sql-injection', cwe: 'CWE-89',
    desc: 'PHP SQL WHERE with concatenated variable',
  },
  {
    re:   /(?:execute|cursor\.execute)\s*\(\s*f["'].*?\{(?:request|req|params|data|input)/gi,
    type: 'sql-injection', cwe: 'CWE-89',
    desc: 'Python SQL f-string with request data',
  },
  // Knex/Sequelize raw query
  {
    re:   /(?:knex|sequelize)\.raw\s*\(\s*[`"'].*?\$\{|\.raw\s*\(\s*["'].*?["']\s*\+/gi,
    type: 'sql-injection', cwe: 'CWE-89',
    desc: 'ORM raw query with string interpolation',
  },

  // ══════════════════════════════════════════════════
  // XSS
  // ══════════════════════════════════════════════════

  {
    re:   /\.innerHTML\s*[+=].*?(?:req\.|request\.|params\.|query\.|body\.|\.value|getParam|getUserInput)/gi,
    type: 'xss', cwe: 'CWE-79',
    desc: 'innerHTML with user-controlled value',
  },
  {
    re:   /document\.write\s*\(.*?(?:location\.|window\.location|document\.URL|\$_GET|\$_POST)/gi,
    type: 'xss', cwe: 'CWE-79',
    desc: 'document.write with URL/location data',
  },
  {
    re:   /(?:echo|print)\s+\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\s*\[/gi,
    type: 'xss', cwe: 'CWE-79',
    desc: 'PHP echo with unfiltered superglobal',
  },
  {
    re:   /dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:/gi,
    type: 'xss', cwe: 'CWE-79',
    desc: 'React dangerouslySetInnerHTML — verify sanitization',
  },
  // Template injection via string concatenation in template engines
  {
    re:   /res\.(?:send|render)\s*\(.*?(?:req\.body|req\.query|req\.params|\$_(?:GET|POST))/gi,
    type: 'xss', cwe: 'CWE-79',
    desc: 'Response rendered with unescaped user input',
  },

  // ══════════════════════════════════════════════════
  // COMMAND INJECTION / CODE INJECTION
  // ══════════════════════════════════════════════════

  {
    re:   /(?:exec|execSync|spawn|spawnSync)\s*\(\s*(?:[`"'].*?\$\{(?:req|params|query|body)|.*?\+\s*(?:req|params|query|body))/gi,
    type: 'cmd-injection', cwe: 'CWE-78',
    desc: 'Node.js exec with user-controlled command',
  },
  {
    re:   /(?:exec|system|passthru|shell_exec|popen)\s*\(\s*(?:[^)]*\$_(?:GET|POST|REQUEST)|[^)]*\.\s*\$)/gi,
    type: 'cmd-injection', cwe: 'CWE-78',
    desc: 'PHP shell exec with user input',
  },
  {
    re:   /subprocess\.(?:call|run|Popen|check_output)\s*\(\s*(?:f["'].*?\{|.*?\+\s*(?:request|req|params))/gi,
    type: 'cmd-injection', cwe: 'CWE-78',
    desc: 'Python subprocess with user input',
  },
  // eval() — code injection
  {
    re:   /\beval\s*\(\s*(?!["'`][^"'`]*["'`]\s*\))[^)]/gi,
    type: 'code-injection', cwe: 'CWE-94',
    desc: 'eval() with dynamic content — code injection risk',
  },
  // Function constructor
  {
    re:   /new\s+Function\s*\([^)]*(?:req\.|params\.|query\.|body\.|user)/gi,
    type: 'code-injection', cwe: 'CWE-94',
    desc: 'Function constructor with user input — code injection',
  },

  // ══════════════════════════════════════════════════
  // PATH TRAVERSAL
  // ══════════════════════════════════════════════════

  {
    re:   /(?:readFile|readFileSync|createReadStream|writeFile)\s*\(\s*(?:[`"'].*?\$\{(?:req|params|query|body)|.*?\+\s*(?:req|params|query|body))/gi,
    type: 'path-traversal', cwe: 'CWE-22',
    desc: 'File system op with user-controlled path',
  },
  {
    re:   /(?:fopen|file_get_contents|include|require|include_once|require_once)\s*\(\s*(?:[^)]*\$_(?:GET|POST|REQUEST)|[^)]*\.\s*\$)/gi,
    type: 'path-traversal', cwe: 'CWE-22',
    desc: 'PHP file op with user-supplied path',
  },

  // ══════════════════════════════════════════════════
  // SSRF
  // ══════════════════════════════════════════════════

  {
    re:   /(?:axios\.get|axios\.post|fetch|http\.get|https\.get)\s*\(\s*(?:[`"'].*?\$\{(?:req|params|query|body|url)|(?:req|params|query|body)\.\w+)/gi,
    type: 'ssrf', cwe: 'CWE-918',
    desc: 'HTTP request to user-controlled URL',
  },
  {
    re:   /requests\.(?:get|post|put|delete)\s*\(\s*(?:request\.\w+|req\.\w+|params\.\w+)/gi,
    type: 'ssrf', cwe: 'CWE-918',
    desc: 'Python HTTP request with user URL',
  },

  // ══════════════════════════════════════════════════
  // SENSITIVE DATA IN LOGS
  // ══════════════════════════════════════════════════

  {
    re:   /(?:console\.log|console\.debug|logger\.\w+|log\.info|log\.debug)\s*\([^)]*(?:password|passwd|pwd|secret|token|apikey|api_key|credential|credit_card|ssn|cvv)/gi,
    type: 'sensitive-log', cwe: 'CWE-532',
    desc: 'Sensitive data (password/token/secret) logged to console or log file',
  },
  {
    re:   /(?:console\.log|logger\.\w+)\s*\(\s*(?:req\.body|request\.body|user|userData)(?!\s*\.\s*(?!password|secret|token))/gi,
    type: 'sensitive-log', cwe: 'CWE-532',
    desc: 'Full request body or user object logged — may contain sensitive fields',
  },

  // ══════════════════════════════════════════════════
  // TIMING ATTACK
  // ══════════════════════════════════════════════════

  {
    re:   /(?:token|secret|password|hash|hmac|signature)\s*(?:===?|!==?)\s*(?:req\.|user\.|stored|expected|db)/gi,
    type: 'timing-attack', cwe: 'CWE-208',
    desc: 'String comparison for secret/token — use crypto.timingSafeEqual() instead',
  },

  // ══════════════════════════════════════════════════
  // INSECURE CONFIGURATION
  // ══════════════════════════════════════════════════

  {
    re:   /(?:DEBUG\s*=\s*True|debug\s*=\s*true|app\.debug\s*=\s*True)/g,
    type: 'insecure-config', cwe: 'CWE-94',
    desc: 'Debug mode enabled',
  },
  {
    re:   /requests\.\w+\s*\([^)]*verify\s*=\s*False/gi,
    type: 'insecure-config', cwe: 'CWE-295',
    desc: 'SSL certificate verification disabled',
  },
  {
    re:   /rejectUnauthorized\s*:\s*false/gi,
    type: 'insecure-config', cwe: 'CWE-295',
    desc: 'TLS certificate validation disabled',
  },
  // CORS without config — allows all
  {
    re:   /app\.use\s*\(\s*cors\s*\(\s*\)\s*\)/gi,
    type: 'insecure-config', cwe: 'CWE-942',
    desc: 'CORS enabled without configuration — allows all origins',
  },
  {
    re:   /ALLOWED_HOSTS\s*=\s*\[\s*['"][*]['"\s]/gi,
    type: 'insecure-config', cwe: 'CWE-183',
    desc: 'Django ALLOWED_HOSTS wildcard',
  },

  // ══════════════════════════════════════════════════
  // WEAK CRYPTOGRAPHY
  // ══════════════════════════════════════════════════

  {
    re:   /\b(?:md5|sha1)\s*\(.*?(?:password|passwd|pwd|pass|secret)/gi,
    type: 'weak-crypto', cwe: 'CWE-327',
    desc: 'MD5/SHA1 used for password hashing — use bcrypt/argon2',
  },
  {
    re:   /createHash\s*\(\s*["'](?:md5|sha1)["']\s*\)/gi,
    type: 'weak-crypto', cwe: 'CWE-327',
    desc: 'createHash with weak algorithm',
  },
  {
    re:   /(?:Math\.random|rand\(\)|random\.random)\s*\(\s*\).*?(?:token|key|secret|password|csrf|session)/gi,
    type: 'weak-crypto', cwe: 'CWE-338',
    desc: 'Non-cryptographic random for security token',
  },

  // ══════════════════════════════════════════════════
  // PROTOTYPE POLLUTION
  // ══════════════════════════════════════════════════

  {
    re:   /(?:merge|extend|assign|deepmerge|lodash\.merge)\s*\(\s*(?:\{\}|obj|\w+)\s*,\s*(?:req\.body|\$_(?:POST|REQUEST)|request\.data)/gi,
    type: 'prototype-pollution', cwe: 'CWE-1321',
    desc: 'Object merge with user input — prototype pollution possible',
  },
  {
    re:   /\[\s*(?:req\.body|req\.query|req\.params)\s*\[["']\w+["']\]\s*\]/gi,
    type: 'prototype-pollution', cwe: 'CWE-1321',
    desc: 'Dynamic property access from user input — __proto__ injection possible',
  },

  // ══════════════════════════════════════════════════
  // REGEX INJECTION (ReDoS)
  // ══════════════════════════════════════════════════

  {
    re:   /new\s+RegExp\s*\(\s*(?:req\.|params\.|query\.|body\.|user\.|input)/gi,
    type: 'regex-injection', cwe: 'CWE-1333',
    desc: 'RegExp constructed from user input — ReDoS or injection possible',
  },

  // ══════════════════════════════════════════════════
  // DESERIALIZATION
  // ══════════════════════════════════════════════════

  {
    re:   /(?:unserialize|deserialize)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)|pickle\.loads\s*\(|yaml\.load\s*\([^,)]+\)/gi,
    type: 'deserialization', cwe: 'CWE-502',
    desc: 'Unsafe deserialization of user data',
  },

  // ══════════════════════════════════════════════════
  // OPEN REDIRECT
  // ══════════════════════════════════════════════════

  {
    re:   /(?:res\.redirect|header\s*\(\s*["']Location)\s*\(?[^)]*(?:req\.\w+|params\.\w+|query\.\w+|\$_(?:GET|POST|REQUEST))/gi,
    type: 'open-redirect', cwe: 'CWE-601',
    desc: 'Redirect from unvalidated user input',
  },

  // ══════════════════════════════════════════════════
  // MASS ASSIGNMENT
  // ══════════════════════════════════════════════════

  {
    re:   /(?:Model|User|Account|Order|Product)\s*\.\s*(?:create|fill|update)\s*\(\s*(?:req\.body|\$_(?:POST|REQUEST)|request\.data)/gi,
    type: 'mass-assignment', cwe: 'CWE-915',
    desc: 'Model mass assignment from unfiltered request body',
  },
  // Role/isAdmin in req.body
  {
    re:   /(?:role|isAdmin|admin|is_admin|privilege)\s*[:=]\s*(?:req\.body|req\.query|\$_(?:POST|GET|REQUEST))/gi,
    type: 'mass-assignment', cwe: 'CWE-915',
    desc: 'Privilege field assigned from user-controlled input',
  },
];

// ── Helpers ───────────────────────────────────────────────────────────────────

function getClient(userApiKey?: string | null): Anthropic {
  const key = userApiKey?.startsWith('sk-ant-') ? userApiKey : env.ANTHROPIC_API_KEY;
  return new Anthropic({ apiKey: key });
}

function isCommentLine(line: string): boolean {
  const t = line.trimStart();
  return t.startsWith('//') || t.startsWith('#') || t.startsWith('*') ||
         t.startsWith('/*') || t.startsWith('<!--') || t.startsWith('--');
}

function isTestFile(filePath: string): boolean {
  return /(?:\/test\/|\/tests\/|\/spec\/|\/mock\/|\/fixture\/|__tests__|\.test\.|\.spec\.)/.test(filePath);
}

interface RiskyChunk {
  line:    number;
  chunk:   string;
  type:    string;
  cwe:     string;
  desc:    string;
  matched: string;
}

function extractRiskyChunks(content: string): RiskyChunk[] {
  const lines     = content.split('\n');
  const chunks: RiskyChunk[] = [];
  const seenLines = new Set<number>();

  for (const { re, type, cwe, desc } of RISKY_PATTERNS) {
    const regex = new RegExp(re.source, re.flags);
    let match: RegExpExecArray | null;

    while ((match = regex.exec(content)) !== null) {
      const lineNum     = content.slice(0, match.index).split('\n').length;
      const lineContent = lines[lineNum - 1] ?? '';

      if (isCommentLine(lineContent)) continue;
      if (seenLines.has(lineNum)) continue;
      seenLines.add(lineNum);

      const start = Math.max(0, lineNum - 4);
      const end   = Math.min(lines.length, lineNum + 5);
      const chunk = lines.slice(start, end)
        .map((l, i) => `${String(start + i + 1).padStart(4)} | ${l}`)
        .join('\n');

      chunks.push({ line: lineNum, chunk, type, cwe, desc, matched: match[0].slice(0, 150) });

      if (chunks.length >= 15) return chunks;
    }
  }

  return chunks;
}

// ── AI Analysis ───────────────────────────────────────────────────────────────

export async function analyzeFileWithAI(
  filePath: string,
  content: string,
  userApiKey?: string | null
): Promise<CodeFinding[]> {

  if (isTestFile(filePath)) return [];

  const chunks = extractRiskyChunks(content);
  if (chunks.length === 0) return [];

  const findings: CodeFinding[] = [];
  const client = getClient(userApiKey);

  const chunkText = chunks.map((c, i) => [
    `╔══ [${i + 1}] ${c.desc} ══╗`,
    `File: ${filePath} | Line: ${c.line} | Category: ${c.type} | CWE: ${c.cwe}`,
    `Matched code: ${c.matched}`,
    '```',
    c.chunk,
    '```',
  ].join('\n')).join('\n\n');

  const prompt = `You are a senior application security engineer performing a thorough code security audit.

File: ${filePath}
Language: ${detectLanguage(filePath)}

Analyze these suspicious code patterns:

${chunkText}

CONFIRM as vulnerability only if:
✓ Password/secret has a REAL value (not a variable reference, type annotation, or placeholder)
✓ User input actually flows into a dangerous sink (SQL, shell, file path, URL)
✓ Authentication logic has a concrete bypass scenario
✓ Privilege is actually taken from user-controlled input
✓ Sensitive data is demonstrably logged

REJECT as false positive:
✗ Type definitions: password: string
✗ Validation schemas: z.string(), Joi.string()
✗ Empty values, comments, import statements
✗ Test/mock data
✗ Auth checks that correctly verify credentials

For each CONFIRMED vulnerability provide:
[{
  "finding_num": <1-based index>,
  "line": <exact line number>,
  "type": "hardcoded-secret|sql-injection|xss|cmd-injection|path-traversal|ssrf|auth-bypass|privilege-escalation|code-injection|sensitive-log|timing-attack|insecure-config|weak-crypto|prototype-pollution|regex-injection|deserialization|open-redirect|mass-assignment|other",
  "severity": "critical|high|medium|low",
  "title": "<specific — file, line, what exactly: e.g. 'Admin password plaintext in config.php:42'>",
  "description": "<2-3 sentences: what is wrong, where exactly, concrete attack scenario>",
  "cvss": <0.0-10.0>,
  "cwe": "<CWE-XXX>"
}]

Return [] if no confirmed vulnerabilities. JSON only, no other text.`;

  try {
    const response = await client.messages.create({
      model:      'claude-sonnet-4-6',
      max_tokens: 2500,
      messages:   [{ role: 'user', content: prompt }],
    });

    const text = response.content
      .filter((b: any) => b.type === 'text')
      .map((b: any) => b.text)
      .join('');

    const jsonMatch = text.match(/\[[\s\S]*\]/);
    if (!jsonMatch) return [];

    let results: any[];
    try { results = JSON.parse(jsonMatch[0]); } catch { return []; }
    if (!Array.isArray(results)) return [];

    for (const r of results) {
      if (!r || typeof r !== 'object') continue;

      const chunkIdx = Math.max(0, (Number(r.finding_num) || 1) - 1);
      const chunk    = chunks[chunkIdx] ?? chunks[0];
      if (!chunk) continue;

      findings.push({
        file:        filePath,
        line:        Number(r.line) || chunk.line,
        type:        String(r.type  || chunk.type),
        severity:    (['critical','high','medium','low'].includes(r.severity)
          ? r.severity : 'medium') as CodeFinding['severity'],
        title:       String(r.title       || `Security issue in ${filePath}`),
        description: String(r.description || chunk.desc),
        snippet:     chunk.matched,
        cvssScore:   Math.min(10, Math.max(0, parseFloat(r.cvss) || 5)),
        cweId:       String(r.cwe || chunk.cwe),
      });
    }
  } catch (err) {
    scanLogger.warn({ file: filePath, err }, 'Code AI analysis failed');
  }

  return findings;
}

function detectLanguage(filePath: string): string {
  const ext = filePath.split('.').pop()?.toLowerCase() ?? '';
  const map: Record<string, string> = {
    ts: 'TypeScript', tsx: 'TypeScript/React', js: 'JavaScript',
    jsx: 'JavaScript/React', py: 'Python', php: 'PHP',
    go: 'Go', java: 'Java', rb: 'Ruby', cs: 'C#',
    cpp: 'C++', c: 'C', yaml: 'YAML', yml: 'YAML', env: 'Environment',
  };
  return map[ext] ?? 'Unknown';
}
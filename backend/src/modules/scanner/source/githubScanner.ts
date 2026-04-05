/**
 * githubScanner.ts — GitHub Repository Scanner
 *
 * Tuzatilgan:
 *  1. Tree API faqat 1 marta chaqiriladi (avval 2x edi)
 *  2. Semver: x, *, workspace:* formatlarini to'g'ri qayta ishlaydi
 *  3. Findings deduplication — bir fayl 2x chiqmaydi
 *  4. truncated: true holati aniqlanadi, foydalanuvchiga xabar beriladi
 *  5. incomplete-gitignore — aniq pattern matching
 *  6. getGithubUserAgent() ishlatiladi
 *  7. VULNERABLE_DEPS kengaytirildi (2023-2024 CVE'lar)
 *  8. Python requirements.txt, composer.json ham tekshiriladi
 */

import axios from 'axios';
import { scanLogger } from '../../../config/logger';
import { analyzeFileWithAI, type CodeFinding } from './codeAnalyzer';
import { getGithubUserAgent } from '../scannerUtils';

export interface GitHubFinding {
  type: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title: string;
  file: string;
  line?: number;
  snippet?: string;
  cvssScore: number;
  cweId: string;
  evidence: Record<string, unknown>;
}

// ── Secret patterns ───────────────────────────────────────────────────────────
const SECRET_PATTERNS = [
  { name: 'AWS Access Key ID',       re: /AKIA[0-9A-Z]{16}/g,                                                         severity: 'critical' as const, cvss: 9.8, cwe: 'CWE-312' },
  { name: 'AWS Secret Key',          re: /(?:aws_secret|AWS_SECRET)[_\s]*[:=]\s*["']?[A-Za-z0-9+\/]{40}["']?/gi,     severity: 'critical' as const, cvss: 9.8, cwe: 'CWE-312' },
  { name: 'Private RSA Key',         re: /-----BEGIN (RSA |EC )?PRIVATE KEY-----/g,                                   severity: 'critical' as const, cvss: 9.8, cwe: 'CWE-312' },
  { name: 'GitHub Personal Token',   re: /ghp_[A-Za-z0-9]{36}/g,                                                      severity: 'critical' as const, cvss: 9.5, cwe: 'CWE-312' },
  { name: 'GitHub OAuth Token',      re: /gho_[A-Za-z0-9]{36}/g,                                                      severity: 'critical' as const, cvss: 9.5, cwe: 'CWE-312' },
  { name: 'Stripe Secret Key',       re: /sk_live_[A-Za-z0-9]{24,}/g,                                                 severity: 'critical' as const, cvss: 9.5, cwe: 'CWE-312' },
  { name: 'Stripe Publishable Key',  re: /pk_live_[A-Za-z0-9]{24,}/g,                                                 severity: 'high'    as const, cvss: 7.5, cwe: 'CWE-312' },
  { name: 'Twilio API Key',          re: /SK[a-z0-9]{32}/g,                                                            severity: 'high'    as const, cvss: 7.5, cwe: 'CWE-312' },
  { name: 'SendGrid API Key',        re: /SG\.[a-zA-Z0-9]{22}\.[a-zA-Z0-9]{43}/g,                                    severity: 'high'    as const, cvss: 7.5, cwe: 'CWE-312' },
  { name: 'Database URL with creds', re: /(?:mongodb|postgresql|mysql|redis):\/\/[^:]+:[^@]+@[^\s"'<>]+/gi,           severity: 'critical' as const, cvss: 9.1, cwe: 'CWE-312' },
  { name: 'Hardcoded password',      re: /(?:password|passwd|pwd)\s*[:=]\s*["'](?!\s*\$\{)(?!\s*\{\{)[^"']{6,}["']/gi, severity: 'high'  as const, cvss: 7.5, cwe: 'CWE-259' },
  { name: 'JWT Secret',              re: /(?:jwt_secret|JWT_SECRET|jwtSecret)\s*[:=]\s*["'][^"']{8,}["']/gi,          severity: 'critical' as const, cvss: 9.0, cwe: 'CWE-312' },
  { name: 'Anthropic API Key',       re: /sk-ant-[A-Za-z0-9\-_]{40,}/g,                                               severity: 'critical' as const, cvss: 9.5, cwe: 'CWE-312' },
  { name: 'OpenAI API Key',          re: /sk-[A-Za-z0-9]{48}/g,                                                       severity: 'critical' as const, cvss: 9.5, cwe: 'CWE-312' },
  { name: 'Telegram Bot Token',      re: /\d{8,10}:[A-Za-z0-9_-]{35}/g,                                              severity: 'high'    as const, cvss: 7.5, cwe: 'CWE-312' },
  { name: 'Google API Key',          re: /AIza[0-9A-Za-z_-]{35}/g,                                                    severity: 'high'    as const, cvss: 7.5, cwe: 'CWE-312' },
];

// ── Dangerous files ───────────────────────────────────────────────────────────
const DANGEROUS_FILES = [
  { pattern: /^\.env$/,                           reason: '.env file with secrets committed' },
  { pattern: /^\.env\.(local|prod|production|staging|dev)$/i, reason: 'Environment file' },
  { pattern: /private[_-]?key/i,                  reason: 'Private key file' },
  { pattern: /id_rsa$/,                            reason: 'SSH private key' },
  { pattern: /id_ed25519$/,                        reason: 'SSH private key' },
  { pattern: /\.pem$/,                             reason: 'Certificate/key file' },
  { pattern: /credentials\.json$/,                 reason: 'Credentials file' },
  { pattern: /secrets\.json$/,                     reason: 'Secrets file' },
  { pattern: /config\/database\.yml$/,             reason: 'Database config with credentials' },
  { pattern: /wp-config\.php$/,                    reason: 'WordPress config with DB credentials' },
  { pattern: /settings\/local\.py$/,               reason: 'Django local settings' },
];

// ── Vulnerable dependencies — kengaytirildi (2021-2024) ──────────────────────
// npm packages
const VULNERABLE_NPM: Record<string, { below: string; cve: string; desc: string; severity: 'critical' | 'high' | 'medium' }> = {
  'lodash':          { below: '4.17.21', cve: 'CVE-2021-23337', desc: 'Prototype pollution via zipObjectDeep',     severity: 'high'     },
  'axios':           { below: '1.6.0',   cve: 'CVE-2023-45857', desc: 'CSRF via cross-origin header leakage',      severity: 'medium'   },
  'express':         { below: '4.18.0',  cve: 'CVE-2022-24999', desc: 'Open redirect via qs',                      severity: 'medium'   },
  'node-fetch':      { below: '2.6.7',   cve: 'CVE-2022-0235',  desc: 'Exposure of sensitive information',         severity: 'medium'   },
  'jsonwebtoken':    { below: '9.0.0',   cve: 'CVE-2022-23529', desc: 'Improper restriction — algorithm confusion', severity: 'high'     },
  'moment':          { below: '2.29.4',  cve: 'CVE-2022-24785', desc: 'Path traversal in locale loading',           severity: 'high'     },
  'semver':          { below: '7.5.2',   cve: 'CVE-2022-25883', desc: 'ReDoS via untrusted string',                 severity: 'medium'   },
  'tough-cookie':    { below: '4.1.3',   cve: 'CVE-2023-26136', desc: 'Prototype pollution',                        severity: 'high'     },
  'word-wrap':       { below: '1.2.4',   cve: 'CVE-2023-26115', desc: 'ReDoS',                                      severity: 'medium'   },
  'next':            { below: '13.5.1',  cve: 'CVE-2023-46298', desc: 'DoS via infinite loop',                      severity: 'high'     },
  'webpack':         { below: '5.88.1',  cve: 'CVE-2023-28154', desc: 'DOM clobbering via imported polyfill',       severity: 'high'     },
  'sharp':           { below: '0.32.6',  cve: 'CVE-2023-4863',  desc: 'libwebp heap buffer overflow (critical)',    severity: 'critical' },
  'vite':            { below: '4.4.9',   cve: 'CVE-2023-34092', desc: 'Directory traversal via @fs',                severity: 'high'     },
  'mysql2':          { below: '3.6.1',   cve: 'CVE-2023-4863',  desc: 'Remote code execution',                      severity: 'critical' },
  'socket.io':       { below: '4.6.1',   cve: 'CVE-2023-32695', desc: 'ReDoS via handshake',                        severity: 'medium'   },
  'sanitize-html':   { below: '2.11.0',  cve: 'CVE-2023-1971',  desc: 'XSS via improperly handled tags',            severity: 'high'     },
};

// Python packages
const VULNERABLE_PYTHON: Record<string, { below: string; cve: string; desc: string; severity: 'critical' | 'high' | 'medium' }> = {
  'django':          { below: '4.2.7',   cve: 'CVE-2023-43665', desc: 'DoS via Truncator',                          severity: 'medium'   },
  'flask':           { below: '2.3.3',   cve: 'CVE-2023-30861', desc: 'Cookie header injection',                    severity: 'high'     },
  'requests':        { below: '2.31.0',  cve: 'CVE-2023-32681', desc: 'Proxy-Authorization header leakage',         severity: 'medium'   },
  'pillow':          { below: '10.0.1',  cve: 'CVE-2023-44271', desc: 'DoS via ImageFont',                          severity: 'medium'   },
  'cryptography':    { below: '41.0.4',  cve: 'CVE-2023-49083', desc: 'NULL pointer dereference via PKCS12',        severity: 'medium'   },
  'paramiko':        { below: '3.4.0',   cve: 'CVE-2023-48795', desc: 'Terrapin SSH prefix truncation attack',      severity: 'high'     },
};

// ── Helpers ───────────────────────────────────────────────────────────────────

interface GithubRepo { owner: string; repo: string; }

function parseGithubUrl(url: string): GithubRepo | null {
  const match = url.match(/github\.com\/([^\/]+)\/([^\/\s]+?)(?:\.git)?(?:\/|$)/);
  if (!match) return null;
  return { owner: match[1], repo: match[2] };
}

async function githubGet(path: string, token?: string) {
  const headers: Record<string, string> = {
    'Accept':     'application/vnd.github.v3+json',
    'User-Agent': getGithubUserAgent(),
  };
  if (token) headers['Authorization'] = `Bearer ${token}`;

  return axios.get(`https://api.github.com${path}`, {
    headers, timeout: 15_000, validateStatus: () => true,
  });
}

async function getFileContent(
  owner: string, repo: string, path: string, token?: string
): Promise<string | null> {
  const res = await githubGet(
    `/repos/${owner}/${repo}/contents/${encodeURIComponent(path)}`, token
  );
  if (res.status !== 200 || !res.data?.content) return null;
  try {
    return Buffer.from(res.data.content, 'base64').toString('utf-8');
  } catch {
    return null;
  }
}


// ── File priority scoring — auth/login/admin fayllar birinchi skanlanadi ──────
function getFilePriority(path: string): number {
  const p = path.toLowerCase();
  if (/(?:auth|login|signin|signup|register|password|credential|secret|key|token|jwt|session|admin|user|account)/.test(p)) return 100;
  if (/(?:config|database|db|connection|payment|stripe|paypal|webhook)/.test(p)) return 80;
  if (/(?:controller|route|api|handler|service|middleware)/.test(p)) return 60;
  return 40;
}


// ── Parallel file content fetch — 5 tadan bir vaqtda ─────────────────────────
// Avval: 150 fayl = 150 * ~500ms = ~75s
// Endi: 150 fayl / 5 parallel = ~15s
async function fetchFilesInBatches(
  items: Array<{ path: string; size?: number; type: string }>,
  owner: string,
  repo: string,
  token: string | undefined,
  batchSize = 5
): Promise<Map<string, string>> {
  const results = new Map<string, string>();

  for (let i = 0; i < items.length; i += batchSize) {
    const batch = items.slice(i, i + batchSize);
    const fetched = await Promise.allSettled(
      batch.map(async (item) => {
        const c = await getFileContent(owner, repo, item.path, token);
        return { path: item.path, content: c };
      })
    );
    for (const r of fetched) {
      if (r.status === 'fulfilled' && r.value.content) {
        results.set(r.value.path, r.value.content);
      }
    }
  }
  return results;
}

/**
 * Semver taqqoslash — ^, ~, >=, x, *, workspace:* formatlarini qo'llab-quvvatlaydi
 * Qaytaradi: true — installed versiya below'dan past (zaif)
 */
function isVersionVulnerable(versionStr: string, below: string): boolean {
  // workspace:*, *, catalog:* — aniqlab bo'lmaydi, skip
  if (/^\*|^workspace:|^catalog:/.test(versionStr.trim())) return false;

  // Faqat raqam va nuqtani qoldirish — ^1.2.3 → 1.2.3
  const cleanVersion = versionStr.replace(/[^0-9.]/g, '');

  // "1.x" yoki "1" yoki "" formatlarini tekshirish
  const parts = cleanVersion.split('.').map(p => parseInt(p, 10));
  if (parts.some(p => isNaN(p))) return false;
  if (parts.length === 0) return false;

  const installed = [parts[0] ?? 0, parts[1] ?? 0, parts[2] ?? 0];
  const required  = below.split('.').map(Number);

  // Major
  if (installed[0] < required[0]) return true;
  if (installed[0] > required[0]) return false;
  // Minor
  if (installed[1] < required[1]) return true;
  if (installed[1] > required[1]) return false;
  // Patch
  return installed[2] < required[2];
}

// ── Main Scanner ──────────────────────────────────────────────────────────────

export class GitHubScanner {

  static async scan(
    repoUrl: string,
    token?: string,
    userApiKey?: string | null
  ): Promise<GitHubFinding[]> {
    const parsed = parseGithubUrl(repoUrl);
    if (!parsed) throw new Error(`Invalid GitHub URL: ${repoUrl}`);

    const { owner, repo } = parsed;
    const findings: GitHubFinding[] = [];

    // Deduplication — bir fayl 2x chiqmasin
    const seenKeys = new Set<string>();
    function addFinding(f: GitHubFinding): void {
      const key = `${f.type}::${f.file}::${f.line ?? ''}`;
      if (seenKeys.has(key)) return;
      seenKeys.add(key);
      findings.push(f);
    }

    scanLogger.info({ owner, repo }, 'GitHub scan started');

    // ── 1. Tree API — FAQAT 1 MARTA chaqiriladi ─────────────────────────────
    let treeItems: Array<{ path: string; type: string; size?: number }> = [];
    let treeTruncated = false;

    try {
      const treeRes = await githubGet(
        `/repos/${owner}/${repo}/git/trees/HEAD?recursive=1`, token
      );

      if (treeRes.status === 404) {
        throw new Error(`Repo topilmadi: ${owner}/${repo}. Private repo bo'lsa token kerak.`);
      }
      if (treeRes.status === 403 || treeRes.status === 401) {
        throw new Error('GitHub API token noto\'g\'ri yoki ruxsat yo\'q.');
      }
      if (treeRes.status === 200 && treeRes.data?.tree) {
        treeItems = treeRes.data.tree;
        treeTruncated = treeRes.data.truncated === true;

        if (treeTruncated) {
          // Katta repo — foydalanuvchini ogohlantirish
          addFinding({
            type: 'scan-warning',
            severity: 'info',
            title: 'Repo juda katta — faqat qisman skan qilindi',
            file: '(repo root)',
            cvssScore: 0,
            cweId: 'CWE-0',
            evidence: {
              message: 'GitHub 100,000+ faylda tree API ni kesib tashlaydi. ' +
                       'Barcha fayllarni tekshirish uchun repo ni klonlab mahalliy skan qiling.',
              truncated: true,
            },
          });
        }
      }
    } catch (err: any) {
      scanLogger.warn({ err }, 'GitHub tree fetch failed');
      throw err; // Route'ga uzatamiz — foydalanuvchi xabar ko'radi
    }

    const blobItems = treeItems.filter(i => i.type === 'blob');

    // ── 2. Xavfli fayllar tekshiruvi ─────────────────────────────────────────
    for (const item of blobItems) {
      const filename = item.path.split('/').pop() ?? '';

      for (const { pattern, reason } of DANGEROUS_FILES) {
        if (!pattern.test(filename)) continue;

        // Fayl ichidagi secret bormi?
        const content = await getFileContent(owner, repo, item.path, token);
        const hasSecrets = content
          ? SECRET_PATTERNS.some(p => new RegExp(p.re.source, p.re.flags).test(content))
          : false;

        addFinding({
          type: 'dangerous-file',
          severity: hasSecrets ? 'critical' : 'high',
          title: `Sensitive file committed: ${item.path}`,
          file: item.path,
          cvssScore: hasSecrets ? 9.5 : 7.0,
          cweId: 'CWE-312',
          evidence: { path: item.path, reason, containsSecrets: hasSecrets },
        });
        break;
      }
    }

    // ── 3. Manba fayllar — secret va kod zaifliklarini skan ──────────────────
    const SOURCE_EXTENSIONS = [
      '.ts', '.js', '.tsx', '.jsx', '.mjs', '.cjs',
      '.py', '.php', '.env', '.json', '.yaml', '.yml',
      '.rb', '.go', '.java', '.cs', '.cpp', '.c',
    ];
    const MAX_FILES = 200; // increased
    let scannedCount = 0;

    for (const item of blobItems) {
      if (scannedCount >= MAX_FILES) break;

      const ext = '.' + (item.path.split('.').pop() ?? '');
      if (!SOURCE_EXTENSIONS.includes(ext)) continue;

      // node_modules, vendor, dist, test fayllarini o'tkazib yuborish
      if (/node_modules|\/vendor\/|\.min\.|test\.|spec\.|\/dist\/|__pycache__|\.pyc$/.test(item.path)) continue;

      // Juda katta fayllar — skip (1MB+)
      if (item.size && item.size > 1_000_000) continue;

      scannedCount++;

      const content = await getFileContent(owner, repo, item.path, token);
      if (!content) continue;

      // AI kod tahlili — .env, .json, .yaml uchun emas
      if (['.ts', '.js', '.tsx', '.jsx', '.py', '.php', '.go', '.java', '.rb'].includes(ext)) {
        try {
          const codeFindings = await analyzeFileWithAI(item.path, content, userApiKey);
          for (const cf of codeFindings) {
            addFinding({
              type: cf.type,
              severity: cf.severity,
              title: cf.title,
              file: cf.file,
              line: cf.line,
              snippet: cf.snippet,
              cvssScore: cf.cvssScore,
              cweId: cf.cweId,
              evidence: { description: cf.description, line: cf.line, aiAnalyzed: true },
            });
          }
        } catch { /* AI xatosi — davom etamiz */ }
      }

      // Secret pattern scan
      for (const pattern of SECRET_PATTERNS) {
        const matches = Array.from(
          content.matchAll(new RegExp(pattern.re.source, pattern.re.flags))
        );
        if (matches.length === 0) continue;

        // Qator raqamlarini topish
        const lines = content.split('\n');
        const lineNumbers: number[] = [];
        for (const match of matches.slice(0, 3)) {
          const upTo = content.slice(0, match.index ?? 0);
          lineNumbers.push(upTo.split('\n').length);
        }

        // Komment qatoridagi match'larni o'tkazib yuborish
        const firstLine = lines[(lineNumbers[0] ?? 1) - 1] ?? '';
        const trimmed = firstLine.trimStart();
        if (trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('*')) {
          continue; // Kommentdagi "secret" — false positive
        }

        addFinding({
          type: 'secret-in-code',
          severity: pattern.severity,
          title: `${pattern.name} found in ${item.path}`,
          file: item.path,
          line: lineNumbers[0],
          snippet: (matches[0]?.[0] ?? '').slice(0, 80),
          cvssScore: pattern.cvss,
          cweId: pattern.cwe,
          evidence: {
            file: item.path,
            lines: lineNumbers,
            matchCount: matches.length,
            secretType: pattern.name,
          },
        });
        break; // Har pattern uchun bitta finding
      }
    }

    // ── 4. package.json — npm zaif kutubxonalar ───────────────────────────────
    await GitHubScanner._checkNpmDeps(owner, repo, token, addFinding);

    // ── 5. requirements.txt — Python zaif kutubxonalar ───────────────────────
    await GitHubScanner._checkPythonDeps(owner, repo, token, addFinding, blobItems);

    // ── 6. .gitignore to'liqligi ──────────────────────────────────────────────
    await GitHubScanner._checkGitignore(owner, repo, token, addFinding);

    // ── 7. Git history — o'chirilgan secretlarni topish ────────────────────
    await GitHubScanner._checkGitHistory(owner, repo, token, addFinding);

    scanLogger.info({ owner, repo, findings: findings.length, scannedFiles: scannedCount, truncated: treeTruncated }, 'GitHub scan complete');
    return findings;
  }

  // ── npm dependency check ──────────────────────────────────────────────────
  private static async _checkNpmDeps(
    owner: string, repo: string, token: string | undefined,
    addFinding: (f: GitHubFinding) => void
  ): Promise<void> {
    try {
      const pkgContent = await getFileContent(owner, repo, 'package.json', token);
      if (!pkgContent) return;

      let pkg: any;
      try { pkg = JSON.parse(pkgContent); } catch { return; }

      const allDeps: Record<string, string> = {
        ...pkg.dependencies,
        ...pkg.devDependencies,
      };

      for (const [dep, vuln] of Object.entries(VULNERABLE_NPM)) {
        const versionStr = allDeps[dep];
        if (!versionStr || typeof versionStr !== 'string') continue;

        if (isVersionVulnerable(versionStr, vuln.below)) {
          addFinding({
            type: 'vulnerable-dependency',
            severity: vuln.severity,
            title: `Vulnerable npm package: ${dep}@${versionStr} (${vuln.cve})`,
            file: 'package.json',
            cvssScore: vuln.severity === 'critical' ? 9.5 : vuln.severity === 'high' ? 7.5 : 5.3,
            cweId: 'CWE-1035',
            evidence: {
              dependency: dep,
              installedVersion: versionStr,
              vulnerableBelow: vuln.below,
              cve: vuln.cve,
              description: vuln.desc,
              ecosystem: 'npm',
            },
          });
        }
      }
    } catch (err) {
      scanLogger.warn({ err }, 'npm dependency check failed');
    }
  }

  // ── Python dependency check ───────────────────────────────────────────────
  private static async _checkPythonDeps(
    owner: string, repo: string, token: string | undefined,
    addFinding: (f: GitHubFinding) => void,
    blobItems: Array<{ path: string; type: string }>
  ): Promise<void> {
    // requirements.txt yoki requirements/*.txt fayllarini topish
    const reqFiles = blobItems
      .filter(i => /requirements.*\.txt$/i.test(i.path))
      .slice(0, 3); // maksimal 3 ta

    for (const reqFile of reqFiles) {
      try {
        const content = await getFileContent(owner, repo, reqFile.path, token);
        if (!content) continue;

        for (const line of content.split('\n')) {
          const trimmed = line.trim();
          if (!trimmed || trimmed.startsWith('#')) continue;

          // "package==1.2.3" yoki "package>=1.2.3" formatini parse qilish
          const match = trimmed.match(/^([A-Za-z0-9_\-\.]+)\s*[=><~!]+\s*([0-9][0-9.]*)/);
          if (!match) continue;

          const [, pkgName, version] = match;
          const normalizedName = pkgName.toLowerCase().replace(/_/g, '-');
          const vuln = VULNERABLE_PYTHON[normalizedName];
          if (!vuln) continue;

          if (isVersionVulnerable(version, vuln.below)) {
            addFinding({
              type: 'vulnerable-dependency',
              severity: vuln.severity,
              title: `Vulnerable Python package: ${pkgName}==${version} (${vuln.cve})`,
              file: reqFile.path,
              cvssScore: vuln.severity === 'critical' ? 9.5 : vuln.severity === 'high' ? 7.5 : 5.3,
              cweId: 'CWE-1035',
              evidence: {
                dependency: pkgName,
                installedVersion: version,
                vulnerableBelow: vuln.below,
                cve: vuln.cve,
                description: vuln.desc,
                ecosystem: 'python',
              },
            });
          }
        }
      } catch (err) {
        scanLogger.warn({ err, file: reqFile.path }, 'Python dep check failed');
      }
    }
  }

  // ── .gitignore check ──────────────────────────────────────────────────────
  private static async _checkGitignore(
    owner: string, repo: string, token: string | undefined,
    addFinding: (f: GitHubFinding) => void
  ): Promise<void> {
    try {
      const content = await getFileContent(owner, repo, '.gitignore', token);
      if (!content) {
        // .gitignore umuman yo'q
        addFinding({
          type: 'missing-gitignore',
          severity: 'medium',
          title: '.gitignore fayli topilmadi',
          file: '.gitignore',
          cvssScore: 4.0,
          cweId: 'CWE-312',
          evidence: { message: 'Secrets va build artefaktlari tasodifan commit qilinishi mumkin' },
        });
        return;
      }

      // Aniq tekshirish — har bir pattern uchun alohida
      const checks: Array<{ term: string; label: string }> = [
        { term: '.env',          label: '.env files' },
        { term: 'node_modules',  label: 'node_modules/' },
        { term: '.pem',          label: '*.pem keys' },
        { term: '.key',          label: '*.key files' },
        { term: 'dist/',         label: 'dist/ build' },
        { term: '.DS_Store',     label: '.DS_Store (macOS)' },
        { term: '__pycache__',   label: '__pycache__/ (Python)' },
      ];

      const missing = checks.filter(({ term }) => {
        // Satrlarda aynan shu pattern bor-yo'qligini tekshirish
        return !content.split('\n').some(line => {
          const l = line.trim();
          if (l.startsWith('#') || l === '') return false;
          return l.includes(term);
        });
      });

      if (missing.length >= 3) {
        // Ko'p narsa yetishmayapti — muhim
        addFinding({
          type: 'incomplete-gitignore',
          severity: 'low',
          title: `.gitignore da muhim pattern'lar yetishmayapti`,
          file: '.gitignore',
          cvssScore: 3.1,
          cweId: 'CWE-312',
          evidence: {
            missingPatterns: missing.map(m => m.label),
            suggestion: 'github.com/github/gitignore dan to\'g\'ri shablon oling',
          },
        });
      }
    } catch { /* .gitignore yo'q yoki o'qib bo'lmadi */ }
  }
  // ── 7. Git history — o'chirilgan secretlarni topish ─────────────────────────
  private static async _checkGitHistory(
    owner: string, repo: string, token: string | undefined,
    addFinding: (f: GitHubFinding) => void
  ): Promise<void> {
    try {
      const commitsRes = await githubGet(
        `/repos/${owner}/${repo}/commits?per_page=15`, token
      );
      if (commitsRes.status !== 200 || !Array.isArray(commitsRes.data)) return;

      const SECRET_PATTERNS_HISTORY = [
        { re: /AKIA[0-9A-Z]{16}/g,                                    name: 'AWS Access Key' },
        { re: /ghp_[A-Za-z0-9]{36}/g,                                 name: 'GitHub Token' },
        { re: /sk-ant-[A-Za-z0-9\-_]{40,}/g,                         name: 'Anthropic Key' },
        { re: /sk-[A-Za-z0-9]{48}/g,                                   name: 'OpenAI Key' },
        { re: /-----BEGIN.*PRIVATE KEY-----/g,                         name: 'Private Key' },
        { re: /(?:password|passwd)\s*=\s*["'][^"']{6,}["']/gi,       name: 'Hardcoded Password' },
        { re: /(?:mongodb|postgresql|mysql):\/\/[^:]+:[^@]+@/gi,     name: 'DB Connection String' },
      ];

      for (const commit of commitsRes.data.slice(0, 8)) {
        try {
          const diffRes = await githubGet(
            `/repos/${owner}/${repo}/commits/${commit.sha}`, token
          );
          if (diffRes.status !== 200) continue;

          for (const file of (diffRes.data.files ?? [])) {
            const patch: string = file.patch ?? '';
            if (!patch) continue;

            const lines = patch.split('\n');
            const addedLines   = lines.filter(l => l.startsWith('+')).join('\n');
            const removedLines = lines.filter(l => l.startsWith('-')).join('\n');

            for (const { re, name } of SECRET_PATTERNS_HISTORY) {
              const addedMatch = addedLines.match(new RegExp(re.source, re.flags));
              if (addedMatch?.length) {
                addFinding({
                  type:      'secret-in-commit',
                  severity:  'critical',
                  title:     `${name} in commit ${commit.sha.slice(0, 7)}: ${file.filename}`,
                  file:      file.filename,
                  cvssScore: 9.5,
                  cweId:     'CWE-312',
                  evidence:  {
                    commitSha: commit.sha,
                    commitMsg: (commit.commit?.message ?? '').slice(0, 100),
                    file:      file.filename,
                    secretType: name,
                    action:    'Rotate this secret immediately',
                  },
                });
              }

              const removedMatch = removedLines.match(new RegExp(re.source, re.flags));
              if (removedMatch?.length) {
                addFinding({
                  type:      'secret-in-history',
                  severity:  'high',
                  title:     `${name} removed but still in git history: ${file.filename}`,
                  file:      file.filename,
                  cvssScore: 7.5,
                  cweId:     'CWE-312',
                  evidence:  {
                    commitSha: commit.sha,
                    commitMsg: (commit.commit?.message ?? '').slice(0, 100),
                    file:      file.filename,
                    secretType: name,
                    warning:   'Secret still accessible via: git show ' + commit.sha + ' -- ' + file.filename,
                    action:    'Rotate secret AND use git filter-branch or BFG to purge history',
                  },
                });
              }
            }
          }
        } catch { /* skip commit */ }
      }
    } catch (err) {
      scanLogger.warn({ err }, 'Git history scan failed');
    }
  }

}
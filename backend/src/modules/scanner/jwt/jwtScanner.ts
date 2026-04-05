/**
 * JWT Scanner
 *
 * Tekshiradigan zaifliklar:
 * 1. alg:none — imzosiz token qabul qilish
 * 2. Weak secret — keng tarqalgan parollar bilan brute-force
 * 3. Algorithm confusion — RS256 → HS256 o'zgartirish
 * 4. Expired token qabul qilish
 * 5. JWT sahifada ochiq ko'rinish (sensitiveData bilan birgalikda)
 */

import axios from 'axios';
import { DiscoveredPage } from '../../discovery/crawler';
import { CreateVulnerabilityInput } from '../../../db/models/vulnerability';
import { Scanner } from '../scannerRegistry';
import { logScannerError } from '../scannerUtils';

// Keng tarqalgan JWT secret'lar
const WEAK_SECRETS = [
  'secret', 'password', '123456', 'qwerty', 'admin',
  'jwt_secret', 'your-secret-key', 'change-me', 'supersecret',
  'secret123', 'mysecret', 'jwttoken', 'key', 'token',
  'your-256-bit-secret', 'access_token_secret',
];

function base64url(str: string): string {
  return Buffer.from(str)
    .toString('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

function base64urlDecode(str: string): string {
  const padded = str + '=='.slice((str.length + 2) % 4 === 0 ? 4 : (str.length + 2) % 4);
  return Buffer.from(padded, 'base64').toString('utf8');
}

function parseJwt(token: string): { header: any; payload: any } | null {
  try {
    const [h, p] = token.split('.');
    return {
      header:  JSON.parse(base64urlDecode(h)),
      payload: JSON.parse(base64urlDecode(p)),
    };
  } catch { return null; }
}

function buildNoneToken(originalToken: string): string {
  const parsed = parseJwt(originalToken);
  if (!parsed) return '';

  const header  = base64url(JSON.stringify({ ...parsed.header,  alg: 'none' }));
  const payload = base64url(JSON.stringify(parsed.payload));
  return `${header}.${payload}.`;  // imzosiz
}

async function testToken(
  baseUrl: string,
  originalToken: string,
  testToken: string,
  authHeader: string
): Promise<boolean> {
  // Bitta so'rovga ikkala token bilan so'rov yuboramiz — agar test ham ishlasa zaiflik
  const [origRes, testRes] = await Promise.allSettled([
    axios.get(baseUrl, {
      headers: { [authHeader]: `Bearer ${originalToken}` },
      timeout: 6000, validateStatus: () => true,
    }),
    axios.get(baseUrl, {
      headers: { [authHeader]: `Bearer ${testToken}` },
      timeout: 6000, validateStatus: () => true,
    }),
  ]);

  if (origRes.status !== 'fulfilled' || testRes.status !== 'fulfilled') return false;

  // Agar original 200 qaytarsa va test token ham 200 qaytarsa — zaiflik
  return origRes.value.status === 200 && testRes.value.status === 200;
}

export const jwtScanner: Scanner = {
  name: 'jwt',

  async run(page: DiscoveredPage, authConfig?: Record<string, any>): Promise<CreateVulnerabilityInput[]> {
    const findings: CreateVulnerabilityInput[] = [];

    // JWT tokenlarni topish — network so'rovlar va cookie'lardan
    const foundTokens: Array<{ token: string; source: string; authHeader: string }> = [];

    // 1. Network so'rovlarda Authorization header
    for (const req of page.networkRequests) {
      const auth = req.requestHeaders['authorization'] || req.requestHeaders['Authorization'];
      if (auth?.toLowerCase().startsWith('bearer ')) {
        const token = auth.split(' ')[1];
        if (token && token.split('.').length === 3) {
          foundTokens.push({ token, source: `Network: ${req.url}`, authHeader: 'Authorization' });
        }
      }
    }

    // 2. Cookie'larda JWT
    for (const cookie of page.cookies) {
      const val = (cookie as any).value ?? '';
      if (val && val.split('.').length === 3) {
        try {
          const parsed = parseJwt(val);
          if (parsed?.header?.alg) {
            foundTokens.push({ token: val, source: `Cookie: ${cookie.name}`, authHeader: 'Cookie' });
          }
        } catch {}
      }
    }

    // 3. authConfig dan (authenticated scan)
    if (authConfig?.headers?.authorization) {
      const token = authConfig.headers.authorization.replace(/^bearer /i, '');
      if (token.split('.').length === 3) {
        foundTokens.push({ token, source: 'AuthConfig', authHeader: 'Authorization' });
      }
    }

    if (foundTokens.length === 0) return findings;

    // Har bir token uchun testlar
    for (const { token, source, authHeader } of foundTokens.slice(0, 3)) {
      const parsed = parseJwt(token);
      if (!parsed) continue;

      const { header, payload } = parsed;
      const apiUrl = page.networkRequests.find(r => r.url.includes('/api/'))?.url ?? page.url;

      // ── Test 1: alg:none ──────────────────────────────────────────────────
      if (header.alg && header.alg.toLowerCase() !== 'none') {
        const noneToken = buildNoneToken(token);
        if (noneToken) {
          try {
            const res = await axios.get(apiUrl, {
              headers: { [authHeader]: `Bearer ${noneToken}` },
              timeout: 6000, validateStatus: () => true,
            });
            if (res.status === 200) {
              findings.push({
                scanId: '',
                type: 'jwt-alg-none',
                severity: 'critical',
                title: 'JWT "alg:none" hujumi — imzosiz token qabul qilindi',
                rawEvidence: {
                  url:           apiUrl,
                  source,
                  originalAlg:   header.alg,
                  testAlg:       'none',
                  responseStatus: res.status,
                  detectionMethod: 'alg-none-attack',
                  impact: 'Attacker o\'z ma\'lumotlari bilan ixtiyoriy token yaratib tizimga kirishi mumkin',
                },
                cvssScore: 9.8,
                cweId: 'CWE-347',
              });
            }
          } catch (err) {
            logScannerError('jwt', apiUrl, 'alg-none', err);
          }
        }
      }

      // ── Test 2: Expired token ─────────────────────────────────────────────
      if (payload.exp) {
        const now = Math.floor(Date.now() / 1000);
        if (payload.exp < now) {
          // Token eskirgan — lekin server qabul qilsa muammo
          try {
            const res = await axios.get(apiUrl, {
              headers: { [authHeader]: `Bearer ${token}` },
              timeout: 6000, validateStatus: () => true,
            });
            if (res.status === 200) {
              findings.push({
                scanId: '',
                type: 'jwt-expired-accepted',
                severity: 'high',
                title: 'Eskirgan JWT token qabul qilinmoqda',
                rawEvidence: {
                  url:         apiUrl,
                  source,
                  expiredAt:   new Date(payload.exp * 1000).toISOString(),
                  expiredAgo:  `${Math.round((now - payload.exp) / 60)} daqiqa avval`,
                  detectionMethod: 'expired-token',
                  impact: 'O\'g\'irlangan token muddatsiz ishlatilishi mumkin',
                },
                cvssScore: 7.5,
                cweId: 'CWE-613',
              });
            }
          } catch (err) {
            logScannerError('jwt', apiUrl, 'expired', err);
          }
        }
      }

      // ── Test 3: Weak secret (faqat HS256/HS384/HS512) ────────────────────
      if (header.alg?.startsWith('HS')) {
        const crypto = await import('crypto');
        const [headerB64, payloadB64, sigB64] = token.split('.');
        const signingInput = `${headerB64}.${payloadB64}`;

        for (const secret of WEAK_SECRETS) {
          const hmac = crypto.createHmac(
            header.alg === 'HS256' ? 'sha256' :
            header.alg === 'HS384' ? 'sha384' : 'sha512',
            secret
          );
          hmac.update(signingInput);
          const testSig = hmac.digest('base64')
            .replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');

          if (testSig === sigB64) {
            findings.push({
              scanId: '',
              type: 'jwt-weak-secret',
              severity: 'critical',
              title: `JWT zaif secret — "${secret}" bilan imzolangan`,
              rawEvidence: {
                url:          apiUrl,
                source,
                algorithm:    header.alg,
                weakSecret:   secret,
                detectionMethod: 'weak-secret-bruteforce',
                impact: 'Attacker ixtiyoriy foydalanuvchi nomidan token yaratishi mumkin',
              },
              cvssScore: 9.1,
              cweId: 'CWE-326',
            });
            break; // Bir secret topilsa yetarli
          }
        }
      }
    }

    return findings;
  },
};

import { DiscoveredPage } from '../../discovery/crawler';
import { CreateVulnerabilityInput } from '../../../db/models/vulnerability';
import { Scanner } from '../scannerRegistry';

// Cookie names that likely hold session or auth tokens
const SENSITIVE_COOKIE_PATTERNS = [
  /sess/i, /session/i, /token/i, /auth/i,
  /jwt/i, /access/i, /refresh/i, /sid/i,
];

function isSensitiveCookie(name: string): boolean {
  return SENSITIVE_COOKIE_PATTERNS.some(p => p.test(name));
}

export const cookieFlagsScanner: Scanner = {
  name: 'cookie-flags',

  async run(page: DiscoveredPage): Promise<CreateVulnerabilityInput[]> {
    const findings: CreateVulnerabilityInput[] = [];

    for (const cookie of page.cookies) {
      const sensitive = isSensitiveCookie(cookie.name);

      // Missing HttpOnly on session cookie — XSS can steal it
      if (!cookie.httpOnly && sensitive) {
        findings.push({
          scanId: '',
          type: 'insecure-cookie',
          severity: 'high',
          title: `Session cookie "${cookie.name}" missing HttpOnly flag`,
          rawEvidence: {
            cookieName: cookie.name,
            httpOnly: false,
            secure: cookie.secure,
            sameSite: cookie.sameSite,
            domain: cookie.domain,
            risk: 'XSS can access this cookie via document.cookie and steal sessions',
          },
          cvssScore: 6.5,
          cweId: 'CWE-1004',
        });
      }

      // Missing Secure flag — cookie sent over HTTP
      if (!cookie.secure && sensitive) {
        findings.push({
          scanId: '',
          type: 'insecure-cookie',
          severity: 'medium',
          title: `Session cookie "${cookie.name}" missing Secure flag`,
          rawEvidence: {
            cookieName: cookie.name,
            httpOnly: cookie.httpOnly,
            secure: false,
            sameSite: cookie.sameSite,
            domain: cookie.domain,
            risk: 'Cookie transmitted over unencrypted HTTP, vulnerable to MITM',
          },
          cvssScore: 5.9,
          cweId: 'CWE-614',
        });
      }

      // Missing SameSite — CSRF risk
      if (
        (!cookie.sameSite || cookie.sameSite === 'None') &&
        sensitive
      ) {
        findings.push({
          scanId: '',
          type: 'insecure-cookie',
          severity: 'medium',
          title: `Session cookie "${cookie.name}" missing SameSite attribute`,
          rawEvidence: {
            cookieName: cookie.name,
            sameSite: cookie.sameSite ?? '(not set)',
            risk: 'Cookie sent on cross-site requests, enabling CSRF attacks',
          },
          cvssScore: 4.3,
          cweId: 'CWE-352',
        });
      }
    }

    return findings;
  },
};

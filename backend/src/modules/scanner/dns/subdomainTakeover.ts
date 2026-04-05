/**
 * Subdomain Takeover Scanner
 *
 * DNS CNAME unclaimed hosting'ga ishora qilsa — subdomain takeover mumkin.
 * Hujumchi o'sha hosting'da hisob ochib, subdomaini o'g'irlaydi.
 *
 * Sinaydigan hosting'lar (fingerprint asosida):
 *   GitHub Pages, Heroku, Netlify, Vercel, AWS S3, Fastly,
 *   Azure, Shopify, Tumblr, Ghost, Surge.sh, Readme.io
 *
 * O'zbekistonda dolzarb:
 *   Ko'p saytlar CDN va hosting servislarini ishlatadi.
 *   Subdomain bekor qilinsa, lekin DNS o'chirilmasa — xavf.
 */

import dns from 'dns/promises';
import axios from 'axios';
import { DiscoveredPage } from '../../discovery/crawler';
import { CreateVulnerabilityInput } from '../../../db/models/vulnerability';
import { Scanner } from '../scannerRegistry';
import { logScannerError } from '../scannerUtils';

// Hosting servis fingerprint'lari
// Agar CNAME bu domenga ishora qilsa va bu xato kelsa — takeover mumkin
interface TakeoverSignature {
  service:     string;
  cnameMatch:  RegExp;
  bodyMatch?:  RegExp;   // Response body'da bu pattern bo'lsa tasdiqlangan
  status?:     number;
  description: string;
}

const SIGNATURES: TakeoverSignature[] = [
  {
    service:     'GitHub Pages',
    cnameMatch:  /\.github\.io$/i,
    bodyMatch:   /There isn't a GitHub Pages site here\.|404 There is no GitHub Pages/i,
    description: 'GitHub Pages sayt mavjud emas — subdomain bo\'sh',
  },
  {
    service:     'Heroku',
    cnameMatch:  /\.heroku(app)?\.com$/i,
    bodyMatch:   /No such app|herokucdn\.com|We're sorry, but something went wrong/i,
    description: 'Heroku app o\'chirilgan — subdomain bo\'sh',
  },
  {
    service:     'Netlify',
    cnameMatch:  /\.netlify\.(app|com)$/i,
    bodyMatch:   /Not Found|Page Not Found/i,
    status:      404,
    description: 'Netlify sayt topilmadi — subdomain bo\'sh',
  },
  {
    service:     'Vercel',
    cnameMatch:  /\.vercel\.app$/i,
    bodyMatch:   /The deployment could not be found|404: NOT_FOUND/i,
    description: 'Vercel deployment topilmadi',
  },
  {
    service:     'AWS S3',
    cnameMatch:  /\.s3(-website)?(-[a-z0-9-]+)?\.amazonaws\.com$/i,
    bodyMatch:   /NoSuchBucket|The specified bucket does not exist/i,
    description: 'S3 bucket topilmadi — subdomain bo\'sh',
  },
  {
    service:     'Azure',
    cnameMatch:  /\.azurewebsites\.net$/i,
    bodyMatch:   /404 Web Site not found/i,
    description: 'Azure web app topilmadi',
  },
  {
    service:     'Shopify',
    cnameMatch:  /\.myshopify\.com$/i,
    bodyMatch:   /Sorry, this shop is currently unavailable/i,
    description: 'Shopify do\'kon mavjud emas',
  },
  {
    service:     'Ghost',
    cnameMatch:  /\.ghost\.io$/i,
    bodyMatch:   /The thing you were looking for is no longer here/i,
    description: 'Ghost blog topilmadi',
  },
  {
    service:     'Surge.sh',
    cnameMatch:  /\.surge\.sh$/i,
    bodyMatch:   /project not found/i,
    description: 'Surge loyiha topilmadi',
  },
  {
    service:     'Readme.io',
    cnameMatch:  /\.readme\.io$/i,
    bodyMatch:   /Oops! Looks like this project doesn't exist/i,
    description: 'Readme.io loyiha topilmadi',
  },
  {
    service:     'Fastly',
    cnameMatch:  /\.fastly\.net$/i,
    bodyMatch:   /Fastly error: unknown domain/i,
    description: 'Fastly CDN domenida xato',
  },
];

// Linkdagi subdomainlarni topish
function extractSubdomains(baseUrl: string, links: string[]): string[] {
  const baseDomain = new URL(baseUrl).hostname;
  const subdomains = new Set<string>();

  for (const link of links) {
    try {
      const u       = new URL(link);
      const host    = u.hostname;
      if (host === baseDomain) continue;
      // Asosiy domenning subdomain'imi?
      if (host.endsWith(`.${baseDomain}`) || host.endsWith(baseDomain)) {
        subdomains.add(host);
      }
    } catch {}
  }

  return [...subdomains];
}

async function checkSubdomain(subdomain: string): Promise<CreateVulnerabilityInput | null> {
  // CNAME tekshirish
  let cname: string | null = null;
  try {
    const records = await dns.resolveCname(subdomain);
    cname = records[0] ?? null;
  } catch {
    return null; // CNAME yo'q — oddiy A record, takeover mumkin emas
  }

  if (!cname) return null;

  // Signature bilan taqqoslash
  const sig = SIGNATURES.find(s => s.cnameMatch.test(cname!));
  if (!sig) return null;

  // HTTP tekshiruv — haqiqatan bo'shmi?
  try {
    const res = await axios.get(`https://${subdomain}`, {
      timeout: 10000,
      validateStatus: () => true,
      headers: { 'User-Agent': 'SecurityCopilot-Scanner/1.0' },
      transformResponse: [(d) => d],
    });

    const body    = String(res.data ?? '');
    const isEmpty = (sig.bodyMatch && sig.bodyMatch.test(body)) ||
                    (sig.status   && res.status === sig.status);

    if (isEmpty) {
      return {
        scanId: '',
        type:   'subdomain-takeover',
        severity: 'high',
        title:  `Subdomain Takeover xavfi — ${subdomain} (${sig.service})`,
        rawEvidence: {
          subdomain,
          cname,
          service:    sig.service,
          httpStatus: res.status,
          bodySnippet: body.slice(0, 300),
          description: sig.description,
          detectionMethod: 'cname-fingerprint',
          impact: `Hujumchi ${sig.service} da hisob ochib, ${subdomain} domenini egallashi mumkin`,
          howToFix: `DNS dan ${subdomain} CNAME yozuvini o'chiring yoki ${sig.service} da yangi sayt yarating`,
        },
        cvssScore: 8.1,
        cweId:    'CWE-350',
      };
    }
  } catch (err) {
    logScannerError('subdomain-takeover', subdomain, cname, err);
  }

  return null;
}

export const subdomainTakeoverScanner: Scanner = {
  name: 'subdomain-takeover',

  async run(page: DiscoveredPage): Promise<CreateVulnerabilityInput[]> {
    const findings: CreateVulnerabilityInput[] = [];

    // Sahifadagi barcha linkdan subdomain'larni topish
    const subdomains = extractSubdomains(page.url, page.links);
    if (subdomains.length === 0) return findings;

    // Maksimal 10 ta subdomain tekshiramiz
    const toCheck = subdomains.slice(0, 10);

    const results = await Promise.allSettled(
      toCheck.map(sub => checkSubdomain(sub))
    );

    for (const result of results) {
      if (result.status === 'fulfilled' && result.value) {
        findings.push(result.value);
      }
    }

    return findings;
  },
};

/**
 * SPA Extractor — JS bilan render bo'lgan saytlar uchun
 * React, Vue, Angular, Next.js kabilardan endpoint va formalar topish
 */
import { chromium } from 'playwright';
import { scanLogger } from '../../config/logger';

export interface SpaEndpoint {
  url: string;
  method: 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH';
  headers: Record<string, string>;
  isApi: boolean;
  isAuth: boolean;
  params: string[];
}

export interface SpaForm {
  url: string;
  fields: Array<{ name: string; type: string; placeholder?: string }>;
  submitUrl?: string;
}

export interface SpaData {
  endpoints: SpaEndpoint[];
  forms: SpaForm[];
  routes: string[];
  framework: string | null;
  hasAuth: boolean;
}

function getLaunchOptions() {
  const exec = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
  return {
    headless: true,
    args: ['--no-sandbox','--disable-setuid-sandbox','--disable-dev-shm-usage','--disable-gpu','--single-process'],
    ...(exec?.trim() ? { executablePath: exec } : {}),
  };
}

export class SpaExtractor {
  static async extract(targetUrl: string, waitMs = 2500): Promise<SpaData> {
    const result: SpaData = { endpoints: [], forms: [], routes: [], framework: null, hasAuth: false };
    let browser;
    try {
      browser = await chromium.launch(getLaunchOptions());
    } catch (err) {
      scanLogger.warn({ err }, 'SpaExtractor: Playwright launch failed');
      return result;
    }
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    try {
      const page = await context.newPage();
      const networkRequests: SpaEndpoint[] = [];

      page.on('request', req => {
        const url = req.url();
        const method = req.method() as SpaEndpoint['method'];
        if (!url.startsWith('http')) return;
        if (/\.(png|jpg|gif|svg|ico|woff|ttf|css)(\?|$)/.test(url)) return;
        const isApi = /\/api\/|\/v[0-9]+\/|graphql|\.json|ajax/i.test(url) || ['POST','PUT','DELETE','PATCH'].includes(method);
        if (!isApi && method === 'GET') return;
        const headers = req.headers();
        networkRequests.push({
          url, method, headers,
          isApi,
          isAuth: !!(headers['authorization'] || headers['cookie']),
          params: (() => { try { return Array.from(new URL(url).searchParams.keys()); } catch { return []; } })(),
        });
      });

      try {
        await page.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 15000 });
        await page.waitForTimeout(waitMs);
      } catch { await browser.close(); return result; }

      result.framework = await page.evaluate(() => {
        if ((window as any).__NEXT_DATA__) return 'Next.js';
        if ((window as any).__NUXT__) return 'Nuxt.js';
        if ((window as any).React || document.querySelector('[data-reactroot]')) return 'React';
        if ((window as any).Vue || document.querySelector('[data-v-]')) return 'Vue';
        if ((window as any).ng || document.querySelector('[ng-version]')) return 'Angular';
        return null;
      }).catch(() => null);

      result.forms = await page.evaluate((url) => {
        const forms: any[] = [];
        document.querySelectorAll('form').forEach(form => {
          const fields: any[] = [];
          form.querySelectorAll('input,textarea,select').forEach(el => {
            const inp = el as HTMLInputElement;
            if (['hidden','submit','button'].includes(inp.type)) return;
            fields.push({ name: inp.name || inp.id || '', type: inp.type || 'text', placeholder: inp.placeholder });
          });
          if (fields.length > 0) forms.push({ url, fields, submitUrl: form.action || url });
        });
        if (forms.length === 0) {
          const inputs: any[] = [];
          document.querySelectorAll('input:not([type=hidden]):not([type=submit])').forEach(inp => {
            const el = inp as HTMLInputElement;
            inputs.push({ name: el.name || el.id || '', type: el.type || 'text', placeholder: el.placeholder });
          });
          if (inputs.length > 0) forms.push({ url, fields: inputs });
        }
        return forms;
      }, targetUrl).catch(() => []);

      result.routes = await page.evaluate(() => {
        const links = new Set<string>();
        document.querySelectorAll('a[href]').forEach(a => {
          const href = (a as HTMLAnchorElement).href;
          if (href && !href.startsWith('javascript')) links.add(href);
        });
        return Array.from(links);
      }).catch(() => []);

      result.hasAuth = result.forms.some(f =>
        f.fields.some((field: any) => ['password','pass','passwd'].includes(field.name?.toLowerCase()))
      );
      result.endpoints = networkRequests.slice(0, 100);
    } finally {
      await browser.close();
    }
    scanLogger.info({ url: targetUrl, framework: result.framework, endpoints: result.endpoints.length, forms: result.forms.length }, 'SPA extraction done');
    return result;
  }
}

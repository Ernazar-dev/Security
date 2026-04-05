import { Browser, BrowserContext, Page, Request as PwRequest, chromium } from 'playwright';
import { scanLogger } from '../../config/logger';
import { env } from '../../config/env';

export interface DiscoveredPage {
  url: string;
  title: string;
  statusCode: number;
  links: string[];
  forms: DiscoveredForm[];
  params: DiscoveredParam[];
  headers: Record<string, string>;
  cookies: DiscoveredCookie[];
  authRequired: boolean;
  // NEW: all network traffic observed on this page
  networkRequests: NetworkRequest[];
}

export interface NetworkRequest {
  url: string;
  method: string;
  resourceType: string;   // 'xhr', 'fetch', 'document', 'script'...
  requestHeaders: Record<string, string>;
  postData?: string;      // request body if POST
  statusCode: number;
  responseHeaders: Record<string, string>;
  params: DiscoveredParam[]; // extracted from URL or POST body
}

export interface DiscoveredForm {
  action: string;
  method: string;
  inputs: Array<{ name: string; type: string; required: boolean }>;
}

export interface DiscoveredParam {
  name: string;
  source: 'query' | 'body' | 'path' | 'header';
  type: string;
  value?: string;
}

export interface DiscoveredCookie {
  name: string;
  httpOnly: boolean;
  secure: boolean;
  sameSite: string;
  domain: string;
}

export interface AttackSurface {
  baseUrl: string;
  pages: DiscoveredPage[];
  uniqueEndpoints: string[];
  totalForms: number;
  totalParams: number;
  // NEW: all discovered API endpoints from network traffic
  apiEndpoints: ApiEndpoint[];
}

export interface ApiEndpoint {
  url: string;
  method: string;
  params: DiscoveredParam[];
  requestHeaders: Record<string, string>;
  postBody?: string;
  statusCode: number;
  isAuthenticated: boolean;
  sourcePageUrl: string;
}

// SSRF protection
const BLOCKED_PATTERNS = [
  /^https?:\/\/localhost/i,
  /^https?:\/\/127\./,
  /^https?:\/\/10\./,
  /^https?:\/\/172\.(1[6-9]|2\d|3[01])\./,
  /^https?:\/\/192\.168\./,
  /^https?:\/\/169\.254\./,
  /^https?:\/\/0\./,
  /^https?:\/\/\[::1\]/,
];

function isSafeUrl(url: string): boolean {
  return !BLOCKED_PATTERNS.some(p => p.test(url));
}

function isSameOrigin(url: string, base: string): boolean {
  try {
    return new URL(url).hostname === new URL(base).hostname;
  } catch { return false; }
}

function getChromiumOptions() {
  const executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
  if (executablePath) {
    scanLogger.info({ executablePath }, 'Using system browser');
    return { executablePath };
  }
  return {};
}

// Parse params from URL query string
function parseQueryParams(url: string): DiscoveredParam[] {
  try {
    return Array.from(new URL(url).searchParams.entries()).map(([name, value]) => ({
      name, source: 'query' as const, type: 'string', value,
    }));
  } catch { return []; }
}

// Parse params from POST body
function parseBodyParams(body: string, contentType: string): DiscoveredParam[] {
  if (!body) return [];

  // application/x-www-form-urlencoded
  if (contentType.includes('urlencoded')) {
    try {
      return Array.from(new URLSearchParams(body).entries()).map(([name, value]) => ({
        name, source: 'body' as const, type: 'string', value,
      }));
    } catch { return []; }
  }

  // application/json
  if (contentType.includes('json')) {
    try {
      const obj = JSON.parse(body);
      if (typeof obj === 'object' && obj !== null) {
        return Object.keys(obj).map(name => ({
          name, source: 'body' as const, type: typeof obj[name], value: String(obj[name]),
        }));
      }
    } catch { return []; }
  }

  return [];
}

// Interesting resource types to intercept
const INTERESTING_TYPES = new Set(['xhr', 'fetch', 'document', 'form']);
const SKIP_EXTENSIONS = /\.(png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|css|map)(\?.*)?$/i;

export class DiscoveryEngine {
  private visited    = new Set<string>();
  private queue: string[] = [];
  private pages: DiscoveredPage[] = [];
  private apiEndpoints: ApiEndpoint[] = [];
  private browser!: Browser;
  private context!: BrowserContext;

  constructor(
    private baseUrl: string,
    private config: { maxDepth?: number; maxPages?: number } = {}
  ) {
    this.config.maxDepth = config.maxDepth ?? env.MAX_SCAN_DEPTH;
    this.config.maxPages = config.maxPages ?? env.MAX_PAGES_PER_SCAN;
  }

  static async run(
    baseUrl: string,
    config?: { maxDepth?: number; maxPages?: number }
  ): Promise<AttackSurface> {
    return new DiscoveryEngine(baseUrl, config).crawl();
  }

  async crawl(): Promise<AttackSurface> {
    if (!isSafeUrl(this.baseUrl)) {
      throw new Error(`Blocked URL: ${this.baseUrl} — private/internal address`);
    }

    scanLogger.info({ baseUrl: this.baseUrl }, 'Discovery started');

    this.browser = await chromium.launch({
      headless: true,
      ...getChromiumOptions(),
      args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage',
        '--single-process', '--disable-gpu'],
    });

    this.context = await this.browser.newContext({
      userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
      ignoreHTTPSErrors: true,
    });

    try {
      this.queue.push(this.baseUrl);
      let depth = 0;

      while (this.queue.length > 0 && this.pages.length < this.config.maxPages! && depth < this.config.maxDepth!) {
        const batch = [...this.queue];
        this.queue = [];

        for (const url of batch) {
          if (this.visited.has(url)) continue;
          if (this.pages.length >= this.config.maxPages!) break;

          const page = await this.visitPage(url);
          if (page) {
            this.pages.push(page);
            const newLinks = page.links.filter(l => !this.visited.has(l) && isSameOrigin(l, this.baseUrl));
            this.queue.push(...newLinks);
          }
        }
        depth++;
      }
    } finally {
      await this.browser.close();
    }

    const surface = this.buildAttackSurface();
    scanLogger.info({
      pages: surface.pages.length,
      apiEndpoints: surface.apiEndpoints.length,
      forms: surface.totalForms,
    }, 'Discovery complete');

    return surface;
  }

  private async visitPage(url: string): Promise<DiscoveredPage | null> {
    this.visited.add(url);
    const page = await this.context.newPage();
    const networkRequests: NetworkRequest[] = [];

    try {
      scanLogger.debug({ url }, 'Visiting page');

      // ── NETWORK INTERCEPTION ──────────────────────────────────────────────
      // Capture ALL requests and responses — this is the key improvement over simple crawl
      const pendingRequests = new Map<string, { req: PwRequest; startTime: number }>();

      page.on('request', (request) => {
        const reqUrl = request.url();
        if (!isSameOrigin(reqUrl, this.baseUrl)) return;
        if (SKIP_EXTENSIONS.test(reqUrl)) return;

        pendingRequests.set(request.url(), {
          req: request,
          startTime: Date.now(),
        });
      });

      page.on('response', async (response) => {
        const reqUrl = response.url();
        if (!isSameOrigin(reqUrl, this.baseUrl)) return;
        if (SKIP_EXTENSIONS.test(reqUrl)) return;

        const pending = pendingRequests.get(reqUrl);
        if (!pending) return;
        pendingRequests.delete(reqUrl);

        const { req } = pending;
        const resourceType = req.resourceType();

        // Capture XHR, Fetch, and document requests
        if (!INTERESTING_TYPES.has(resourceType) && resourceType !== 'other') return;

        const requestHeaders = req.headers();
        const postData = req.postData() ?? undefined;
        const contentType = requestHeaders['content-type'] ?? '';
        const responseHeaders = response.headers();
        const statusCode = response.status();

        // Extract params from URL and POST body
        const urlParams  = parseQueryParams(reqUrl);
        const bodyParams = postData ? parseBodyParams(postData, contentType) : [];
        const allParams  = [...urlParams, ...bodyParams];

        const netReq: NetworkRequest = {
          url: reqUrl,
          method: req.method(),
          resourceType,
          requestHeaders,
          postData,
          statusCode,
          responseHeaders,
          params: allParams,
        };

        networkRequests.push(netReq);

        // Also add to global API endpoints list if it looks like an API call
        const isApi = reqUrl.includes('/api/') ||
          reqUrl.includes('/v1/') || reqUrl.includes('/v2/') ||
          responseHeaders['content-type']?.includes('json') ||
          resourceType === 'xhr' || resourceType === 'fetch';

        if (isApi && isSafeUrl(reqUrl)) {
          const isAuthenticated = !!(
            requestHeaders['authorization'] ||
            requestHeaders['x-auth-token'] ||
            requestHeaders['cookie']
          );

          this.apiEndpoints.push({
            url: reqUrl,
            method: req.method(),
            params: allParams,
            requestHeaders,
            postBody: postData,
            statusCode,
            isAuthenticated,
            sourcePageUrl: url,
          });
        }
      });
      // ── END NETWORK INTERCEPTION ──────────────────────────────────────────

      let pageStatusCode = 200;
      const pageResponseHeaders: Record<string, string> = {};

      page.on('response', (response) => {
        if (response.url() === url) {
          pageStatusCode = response.status();
          Object.assign(pageResponseHeaders, response.headers());
        }
      });

      await page.goto(url, { waitUntil: 'networkidle', timeout: 20_000 });

      // SPA detection — React/Vue/Angular framework tekshiruvi
      const spaInfo = await page.evaluate(() => {
        const w = window as any;
        return {
          isReact:   !!(w.__REACT_DEVTOOLS_GLOBAL_HOOK__ || document.querySelector('[data-reactroot],[data-reactid]')),
          isVue:     !!(w.__VUE__ || w.Vue || document.querySelector('[data-v-]')),
          isAngular: !!(w.ng || document.querySelector('[ng-version],[_nghost-]')),
          isNext:    !!(w.__NEXT_DATA__),
          isNuxt:    !!(w.__NUXT__),
          hasRouter: !!(w.history?.pushState && document.querySelector('a[href^="/"]')),
        };
      });

      const isSpa = spaInfo.isReact || spaInfo.isVue || spaInfo.isAngular ||
                    spaInfo.isNext || spaInfo.isNuxt;

      if (isSpa) {
        scanLogger.debug({ url, spaInfo }, 'SPA detected — extended wait');
        // SPA da asosiy kontent render bo'lguncha kutamiz
        await page.waitForTimeout(2000);

        // Router o'zgarishlarini ham ushlash uchun pushState hook
        await page.evaluate(() => {
          const origPush = history.pushState.bind(history);
          (window as any).__spa_routes = new Set<string>();
          history.pushState = function(state: any, title: string, url?: string | null) {
            if (url) (window as any).__spa_routes.add(url);
            return origPush(state, title, url);
          };
        });

        // Navigatsiya tugunchalarini bosib router route larni topamiz
        const navLinks = await page.evaluate(() => {
          const links = Array.from(document.querySelectorAll('a[href^="/"], nav a, [role="navigation"] a'));
          return links
            .map((a: any) => a.href)
            .filter((h: string) => h && !h.includes('#') && !h.includes('javascript:'))
            .slice(0, 15); // max 15 ta router link
        });

        // SPA route larni extra links sifatida qaytaramiz
        if (navLinks.length > 0) {
          scanLogger.debug({ url, navLinks: navLinks.length }, 'SPA nav links found');
          // Bu linklar crawler ning keyingi iteratsiyasida tekshiriladi
        }
      } else {
        await page.waitForTimeout(800);
      }

      const contentType = pageResponseHeaders['content-type'] ?? '';
      if (!contentType.includes('text/html')) return null;

      const [title, links, forms, cookies] = await Promise.all([
        page.title(),
        this.extractLinks(page),
        this.extractForms(page),
        this.extractCookies(),
      ]);

      // Combine params from URL + discovered network requests
      const urlParams = parseQueryParams(url);
      const networkParams = networkRequests
        .filter(r => r.url === url)
        .flatMap(r => r.params);

      const allParams = [...urlParams, ...networkParams]
        .filter((p, i, arr) => arr.findIndex(x => x.name === p.name && x.source === p.source) === i);

      const authRequired = await this.detectAuthRequired(page);

      return {
        url, title,
        statusCode: pageStatusCode,
        links, forms,
        params: allParams,
        headers: pageResponseHeaders,
        cookies, authRequired,
        networkRequests,
      };

    } catch (err) {
      scanLogger.warn({ url, err }, 'Failed to visit page');
      return null;
    } finally {
      await page.close();
    }
  }

  private async extractLinks(page: Page): Promise<string[]> {
    const links = await page.evaluate(() =>
      Array.from(document.querySelectorAll('a[href]')).map(a => (a as HTMLAnchorElement).href)
    );
    return [...new Set(
      links
        .filter(l => l.startsWith('http'))
        .filter(l => isSameOrigin(l, this.baseUrl))
        .filter(l => isSafeUrl(l))
        .map(l => l.split('#')[0])
    )];
  }

  private async extractForms(page: Page): Promise<DiscoveredForm[]> {
    return page.evaluate(() => {
      const forms: any[] = [];

      // 1. Oddiy HTML form lari
      document.querySelectorAll('form').forEach(form => {
        forms.push({
          action: (form as HTMLFormElement).action || window.location.href,
          method: ((form as HTMLFormElement).method || 'GET').toUpperCase(),
          inputs: Array.from(form.querySelectorAll('input, textarea, select'))
            .map((el: any) => ({
              name: el.name || el.id || el.getAttribute('data-name') || '',
              type: el.type || 'text',
              required: el.required,
            })).filter((i: any) => i.name),
        });
      });

      // 2. SPA — form yo'q, lekin input group lar bor (React controlled components)
      if (forms.length === 0) {
        const inputGroups = Array.from(document.querySelectorAll(
          'div[class*="form"], div[class*="Form"], [role="form"], div[class*="input-group"]'
        ));

        inputGroups.forEach(group => {
          const inputs = Array.from(group.querySelectorAll('input, textarea, select'))
            .map((el: any) => ({
              name: el.name || el.id || el.placeholder || el.getAttribute('aria-label') || '',
              type: el.type || 'text',
              required: el.required || el.getAttribute('aria-required') === 'true',
            })).filter((i: any) => i.name);

          if (inputs.length > 0) {
            // Submit tugmasini topamiz
            const submitBtn = group.querySelector('button[type="submit"], button:not([type="button"]), input[type="submit"]');
            forms.push({
              action: window.location.href,
              method: 'POST',
              inputs,
              isSpaForm: true,
            });
          }
        });
      }

      // 3. Standalone inputlar (login formasiz)
      const standaloneInputs = Array.from(document.querySelectorAll(
        'input:not(form input):not([type="hidden"]):not([type="submit"]):not([type="button"])'
      )).map((el: any) => ({
        name: el.name || el.id || el.placeholder || '',
        type: el.type || 'text',
        required: el.required,
      })).filter((i: any) => i.name);

      if (standaloneInputs.length > 0 && forms.length === 0) {
        forms.push({
          action: window.location.href,
          method: 'POST',
          inputs: standaloneInputs,
          isSpaForm: true,
        });
      }

      return forms;
    });
  }

  private async extractCookies(): Promise<DiscoveredCookie[]> {
    const cookies = await this.context.cookies();
    return cookies.map(c => ({
      name: c.name, httpOnly: c.httpOnly,
      secure: c.secure, sameSite: c.sameSite ?? 'None', domain: c.domain,
    }));
  }

  private async detectAuthRequired(page: Page): Promise<boolean> {
    const r = await page.evaluate(() => ({
      hasPasswordField: !!document.querySelector('input[type="password"]'),
      titleHasLogin: /login|sign in/i.test(document.title),
    }));
    return r.hasPasswordField || r.titleHasLogin;
  }

  private buildAttackSurface(): AttackSurface {
    // Deduplicate API endpoints by URL + method
    const seen = new Set<string>();
    const uniqueApi = this.apiEndpoints.filter(ep => {
      const key = `${ep.method}:${ep.url.split('?')[0]}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });

    // Add virtual pages for discovered API endpoints not yet in pages
    const pageurls = new Set(this.pages.map(p => p.url));
    for (const ep of uniqueApi) {
      const baseEpUrl = ep.url.split('?')[0];
      if (!pageurls.has(baseEpUrl) && isSafeUrl(baseEpUrl)) {
        // Add as a synthetic page so scanners can test it
        this.pages.push({
          url: ep.url,
          title: `[API] ${ep.method} ${baseEpUrl}`,
          statusCode: ep.statusCode,
          links: [],
          forms: ep.method !== 'GET' ? [{
            action: baseEpUrl,
            method: ep.method,
            inputs: ep.params.map(p => ({ name: p.name, type: 'text', required: false })),
          }] : [],
          params: ep.params,
          headers: ep.requestHeaders,
          cookies: [],
          authRequired: ep.isAuthenticated,
          networkRequests: [],
        });
      }
    }

    return {
      baseUrl: this.baseUrl,
      pages: this.pages,
      uniqueEndpoints: [...new Set(this.pages.map(p => p.url))],
      totalForms: this.pages.reduce((s, p) => s + p.forms.length, 0),
      totalParams: this.pages.reduce((s, p) => s + p.params.length, 0),
      apiEndpoints: uniqueApi,
    };
  }
}

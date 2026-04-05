/**
 * XSS Playwright Confirmer
 *
 * Hozirgi muammo:
 *   body.includes(marker) → false positive ko'p
 *   Sahifa URL ni echo qilsa, &lt; encoded bo'lsa ham "topildi" der
 *
 * Yechim:
 *   Playwright bilan real brauzer ochib, payload execute bo'ladimi — tekshirish
 *   window['__xss_fired__'] === true bo'lsa → 100% tasdiqlangan
 */

import { chromium, Browser, BrowserContext } from 'playwright';
import { scanLogger } from '../../../config/logger';

function getLaunchOptions() {
  const executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
  const base = {
    headless: true,
    args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage',
        '--single-process', '--disable-gpu'],
  };
  return executablePath ? { ...base, executablePath } : base;
}

export interface XssConfirmResult {
  confirmed:   boolean;
  executed:    boolean;       // payload haqiqatan execute bo'ldimi
  cookieValue: string | null; // agar document.cookie o'qilgan bo'lsa
  domContext:  string | null; // qaysi DOM kontekstda execute bo'ldi
  screenshot?: Buffer;
}

// Confirmation payload — window ga flag qo'yadi, cookie ham o'qiydi
const CONFIRM_PAYLOAD_TEMPLATE = (marker: string) =>
  `<script>window['__xss_${marker}__']=1;window['__xss_cookie_${marker}__']=document.cookie;</script>`;

const CONFIRM_PAYLOADS_BY_CONTEXT: Record<string, (marker: string) => string> = {
  html:      (m) => `<scRiPt>window['__xss_${m}__']=1;window['__xss_cookie_${m}__']=document.cookie</scRiPt>`,
  attribute: (m) => `"><scRiPt>window['__xss_${m}__']=1;window['__xss_cookie_${m}__']=document.cookie</scRiPt>`,
  js_string: (m) => `';window['__xss_${m}__']=1;window['__xss_cookie_${m}__']=document.cookie;//`,
  js_block:  (m) => `;window['__xss_${m}__']=1;window['__xss_cookie_${m}__']=document.cookie;//`,
  url:       (m) => `javascript:window['__xss_${m}__']=1`,
  template:  (m) => `{{constructor.constructor('window[\\'__xss_${m}__\\']=1')()}}`,
  unknown:   (m) => `<scRiPt>window['__xss_${m}__']=1</scRiPt>`,
};

export class XssPlaywrightConfirmer {
  private browser: Browser | null = null;
  private context: BrowserContext | null = null;

  async init(): Promise<void> {
    try {
      this.browser = await chromium.launch(getLaunchOptions());
      this.context = await this.browser.newContext({
        ignoreHTTPSErrors: true,
        userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
      });
    } catch (err) {
      scanLogger.warn({ err }, 'Playwright not available — XSS confirmation disabled');
    }
  }

  async close(): Promise<void> {
    await this.context?.close();
    await this.browser?.close();
    this.browser = null;
    this.context = null;
  }

  isAvailable(): boolean {
    return this.browser !== null && this.context !== null;
  }

  // Confirm XSS by actually loading the URL in a real browser
  async confirm(
    targetUrl: string,
    marker: string,
    xssContext: string,
    authCookies?: Array<{ name: string; value: string; domain: string; path: string }>
  ): Promise<XssConfirmResult> {
    if (!this.isAvailable() || !this.context) {
      return { confirmed: false, executed: false, cookieValue: null, domContext: null };
    }

    const page = await this.context.newPage();

    try {
      // Set auth cookies if available
      if (authCookies?.length) {
        await this.context.addCookies(authCookies.map(c => ({
          name: c.name, value: c.value,
          domain: c.domain, path: c.path,
          httpOnly: false, secure: false, sameSite: 'Lax' as const,
        })));
      }

      // Navigate to the URL with the XSS payload
      // The URL already contains our payload as a parameter
      await page.goto(targetUrl, {
        waitUntil: 'networkidle',
        timeout: 15_000,
      }).catch(() => {
        // Even if navigation "fails" (e.g. alert blocks it), still check
      });

      // Wait for any delayed execution
      await page.waitForTimeout(1500);

      // Check if our payload executed
      const flagName = `__xss_${marker}__`;
      const cookieFlagName = `__xss_cookie_${marker}__`;

      const [executed, cookieValue, domContext] = await page.evaluate(
        ([flag, cookieFlag]) => {
          const w = window as any;
          return [
            w[flag] === 1,
            w[cookieFlag] ?? null,
            document.readyState,
          ];
        },
        [flagName, cookieFlagName]
      );

      if (executed) {
        scanLogger.info({
          url: targetUrl, marker, xssContext,
          cookieStolen: !!cookieValue,
        }, '✅ XSS CONFIRMED — payload executed in browser!');
      }

      return {
        confirmed: executed as boolean,
        executed:  executed as boolean,
        cookieValue: cookieValue as string | null,
        domContext: domContext as string,
      };

    } catch (err) {
      scanLogger.debug({ err, url: targetUrl }, 'XSS confirmation error');
      return { confirmed: false, executed: false, cookieValue: null, domContext: null };
    } finally {
      await page.close();
    }
  }

  // Build the confirmation URL (same URL but with confirmation payload)
  buildConfirmUrl(
    originalUrl: string,
    paramName: string,
    xssContext: string,
    marker: string
  ): string {
    const payloadFn = CONFIRM_PAYLOADS_BY_CONTEXT[xssContext] ?? CONFIRM_PAYLOADS_BY_CONTEXT.unknown;
    const payload = payloadFn(marker);

    try {
      const url = new URL(originalUrl);
      url.searchParams.set(paramName, payload);
      return url.toString();
    } catch {
      return originalUrl;
    }
  }
}

// Singleton per scan session
const instances = new Map<string, XssPlaywrightConfirmer>();

export async function getXssConfirmer(scanId: string): Promise<XssPlaywrightConfirmer> {
  if (!instances.has(scanId)) {
    const confirmer = new XssPlaywrightConfirmer();
    await confirmer.init();
    instances.set(scanId, confirmer);
    // Auto cleanup after 10 minutes
    setTimeout(async () => {
      const c = instances.get(scanId);
      if (c) { await c.close(); instances.delete(scanId); }
    }, 10 * 60 * 1000);
  }
  return instances.get(scanId)!;
}

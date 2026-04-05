/**
 * Interaction Engine — Playwright bilan forma va login testlari
 *
 * Pool integratsiyasi:
 * - Avval: har run() da yangi chromium.launch() — 2-3s startup, xotira oqishi
 * - Endi: browserPool.acquire() — tayyor context, startup yo'q, izolyatsiya
 */

import { DiscoveredPage, DiscoveredForm } from '../discovery/crawler';
import { scanLogger } from '../../config/logger';
import { browserPool } from './browserPool';

export interface InteractionResult {
  url: string;
  form?: DiscoveredForm;
  submittedPayload: Record<string, string>;
  responseUrl: string;
  responseBody: string;
  statusCode: number;
  errorMessages: string[];
  newEndpointsFound: string[];
}

const GENERIC_PAYLOADS: Record<string, string> = {
  text:     'TestValue123',
  email:    'test@example.com',
  password: 'TestPassword123!',
  number:   '42',
  tel:      '+1234567890',
  url:      'https://example.com',
  search:   'test query',
  date:     '2024-01-01',
  default:  'test',
};

export class InteractionEngine {

  static async augment(
    pages: DiscoveredPage[],
    credentials?: { username: string; password: string; loginUrl?: string }
  ): Promise<InteractionResult[]> {
    const results: InteractionResult[] = [];
    let contextHandle: Awaited<ReturnType<typeof browserPool.acquire>> | null = null;

    try {
      contextHandle = await browserPool.acquire();
      const { context } = contextHandle;

      if (credentials) {
        await InteractionEngine.attemptLogin(context, pages, credentials);
      }

      for (const pg of pages) {
        for (const form of pg.forms) {
          const result = await InteractionEngine.submitForm(context, pg.url, form);
          if (result) results.push(result);
        }
      }
    } catch (err) {
      scanLogger.warn({ err }, 'Interaction engine error — continuing without interaction');
    } finally {
      if (contextHandle) await contextHandle.release();
    }

    scanLogger.info({ interactions: results.length, poolStats: browserPool.stats }, 'Interaction engine complete');
    return results;
  }

  private static async submitForm(
    context: any,
    pageUrl: string,
    form: DiscoveredForm
  ): Promise<InteractionResult | null> {
    const page = await context.newPage();
    try {
      await page.goto(pageUrl, { waitUntil: 'domcontentloaded', timeout: 15_000 });

      const payload: Record<string, string> = {};
      const newEndpoints: string[] = [];
      let statusCode = 200;

      for (const input of form.inputs) {
        const value = GENERIC_PAYLOADS[input.type] ?? GENERIC_PAYLOADS.default;
        payload[input.name] = value;
        try {
          const selector = `[name="${input.name}"]`;
          const el = await page.$(selector);
          if (!el) continue;
          if (input.type === 'select') {
            await page.selectOption(selector, { index: 1 }).catch(() => {});
          } else if (input.type === 'checkbox' || input.type === 'radio') {
            await page.check(selector).catch(() => {});
          } else if (!['submit','button','hidden','file'].includes(input.type)) {
            await page.fill(selector, value).catch(() => {});
          }
        } catch { /* input topilmadi */ }
      }

      page.on('response', (resp: any) => {
        try {
          if (resp.url().includes(new URL(form.action).pathname)) statusCode = resp.status();
        } catch {}
      });

      const currentUrl = page.url();
      page.on('framenavigated', (frame: any) => {
        const u = frame.url();
        if (u !== currentUrl && u !== 'about:blank') newEndpoints.push(u);
      });

      await Promise.all([
        page.waitForNavigation({ timeout: 5_000 }).catch(() => {}),
        page.keyboard.press('Enter'),
      ]);

      const responseBody = await page.content().catch(() => '');
      const errorMessages: string[] = await page.evaluate(() =>
        Array.from(document.querySelectorAll(
          '.error,.alert,[class*="error"],[class*="alert"],[role="alert"]'
        )).map((el: any) => el.innerText?.trim() ?? '').filter((t: string) => t.length > 2).slice(0, 5)
      ).catch(() => []);

      return {
        url: pageUrl, form,
        submittedPayload: payload,
        responseUrl: page.url(),
        responseBody: responseBody.slice(0, 5000),
        statusCode, errorMessages,
        newEndpointsFound: [...new Set(newEndpoints)],
      };
    } catch (err) {
      scanLogger.warn({ url: pageUrl, err }, 'Form submission failed');
      return null;
    } finally {
      await page.close().catch(() => {});
    }
  }

  private static async attemptLogin(
    context: any,
    pages: DiscoveredPage[],
    credentials: { username: string; password: string; loginUrl?: string }
  ): Promise<void> {
    const loginUrl = credentials.loginUrl
      ?? pages.find(p =>
          p.url.match(/\/(login|signin|auth|kirish|giris)/i) ||
          p.forms.some(f => f.inputs.some(i => i.type === 'password'))
        )?.url;

    if (!loginUrl) { scanLogger.debug('No login page found'); return; }

    const page = await context.newPage();
    try {
      await page.goto(loginUrl, { waitUntil: 'domcontentloaded', timeout: 15_000 });

      const userSelectors = [
        '[name="username"],[name="email"],[type="email"]',
        '[autocomplete="username"],[autocomplete="email"]',
        'input[name*="user"],input[name*="email"],input[name*="login"]',
      ];
      const passSelectors = ['[type="password"],[name="password"],[name="pass"]'];

      for (const uSel of userSelectors) {
        const uEl = await page.$(uSel).catch(() => null);
        if (!uEl) continue;
        await page.fill(uSel, credentials.username).catch(() => {});
        for (const pSel of passSelectors) {
          const pEl = await page.$(pSel).catch(() => null);
          if (!pEl) continue;
          await page.fill(pSel, credentials.password).catch(() => {});
          await Promise.all([
            page.waitForNavigation({ timeout: 8_000 }).catch(() => {}),
            page.keyboard.press('Enter'),
          ]);
          scanLogger.info({ loginUrl }, 'Login attempted');
          return;
        }
      }
    } catch (err) {
      scanLogger.warn({ loginUrl, err }, 'Login failed');
    } finally {
      await page.close().catch(() => {});
    }
  }
}

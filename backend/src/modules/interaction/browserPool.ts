/**
 * Browser Pool — Playwright instance boshqaruvi
 *
 * Muammo: Avval har scan uchun yangi Chromium ochilardi:
 *   - ~2-3 sekund startup vaqti
 *   - Xotira oqishi (yopilmagan browser'lar)
 *   - Resurs isrof
 *
 * Yechim: N ta browser instance pool'da ushlanadi.
 *   - Startup faqat bir marta
 *   - Context izolyatsiya (har scan uchun yangi context — cookie, session ajralgan)
 *   - Avtomatik tozalash
 */

import { Browser, BrowserContext, chromium } from 'playwright';
import { scanLogger } from '../../config/logger';

const POOL_SIZE   = parseInt(process.env.BROWSER_POOL_SIZE ?? '2', 10);
const PAGE_TIMEOUT = parseInt(process.env.PAGE_TIMEOUT_MS ?? '30000', 10);

interface PoolEntry {
  browser:  Browser;
  inUse:    boolean;
  lastUsed: Date;
}

class BrowserPool {
  private pool: PoolEntry[] = [];
  private initialized = false;

  async init(): Promise<void> {
    if (this.initialized) return;
    this.initialized = true;

    scanLogger.info({ poolSize: POOL_SIZE }, 'Browser pool initializing...');

    for (let i = 0; i < POOL_SIZE; i++) {
      const browser = await this.launchBrowser();
      this.pool.push({ browser, inUse: false, lastUsed: new Date() });
    }

    scanLogger.info({ poolSize: POOL_SIZE }, 'Browser pool ready');

    // Har 5 daqiqada yopilgan browser'larni qayta ishga tushirish
    setInterval(() => this.healthCheck(), 5 * 60 * 1000);
  }

  private async launchBrowser(): Promise<Browser> {
    const executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
    return chromium.launch({
      ...(executablePath ? { executablePath } : {}),
      headless: true,
      args: [
        '--no-sandbox',
        '--disable-setuid-sandbox',
        '--disable-dev-shm-usage',
        '--disable-accelerated-2d-canvas',
        '--disable-gpu',
        '--window-size=1280,720',
        // Xotira tejash
        '--js-flags=--max-old-space-size=256',
        '--disable-extensions',
        '--disable-default-apps',
      ],
    });
  }

  /**
   * Pool dan browser olib, unga yangi izolyatsiyalangan context yaratadi.
   * Context har scan uchun alohida — cookie, session, storage ajralgan.
   */
  async acquire(): Promise<{ context: BrowserContext; release: () => Promise<void> }> {
    await this.init();

    // Bo'sh browser topish — 30 sekund kutish
    const entry = await this.waitForFree();
    entry.inUse   = true;
    entry.lastUsed = new Date();

    // Yangi izolyatsiyalangan context yaratish
    const context = await entry.browser.newContext({
      userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
      viewport:  { width: 1280, height: 720 },
      // Har context uchun yangi bo'sh storage
      storageState: undefined,
    });

    // Timeout sozlash
    context.setDefaultTimeout(PAGE_TIMEOUT);
    context.setDefaultNavigationTimeout(PAGE_TIMEOUT);

    const release = async () => {
      try {
        await context.close();
      } catch (err) {
        scanLogger.warn({ err }, 'Context close error');
      } finally {
        entry.inUse    = false;
        entry.lastUsed = new Date();
      }
    };

    return { context, release };
  }

  private async waitForFree(maxWaitMs = 30_000): Promise<PoolEntry> {
    const start = Date.now();

    while (Date.now() - start < maxWaitMs) {
      const free = this.pool.find(e => !e.inUse);
      if (free) return free;
      await new Promise(r => setTimeout(r, 500));
    }

    // Timeout — yangi browser yaratib pool ga qo'shish
    scanLogger.warn({ poolSize: this.pool.length }, 'Pool full — adding extra browser');
    const browser = await this.launchBrowser();
    const entry: PoolEntry = { browser, inUse: false, lastUsed: new Date() };
    this.pool.push(entry);
    return entry;
  }

  private async healthCheck(): Promise<void> {
    for (let i = 0; i < this.pool.length; i++) {
      const entry = this.pool[i];
      if (entry.inUse) continue;

      try {
        // Browser sog'lommi? — oddiy ping
        await entry.browser.version();
      } catch {
        // Browser o'lgan — qayta ishga tushirish
        scanLogger.warn({ index: i }, 'Browser unhealthy — restarting');
        try { await entry.browser.close(); } catch {}
        try {
          this.pool[i].browser  = await this.launchBrowser();
          this.pool[i].lastUsed = new Date();
          scanLogger.info({ index: i }, 'Browser restarted');
        } catch (err) {
          scanLogger.error({ err }, 'Browser restart failed');
        }
      }
    }
  }

  async closeAll(): Promise<void> {
    await Promise.allSettled(this.pool.map(e => e.browser.close()));
    this.pool = [];
    this.initialized = false;
    scanLogger.info('Browser pool closed');
  }

  get stats() {
    return {
      total:  this.pool.length,
      inUse:  this.pool.filter(e => e.inUse).length,
      free:   this.pool.filter(e => !e.inUse).length,
    };
  }
}

// Singleton — butun worker jarayonida bitta pool
export const browserPool = new BrowserPool();

// Graceful shutdown
process.on('SIGTERM', () => browserPool.closeAll());
process.on('SIGINT',  () => browserPool.closeAll());

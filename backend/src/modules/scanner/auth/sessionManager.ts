import { Browser, BrowserContext, chromium } from 'playwright';
import { scanLogger } from '../../../config/logger';

export interface Credentials {
  username: string;
  password: string;
  loginUrl?: string;       // Agar ko'rsatilmasa, avtomatik topiladi
  usernameField?: string;  // Field nomi, default: email/username
  passwordField?: string;  // Field nomi, default: password
}

export interface AuthSession {
  cookies: Array<{ name: string; value: string; domain: string; path: string; httpOnly: boolean; secure: boolean }>;
  headers: Record<string, string>;
  loggedIn: boolean;
  loginUrl: string;
  detectedMethod: 'form' | 'token' | 'none';
}

function getLaunchOptions() {
  const executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
  const base = { headless: true, args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage',
        '--single-process', '--disable-gpu'] };
  return executablePath ? { ...base, executablePath } : base;
}

export class AuthSessionManager {

  static async login(baseUrl: string, credentials: Credentials): Promise<AuthSession> {
    let browser: Browser | null = null;

    try {
      browser = await chromium.launch(getLaunchOptions());
      const context = await browser.newContext({ ignoreHTTPSErrors: true });
      const page = await context.newPage();

      // Find login page
      const loginUrl = credentials.loginUrl ?? await AuthSessionManager.findLoginUrl(page, baseUrl);
      scanLogger.info({ loginUrl }, 'Attempting login');

      await page.goto(loginUrl, { waitUntil: 'networkidle', timeout: 20_000 });

      // Detect login form
      const form = await AuthSessionManager.detectLoginForm(page);
      if (!form.hasPasswordField) {
        return { cookies: [], headers: {}, loggedIn: false, loginUrl, detectedMethod: 'none' };
      }

      // Fill credentials
      const userSelector   = credentials.usernameField
        ? `[name="${credentials.usernameField}"]`
        : form.usernameSelector;
      const passSelector   = credentials.passwordField
        ? `[name="${credentials.passwordField}"]`
        : form.passwordSelector;

      if (userSelector) {
        await page.fill(userSelector, credentials.username).catch(() => {});
      }
      if (passSelector) {
        await page.fill(passSelector, credentials.password).catch(() => {});
      }

      // Capture request headers after login (for token-based auth)
      let authHeader = '';
      page.on('request', req => {
        const h = req.headers()['authorization'];
        if (h) authHeader = h;
      });

      // Submit
      const [response] = await Promise.all([
        page.waitForNavigation({ timeout: 10_000, waitUntil: 'networkidle' }).catch(() => null),
        page.keyboard.press('Enter'),
      ]);

      // Check if login succeeded
      const postUrl = page.url();
      const isLoginPage = postUrl.includes('login') || postUrl.includes('signin') || postUrl.includes('auth');
      const loggedIn = !isLoginPage || (response?.status() ?? 200) < 400;

      // Collect cookies
      const cookies = await context.cookies();

      // Build auth headers if token-based
      const headers: Record<string, string> = {};
      if (authHeader) headers['Authorization'] = authHeader;

      // Check for JWT/token in localStorage/sessionStorage
      const storedToken = await page.evaluate(() => {
        return localStorage.getItem('token') ||
          localStorage.getItem('access_token') ||
          localStorage.getItem('jwt') ||
          sessionStorage.getItem('token') ||
          sessionStorage.getItem('access_token') ||
          null;
      }).catch(() => null);

      if (storedToken) {
        headers['Authorization'] = `Bearer ${storedToken}`;
      }

      scanLogger.info({ loggedIn, cookies: cookies.length, hasAuthHeader: !!authHeader }, 'Login attempt complete');

      return {
        cookies: cookies.map(c => ({
          name: c.name, value: c.value, domain: c.domain,
          path: c.path, httpOnly: c.httpOnly, secure: c.secure,
        })),
        headers,
        loggedIn,
        loginUrl,
        detectedMethod: authHeader || storedToken ? 'token' : 'form',
      };

    } catch (err) {
      scanLogger.warn({ err }, 'Login failed');
      return { cookies: [], headers: {}, loggedIn: false, loginUrl: credentials.loginUrl ?? baseUrl, detectedMethod: 'none' };
    } finally {
      await browser?.close();
    }
  }

  private static async findLoginUrl(page: any, baseUrl: string): Promise<string> {
    const commonPaths = [
      '/login', '/signin', '/auth/login', '/user/login',
      '/account/login', '/kirish', '/session/new',
      '/auth', '/users/sign_in',
    ];

    for (const path of commonPaths) {
      try {
        const url = new URL(path, baseUrl).toString();
        const res = await page.goto(url, { timeout: 5_000 }).catch(() => null);
        if (res?.status() === 200) {
          const hasForm = await page.$('input[type="password"]').catch(() => null);
          if (hasForm) return url;
        }
      } catch { /* try next */ }
    }

    return baseUrl;
  }

  private static async detectLoginForm(page: any): Promise<{
    hasPasswordField: boolean;
    usernameSelector: string;
    passwordSelector: string;
  }> {
    return page.evaluate(() => {
      const passField = document.querySelector('input[type="password"]') as HTMLInputElement | null;
      if (!passField) return { hasPasswordField: false, usernameSelector: '', passwordSelector: '' };

      // Find username field — look for email, text field near password
      const form = passField.closest('form');
      const userField = form?.querySelector('input[type="email"], input[type="text"], input[name*="user"], input[name*="email"], input[name*="login"]') as HTMLInputElement | null;

      const getSelector = (el: HTMLInputElement | null) => {
        if (!el) return '';
        if (el.id) return `#${el.id}`;
        if (el.name) return `[name="${el.name}"]`;
        return '';
      };

      return {
        hasPasswordField: true,
        usernameSelector: getSelector(userField),
        passwordSelector: getSelector(passField),
      };
    }).catch(() => ({ hasPasswordField: false, usernameSelector: '', passwordSelector: '' }));
  }

  // Build axios config from session (for use in other scanners)
  static toAxiosConfig(session: AuthSession): Record<string, any> {
    const cookieStr = session.cookies.map(c => `${c.name}=${c.value}`).join('; ');
    return {
      headers: {
        ...session.headers,
        ...(cookieStr ? { Cookie: cookieStr } : {}),
        'User-Agent': 'SecurityCopilot/1.0',
      },
    };
  }
}

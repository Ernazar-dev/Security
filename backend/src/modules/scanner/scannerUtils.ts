

import * as crypto from 'crypto';
import { scanLogger } from '../../config/logger';

// ─── Probe Marker ─────────────────────────────────────────────────────────────
// Har scan uchun unikal kriptografik random token — WAF/IDS bloklolmaydi

export function generateProbeMarker(): string {
  return crypto.randomBytes(4).toString('hex'); // 8 hex char: a3f9c12e
}

export function generateStoredMarker(): string {
  return `sc_${crypto.randomBytes(4).toString('hex')}_${crypto.randomBytes(2).toString('hex')}`;
}

// ─── User-Agent rotatsiyasi ───────────────────────────────────────────────────
// Har so'rovda boshqa real brauzer UA — scanner fingerprint'ini yashiradi

const USER_AGENTS: readonly string[] = [
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:124.0) Gecko/20100101 Firefox/124.0',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 14.4; rv:125.0) Gecko/20100101 Firefox/125.0',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.0.0',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Safari/605.1.15',
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
];

export function getRandomUserAgent(): string {
  return USER_AGENTS[Math.floor(Math.random() * USER_AGENTS.length)];
}

export function getGithubUserAgent(): string {
  return 'Mozilla/5.0 (compatible; SecurityScanner/2.0; +https://github.com)';
}

// ─── Error logging ────────────────────────────────────────────────────────────
// 7 ta scanner fayli shu funksiyani import qilmoqda edi — lekin mavjud emasdi
// Bu TypeScript xatosini tuzatadi

export function logScannerError(
  scannerName: string,
  url: string,
  context: string,
  err: unknown
): void {
  const message = err instanceof Error ? err.message : String(err);
  const isNetworkError =
    message.includes('ECONNREFUSED') ||
    message.includes('ETIMEDOUT') ||
    message.includes('ENOTFOUND') ||
    message.includes('socket hang up') ||
    message.includes('EHOSTUNREACH');

  if (isNetworkError) {
    scanLogger.debug(
      { scanner: scannerName, url, context, err: message },
      'Network error (target unreachable)'
    );
  } else {
    scanLogger.warn(
      { scanner: scannerName, url, context, err: message },
      'Scanner error'
    );
  }
}

export async function safeRequest(
  fn: () => Promise<any>,
  scannerName: string,
  url: string,
  context: string
): Promise<any | null> {
  try {
    return await fn();
  } catch (err) {
    logScannerError(scannerName, url, context, err);
    return null;
  }
}

// ─── Realistic form field values ──────────────────────────────────────────────
// Bot-detection va honeypot trap'larini aylab o'tish uchun

const REALISTIC_NAMES   = ['Alisher', 'Kamola', 'Sardor', 'Nilufar', 'Jasur', 'Zulfiya', 'Bobur'];
const REALISTIC_DOMAINS = ['gmail.com', 'mail.ru', 'yahoo.com', 'inbox.uz', 'yandex.com'];
const REALISTIC_WORDS   = ['salom', 'yangilik', 'savol', 'xabar', 'izoh', 'taklif', 'muammo'];

export function realisticFieldValue(inputName: string, inputType: string): string {
  const n = inputName.toLowerCase();

  if (inputType === 'email' || n.includes('email') || n.includes('mail'))
    return `${REALISTIC_NAMES[Math.floor(Math.random() * REALISTIC_NAMES.length)].toLowerCase()}@${REALISTIC_DOMAINS[Math.floor(Math.random() * REALISTIC_DOMAINS.length)]}`;
  if (inputType === 'number' || n.includes('age') || n.includes('yosh'))
    return String(Math.floor(Math.random() * 40) + 18);
  if (inputType === 'tel' || n.includes('phone') || n.includes('tel') || n.includes('mobile'))
    return `+998${Math.floor(Math.random() * 90000000 + 10000000)}`;
  if (inputType === 'url' || n.includes('url') || n.includes('website') || n.includes('link'))
    return 'https://example.uz';
  if (inputType === 'date')
    return '1995-06-15';
  if (inputType === 'checkbox')
    return '1';
  if (n.includes('name') || n.includes('ism') || n.includes('first') || n.includes('last'))
    return REALISTIC_NAMES[Math.floor(Math.random() * REALISTIC_NAMES.length)];
  if (n.includes('comment') || n.includes('message') || n.includes('body') ||
      n.includes('text') || n.includes('description') || n.includes('content'))
    return `${REALISTIC_WORDS[Math.floor(Math.random() * REALISTIC_WORDS.length)]} - ${REALISTIC_WORDS[Math.floor(Math.random() * REALISTIC_WORDS.length)]}`;
  if (n.includes('title') || n.includes('subject') || n.includes('sarlavha'))
    return REALISTIC_WORDS[Math.floor(Math.random() * REALISTIC_WORDS.length)];
  if (n.includes('city') || n.includes('shahar'))   return 'Toshkent';
  if (n.includes('country') || n.includes('davlat')) return 'UZ';
  if (n.includes('zip') || n.includes('postal'))     return '100000';
  if (n.includes('address') || n.includes('manzil')) return 'Yunusobod 19-kvartal';

  return REALISTIC_WORDS[Math.floor(Math.random() * REALISTIC_WORDS.length)];
}
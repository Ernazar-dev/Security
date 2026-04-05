/**
 * Event Bus — Redis Pub/Sub orqali real-time hodisalar
 *
 * Arxitektura:
 *   Worker jarayoni  →  Redis PUBLISH  →  API Server  →  Socket.io  →  Browser
 *
 * Nima uchun Redis?
 *   - Worker va API server — ALOHIDA jarayonlar (hatto alohida serverlar)
 *   - Ular o'rtasida to'g'ridan xotira ulashib bo'lmaydi
 *   - Redis Pub/Sub — bir jarayondan ikkinchisiga xabar yuborishning eng tez yo'li
 *   - Bull ham Redis ishlatadi — qo'shimcha infratuzilma kerak emas
 */

import { env } from '../../config/env';

// Kanallar
export const CHANNELS = {
  SCAN_PROGRESS:  'scan:progress',    // { scanId, status, progress }
  SCAN_DONE:      'scan:done',        // { scanId, userId, counts }
  SCAN_FAILED:    'scan:failed',      // { scanId, userId, error }
  VULN_FOUND:     'scan:vuln',        // { scanId, userId, vuln }
} as const;

export type ChannelName = typeof CHANNELS[keyof typeof CHANNELS];

export interface ScanProgressEvent {
  scanId:   string;
  userId:   string;
  status:   string;
  progress: number;
  phase?:   string;
}

export interface ScanDoneEvent {
  scanId:    string;
  userId:    string;
  targetUrl: string;
  counts:    { critical: number; high: number; medium: number; low: number; info: number };
  duration:  number; // ms
}

export interface VulnFoundEvent {
  scanId:   string;
  userId:   string;
  vulnType: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title:    string;
}

// ─── Publisher (Worker jarayonida ishlatiladi) ────────────────────────────────

let _publisher: any = null;

async function getPublisher() {
  if (_publisher) return _publisher;
  const { default: Redis } = await import('ioredis');
  _publisher = new Redis(env.REDIS_URL, {
    lazyConnect:      true,
    maxRetriesPerRequest: 3,
    enableReadyCheck: false,
  });
  await _publisher.connect().catch(() => {}); // Ulanish xatosi asosiy oqimni to'xtatmasin
  return _publisher;
}

export async function publishEvent(channel: ChannelName, data: object): Promise<void> {
  try {
    const pub = await getPublisher();
    await pub.publish(channel, JSON.stringify(data));
  } catch {
    // Redis yo'q bo'lsa — davom etamiz (SSE polling fallback bor)
  }
}

// ─── Subscriber (API Server jarayonida ishlatiladi) ──────────────────────────

let _subscriber: any = null;

export async function getSubscriber() {
  if (_subscriber) return _subscriber;
  const { default: Redis } = await import('ioredis');
  _subscriber = new Redis(env.REDIS_URL, {
    lazyConnect:      true,
    maxRetriesPerRequest: 3,
    enableReadyCheck: false,
  });
  await _subscriber.connect().catch(() => {});
  return _subscriber;
}

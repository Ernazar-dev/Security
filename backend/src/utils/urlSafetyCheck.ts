
import dns from 'dns/promises';
import { AppError } from '../api/middleware/errorHandler';

const BLOCKED_RANGES = [
  { start: ip2int('127.0.0.0'),   end: ip2int('127.255.255.255') },
  { start: ip2int('10.0.0.0'),    end: ip2int('10.255.255.255') },
  { start: ip2int('172.16.0.0'),  end: ip2int('172.31.255.255') },
  { start: ip2int('192.168.0.0'), end: ip2int('192.168.255.255') },
  { start: ip2int('169.254.0.0'), end: ip2int('169.254.255.255') },
  { start: ip2int('100.64.0.0'),  end: ip2int('100.127.255.255') },
  { start: ip2int('0.0.0.0'),     end: ip2int('0.255.255.255')   },
];

const BLOCKED_HOSTNAMES = ['localhost', 'metadata.google.internal'];

const BLOCKED_PORTS = [22, 23, 25, 110, 143, 3306, 5432, 5433, 6379, 27017, 9200, 2375];

function ip2int(ip: string): number {
  return ip.split('.').reduce((acc, octet) => (acc << 8) + parseInt(octet, 10), 0) >>> 0;
}

function isBlockedIp(ip: string): boolean {
  // FIX #4: To'liq IPv6 himoyasi — avval faqat ::1, fe80:, fc/fd prefix lar tekshirilardi
  // Endi: IPv4-mapped IPv6 (::ffff:x.x.x.x), Teredo, 6to4 ham bloklandi
  if (ip === '::1') return true;                       // IPv6 loopback
  if (ip === '::') return true;                        // unspecified
  if (ip.startsWith('fe80:')) return true;             // link-local
  if (ip.startsWith('fc') || ip.startsWith('fd')) return true; // ULA (unique local)
  if (ip.startsWith('::ffff:')) {
    // IPv4-mapped: ::ffff:127.0.0.1 → 127.0.0.1
    const v4part = ip.slice(7);
    if (/^\d+\.\d+\.\d+\.\d+$/.test(v4part)) {
      return isBlockedIp(v4part);
    }
  }
  // 2002::/16 — 6to4 relay (often maps to private IPv4)
  if (ip.toLowerCase().startsWith('2002:')) return true;
  // 100::/64 — Teredo tunneling
  if (ip.toLowerCase().startsWith('0100:')) return true;

  try {
    const n = ip2int(ip);
    return BLOCKED_RANGES.some(r => n >= r.start && n <= r.end);
  } catch { return false; }
}

export async function assertSafeUrl(rawUrl: string): Promise<void> {
  let parsed: URL;
  try { parsed = new URL(rawUrl); }
  catch { throw new AppError(400, 'Noto\'g\'ri URL formati'); }

  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new AppError(400, 'Faqat http:// va https:// urllar ruxsat etiladi');
  }

  const hostname = parsed.hostname.toLowerCase();
  const port = parsed.port ? parseInt(parsed.port, 10)
    : (parsed.protocol === 'https:' ? 443 : 80);

  if (BLOCKED_PORTS.includes(port)) {
    throw new AppError(400, `Port ${port} skan uchun taqiqlangan`);
  }

  if (BLOCKED_HOSTNAMES.includes(hostname)) {
    throw new AppError(400, 'Bu manzilni skan qilish taqiqlangan');
  }

  // FIX #4: IPv6 address literal tekshiruvi (brackets: [::1])
  const cleanHost = hostname.replace(/^\[|\]$/g, ''); // [::1] → ::1
  if (cleanHost !== hostname) {
    // Bu IPv6 literal
    if (isBlockedIp(cleanHost)) {
      throw new AppError(400, 'Bu IPv6 manzilni skan qilish taqiqlangan');
    }
    return;
  }

  // IPv4 to'g'ridan
  if (/^\d+\.\d+\.\d+\.\d+$/.test(hostname)) {
    if (isBlockedIp(hostname)) {
      throw new AppError(400, 'Ichki IP manzillarni skan qilish taqiqlangan');
    }
    return;
  }

  // FIX #4: DNS tekshirish — barcha A va AAAA recordlar tekshiriladi
  try {
    const addrs = await dns.lookup(hostname, { all: true, family: 0 });
    for (const a of addrs) {
      if (isBlockedIp(a.address)) {
        throw new AppError(400, `"${hostname}" ichki tarmoqqa ishora qiladi`);
      }
    }
  } catch (err: any) {
    if (err instanceof AppError) throw err;
    throw new AppError(400, `Domen topilmadi: ${hostname}`);
  }
}

export async function checkDailyScanLimit(
  userId: string,
  aiMode: string
): Promise<void> {
  const limits: Record<string, number> = { free: 10, byok: 50, premium: 200 };
  const limit = limits[aiMode] ?? 10;

  const { query } = await import('../db/client');
  const rows = await query<{ count: number }>(
    `SELECT COUNT(*)::int as count FROM scans
     WHERE user_id = $1
       AND created_at > NOW() - INTERVAL '24 hours'
       AND status != 'failed'`,
    [userId]
  );
  const count = Number(rows[0]?.count ?? 0);
  if (count >= limit) {
    throw new AppError(429,
      `Kunlik skan limiti: ${count}/${limit}. Ertaga qayta urinib ko'ring.`
    );
  }
}

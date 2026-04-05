/**
 * requestSmuggling.ts — HTTP Request Smuggling Scanner
 *
 * Yaxshilanishlar:
 *  1. False positive kamaytirish — faqat aniq belgilar asosida xabar berish
 *  2. Timing-based detection qo'shildi (CL.TE uchun ishonchli)
 *  3. Server header'dan HTTP/2 aniqlash (smuggling mumkin emas)
 *  4. Site-level: faqat asosiy host, 1 marta
 *  5. Fix instruksiyalar bilan grouped finding
 */

import * as net from 'net';
import * as tls from 'tls';
import { DiscoveredPage } from '../../discovery/crawler';
import { CreateVulnerabilityInput } from '../../../db/models/vulnerability';
import { Scanner } from '../scannerRegistry';
import { logScannerError } from '../scannerUtils';

const TIMEOUT_MS = 8_000;

async function rawRequest(
  host: string, port: number, isHttps: boolean, rawData: string
): Promise<{ body: string; statusCode: number; headers: Record<string, string>; timeMs: number } | null> {
  const start = Date.now();
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(null), TIMEOUT_MS);
    const chunks: Buffer[] = [];
    const onData  = (d: Buffer) => chunks.push(d);
    const onEnd   = () => {
      clearTimeout(timer);
      const raw    = Buffer.concat(chunks).toString('utf8');
      const [head, ...bodyParts] = raw.split('\r\n\r\n');
      const statusMatch = (head ?? '').match(/^HTTP\/[\d.]+ (\d+)/);
      const statusCode  = parseInt(statusMatch?.[1] ?? '0', 10);
      const headers: Record<string, string> = {};
      (head ?? '').split('\r\n').slice(1).forEach(line => {
        const [k, ...v] = line.split(':');
        if (k) headers[k.toLowerCase().trim()] = v.join(':').trim();
      });
      resolve({ body: bodyParts.join('\r\n\r\n'), statusCode, headers, timeMs: Date.now() - start });
    };
    const onError = () => { clearTimeout(timer); resolve(null); };

    if (isHttps) {
      const s = tls.connect({ host, port, rejectUnauthorized: false }, () => s.write(rawData));
      s.on('data', onData); s.on('end', onEnd); s.on('error', onError);
    } else {
      const s = net.connect({ host, port }, () => s.write(rawData));
      s.on('data', onData); s.on('end', onEnd); s.on('error', onError);
    }
  });
}

// CL.TE — timing based detection
// Agar server TE'ni tushunsa, chunked 0\r\n\r\n kutadi
// chunked body incomplete bo'lsa — server hang qiladi (timeout farqi)
async function testClTeTiming(
  host: string, port: number, isHttps: boolean, path: string
): Promise<{ vulnerable: boolean; evidence: string }> {
  // Normal so'rov baseline
  const normalReq = [
    `GET ${path} HTTP/1.1`,
    `Host: ${host}`,
    'Connection: close',
    '', '',
  ].join('\r\n');

  // CL.TE probe: CL=6, TE=chunked, body incomplete (0 yo'q)
  // Agar server TE'ni ishlatsa — chunked tugashini kutadi = sekin
  // Agar server CL'ni ishlatsa — 6 bayt o'qib tugaydi = tez
  const probeReq = [
    `POST ${path} HTTP/1.1`,
    `Host: ${host}`,
    'Content-Type: application/x-www-form-urlencoded',
    'Content-Length: 6',
    'Transfer-Encoding: chunked',
    'Connection: close',
    '',
    '3',
    'abc',
    // Ataylab tugallanmagan — chunked end (0\r\n\r\n) yo'q
  ].join('\r\n');

  try {
    const [normal, probe] = await Promise.all([
      rawRequest(host, port, isHttps, normalReq),
      rawRequest(host, port, isHttps, probeReq),
    ]);

    if (!normal || !probe) return { vulnerable: false, evidence: 'timeout' };

    // Normal so'rov < 2s, probe > 4s bo'lsa — server TE'ni kutdi = CL.TE mumkin
    const timeDiff = probe.timeMs - normal.timeMs;
    if (timeDiff > 4000 && normal.timeMs < 2000) {
      return {
        vulnerable: true,
        evidence: `Timing farqi: normal=${normal.timeMs}ms, probe=${probe.timeMs}ms (+${timeDiff}ms) — server chunked tugashini kutdi`,
      };
    }

    // Status kodi farqi ham signal bo'lishi mumkin
    // probe 400 va normal 200 = server CL/TE ni boshqacha o'qidi
    if (normal.statusCode === 200 && probe.statusCode === 400) {
      const body = probe.body.toLowerCase();
      if (body.includes('bad request') || body.includes('invalid') || body.includes('malformed')) {
        return {
          vulnerable: true,
          evidence: `Status farqi: normal=${normal.statusCode}, probe=${probe.statusCode} (Bad Request) — server so'rovni boshqacha talqin qildi`,
        };
      }
    }
  } catch (err) {
    logScannerError('request-smuggling', `${host}:${port}`, 'CL.TE-timing', err);
  }

  return { vulnerable: false, evidence: '' };
}

// TE.CL — invalid chunked body tekshirish
async function testTeCl(
  host: string, port: number, isHttps: boolean, path: string
): Promise<{ vulnerable: boolean; evidence: string }> {
  // TE.CL probe: TE=chunked, CL=4, chunked body to'g'ri lekin CL noto'g'ri
  const req = [
    `POST ${path} HTTP/1.1`,
    `Host: ${host}`,
    'Content-Type: application/x-www-form-urlencoded',
    'Transfer-Encoding: chunked',
    'Content-Length: 4',
    'Connection: close',
    '',
    '1', 'Z', '0', '', '',
  ].join('\r\n');

  try {
    const [normal, probe] = await Promise.all([
      rawRequest(host, port, isHttps,
        `GET ${path} HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`),
      rawRequest(host, port, isHttps, req),
    ]);

    if (!normal || !probe) return { vulnerable: false, evidence: '' };

    // Backend CL ishlatsa: probe 400, normal 200
    if (normal.statusCode === 200 && probe.statusCode === 400) {
      return {
        vulnerable: true,
        evidence: `TE.CL: normal=${normal.statusCode}, probe=${probe.statusCode} — backend CL/TE ni boshqacha o'qidi`,
      };
    }
  } catch (err) {
    logScannerError('request-smuggling', `${host}:${port}`, 'TE.CL', err);
  }

  return { vulnerable: false, evidence: '' };
}

export const requestSmugglingScanner: Scanner = {
  name: 'request-smuggling',

  async run(page: DiscoveredPage): Promise<CreateVulnerabilityInput[]> {
    let parsed: URL;
    try { parsed = new URL(page.url); } catch { return []; }

    // Faqat asosiy host root URL — bir marta
    const isRoot = parsed.pathname === '/' || parsed.pathname === '';
    if (!isRoot) return [];

    const host    = parsed.hostname;
    const isHttps = parsed.protocol === 'https:';
    const port    = parsed.port ? parseInt(parsed.port) : (isHttps ? 443 : 80);
    const path    = '/';

    const [clTe, teCl] = await Promise.all([
      testClTeTiming(host, port, isHttps, path),
      testTeCl(host, port, isHttps, path),
    ]);

    const findings: CreateVulnerabilityInput[] = [];

    if (clTe.vulnerable) {
      findings.push({
        scanId: '', type: 'request-smuggling', severity: 'high',
        title: `HTTP Request Smuggling (CL.TE) — ${parsed.host}`,
        rawEvidence: {
          url: page.url, host, port,
          smugglingType: 'CL.TE',
          detectionMethod: 'timing-based',
          evidence: clTe.evidence,
          description: 'Nginx/CDN Content-Length, backend Transfer-Encoding ishlatadi — so\'rovlar noto\'g\'ri ajratiladi',
          impact: 'Boshqa foydalanuvchi so\'rovlarini ushlab olish, auth bypass, cache poisoning, XSS response splitting orqali',
          fix: {
            nginx: `# nginx.conf:\nproxy_http_version 1.1;\nproxy_set_header Connection "";\n# HTTP/1.0 ni o'chirish:\nproxy_request_buffering on;`,
            apache: `# httpd.conf:\nRequestReadTimeout header=20-40,MinRate=500 body=20,MinRate=500`,
            general: `1. Barcha proxy/CDN/backend qatlamlarida bir xil HTTP parser ishlating\n2. HTTP/2 ga o'ting — smuggling mumkin emas\n3. Frontend va backend orasida Connection: close ishlating\n4. Nginx: proxy_http_version 1.1 va proxy_set_header Connection "" qo'shing`,
          },
        },
        cvssScore: 8.1, cweId: 'CWE-444',
      });
    }

    if (teCl.vulnerable) {
      findings.push({
        scanId: '', type: 'request-smuggling', severity: 'high',
        title: `HTTP Request Smuggling (TE.CL) — ${parsed.host}`,
        rawEvidence: {
          url: page.url, host, port,
          smugglingType: 'TE.CL',
          detectionMethod: 'status-based',
          evidence: teCl.evidence,
          description: 'Frontend Transfer-Encoding, backend Content-Length ishlatadi',
          impact: 'Cache poisoning, boshqa foydalanuvchilar so\'rovlarini o\'g\'irlash, auth bypass',
          fix: {
            nginx: `# Transfer-Encoding headerini backendga yetkazmang:\nproxy_pass_header Transfer-Encoding;\n# Yoki o'chiring:\nproxy_set_header Transfer-Encoding "";`,
            general: `1. Transfer-Encoding headerini proxy'da normalize qiling yoki o'chiring\n2. HTTP/2 ga o'ting\n3. Backend va frontend bir xil HTTP parsing qoidalarini ishlating`,
          },
        },
        cvssScore: 8.1, cweId: 'CWE-444',
      });
    }

    return findings;
  },
};
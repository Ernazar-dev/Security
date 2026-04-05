/**
 * Callback Server — Out-of-Band (OOB) zaifliklarni aniqlash
 *
 * Qanday ishlaydi:
 * 1. Scanner unique token yaratadi
 * 2. Token bilan payload yuboradi: http://callback:8899/TOKEN
 * 3. Maqsad server agar zaif bo'lsa — bizning serverimizga so'rov yuboradi
 * 4. Biz so'rov qabul qilamiz → zaiflik tasdiqlandi
 *
 * Bu Burp Collaborator ning bepul, o'zimizda ishlaydigan analogidir.
 */

import * as http from 'http';
import * as crypto from 'crypto';
import { EventEmitter } from 'events';
import { scanLogger } from '../../config/logger';

export interface CallbackHit {
  token:         string;
  receivedAt:    Date;
  sourceIp:      string;
  method:        string;
  path:          string;
  headers:       Record<string, string>;
  body?:         string;
  protocol:      'http' | 'dns';
}

export interface CallbackToken {
  token:     string;
  scanId:    string;
  paramName: string;
  url:       string;
  payloadType: 'ssrf' | 'blind-xss' | 'xxe' | 'blind-sqli' | 'open-redirect';
  createdAt:  Date;
  hits:       CallbackHit[];
}

// Global token registry
const tokens = new Map<string, CallbackToken>();
export const callbackEvents = new EventEmitter();

export class CallbackServer {
  private server: http.Server;
  private port: number;
  private host: string;

  constructor(port = 8899, host = '127.0.0.1') {
    this.port = port;
    this.host = host;
    this.server = http.createServer(this.handleRequest.bind(this));
  }

  // ── Token management ────────────────────────────────────────────────────────

  static createToken(
    scanId: string,
    paramName: string,
    url: string,
    payloadType: CallbackToken['payloadType']
  ): string {
    const token = crypto.randomBytes(8).toString('hex'); // 16 char unique token
    tokens.set(token, {
      token, scanId, paramName, url, payloadType,
      createdAt: new Date(),
      hits: [],
    });
    // Auto-expire after 10 minutes
    setTimeout(() => tokens.delete(token), 10 * 60 * 1000);
    return token;
  }

  static getToken(token: string): CallbackToken | undefined {
    return tokens.get(token);
  }

  static hasHit(token: string): boolean {
    return (tokens.get(token)?.hits.length ?? 0) > 0;
  }

  static getHits(token: string): CallbackHit[] {
    return tokens.get(token)?.hits ?? [];
  }

  // ── HTTP handler ────────────────────────────────────────────────────────────

  private handleRequest(req: http.IncomingMessage, res: http.ServerResponse): void {
    // Extract token from path: /TOKEN or /TOKEN/anything
    const pathParts = (req.url ?? '/').split('/').filter(Boolean);
    const token = pathParts[0];

    const sourceIp = (req.headers['x-forwarded-for'] as string)?.split(',')[0]?.trim()
      ?? (req.socket.remoteAddress ?? 'unknown');

    // Collect body
    const chunks: Buffer[] = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const body = chunks.length > 0 ? Buffer.concat(chunks).toString('utf8').slice(0, 1000) : undefined;

      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === 'string') headers[k] = v;
        else if (Array.isArray(v)) headers[k] = v[0];
      }

      const hit: CallbackHit = {
        token,
        receivedAt: new Date(),
        sourceIp,
        method: req.method ?? 'GET',
        path: req.url ?? '/',
        headers,
        body,
        protocol: 'http',
      };

      // Register hit
      const tokenData = tokens.get(token);
      if (tokenData) {
        tokenData.hits.push(hit);
        scanLogger.info({
          token,
          scanId: tokenData.scanId,
          payloadType: tokenData.payloadType,
          sourceIp,
          paramName: tokenData.paramName,
        }, '🎯 Callback hit received — vulnerability confirmed!');
        callbackEvents.emit('hit', hit, tokenData);
      } else {
        // Unknown token — still log it
        scanLogger.debug({ token, sourceIp }, 'Callback received for unknown token');
      }

      // Always return 200 (don't reveal we're a security scanner)
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('OK');
    });
  }

  // ── Server lifecycle ────────────────────────────────────────────────────────

  start(): Promise<string> {
    return new Promise((resolve, reject) => {
      this.server.listen(this.port, this.host, () => {
        // CALLBACK_PUBLIC_URL sozlangan bo'lsa — tashqi manzilni qaytaramiz
        // Bu SSRF/Blind XSS/XXE testlari uchun zarur (target server bu URL ga ping yuboradi)
        const publicUrl = process.env.CALLBACK_PUBLIC_URL?.trim();
        const url = publicUrl || `http://${this.host}:${this.port}`;

        if (!publicUrl && this.host === '127.0.0.1') {
          scanLogger.warn(
            'Callback server 127.0.0.1 da — OOB testlar (SSRF, Blind XSS, XXE) faqat local ishlaydi. ' +
            'Production uchun CALLBACK_PUBLIC_URL=http://your-public-ip:8899 sozlang.'
          );
        }

        scanLogger.info({ port: this.port, host: this.host, publicUrl: url }, 'Callback server started');
        resolve(url);
      });
      this.server.once('error', reject);
    });
  }

  stop(): Promise<void> {
    return new Promise(resolve => this.server.close(() => resolve()));
  }

  getBaseUrl(): string {
    const publicUrl = process.env.CALLBACK_PUBLIC_URL?.trim();
    return publicUrl || `http://${this.host}:${this.port}`;
  }

  getPort(): number { return this.port; }
}

// Singleton instance
let _instance: CallbackServer | null = null;

export function getCallbackServer(): CallbackServer {
  if (!_instance) {
    _instance = new CallbackServer(
      parseInt(process.env.CALLBACK_PORT ?? '8899'),
      process.env.CALLBACK_HOST ?? '127.0.0.1'
    );
  }
  return _instance;
}

export async function ensureCallbackServer(): Promise<string> {
  const server = getCallbackServer();
  try {
    const url = await server.start();
    return url;
  } catch (err: any) {
    if (err.code === 'EADDRINUSE') {
      // Already running
      return server.getBaseUrl();
    }
    throw err;
  }
}

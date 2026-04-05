import { ProxyServer } from './proxyServer';
import { TrafficStore, type InterceptedRequest } from './trafficStore';
import { generateRootCa, getRootCaPath } from './certManager';
import { v4 as uuidv4 } from 'uuid';
import { scanLogger } from '../../config/logger';
import * as fs from 'fs';

// Port range for proxy instances
const BASE_PORT = 8100;
const MAX_PORT  = 8200;
const usedPorts = new Set<number>();

function allocatePort(): number {
  for (let p = BASE_PORT; p <= MAX_PORT; p++) {
    if (!usedPorts.has(p)) {
      usedPorts.add(p);
      return p;
    }
  }
  throw new Error('No available proxy ports');
}

function releasePort(port: number): void {
  usedPorts.delete(port);
}

export interface ProxySessionInfo {
  sessionId:    string;
  port:         number;
  proxyUrl:     string;
  caCertUrl:    string;
  targetDomain: string;
  startedAt:    Date;
  isActive:     boolean;
  stats: {
    total: number;
    apiCalls: number;
    authenticated: number;
  };
}

// FIX #2: activeSessions endi userId ham saqlaydi — sessiya izolyatsiyasi ta'minlandi
// Avval: Map<sessionId, {server, port, info}> — userId tekshirilmasdi
// Endi:  Map<sessionId, {server, port, info, userId}> — har so'rovda ownership tekshiriladi
const activeSessions = new Map<string, {
  server: ProxyServer;
  port: number;
  info: ProxySessionInfo;
  userId: string;  // ← yangi: egasi
}>();

export const ProxySessionManager = {

  async createSession(targetDomain: string, userId: string): Promise<ProxySessionInfo> {
    const sessionId = uuidv4();
    const port = allocatePort();

    const server = new ProxyServer({
      port,
      sessionId,
      targetDomain,
      onRequest: (req: InterceptedRequest) => {
        scanLogger.debug({ sessionId, url: req.url, method: req.method }, 'Intercepted');
      },
    });

    await server.start();

    TrafficStore.createSession(sessionId, targetDomain);

    const info: ProxySessionInfo = {
      sessionId,
      port,
      proxyUrl:     `http://127.0.0.1:${port}`,
      caCertUrl:    `/api/proxy/ca-cert`,
      targetDomain,
      startedAt:    new Date(),
      isActive:     true,
      stats:        { total: 0, apiCalls: 0, authenticated: 0 },
    };

    // FIX #2: userId bilan birga saqlanadi
    activeSessions.set(sessionId, { server, port, info, userId });
    scanLogger.info({ sessionId, port, targetDomain, userId }, 'Proxy session created');

    return info;
  },

  async stopSession(sessionId: string, requestingUserId?: string): Promise<void> {
    const s = activeSessions.get(sessionId);
    if (!s) return;

    // FIX #2: Faqat egasi to'xtata oladi
    if (requestingUserId && s.userId !== requestingUserId) {
      scanLogger.warn({ sessionId, requestingUserId, ownerId: s.userId }, 'Unauthorized stop attempt');
      throw new Error('Unauthorized: not your session');
    }

    await s.server.stop();
    releasePort(s.port);
    activeSessions.delete(sessionId);
    scanLogger.info({ sessionId }, 'Proxy session stopped');
  },

  // FIX #2: Barcha getter'larda userId tekshiruvi
  getSession(sessionId: string, requestingUserId?: string): ProxySessionInfo | null {
    const s = activeSessions.get(sessionId);
    if (!s) return null;

    // Agar userId berilgan bo'lsa — ownership tekshir
    if (requestingUserId && s.userId !== requestingUserId) {
      scanLogger.warn({ sessionId, requestingUserId, ownerId: s.userId }, 'Unauthorized session access');
      return null;
    }

    const stats = TrafficStore.getStats(sessionId);
    return {
      ...s.info,
      isActive: true,
      stats: {
        total:         stats.total,
        apiCalls:      stats.apiCalls,
        authenticated: stats.authenticated,
      },
    };
  },

  getTraffic(sessionId: string, requestingUserId?: string, filter?: { isApi?: boolean; method?: string }) {
    // FIX #2: Faqat egasiga trafik ko'rsatiladi
    const s = activeSessions.get(sessionId);
    if (!s) return [];
    if (requestingUserId && s.userId !== requestingUserId) {
      scanLogger.warn({ sessionId, requestingUserId }, 'Unauthorized traffic access');
      return [];
    }
    return TrafficStore.getRequests(sessionId, filter);
  },

  getUniqueEndpoints(sessionId: string, requestingUserId?: string) {
    // FIX #2: Faqat egasiga endpoint'lar ko'rsatiladi
    const s = activeSessions.get(sessionId);
    if (!s) return [];
    if (requestingUserId && s.userId !== requestingUserId) {
      scanLogger.warn({ sessionId, requestingUserId }, 'Unauthorized endpoints access');
      return [];
    }
    return TrafficStore.getUniqueEndpoints(sessionId);
  },

  getCaCert(): string | null {
    const { cert } = getRootCaPath();
    if (fs.existsSync(cert)) {
      return fs.readFileSync(cert, 'utf8');
    }
    const ca = generateRootCa();
    return ca.cert;
  },

  getCaCertPath(): string {
    const { cert } = getRootCaPath();
    if (!fs.existsSync(cert)) generateRootCa();
    return cert;
  },

  toScanPages(sessionId: string, requestingUserId?: string) {
    // FIX #2: Faqat egasiga scan sahifalari beriladi
    const s = activeSessions.get(sessionId);
    if (!s) return [];
    if (requestingUserId && s.userId !== requestingUserId) {
      scanLogger.warn({ sessionId, requestingUserId }, 'Unauthorized toScanPages access');
      return [];
    }

    const endpoints = TrafficStore.getUniqueEndpoints(sessionId);

    return endpoints.map(ep => ({
      url:          ep.url,
      title:        `[Proxy] ${ep.method} ${ep.path.split('?')[0]}`,
      statusCode:   ep.statusCode ?? 200,
      links:        [] as string[],
      forms:        ep.method !== 'GET' && ep.params.filter((p: any) => p.source === 'body').length > 0 ? [{
        action: `${ep.protocol}://${ep.host}${ep.path.split('?')[0]}`,
        method: ep.method,
        inputs: ep.params
          .filter((p: any) => p.source === 'body')
          .map((p: any) => ({ name: p.name, type: 'text', required: false })),
      }] : [] as any[],
      params: ep.params
        .filter((p: any) => p.source === 'query')
        .map((p: any) => ({ name: p.name, source: 'query' as const, type: 'string', value: p.value })),
      headers:      ep.requestHeaders,
      cookies:      [] as any[],
      authRequired: ep.isAuthenticated,
      networkRequests: [] as any[],
    }));
  },
};

import { EventEmitter } from 'events';

export interface InterceptedRequest {
  id:              string;
  sessionId:       string;
  timestamp:       Date;
  // Request
  method:          string;
  url:             string;
  host:            string;
  path:            string;
  protocol:        'http' | 'https';
  requestHeaders:  Record<string, string>;
  requestBody?:    string;
  // Response
  statusCode?:     number;
  responseHeaders?: Record<string, string>;
  responseBody?:   string;
  responseTime?:   number;  // ms
  // Extracted
  params:          ExtractedParam[];
  isAuthenticated: boolean;
  contentType:     string;
  isApi:           boolean;
}

export interface ExtractedParam {
  name:   string;
  value:  string;
  source: 'query' | 'body' | 'header' | 'cookie' | 'path';
}

export interface ProxySession {
  id:           string;
  startedAt:    Date;
  targetDomain: string;
  requests:     InterceptedRequest[];
  isActive:     boolean;
}

// In-memory store — sessions keyed by sessionId
const sessions = new Map<string, ProxySession>();
export const trafficEvents = new EventEmitter();

export const TrafficStore = {

  createSession(sessionId: string, targetDomain: string): ProxySession {
    const session: ProxySession = {
      id: sessionId,
      startedAt: new Date(),
      targetDomain,
      requests: [],
      isActive: true,
    };
    sessions.set(sessionId, session);
    return session;
  },

  getSession(sessionId: string): ProxySession | undefined {
    return sessions.get(sessionId);
  },

  closeSession(sessionId: string): void {
    const s = sessions.get(sessionId);
    if (s) s.isActive = false;
  },

  addRequest(req: InterceptedRequest): void {
    const session = sessions.get(req.sessionId);
    if (session) {
      session.requests.push(req);
      trafficEvents.emit('request', req);
    }
  },

  getRequests(sessionId: string, filter?: {
    isApi?: boolean;
    method?: string;
    hasAuth?: boolean;
  }): InterceptedRequest[] {
    const session = sessions.get(sessionId);
    if (!session) return [];

    let reqs = session.requests;
    if (filter?.isApi !== undefined) reqs = reqs.filter(r => r.isApi === filter.isApi);
    if (filter?.method)              reqs = reqs.filter(r => r.method === filter.method!.toUpperCase());
    if (filter?.hasAuth !== undefined) reqs = reqs.filter(r => r.isAuthenticated === filter.hasAuth);
    return reqs;
  },

  // All unique endpoints discovered (deduplicated by method + path)
  getUniqueEndpoints(sessionId: string): InterceptedRequest[] {
    const reqs = TrafficStore.getRequests(sessionId);
    const seen = new Set<string>();
    return reqs.filter(r => {
      const key = `${r.method}:${r.host}${r.path.split('?')[0]}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  },

  // Stats
  getStats(sessionId: string) {
    const reqs = TrafficStore.getRequests(sessionId);
    return {
      total:         reqs.length,
      apiCalls:      reqs.filter(r => r.isApi).length,
      authenticated: reqs.filter(r => r.isAuthenticated).length,
      methods:       [...new Set(reqs.map(r => r.method))],
      statusCodes:   [...new Set(reqs.map(r => r.statusCode).filter(Boolean))],
      uniqueHosts:   [...new Set(reqs.map(r => r.host))],
    };
  },
};

// Helper: extract params from a request
export function extractParams(req: InterceptedRequest): ExtractedParam[] {
  const params: ExtractedParam[] = [];

  // Query params from URL
  try {
    const url = new URL(req.url);
    url.searchParams.forEach((value, name) => {
      params.push({ name, value, source: 'query' });
    });
  } catch { /* skip */ }

  // POST body params
  if (req.requestBody) {
    const ct = req.requestHeaders['content-type'] ?? '';
    if (ct.includes('urlencoded')) {
      try {
        new URLSearchParams(req.requestBody).forEach((value, name) => {
          params.push({ name, value, source: 'body' });
        });
      } catch { /* skip */ }
    } else if (ct.includes('json')) {
      try {
        const obj = JSON.parse(req.requestBody);
        if (typeof obj === 'object' && obj !== null) {
          for (const [name, value] of Object.entries(obj)) {
            params.push({ name, value: String(value), source: 'body' });
          }
        }
      } catch { /* skip */ }
    }
  }

  // Cookie params
  const cookieHeader = req.requestHeaders['cookie'] ?? '';
  if (cookieHeader) {
    cookieHeader.split(';').forEach(part => {
      const [name, ...rest] = part.trim().split('=');
      if (name) params.push({ name: name.trim(), value: rest.join('='), source: 'cookie' });
    });
  }

  // Interesting headers
  const interestingHeaders = ['authorization', 'x-auth-token', 'x-api-key', 'x-user-id', 'x-session-id'];
  for (const h of interestingHeaders) {
    if (req.requestHeaders[h]) {
      params.push({ name: h, value: req.requestHeaders[h], source: 'header' });
    }
  }

  return params;
}

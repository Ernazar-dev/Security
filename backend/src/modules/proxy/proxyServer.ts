import * as http  from 'http';
import * as https from 'https';
import * as net   from 'net';
import * as tls   from 'tls';
import { v4 as uuidv4 } from 'uuid';
import { getCertForDomain, generateRootCa } from './certManager';
import { TrafficStore, extractParams, type InterceptedRequest } from './trafficStore';
import { scanLogger } from '../../config/logger';

const API_INDICATORS = [
  '/api/', '/v1/', '/v2/', '/v3/', '/graphql', '/rest/',
  '/ajax/', '/json/', '/service/', '/endpoint/',
];

function isApiEndpoint(url: string, responseContentType: string): boolean {
  if (API_INDICATORS.some(p => url.includes(p))) return true;
  if (responseContentType?.includes('application/json'))  return true;
  if (responseContentType?.includes('application/xml'))   return true;
  return false;
}

function parseHost(hostHeader: string): { host: string; port: number } {
  const parts = hostHeader.split(':');
  return { host: parts[0], port: parseInt(parts[1] ?? '80', 10) };
}

export interface ProxyServerOptions {
  port:      number;
  sessionId: string;
  targetDomain?: string;    // If set, only intercept this domain
  onRequest?: (req: InterceptedRequest) => void;
}

export class ProxyServer {
  private server: http.Server;
  private port:   number;
  private sessionId: string;

  constructor(private opts: ProxyServerOptions) {
    this.port      = opts.port;
    this.sessionId = opts.sessionId;

    // Ensure CA exists
    generateRootCa();

    this.server = http.createServer(this.handleHttp.bind(this));
    this.server.on('connect', this.handleConnect.bind(this));
    this.server.on('error', err => scanLogger.error({ err }, 'Proxy server error'));
  }

  start(): Promise<void> {
    return new Promise((resolve, reject) => {
      this.server.listen(this.port, '127.0.0.1', () => {
        scanLogger.info({ port: this.port, sessionId: this.sessionId }, 'Proxy server started');
        resolve();
      });
      this.server.once('error', reject);
    });
  }

  stop(): Promise<void> {
    return new Promise(resolve => {
      this.server.close(() => {
        scanLogger.info({ sessionId: this.sessionId }, 'Proxy server stopped');
        TrafficStore.closeSession(this.sessionId);
        resolve();
      });
    });
  }

  // ── Handle plain HTTP ──────────────────────────────────────────────────────
  private handleHttp(req: http.IncomingMessage, res: http.ServerResponse): void {
    const url = req.url ?? '/';
    const host = req.headers.host ?? '';
    const { host: hostname, port } = parseHost(host || 'localhost');

    // Filter to target domain if set
    if (this.opts.targetDomain && !hostname.includes(this.opts.targetDomain)) {
      this.forwardDirect(req, res, hostname, port, false);
      return;
    }

    this.interceptAndForward(req, res, hostname, port, false, url);
  }

  // ── Handle HTTPS CONNECT tunnel ────────────────────────────────────────────
  private handleConnect(req: http.IncomingMessage, socket: net.Socket, head: Buffer): void {
    const [hostname, portStr] = (req.url ?? '').split(':');
    const port = parseInt(portStr ?? '443', 10);

    // Filter to target domain if set
    if (this.opts.targetDomain && !hostname.includes(this.opts.targetDomain)) {
      // Pass-through without interception
      const upstream = net.connect(port, hostname, () => {
        socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        upstream.write(head);
        socket.pipe(upstream);
        upstream.pipe(socket);
      });
      upstream.on('error', () => socket.destroy());
      socket.on('error', () => upstream.destroy());
      return;
    }

    // MITM: intercept HTTPS by creating a fake TLS server for this domain
    const cert = getCertForDomain(hostname);

    socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');

    const tlsServer = new tls.TLSSocket(socket, {
      isServer: true,
      key:  cert.key,
      cert: cert.cert,
    });

    tlsServer.on('error', () => {});
    socket.on('error', () => {});

    const fakeServer = https.createServer(
      { key: cert.key, cert: cert.cert },
      (req: http.IncomingMessage, res: http.ServerResponse) => {
        const path = req.url ?? '/';
        const fullUrl = `https://${hostname}${path}`;
        this.interceptAndForward(req, res, hostname, port, true, fullUrl);
      }
    );

    fakeServer.on('error', () => {});

    // Connect the real socket to our fake HTTPS server
    const proxySocket = new net.Socket();
    fakeServer.emit('connection', proxySocket);

    tlsServer.pipe(proxySocket);
    proxySocket.pipe(tlsServer);
  }

  // ── Core interception + forwarding ────────────────────────────────────────
  private interceptAndForward(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    hostname: string,
    port: number,
    isHttps: boolean,
    fullUrl: string
  ): void {
    const startTime = Date.now();
    const requestId = uuidv4();

    // Collect request body
    const bodyChunks: Buffer[] = [];
    req.on('data', chunk => bodyChunks.push(chunk));

    req.on('end', () => {
      const requestBody = bodyChunks.length > 0
        ? Buffer.concat(bodyChunks).toString('utf8').slice(0, 10_000)
        : undefined;

      const requestHeaders: Record<string, string> = {};
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === 'string') requestHeaders[k] = v;
        else if (Array.isArray(v)) requestHeaders[k] = v.join(', ');
      }

      // Remove proxy-specific headers
      delete requestHeaders['proxy-connection'];

      // Forward to real server
      const options: http.RequestOptions = {
        hostname,
        port,
        path:    req.url ?? '/',
        method:  req.method,
        headers: requestHeaders,
      };

      const proto = isHttps ? https : http;
      const proxyReq = (proto as any).request(options, (proxyRes: http.IncomingMessage) => {
        const responseChunks: Buffer[] = [];
        proxyRes.on('data', chunk => responseChunks.push(chunk));

        proxyRes.on('end', () => {
          const responseTime = Date.now() - startTime;
          const responseBody = Buffer.concat(responseChunks);
          const responseBodyStr = responseBody.toString('utf8').slice(0, 50_000);

          const responseHeaders: Record<string, string> = {};
          for (const [k, v] of Object.entries(proxyRes.headers)) {
            if (typeof v === 'string') responseHeaders[k] = v;
            else if (Array.isArray(v)) responseHeaders[k] = v.join(', ');
          }

          const contentType = responseHeaders['content-type'] ?? '';

          // Send response to browser
          res.writeHead(proxyRes.statusCode ?? 200, responseHeaders);
          res.end(responseBody);

          // Build intercepted request record
          const intercepted: InterceptedRequest = {
            id:              requestId,
            sessionId:       this.sessionId,
            timestamp:       new Date(),
            method:          req.method ?? 'GET',
            url:             fullUrl,
            host:            hostname,
            path:            req.url ?? '/',
            protocol:        isHttps ? 'https' : 'http',
            requestHeaders,
            requestBody,
            statusCode:      proxyRes.statusCode,
            responseHeaders,
            responseBody:    responseBodyStr,
            responseTime,
            params:          [],
            isAuthenticated: !!(requestHeaders['authorization'] || requestHeaders['cookie']),
            contentType,
            isApi:           isApiEndpoint(fullUrl, contentType),
          };

          intercepted.params = extractParams(intercepted);

          // Store and emit
          TrafficStore.addRequest(intercepted);
          this.opts.onRequest?.(intercepted);
        });
      });

      proxyReq.on('error', (err: Error) => {
        scanLogger.debug({ err, hostname }, 'Proxy upstream error');
        if (!res.headersSent) {
          res.writeHead(502);
          res.end('Bad Gateway');
        }
      });

      if (requestBody) proxyReq.write(requestBody);
      proxyReq.end();
    });
  }

  // ── Pass-through without interception ─────────────────────────────────────
  private forwardDirect(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    hostname: string,
    port: number,
    isHttps: boolean
  ): void {
    const options = {
      hostname, port,
      path:    req.url,
      method:  req.method,
      headers: req.headers,
    };
    const proto = isHttps ? https : http;
    const proxyReq = (proto as any).request(options, (proxyRes: http.IncomingMessage) => {
      res.writeHead(proxyRes.statusCode ?? 200, proxyRes.headers as any);
      proxyRes.pipe(res);
    });
    proxyReq.on('error', () => { res.writeHead(502); res.end(); });
    req.pipe(proxyReq);
  }
}

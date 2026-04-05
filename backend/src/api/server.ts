import 'dotenv/config';
import express from 'express';
import { createServer } from 'http';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';

import { env } from '../config/env';
import { logger, apiLogger } from '../config/logger';
import { checkDbConnection } from '../db/client';
import { errorHandler, notFoundHandler } from './middleware/errorHandler';
import { initSocketServer } from '../modules/realtime/socketServer';
import { register, metricsMiddleware } from '../modules/metrics/prometheusMetrics';
import { swaggerSpec } from './swagger';
import swaggerUi from 'swagger-ui-express';

import authRoutes     from './routes/auth';
import scanRoutes     from './routes/scans';
import reportRoutes   from './routes/reports';
import surfaceRoutes  from './routes/surface';
import githubRoutes   from './routes/github';
import pentestRoutes  from './routes/pentest';
import proxyRoutes    from './routes/proxy';
import settingsRoutes      from './routes/settings';
import integrationsRoutes from './routes/integrations';
import analyticsRoutes    from './routes/analytics';

const app        = express();
const httpServer = createServer(app); // Socket.io uchun HTTP server

// ── Security middleware ───────────────────────────────────────────────────────
app.use(helmet({
  contentSecurityPolicy: false,
}));

app.use(cors({
  origin:      env.CORS_ORIGIN.split(',').map(o => o.trim()),
  credentials: true,
}));

const globalRateLimit = rateLimit({
  windowMs: env.RATE_LIMIT_WINDOW_MS,
  max:      env.RATE_LIMIT_MAX,
  standardHeaders: true,
  legacyHeaders:   false,
  keyGenerator: (req) => {
    const auth = req.headers.authorization;
    if (auth?.startsWith('Bearer ')) {
      try {
        const jwtLib = require('jsonwebtoken');
        const payload = jwtLib.decode(auth.slice(7)) as any;
        if (payload?.userId) return `user:${payload.userId}`;
      } catch {}
    }
    return req.ip ?? 'unknown';
  },
  message: { error: 'Juda ko\'p so\'rov. Iltimos, biroz kuting.' },
});

const authRateLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  max:      20,
  standardHeaders: true,
  legacyHeaders:   false,
  message: { error: 'Juda ko\'p urinish. 15 daqiqadan so\'ng qayta urinib ko\'ring.' },
  skipSuccessfulRequests: true,
});

app.use(globalRateLimit);

// ── Body parsing ──────────────────────────────────────────────────────────────
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true }));

// ── Request logging ───────────────────────────────────────────────────────────
app.use((req, _res, next) => {
  apiLogger.info({ method: req.method, url: req.url }, 'Request');
  next();
});

// ── Health check ──────────────────────────────────────────────────────────────
app.get('/health', (_req, res) => {
  res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

// ── API Docs (Swagger UI) ──────────────────────────────────────────────────────
app.use('/api/docs', swaggerUi.serve, swaggerUi.setup(swaggerSpec, {
  customSiteTitle: 'AI Security Copilot API',
  customCss: '.topbar { display: none }',
}));
app.get('/api/docs.json', (_req, res) => {
  res.setHeader('Content-Type', 'application/json');
  res.json(swaggerSpec);
});

// Prometheus metrics — Grafana monitoring uchun
app.get('/metrics', async (_req, res) => {
  res.setHeader('Content-Type', register.contentType);
  res.end(await register.metrics());
});

// HTTP request metrics middleware
app.use(metricsMiddleware);

// ── Routes ────────────────────────────────────────────────────────────────────
app.use('/api/auth',     authRateLimit, authRoutes);
app.use('/api/scans',    scanRoutes);
app.use('/api/reports',  reportRoutes);
app.use('/api/scans',    surfaceRoutes);
app.use('/api/github',   githubRoutes);
app.use('/api/pentest',  pentestRoutes);
app.use('/api/proxy',    proxyRoutes);
app.use('/api/settings',      settingsRoutes);
app.use('/api/integrations', integrationsRoutes);
app.use('/api/analytics',    analyticsRoutes);

// ── Error handling ────────────────────────────────────────────────────────────
app.use(notFoundHandler);
app.use(errorHandler);

// ── Startup ───────────────────────────────────────────────────────────────────
async function start(): Promise<void> {
  try {
    await checkDbConnection();
    logger.info('Database connection verified');

    initSocketServer(httpServer);

    httpServer.listen(env.PORT, () => {
      logger.info({ port: env.PORT, env: env.NODE_ENV }, 'AI Security Copilot started');
    });
  } catch (err) {
    logger.error({ err }, 'Failed to start server');
    process.exit(1);
  }
}

start();
export default app;

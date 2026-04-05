import { Router, Request, Response, NextFunction } from 'express';
import { z } from 'zod';
import { ScanModel } from '../../db/models/scan';
import { VulnerabilityModel } from '../../db/models/vulnerability';
import { enqueueScan } from '../../queue/queues';
import { requireAuth } from '../middleware/auth';
import { AppError } from '../middleware/errorHandler';
import { assertSafeUrl, checkDailyScanLimit } from '../../utils/urlSafetyCheck';
import { UserModel } from '../../db/models/user';
import { encryptCredentials } from '../../utils/crypto';

const router = Router();

// All scan routes require authentication
router.use(requireAuth);

// ─── Validation schemas ───────────────────────────────────────────────────────

const CreateScanSchema = z.discriminatedUnion('targetType', [
  z.object({
    targetType: z.literal('url'),
    targetUrl: z.string().url('Must be a valid URL'),
    config: z.object({
      maxDepth:      z.number().int().min(1).max(5).default(3),
      maxPages:      z.number().int().min(1).max(100).default(50),
      scanXss:       z.boolean().default(true),
      scanSqli:      z.boolean().default(true),
      scanHeaders:   z.boolean().default(true),
      scanCookies:   z.boolean().default(true),
      scanIdor:      z.boolean().default(true),
      scanJs:        z.boolean().default(true),
      scanRateLimit: z.boolean().default(true),
      // Authenticated scan
      credentials: z.object({
        username:      z.string().min(1),
        password:      z.string().min(1),
        loginUrl:      z.string().url().optional(),
        usernameField: z.string().optional(),
        passwordField: z.string().optional(),
      }).optional(),
    }).default({}),
  }),
  z.object({
    targetType: z.literal('git'),
    targetRepo: z.string().url('Must be a valid Git repository URL'),
    config: z.object({}).default({}),
  }),
]);

// ─── Routes ───────────────────────────────────────────────────────────────────

// POST /api/scans — start a new scan
router.post('/', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const body = CreateScanSchema.parse(req.body);

    // Axloqiy himoya — kunlik limit
    const _uRec = await UserModel.findById(req.userId!).catch(() => null);
    await checkDailyScanLimit(req.userId!, _uRec?.ai_mode ?? 'free');
    if ('targetUrl' in body && body.targetUrl) {
      await assertSafeUrl(body.targetUrl);
    }

    const scan = await ScanModel.create({
      userId: req.userId!,
      targetType: body.targetType,
      targetUrl: 'targetUrl' in body ? body.targetUrl : undefined,
      targetRepo: 'targetRepo' in body ? body.targetRepo : undefined,
      // Credentials shifrlash — DB va log'larda parol ochiq ko'rinmasligi uchun
      config: encryptCredentials(body.config as Record<string, any>),
    });

    // Dispatch to background worker — returns immediately
    await enqueueScan({ scanId: scan.id, userId: req.userId! });

    res.status(202).json({
      scan,
      message: 'Scan queued. Use the scan ID to track progress.',
    });
  } catch (err) {
    next(err);
  }
});

// GET /api/scans — list user's scans
router.get('/', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const limit  = Math.min(parseInt(req.query.limit  as string) || 20, 100);
    const offset = parseInt(req.query.offset as string) || 0;

    const { scans, total } = await ScanModel.findByUser(req.userId!, limit, offset);
    res.json({ scans, total, limit, offset });
  } catch (err) {
    next(err);
  }
});

// GET /api/scans/:id — get scan with status
router.get('/:id', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const scan = await ScanModel.findByIdAndUser(req.params.id, req.userId!);
    if (!scan) throw new AppError(404, 'Scan not found');
    res.json(scan);
  } catch (err) {
    next(err);
  }
});

// GET /api/scans/:id/vulnerabilities — get all vulns with AI analyses
router.get('/:id/vulnerabilities', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const scan = await ScanModel.findByIdAndUser(req.params.id, req.userId!);
    if (!scan) throw new AppError(404, 'Scan not found');

    const vulnerabilities = await VulnerabilityModel.findByScan(req.params.id);
    const counts = await VulnerabilityModel.countBySeverity(req.params.id);

    // Optional severity filter
    const { severity } = req.query;
    const filtered = severity
      ? vulnerabilities.filter(v => v.severity === severity)
      : vulnerabilities;

    res.json({ vulnerabilities: filtered, counts });
  } catch (err) {
    next(err);
  }
});

// GET /api/scans/:id/vulnerabilities/:vulnId
router.get('/:id/vulnerabilities/:vulnId', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const scan = await ScanModel.findByIdAndUser(req.params.id, req.userId!);
    if (!scan) throw new AppError(404, 'Scan not found');

    const vuln = await VulnerabilityModel.findByIdWithAnalysis(req.params.vulnId);
    if (!vuln || vuln.scan_id !== req.params.id) {
      throw new AppError(404, 'Vulnerability not found');
    }
    res.json(vuln);
  } catch (err) {
    next(err);
  }
});

// GET /api/scans/:id/progress — SSE stream for real-time progress
router.get('/:id/progress', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const scan = await ScanModel.findByIdAndUser(req.params.id, req.userId!);
    if (!scan) throw new AppError(404, 'Scan not found');

    // Set up Server-Sent Events
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders();

    // Poll the DB every 2 seconds and push updates
    const interval = setInterval(async () => {
      try {
        const updated = await ScanModel.findById(req.params.id);
        if (!updated) return;

        res.write(`data: ${JSON.stringify({
          status: updated.status,
          progress: updated.progress,
        })}\n\n`);

        // Stop polling when scan is finished
        if (updated.status === 'done' || updated.status === 'failed') {
          clearInterval(interval);
          res.end();
        }
      } catch {
        clearInterval(interval);
        res.end();
      }
    }, 2000);

    // Clean up when client disconnects
    req.on('close', () => clearInterval(interval));
  } catch (err) {
    next(err);
  }
});

// DELETE /api/scans/:id
router.delete('/:id', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const deleted = await ScanModel.delete(req.params.id, req.userId!);
    if (!deleted) throw new AppError(404, 'Scan not found');
    res.status(204).send();
  } catch (err) {
    next(err);
  }
});

export default router;

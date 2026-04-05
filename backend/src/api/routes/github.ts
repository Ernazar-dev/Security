/**
 * github.ts — GitHub Scan API Route
 *
 * Tuzatilgan:
 *  1. Scan asinxron — HTTP 202 qaytaradi
 *  2. ReportBuilder.generate() qo'shildi — ScanDetailPage 404 olmassin
 *  3. rate-limit endpointda token query param yoki Authorization header
 */

import { Router, Request, Response, NextFunction } from 'express';
import { z } from 'zod';
import { requireAuth } from '../middleware/auth';
import { AppError } from '../middleware/errorHandler';
import { GitHubScanner } from '../../modules/scanner/source/githubScanner';
import { VulnerabilityModel } from '../../db/models/vulnerability';
import { ScanModel } from '../../db/models/scan';
import { UserModel } from '../../db/models/user';
import { scanLogger } from '../../config/logger';

const router = Router();
router.use(requireAuth);

const GithubScanSchema = z.object({
  repoUrl:      z.string().url().includes('github.com'),
  githubToken:  z.string().optional(),
});

// POST /api/github/scan — asinxron (HTTP 202)
router.post('/scan', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { repoUrl, githubToken } = GithubScanSchema.parse(req.body);

    const scan = await ScanModel.create({
      userId:     req.userId!,
      targetType: 'git',
      targetRepo: repoUrl,
      config: { scanner: 'github', hasToken: !!githubToken },
    });

    res.status(202).json({
      scanId:   scan.id,
      repo:     repoUrl,
      status:   'queued',
      message:  `Scan boshlandi. Holat: GET /api/scans/${scan.id}`,
      trackUrl: `/api/scans/${scan.id}`,
    });

    runGithubScan(scan.id, repoUrl, githubToken, req.userId!).catch(err =>
      scanLogger.error({ err, scanId: scan.id }, 'Background GitHub scan failed')
    );

  } catch (err) {
    next(err);
  }
});

async function runGithubScan(
  scanId:      string,
  repoUrl:     string,
  githubToken: string | undefined,
  userId:      string,
): Promise<void> {
  try {
    await ScanModel.updateStatus(scanId, 'scanning', { progress: 10 });

    const userApiKey = await UserModel.getAnthropicKey(userId).catch(() => null);

    await ScanModel.updateStatus(scanId, 'scanning', { progress: 20 });

    const findings = await GitHubScanner.scan(repoUrl, githubToken, userApiKey);

    await ScanModel.updateStatus(scanId, 'analyzing', { progress: 70 });

    if (findings.length > 0) {
      await VulnerabilityModel.createMany(
        findings.map(f => ({
          scanId,
          type:       f.type,
          severity:   f.severity,
          title:      f.title,
          rawEvidence: {
            ...f.evidence,
            file:    f.file,
            line:    f.line,
            snippet: f.snippet,
          },
          cvssScore: f.cvssScore,
          cweId:     f.cweId,
        }))
      );
    }

    // ReportBuilder — ScanDetailPage /api/reports/:scanId 404 olmasin
    await ScanModel.updateStatus(scanId, 'reporting', { progress: 90 });
    try {
      const { ReportBuilder } = await import('../../modules/reporter/reportBuilder');
      await ReportBuilder.generate(scanId);
    } catch (reportErr) {
      scanLogger.warn({ reportErr, scanId }, 'Report generation failed — continuing');
    }

    await ScanModel.updateStatus(scanId, 'done', { progress: 100 });

    scanLogger.info({ scanId, findings: findings.length }, 'GitHub scan complete');

  } catch (err: any) {
    scanLogger.error({ err, scanId }, 'GitHub scan failed');
    await ScanModel.updateStatus(scanId, 'failed', {
      errorMessage: err?.message ?? 'Unknown error',
    }).catch(() => {});
  }
}

// GET /api/github/rate-limit
router.get('/rate-limit', async (req: Request, res: Response) => {
  try {
    const token =
      (req.query.token as string | undefined) ||
      req.headers.authorization?.replace('Bearer ', '');

    const axios  = (await import('axios')).default;
    const { getGithubUserAgent } = await import('../../modules/scanner/scannerUtils');

    const headers: Record<string, string> = { 'User-Agent': getGithubUserAgent() };
    if (token) headers['Authorization'] = `Bearer ${token}`;

    const resp = await axios.get('https://api.github.com/rate_limit', {
      headers, timeout: 5_000,
    });

    const rate = resp.data?.rate ?? {};
    res.json({
      limit:     rate.limit     ?? 60,
      remaining: rate.remaining ?? '?',
      reset:     rate.reset,
      resetTime: rate.reset ? new Date(rate.reset * 1000).toLocaleTimeString('uz-UZ') : '?',
      hasToken:  !!token,
    });
  } catch {
    res.json({ limit: 60, remaining: '?', message: 'Rate limit ma\'lumotini olishda xato' });
  }
});

export default router;
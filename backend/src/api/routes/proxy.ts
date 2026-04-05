import { Router, Request, Response, NextFunction } from 'express';
import { z } from 'zod';
import { requireAuth } from '../middleware/auth';
import { AppError } from '../middleware/errorHandler';
import { ProxySessionManager } from '../../modules/proxy/proxySessionManager';
import { VulnerabilityScanner } from '../../modules/scanner/scannerRegistry';
import { VulnerabilityModel } from '../../db/models/vulnerability';
import { ScanModel } from '../../db/models/scan';
import { scanLogger } from '../../config/logger';

const router = Router();
router.use(requireAuth);

// POST /api/proxy/session — create a new proxy session
router.post('/session', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { targetDomain } = z.object({
      targetDomain: z.string().min(3),
    }).parse(req.body);

    const info = await ProxySessionManager.createSession(targetDomain, req.userId!);

    res.json({
      ...info,
      instructions: {
        step1: `Brauzeringizda proxy sozlamalarini oching`,
        step2: `HTTP Proxy: 127.0.0.1, Port: ${info.port}`,
        step3: `HTTPS uchun CA sertifikatni yuklab o'rnating: GET /api/proxy/ca-cert`,
        step4: `Saytingizni odatdagidek ishlating`,
        step5: `Tugatgach POST /api/proxy/session/${info.sessionId}/scan ni chaqiring`,
      },
    });
  } catch (err) {
    next(err);
  }
});

// GET /api/proxy/ca-cert — download CA certificate
router.get('/ca-cert', (_req: Request, res: Response) => {
  try {
    const certPath = ProxySessionManager.getCaCertPath();
    res.setHeader('Content-Type', 'application/x-x509-ca-cert');
    res.setHeader('Content-Disposition', 'attachment; filename="security-copilot-ca.crt"');
    res.sendFile(certPath);
  } catch {
    res.status(500).json({ error: 'CA cert not available' });
  }
});

// GET /api/proxy/session/:id — session status + live stats
// SECURITY FIX: req.userId! o'tkaziladi — faqat egasi o'z sessiyasini ko'ra oladi
router.get('/session/:id', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const info = ProxySessionManager.getSession(req.params.id, req.userId!);
    if (!info) throw new AppError(404, 'Proxy session not found');
    res.json(info);
  } catch (err) {
    next(err);
  }
});

// GET /api/proxy/session/:id/traffic — all captured requests
// SECURITY FIX: userId tekshiruvi — boshqa user trafikini ko'rib bo'lmaydi
router.get('/session/:id/traffic', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { isApi, method } = req.query;
    const traffic = ProxySessionManager.getTraffic(req.params.id, req.userId!, {
      isApi: isApi === 'true' ? true : isApi === 'false' ? false : undefined,
      method: method as string | undefined,
    });
    res.json({ traffic, total: traffic.length });
  } catch (err) {
    next(err);
  }
});

// GET /api/proxy/session/:id/endpoints — unique endpoints
// SECURITY FIX: userId tekshiruvi
router.get('/session/:id/endpoints', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const endpoints = ProxySessionManager.getUniqueEndpoints(req.params.id, req.userId!);
    res.json({ endpoints, total: endpoints.length });
  } catch (err) {
    next(err);
  }
});

// POST /api/proxy/session/:id/scan — scan captured traffic
// SECURITY FIX: userId tekshiruvi — faqat o'z sessiyasini skan qila oladi
router.post('/session/:id/scan', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const sessionId = req.params.id;
    const info = ProxySessionManager.getSession(sessionId, req.userId!);
    if (!info) throw new AppError(404, 'Proxy session not found');

    const pages = ProxySessionManager.toScanPages(sessionId, req.userId!);
    if (pages.length === 0) {
      throw new AppError(400, 'No traffic captured yet. Use the proxy first.');
    }

    const scan = await ScanModel.create({
      userId: req.userId!,
      targetType: 'url',
      targetUrl: `https://${info.targetDomain}`,
      config: { source: 'proxy', proxySessionId: sessionId },
    });

    res.status(202).json({
      scanId: scan.id,
      pagesFound: pages.length,
      message: `Scanning ${pages.length} intercepted endpoints...`,
    });

    runProxyScan(scan.id, pages, sessionId).catch(err =>
      scanLogger.error({ err, scanId: scan.id }, 'Proxy scan failed')
    );

  } catch (err) {
    next(err);
  }
});

// DELETE /api/proxy/session/:id — stop proxy
// SECURITY FIX: userId tekshiruvi — faqat egasi to'xtata oladi
router.delete('/session/:id', async (req: Request, res: Response, next: NextFunction) => {
  try {
    await ProxySessionManager.stopSession(req.params.id, req.userId!);
    res.json({ message: 'Proxy session stopped' });
  } catch (err) {
    next(err);
  }
});

async function runProxyScan(scanId: string, pages: any[], sessionId: string) {
  try {
    await ScanModel.updateStatus(scanId, 'scanning', { progress: 10 });

    const findings = await VulnerabilityScanner.runAll(pages, scanId);

    let savedIds: string[] = [];
    if (findings.length > 0) {
      const saved = await VulnerabilityModel.createMany(findings as any);
      savedIds = saved.map((v: any) => v.id);
    }

    await ScanModel.updateStatus(scanId, 'analyzing', { progress: 70 });

    const { AIReasoner } = await import('../../modules/ai/reasoner');
    const { AIFixGenerator } = await import('../../modules/ai/fixGenerator');

    for (const vulnId of savedIds.slice(0, 20)) {
      try {
        const vuln = await VulnerabilityModel.findByIdWithAnalysis(vulnId);
        if (!vuln) continue;
        const [reasoning, fix] = await Promise.all([
          AIReasoner.analyze(vuln),
          AIFixGenerator.generate(vuln),
        ]);
        await VulnerabilityModel.saveAnalysis(vulnId, { ...reasoning, ...fix } as any);
      } catch { /* skip individual vuln errors */ }
    }

    await ScanModel.updateStatus(scanId, 'reporting', { progress: 90 });
    const { ReportBuilder } = await import('../../modules/reporter/reportBuilder');
    await ReportBuilder.generate(scanId);
    await ScanModel.updateStatus(scanId, 'done', { progress: 100 });

    scanLogger.info({ scanId, findings: findings.length }, 'Proxy scan complete');
  } catch (err) {
    await ScanModel.updateStatus(scanId, 'failed', { errorMessage: (err as Error).message });
  }
}

export default router;

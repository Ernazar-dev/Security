/**
 * Integrations Routes
 *
 * GET    /api/integrations              — barcha integratsiyalar
 * POST   /api/integrations/jira        — Jira sozlash
 * POST   /api/integrations/github      — GitHub sozlash
 * DELETE /api/integrations/:type       — integratsiya o'chirish
 * POST   /api/integrations/test/:type  — ulanishni tekshirish
 *
 * POST   /api/integrations/export/:vulnId/jira   — zaiflikni Jira ga
 * POST   /api/integrations/export/:vulnId/github — zaiflikni GitHub ga
 * GET    /api/integrations/exports/:vulnId       — eksport tarixi
 */

import { Router, Request, Response, NextFunction } from 'express';
import { z } from 'zod';
import { requireAuth } from '../middleware/auth';
import { AppError } from '../middleware/errorHandler';
import { query } from '../../db/client';
import { encrypt, decrypt } from '../../utils/crypto';
import { VulnerabilityModel } from '../../db/models/vulnerability';
import { ScanModel } from '../../db/models/scan';
import { v4 as uuidv4 } from 'uuid';

const router = Router();
router.use(requireAuth);

// ─── Sxemalar ────────────────────────────────────────────────────────────────

const JiraSchema = z.object({
  host:       z.string().url('Jira URL to\'g\'ri emas').regex(/atlassian\.net|jira\./i, 'Jira URL bo\'lishi kerak'),
  email:      z.string().email(),
  token:      z.string().min(10, 'API token juda qisqa'),
  projectKey: z.string().min(1).max(20).regex(/^[A-Z0-9]+$/, 'Loyiha kaliti faqat katta harf va raqam'),
  issueType:  z.string().default('Bug'),
});

const GitHubSchema = z.object({
  owner:    z.string().min(1).max(100),
  repo:     z.string().min(1).max(100),
  token:    z.string().min(10, 'GitHub token juda qisqa').startsWith('ghp_', 'GitHub Personal Access Token kerak'),
  labels:   z.array(z.string()).optional().default([]),
  assignee: z.string().optional(),
});

// ─── Yordamchi funksiyalar ────────────────────────────────────────────────────

async function getIntegration(userId: string, type: string) {
  const rows = await query<{ id: string; config: any; is_active: boolean }>(
    'SELECT id, config, is_active FROM integrations WHERE user_id = $1 AND type = $2',
    [userId, type]
  );
  return rows[0] ?? null;
}

function decryptConfig(config: Record<string, any>): Record<string, any> {
  const result = { ...config };
  for (const key of ['token', 'webhook_url']) {
    if (result[key]) {
      try { result[key] = decrypt(result[key]); }
      catch { result[key] = ''; }
    }
  }
  return result;
}

function encryptConfig(config: Record<string, any>): Record<string, any> {
  const result = { ...config };
  for (const key of ['token', 'webhook_url']) {
    if (result[key]) result[key] = encrypt(result[key]);
  }
  return result;
}

function maskConfig(config: Record<string, any>): Record<string, any> {
  const result = { ...config };
  for (const key of ['token', 'webhook_url']) {
    if (result[key]) result[key] = '***masked***';
  }
  return result;
}

// ─── Routes ───────────────────────────────────────────────────────────────────

// GET /api/integrations
router.get('/', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const rows = await query<{ type: string; config: any; is_active: boolean; created_at: Date }>(
      'SELECT type, config, is_active, created_at FROM integrations WHERE user_id = $1 ORDER BY created_at',
      [req.userId!]
    );
    // Token'larni yashirish
    const integrations = rows.map(r => ({
      ...r,
      config: maskConfig(r.config),
    }));
    res.json({ integrations });
  } catch (err) { next(err); }
});

// POST /api/integrations/jira
router.post('/jira', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const body = JiraSchema.parse(req.body);
    const encryptedConfig = encryptConfig({
      host:       body.host,
      email:      body.email,
      token:      body.token,
      projectKey: body.projectKey,
      issueType:  body.issueType,
    });

    await query(
      `INSERT INTO integrations (id, user_id, type, config)
       VALUES ($1, $2, 'jira', $3)
       ON CONFLICT (user_id, type)
       DO UPDATE SET config = $3, is_active = true, updated_at = now()`,
      [uuidv4(), req.userId!, JSON.stringify(encryptedConfig)]
    );

    res.json({ message: 'Jira integratsiyasi saqlandi', type: 'jira' });
  } catch (err) { next(err); }
});

// POST /api/integrations/github
router.post('/github', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const body = GitHubSchema.parse(req.body);
    const encryptedConfig = encryptConfig({
      owner:    body.owner,
      repo:     body.repo,
      token:    body.token,
      labels:   body.labels,
      assignee: body.assignee,
    });

    await query(
      `INSERT INTO integrations (id, user_id, type, config)
       VALUES ($1, $2, 'github', $3)
       ON CONFLICT (user_id, type)
       DO UPDATE SET config = $3, is_active = true, updated_at = now()`,
      [uuidv4(), req.userId!, JSON.stringify(encryptedConfig)]
    );

    res.json({ message: 'GitHub integratsiyasi saqlandi', type: 'github' });
  } catch (err) { next(err); }
});

// DELETE /api/integrations/:type
router.delete('/:type', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const type = z.enum(['jira', 'github', 'slack']).parse(req.params.type);
    await query(
      'UPDATE integrations SET is_active = false WHERE user_id = $1 AND type = $2',
      [req.userId!, type]
    );
    res.json({ message: `${type} integratsiyasi o'chirildi` });
  } catch (err) { next(err); }
});

// POST /api/integrations/test/:type — ulanishni tekshirish
router.post('/test/:type', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const type = z.enum(['jira', 'github']).parse(req.params.type);
    const integration = await getIntegration(req.userId!, type);
    if (!integration || !integration.is_active) {
      throw new AppError(404, `${type} integratsiyasi topilmadi`, 'NOT_CONFIGURED');
    }

    const config = decryptConfig(integration.config);

    if (type === 'jira') {
      const { JiraService } = await import('../../modules/integrations/jiraService');
      const svc    = new JiraService(config as any);
      const result = await svc.testConnection();
      if (!result.ok) throw new AppError(400, result.error ?? 'Jira ulanish xatosi');
      const proj = await svc.getProject();
      res.json({ ok: true, user: result.user, project: proj.name });
    } else {
      const { GitHubService } = await import('../../modules/integrations/githubService');
      const svc    = new GitHubService(config as any);
      const result = await svc.testConnection();
      if (!result.ok) throw new AppError(400, result.error ?? 'GitHub ulanish xatosi');
      res.json({ ok: true, user: result.user, repo: result.repoName });
    }
  } catch (err) { next(err); }
});

// POST /api/integrations/export/:vulnId/jira
router.post('/export/:vulnId/jira', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const vulnId = req.params.vulnId;

    // Zaiflik egasi ekanligini tekshirish
    const vuln = await VulnerabilityModel.findByIdWithAnalysis(vulnId);
    if (!vuln) throw new AppError(404, 'Zaiflik topilmadi');

    const scan = await ScanModel.findByIdAndUser(vuln.scan_id, req.userId!);
    if (!scan) throw new AppError(403, 'Bu zaiflikka ruxsatingiz yo\'q');

    // Integratsiya sozlamalari
    const integration = await getIntegration(req.userId!, 'jira');
    if (!integration || !integration.is_active) {
      throw new AppError(404, 'Jira integratsiyasi sozlanmagan', 'NOT_CONFIGURED');
    }

    // Allaqachon eksport qilinganmi?
    const existing = await query(
      'SELECT id, external_id, external_url FROM integration_exports WHERE integration_id = $1 AND vulnerability_id = $2',
      [integration.id, vulnId]
    );
    if (existing[0]) {
      return res.json({
        alreadyExported: true,
        issueKey: existing[0].external_id,
        issueUrl: existing[0].external_url,
      });
    }

    const config = decryptConfig(integration.config);
    const { JiraService } = await import('../../modules/integrations/jiraService');
    const svc   = new JiraService(config as any);
    const issue = await svc.createIssue(vuln as any);

    // Eksport tarixi saqlash
    await query(
      `INSERT INTO integration_exports (id, integration_id, vulnerability_id, external_id, external_url)
       VALUES ($1, $2, $3, $4, $5)`,
      [uuidv4(), integration.id, vulnId, issue.key, issue.url]
    );

    res.json({ issueKey: issue.key, issueUrl: issue.url });
  } catch (err) { next(err); }
});

// POST /api/integrations/export/:vulnId/github
router.post('/export/:vulnId/github', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const vulnId = req.params.vulnId;

    const vuln = await VulnerabilityModel.findByIdWithAnalysis(vulnId);
    if (!vuln) throw new AppError(404, 'Zaiflik topilmadi');

    const scan = await ScanModel.findByIdAndUser(vuln.scan_id, req.userId!);
    if (!scan) throw new AppError(403, 'Bu zaiflikka ruxsatingiz yo\'q');

    const integration = await getIntegration(req.userId!, 'github');
    if (!integration || !integration.is_active) {
      throw new AppError(404, 'GitHub integratsiyasi sozlanmagan', 'NOT_CONFIGURED');
    }

    const existing = await query(
      'SELECT id, external_id, external_url FROM integration_exports WHERE integration_id = $1 AND vulnerability_id = $2',
      [integration.id, vulnId]
    );
    if (existing[0]) {
      return res.json({
        alreadyExported: true,
        issueNumber: parseInt(existing[0].external_id),
        issueUrl:    existing[0].external_url,
      });
    }

    const config = decryptConfig(integration.config);
    const { GitHubService } = await import('../../modules/integrations/githubService');
    const svc   = new GitHubService(config as any);
    const issue = await svc.createIssue(vuln as any);

    await query(
      `INSERT INTO integration_exports (id, integration_id, vulnerability_id, external_id, external_url)
       VALUES ($1, $2, $3, $4, $5)`,
      [uuidv4(), integration.id, vulnId, String(issue.number), issue.url]
    );

    res.json({ issueNumber: issue.number, issueUrl: issue.url });
  } catch (err) { next(err); }
});

// GET /api/integrations/exports/:vulnId — eksport tarixi
router.get('/exports/:vulnId', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const vuln = await VulnerabilityModel.findByIdWithAnalysis(req.params.vulnId);
    if (!vuln) throw new AppError(404, 'Zaiflik topilmadi');

    const scan = await ScanModel.findByIdAndUser(vuln.scan_id, req.userId!);
    if (!scan) throw new AppError(403, 'Ruxsat yo\'q');

    const exports = await query(
      `SELECT ie.external_id, ie.external_url, ie.status, ie.exported_at, i.type
       FROM integration_exports ie
       JOIN integrations i ON i.id = ie.integration_id
       WHERE ie.vulnerability_id = $1 AND i.user_id = $2`,
      [req.params.vulnId, req.userId!]
    );

    res.json({ exports });
  } catch (err) { next(err); }
});

export default router;

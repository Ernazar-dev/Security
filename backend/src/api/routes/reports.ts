import { Router, Request, Response, NextFunction } from 'express';
import { requireAuth } from '../middleware/auth';
import { AppError } from '../middleware/errorHandler';
import { ScanModel } from '../../db/models/scan';
import { query } from '../../db/client';

const router = Router();
router.use(requireAuth);

// GET /api/reports/:scanId — get full report JSON
router.get('/:scanId', async (req: Request, res: Response, next: NextFunction) => {
  try {
    // Verify ownership
    const scan = await ScanModel.findByIdAndUser(req.params.scanId, req.userId!);
    if (!scan) throw new AppError(404, 'Scan not found');
    if (scan.status !== 'done') {
      throw new AppError(400, `Scan is not complete yet (status: ${scan.status})`);
    }

    const rows = await query(
      'SELECT * FROM reports WHERE scan_id = $1',
      [req.params.scanId]
    );

    if (!rows[0]) throw new AppError(404, 'Report not found');

    res.json(rows[0]);
  } catch (err) {
    next(err);
  }
});

// GET /api/reports/:scanId/summary — lightweight summary for dashboard
router.get('/:scanId/summary', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const scan = await ScanModel.findByIdAndUser(req.params.scanId, req.userId!);
    if (!scan) throw new AppError(404, 'Scan not found');

    const rows = await query(
      'SELECT risk_score, vuln_counts, executive_summary FROM reports WHERE scan_id = $1',
      [req.params.scanId]
    );

    if (!rows[0]) throw new AppError(404, 'Report not found');

    res.json({ ...rows[0], scan_status: scan.status });
  } catch (err) {
    next(err);
  }
});

export default router;

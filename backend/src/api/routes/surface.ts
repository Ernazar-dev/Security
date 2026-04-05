import { Router, Request, Response, NextFunction } from 'express';
import { requireAuth } from '../middleware/auth';
import { AppError } from '../middleware/errorHandler';
import { ScanModel } from '../../db/models/scan';
import { AttackSurfaceModel } from '../../modules/discovery/attackSurface';

const router = Router();
router.use(requireAuth);

// GET /api/scans/:id/surface — discovered attack surface
router.get('/:id/surface', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const scan = await ScanModel.findByIdAndUser(req.params.id, req.userId!);
    if (!scan) throw new AppError(404, 'Scan not found');

    const surface = await AttackSurfaceModel.findByScan(req.params.id);
    res.json({ surface, count: surface.length });
  } catch (err) {
    next(err);
  }
});

export default router;

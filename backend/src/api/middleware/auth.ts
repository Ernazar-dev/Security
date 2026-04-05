/**
 * Auth Middleware
 *
 * Qo'llab-quvvatlangan sxemalar:
 *   Bearer <access_token>   — JWT access token (1 soat)
 *   ApiKey <api_key>        — foydalanuvchi API kaliti
 *
 * Yangi:
 *   requireAuth    — tez JWT tekshiruv (har so'rovda DB ga bormaslik)
 *   requireAuthFull — DB tekshiruv + suspended holat
 */

import { Request, Response, NextFunction } from 'express';
import jwt from 'jsonwebtoken';
import { env } from '../../config/env';
import { UserModel } from '../../db/models/user';
import { apiLogger } from '../../config/logger';

declare global {
  namespace Express {
    interface Request {
      userId?:    string;
      userEmail?: string;
      userPlan?:  string;
    }
  }
}

export interface JwtPayload {
  userId: string;
  email:  string;
  type:   'access';
}

export interface RefreshJwtPayload {
  userId: string;
  email:  string;
  type:   'refresh';
}

// ─── Token generatsiya ────────────────────────────────────────────────────────

export function generateAccessToken(userId: string, email: string): string {
  return jwt.sign(
    { userId, email, type: 'access' } satisfies JwtPayload,
    env.JWT_SECRET,
    { expiresIn: env.JWT_EXPIRES_IN as any }
  );
}

// ─── Middleware ───────────────────────────────────────────────────────────────

export function requireAuth(req: Request, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization ??
    (req.query.token ? `Bearer ${req.query.token}` : undefined);

  if (!authHeader) {
    res.status(401).json({ error: 'Authorization header missing' });
    return;
  }

  const [scheme, token] = authHeader.split(' ');

  if (scheme === 'Bearer') {
    try {
      const payload = jwt.verify(token, env.JWT_SECRET) as JwtPayload;

      // Refresh token'ni access token sifatida ishlatishga ruxsat yo'q
      if ((payload as any).type === 'refresh') {
        res.status(401).json({ error: 'Refresh token access uchun ishlatib bo\'lmaydi' });
        return;
      }

      req.userId    = payload.userId;
      req.userEmail = payload.email;
      next();
    } catch {
      res.status(401).json({ error: 'Token yaroqsiz yoki muddati o\'tgan' });
    }
    return;
  }

  if (scheme === 'ApiKey') {
    UserModel.findByApiKey(token)
      .then(user => {
        if (!user) {
          res.status(401).json({ error: 'API kalit noto\'g\'ri' });
          return;
        }
        if ((user as any).is_suspended) {
          res.status(403).json({ error: 'Hisob vaqtincha to\'xtatilgan' });
          return;
        }
        req.userId    = user.id;
        req.userEmail = user.email;
        req.userPlan  = user.plan;
        next();
      })
      .catch(err => {
        apiLogger.error({ err }, 'API key lookup failed');
        res.status(500).json({ error: 'Ichki server xatosi' });
      });
    return;
  }

  res.status(401).json({ error: 'Noto\'g\'ri autentifikatsiya sxemasi' });
}

// To'liq tekshiruv — DB so'rovi bilan (muhim endpoint'lar uchun)
export async function requireAuthFull(req: Request, res: Response, next: NextFunction): Promise<void> {
  requireAuth(req, res, async () => {
    if (!req.userId) { next(); return; }
    try {
      const user = await UserModel.findById(req.userId);
      if (!user) {
        res.status(401).json({ error: 'Foydalanuvchi topilmadi' });
        return;
      }
      if ((user as any).is_suspended) {
        res.status(403).json({ error: 'Hisob vaqtincha to\'xtatilgan' });
        return;
      }
      req.userPlan = user.plan;
      next();
    } catch (err) {
      apiLogger.error({ err }, 'Full auth check failed');
      res.status(500).json({ error: 'Ichki server xatosi' });
    }
  });
}

// Eski nom — orqaga moslik
export const generateToken = generateAccessToken;

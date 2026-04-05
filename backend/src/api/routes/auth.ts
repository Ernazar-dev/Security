/**
 * Auth Routes
 *
 * Yangi endpoint'lar:
 *   POST /api/auth/refresh         — access token yangilash
 *   POST /api/auth/logout          — token bekor qilish
 *   GET  /api/auth/sessions        — aktiv sessiyalar
 *   DELETE /api/auth/sessions/:id  — sessiyani o'chirish
 *   POST /api/auth/forgot-password — parol tiklash so'rovi
 *   POST /api/auth/reset-password  — yangi parol o'rnatish
 */

import { Router, Request, Response, NextFunction } from 'express';
import { z } from 'zod';
import { UserModel } from '../../db/models/user';
import { generateAccessToken, requireAuth } from '../middleware/auth';
import { AppError } from '../middleware/errorHandler';
import {
  RefreshTokenModel, PasswordResetModel,
  LoginAttemptModel, AuditLog,
} from '../../db/models/authToken';
import { encrypt, decrypt } from '../../utils/crypto';
import { query } from '../../db/client';
import jwt from 'jsonwebtoken';
import { env } from '../../config/env';
import bcrypt from 'bcryptjs';
import { v4 as uuidv4 } from 'uuid';

const router = Router();

// ─── Helpers ──────────────────────────────────────────────────────────────────

function getClientIp(req: Request): string {
  return (req.headers['x-forwarded-for'] as string)?.split(',')[0]?.trim()
    ?? req.socket.remoteAddress ?? 'unknown';
}

function getRefreshSecret(): string {
  return env.REFRESH_SECRET || env.JWT_SECRET + '_refresh';
}

function generateRefreshJwt(userId: string, email: string, tokenId?: string): string {
  return jwt.sign(
    { userId, email, type: 'refresh', jti: tokenId ?? uuidv4() },
    getRefreshSecret(),
    { expiresIn: '30d' }
  );
}

// ─── Sxemalar ────────────────────────────────────────────────────────────────

const RegisterSchema = z.object({
  email:    z.string().email('Noto\'g\'ri email format'),
  password: z.string().min(8, 'Parol kamida 8 ta belgi bo\'lishi kerak'),
  name:     z.string().min(1).max(100).optional(),
});

const LoginSchema = z.object({
  email:    z.string().email(),
  password: z.string().min(1),
});

// ─── Public routes ────────────────────────────────────────────────────────────

// POST /api/auth/register
router.post('/register', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const body = RegisterSchema.parse(req.body);
    const ip   = getClientIp(req);

    // Email band emasligini tekshirish
    const existing = await UserModel.findByEmail(body.email);
    if (existing) throw new AppError(409, 'Bu email allaqachon ro\'yxatdan o\'tgan', 'EMAIL_TAKEN');

    const user         = await UserModel.create(body.email, body.password, body.name);
    const accessToken  = generateAccessToken(user.id, user.email);
    const refreshToken = await RefreshTokenModel.create(user.id, 30, {
      ip,
      userAgent: req.headers['user-agent'],
    });

    await AuditLog.write('login', user.id, { ip, resource: `user:${user.id}`, metadata: { action: 'register' } });

    res.status(201).json({
      user,
      accessToken,
      refreshToken,
      expiresIn: 3600, // 1 soat (soniyada)
    });
  } catch (err) { next(err); }
});

// POST /api/auth/login
router.post('/login', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const body = LoginSchema.parse(req.body);
    const ip   = getClientIp(req);

    // Brute-force tekshiruvi
    const blockStatus = await LoginAttemptModel.isBlocked(body.email, ip);
    if (blockStatus.blocked) {
      const unlockMsg = blockStatus.unlocksAt
        ? ` ${blockStatus.unlocksAt.toLocaleTimeString('uz-UZ')} da ochiladi`
        : '';
      throw new AppError(429, `${blockStatus.reason}.${unlockMsg}`, 'ACCOUNT_LOCKED');
    }

    // Foydalanuvchini topish
    const user = await UserModel.findByEmail(body.email);
    if (!user) {
      await LoginAttemptModel.record(body.email, ip, false);
      throw new AppError(401, 'Email yoki parol noto\'g\'ri', 'INVALID_CREDENTIALS');
    }

    // Parolni tekshirish
    const valid = await UserModel.verifyPassword(user, body.password);
    if (!valid) {
      await LoginAttemptModel.record(body.email, ip, false);
      await AuditLog.write('login_failed', user.id, { ip, metadata: { reason: 'wrong_password' } });
      throw new AppError(401, 'Email yoki parol noto\'g\'ri', 'INVALID_CREDENTIALS');
    }

    // Hisob bloklangan?
    if (user.is_suspended) {
      throw new AppError(403, 'Hisobingiz vaqtincha to\'xtatilgan', 'ACCOUNT_SUSPENDED');
    }

    // Muvaffaqiyatli login
    await LoginAttemptModel.record(body.email, ip, true);

    const accessToken  = generateAccessToken(user.id, user.email);
    const refreshToken = await RefreshTokenModel.create(user.id, 30, {
      ip,
      userAgent: req.headers['user-agent'],
    });

    await AuditLog.write('login', user.id, { ip, resource: `user:${user.id}` });

    const publicUser = UserModel.toPublic(user);
    res.json({
      user: publicUser,
      accessToken,
      refreshToken,
      expiresIn: 3600,
    });
  } catch (err) { next(err); }
});

// POST /api/auth/refresh — access token yangilash
router.post('/refresh', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { refreshToken } = z.object({
      refreshToken: z.string().min(10),
    }).parse(req.body);

    // DB da tekshirish
    const record = await RefreshTokenModel.verify(refreshToken);
    if (!record) {
      throw new AppError(401, 'Refresh token yaroqsiz yoki muddati o\'tgan', 'INVALID_REFRESH_TOKEN');
    }

    // Foydalanuvchini topish
    const user = await UserModel.findById(record.userId);
    if (!user || (user as any).is_suspended) {
      await RefreshTokenModel.revoke(refreshToken);
      throw new AppError(401, 'Foydalanuvchi topilmadi yoki bloklangan', 'USER_UNAVAILABLE');
    }

    // Yangi access token
    const newAccessToken = generateAccessToken(user.id, user.email);

    res.json({
      accessToken: newAccessToken,
      expiresIn:   3600,
    });
  } catch (err) { next(err); }
});

// POST /api/auth/forgot-password
router.post('/forgot-password', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { email } = z.object({ email: z.string().email() }).parse(req.body);
    const ip = getClientIp(req);

    // Email mavjudligidan qat'iy nazar bir xil javob — user enumeration oldini olish
    const successResponse = {
      message: 'Agar bu email ro\'yxatdan o\'tgan bo\'lsa, tiklash havolasi yuborildi',
    };

    const user = await UserModel.findByEmail(email);
    if (!user) {
      // Haqiqiy foydalanuvchi yo'q — lekin xuddi shunday javob
      res.json(successResponse);
      return;
    }

    const resetToken = await PasswordResetModel.create(user.id, ip);
    await AuditLog.write('password_reset_request', user.id, { ip });

    // Email yuborish (background — response'ni kutmaymiz)
    const { EmailService } = await import('../../modules/email/emailService');
    EmailService.sendPasswordReset(email, resetToken, user.name ?? undefined)
      .catch(err => console.error('Password reset email xatosi:', err));

    res.json(successResponse);
  } catch (err) { next(err); }
});

// POST /api/auth/reset-password
router.post('/reset-password', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { token, newPassword } = z.object({
      token:       z.string().min(10),
      newPassword: z.string().min(8, 'Yangi parol kamida 8 ta belgi bo\'lishi kerak'),
    }).parse(req.body);

    const ip = getClientIp(req);

    // Token tekshiruv
    const record = await PasswordResetModel.verify(token);
    if (!record) {
      throw new AppError(400, 'Tiklash havolasi yaroqsiz yoki muddati o\'tgan', 'INVALID_RESET_TOKEN');
    }

    // Yangi parolni saqlash
    const passwordHash = await bcrypt.hash(newPassword, 12);
    await query(
      'UPDATE users SET password_hash = $1, password_changed_at = now() WHERE id = $2',
      [passwordHash, record.userId]
    );

    // Token ishlatilgan deb belgilash
    await PasswordResetModel.markUsed(record.tokenId);

    // Barcha refresh tokenlarni bekor qilish — xavfsizlik uchun
    await RefreshTokenModel.revokeAll(record.userId);

    // Audit
    const user = await UserModel.findById(record.userId);
    await AuditLog.write('password_reset_done', record.userId, { ip, metadata: { email: user?.email } });

    res.json({ message: 'Parol muvaffaqiyatli yangilandi. Qayta kiring.' });
  } catch (err) { next(err); }
});

// ─── Protected routes ─────────────────────────────────────────────────────────
router.use(requireAuth);

// POST /api/auth/logout
router.post('/logout', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { refreshToken } = z.object({
      refreshToken: z.string().optional(),
    }).parse(req.body);

    if (refreshToken) {
      await RefreshTokenModel.revoke(refreshToken);
    }

    await AuditLog.write('logout', req.userId!, { ip: getClientIp(req) });
    res.json({ message: 'Chiqildi' });
  } catch (err) { next(err); }
});

// GET /api/auth/sessions — aktiv sessiyalar
router.get('/sessions', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const sessions = await RefreshTokenModel.getActiveSessions(req.userId!);
    res.json({ sessions });
  } catch (err) { next(err); }
});

// DELETE /api/auth/sessions/:id — boshqa sessiyani o'chirish
router.delete('/sessions/:id', async (req: Request, res: Response, next: NextFunction) => {
  try {
    await query(
      `UPDATE refresh_tokens SET revoked_at = now()
       WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`,
      [req.params.id, req.userId!]
    );
    res.json({ message: 'Sessiya o\'chirildi' });
  } catch (err) { next(err); }
});

// GET /api/auth/me
router.get('/me', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const user = await UserModel.findById(req.userId!);
    if (!user) throw new AppError(404, 'Foydalanuvchi topilmadi');
    res.json({ user });
  } catch (err) { next(err); }
});

// PUT /api/auth/profile
router.put('/profile', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { name } = z.object({ name: z.string().min(1).max(100) }).parse(req.body);
    const rows = await query(
      'UPDATE users SET name = $1, updated_at = now() WHERE id = $2 RETURNING id, email, name, plan, api_key, created_at, updated_at',
      [name, req.userId!]
    );
    res.json({ user: rows[0] });
  } catch (err) { next(err); }
});

// PUT /api/auth/password — parol o'zgartirish (kirgan holda)
router.put('/password', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { currentPassword, newPassword } = z.object({
      currentPassword: z.string().min(1),
      newPassword:     z.string().min(8),
    }).parse(req.body);

    const user = await UserModel.findById(req.userId!) as any;
    if (!user) throw new AppError(404, 'Foydalanuvchi topilmadi');

    // Joriy parolni tekshirish
    const fullUser = (await query<any>('SELECT * FROM users WHERE id = $1', [req.userId!]))[0];
    const valid = await bcrypt.compare(currentPassword, fullUser.password_hash);
    if (!valid) throw new AppError(400, 'Joriy parol noto\'g\'ri', 'WRONG_PASSWORD');

    // Yangi parol
    const hash = await bcrypt.hash(newPassword, 12);
    await query(
      'UPDATE users SET password_hash = $1, password_changed_at = now() WHERE id = $2',
      [hash, req.userId!]
    );

    // Boshqa qurilmalardagi sessiyalarni bekor qilish
    await RefreshTokenModel.revokeAll(req.userId!);

    await AuditLog.write('password_change', req.userId!, { ip: getClientIp(req) });
    res.json({ message: 'Parol o\'zgartirildi. Boshqa qurilmalardagi sessiyalar tugatildi.' });
  } catch (err) { next(err); }
});

// POST /api/auth/rotate-key
router.post('/rotate-key', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const newKey = await UserModel.rotateApiKey(req.userId!);
    await AuditLog.write('api_key_rotated', req.userId!, { ip: getClientIp(req) });
    res.json({ api_key: newKey });
  } catch (err) { next(err); }
});

// PUT /api/auth/ai-key — Anthropic key saqlash (SHIFRLANGAN)
router.put('/ai-key', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { key } = z.object({
      key: z.string().startsWith('sk-ant-').min(20).nullable(),
    }).parse(req.body);

    // Anthropic key ni shifrlash — DB da ochiq saqlanmaydi
    const encryptedKey = key ? encrypt(key) : null;
    await query(
      'UPDATE users SET anthropic_key = $1 WHERE id = $2',
      [encryptedKey, req.userId!]
    );

    await AuditLog.write('anthropic_key_saved', req.userId!, {
      ip: getClientIp(req),
      metadata: { action: key ? 'saved' : 'removed' },
    });

    res.json({ message: key ? 'API kalit saqlandi' : 'API kalit o\'chirildi' });
  } catch (err) { next(err); }
});

// GET /api/auth/ai-key
router.get('/ai-key', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const rows = await query<{ anthropic_key: string | null }>(
      'SELECT anthropic_key FROM users WHERE id = $1',
      [req.userId!]
    );
    const encryptedKey = rows[0]?.anthropic_key ?? null;

    // Eshifrlangan kalitning oxirgi 6 belgisini ko'rsatish
    let masked: string | null = null;
    if (encryptedKey) {
      try {
        const decrypted = decrypt(encryptedKey);
        masked = `sk-ant-...${decrypted.slice(-6)}`;
      } catch {
        masked = 'sk-ant-...(xato)';
      }
    }

    res.json({ hasKey: !!encryptedKey, masked });
  } catch (err) { next(err); }
});

// PUT /api/auth/ai-mode
router.put('/ai-mode', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { mode } = z.object({ mode: z.enum(['free', 'byok', 'premium']) }).parse(req.body);
    await UserModel.setAiMode(req.userId!, mode);
    await AuditLog.write('ai_mode_changed', req.userId!, { metadata: { mode } });
    res.json({ mode });
  } catch (err) { next(err); }
});

// POST /api/auth/onboarding-done
router.post('/onboarding-done', async (req: Request, res: Response, next: NextFunction) => {
  try {
    await UserModel.setOnboardingDone(req.userId!);
    await AuditLog.write('onboarding_done', req.userId!);
    res.json({ done: true });
  } catch (err) { next(err); }
});

// POST /api/auth/accept-terms
router.post('/accept-terms', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const ip = getClientIp(req);
    await UserModel.acceptTerms(req.userId!, ip);
    await AuditLog.write('terms_accepted', req.userId!, { ip });
    res.json({ accepted: true, timestamp: new Date().toISOString() });
  } catch (err) { next(err); }
});

export default router;

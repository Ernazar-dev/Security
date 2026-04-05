/**
 * Settings Routes — foydalanuvchi sozlamalari
 *
 * GET  /api/settings          — barcha sozlamalarni olish
 * PUT  /api/settings          — sozlamalarni yangilash (partial update)
 * POST /api/settings/telegram/verify — Telegram chat ID tekshirish
 * GET  /api/settings/telegram/bot   — bot ma'lumotlari
 */

import { Router, Request, Response, NextFunction } from 'express';
import { z } from 'zod';
import { requireAuth } from '../middleware/auth';
import { AppError } from '../middleware/errorHandler';
import { query } from '../../db/client';

const router = Router();
router.use(requireAuth);

// ─── Sozlamalar sxemasi ───────────────────────────────────────────────────────

const SettingsSchema = z.object({
  // Notification
  notification_email:    z.boolean().optional(),
  notification_telegram: z.boolean().optional(),
  telegram_chat_id:      z.string().max(20).nullable().optional(),
  notify_on_critical:    z.boolean().optional(),
  notify_on_complete:    z.boolean().optional(),
  weekly_report:         z.boolean().optional(),

  // UI
  theme:    z.enum(['light', 'dark', 'system']).optional(),
  language: z.enum(['uz', 'ru', 'en']).optional(),

  // Skan defaults
  scan_defaults: z.object({
    maxDepth:      z.number().int().min(1).max(5).optional(),
    maxPages:      z.number().int().min(1).max(100).optional(),
    scanXss:       z.boolean().optional(),
    scanSqli:      z.boolean().optional(),
    scanHeaders:   z.boolean().optional(),
    scanCookies:   z.boolean().optional(),
    scanIdor:      z.boolean().optional(),
    scanJs:        z.boolean().optional(),
    scanRateLimit: z.boolean().optional(),
    scanSsrf:      z.boolean().optional(),
    scanGraphql:   z.boolean().optional(),
    scanJwt:       z.boolean().optional(),
    scanSsti:      z.boolean().optional(),
  }).optional(),
}).strict();

// ─── Yordamchi funksiya ───────────────────────────────────────────────────────

async function getUserSettings(userId: string): Promise<Record<string, any>> {
  const rows = await query<{ settings: Record<string, any> }>(
    `SELECT settings FROM user_settings WHERE user_id = $1`,
    [userId]
  );

  if (!rows[0]) {
    // Yangi foydalanuvchi — default sozlamalar yaratish
    await query(
      `INSERT INTO user_settings (user_id, settings) VALUES ($1, $2)
       ON CONFLICT (user_id) DO NOTHING`,
      [userId, JSON.stringify(getDefaultSettings())]
    );
    return getDefaultSettings();
  }

  return { ...getDefaultSettings(), ...rows[0].settings };
}

function getDefaultSettings(): Record<string, any> {
  return {
    notification_email:    false,
    notification_telegram: false,
    telegram_chat_id:      null,
    notify_on_critical:    true,
    notify_on_complete:    true,
    weekly_report:         false,
    theme:                 'system',
    language:              'uz',
    scan_defaults: {
      maxDepth:      3,
      maxPages:      50,
      scanXss:       true,
      scanSqli:      true,
      scanHeaders:   true,
      scanCookies:   true,
      scanIdor:      true,
      scanJs:        true,
      scanRateLimit: true,
      scanSsrf:      true,
      scanGraphql:   true,
      scanJwt:       true,
      scanSsti:      true,
    },
  };
}

// ─── Routes ───────────────────────────────────────────────────────────────────

// GET /api/settings
router.get('/', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const settings = await getUserSettings(req.userId!);
    res.json({ settings });
  } catch (err) { next(err); }
});

// PUT /api/settings
router.put('/', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const updates = SettingsSchema.parse(req.body);

    // Joriy sozlamalar bilan birlashtirish (deep merge)
    const current = await getUserSettings(req.userId!);

    const merged = {
      ...current,
      ...updates,
      scan_defaults: updates.scan_defaults
        ? { ...current.scan_defaults, ...updates.scan_defaults }
        : current.scan_defaults,
    };

    await query(
      `INSERT INTO user_settings (user_id, settings)
       VALUES ($1, $2)
       ON CONFLICT (user_id)
       DO UPDATE SET settings = $2`,
      [req.userId!, JSON.stringify(merged)]
    );

    res.json({ settings: merged });
  } catch (err) { next(err); }
});

// POST /api/settings/telegram/verify — Chat ID tekshirish va test xabar
router.post('/telegram/verify', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { chatId } = z.object({
      chatId: z.string().min(5).max(20),
    }).parse(req.body);

    const botToken = process.env.TELEGRAM_BOT_TOKEN;
    if (!botToken) {
      throw new AppError(503, 'Telegram bot sozlanmagan. TELEGRAM_BOT_TOKEN kerak.', 'BOT_NOT_CONFIGURED');
    }

    const { TelegramService } = await import('../../modules/telegram/telegramService');
    const ok = await TelegramService.validateChatId(chatId);

    if (!ok) {
      throw new AppError(400, 'Chat ID noto\'g\'ri yoki bot bloklanган. Botga /start yuboring.', 'INVALID_CHAT_ID');
    }

    // Muvaffaqiyatli — sozlamalarga saqlash
    const current = await getUserSettings(req.userId!);
    await query(
      `INSERT INTO user_settings (user_id, settings)
       VALUES ($1, $2)
       ON CONFLICT (user_id)
       DO UPDATE SET settings = $2`,
      [req.userId!, JSON.stringify({
        ...current,
        telegram_chat_id:      chatId,
        notification_telegram: true,
      })]
    );

    res.json({ verified: true, message: 'Telegram muvaffaqiyatli ulandi!' });
  } catch (err) { next(err); }
});

// GET /api/settings/telegram/bot — Bot ma'lumotlari
router.get('/telegram/bot', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const botToken = process.env.TELEGRAM_BOT_TOKEN;
    if (!botToken) {
      res.json({ configured: false });
      return;
    }

    const { TelegramService } = await import('../../modules/telegram/telegramService');
    const info = await TelegramService.getBotInfo();

    res.json({
      configured: !!info,
      username:   info?.username,
      name:       info?.name,
      startUrl:   info ? `https://t.me/${info.username}?start=connect` : null,
    });
  } catch (err) { next(err); }
});

// DELETE /api/settings/telegram — Telegram uzib qo'yish
router.delete('/telegram', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const current = await getUserSettings(req.userId!);
    await query(
      `INSERT INTO user_settings (user_id, settings)
       VALUES ($1, $2)
       ON CONFLICT (user_id)
       DO UPDATE SET settings = $2`,
      [req.userId!, JSON.stringify({
        ...current,
        telegram_chat_id:      null,
        notification_telegram: false,
      })]
    );
    res.json({ message: 'Telegram uzib qo\'yildi' });
  } catch (err) { next(err); }
});

export default router;

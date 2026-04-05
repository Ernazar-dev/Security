/**
 * Auth Token Model — Refresh token va password reset boshqaruvi
 *
 * Xavfsizlik tamoyillari:
 * - Token DB da HECH QACHON ochiq saqlanmaydi — faqat SHA-256 hash
 * - Har logout'da token bekor qilinadi (revoke)
 * - Muddati o'tgan tokenlar avtomatik e'tiborga olinmaydi
 */

import { query } from '../client';
import * as crypto from 'crypto';
import { v4 as uuidv4 } from 'uuid';

// Token ni SHA-256 bilan hashlash
function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

// Kriptografik jihatdan xavfsiz random token
function generateSecureToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString('hex');
}

// ─── Refresh Token ────────────────────────────────────────────────────────────

export const RefreshTokenModel = {

  /**
   * Yangi refresh token yaratish
   * Qaytaradi: ochiq token (foydalanuvchiga yuboriladi, DB da saqlanmaydi)
   */
  async create(
    userId: string,
    expiresInDays = 30,
    meta: { ip?: string; userAgent?: string } = {}
  ): Promise<string> {
    const token     = generateSecureToken(40);
    const tokenHash = hashToken(token);
    const expiresAt = new Date(Date.now() + expiresInDays * 24 * 60 * 60 * 1000);

    await query(
      `INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at, ip_address, user_agent)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [uuidv4(), userId, tokenHash, expiresAt, meta.ip ?? null, meta.userAgent ?? null]
    );

    return token; // Faqat bu yerda ochiq token — boshqa hech qaerda yo'q
  },

  /**
   * Token'ni tekshirish va userId qaytarish
   * Muddati o'tgan yoki bekor qilingan bo'lsa — null
   */
  async verify(token: string): Promise<{ userId: string; tokenId: string } | null> {
    const tokenHash = hashToken(token);

    const rows = await query<{ id: string; user_id: string; expires_at: Date; revoked_at: Date | null }>(
      `SELECT id, user_id, expires_at, revoked_at
       FROM refresh_tokens
       WHERE token_hash = $1`,
      [tokenHash]
    );

    const record = rows[0];
    if (!record)                    return null; // Topilmadi
    if (record.revoked_at)          return null; // Bekor qilingan
    if (record.expires_at < new Date()) return null; // Muddati o'tgan

    return { userId: record.user_id, tokenId: record.id };
  },

  /**
   * Tokenni bekor qilish (logout)
   */
  async revoke(token: string): Promise<void> {
    const tokenHash = hashToken(token);
    await query(
      'UPDATE refresh_tokens SET revoked_at = now() WHERE token_hash = $1',
      [tokenHash]
    );
  },

  /**
   * Foydalanuvchining barcha tokenlarini bekor qilish (parol o'zgarganda)
   */
  async revokeAll(userId: string): Promise<void> {
    await query(
      'UPDATE refresh_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL',
      [userId]
    );
  },

  /**
   * Foydalanuvchining aktiv sessiyalari
   */
  async getActiveSessions(userId: string): Promise<Array<{
    id: string; createdAt: Date; expiresAt: Date; ip: string | null; userAgent: string | null;
  }>> {
    const rows = await query<any>(
      `SELECT id, created_at, expires_at, ip_address, user_agent
       FROM refresh_tokens
       WHERE user_id = $1
         AND revoked_at IS NULL
         AND expires_at > now()
       ORDER BY created_at DESC
       LIMIT 10`,
      [userId]
    );
    return rows.map(r => ({
      id:        r.id,
      createdAt: r.created_at,
      expiresAt: r.expires_at,
      ip:        r.ip_address,
      userAgent: r.user_agent,
    }));
  },
};

// ─── Password Reset Token ─────────────────────────────────────────────────────

export const PasswordResetModel = {

  /**
   * Parol tiklash token yaratish
   * Avvalgi tokenlar bekor qilinadi (bir foydalanuvchi — bir aktiv token)
   */
  async create(userId: string, ip?: string): Promise<string> {
    // Avvalgi tokenlarni bekor qilish
    await query(
      `UPDATE password_reset_tokens
       SET used_at = now()
       WHERE user_id = $1 AND used_at IS NULL`,
      [userId]
    );

    const token     = generateSecureToken(32);
    const tokenHash = hashToken(token);

    await query(
      `INSERT INTO password_reset_tokens (id, user_id, token_hash, ip_address)
       VALUES ($1, $2, $3, $4)`,
      [uuidv4(), userId, tokenHash, ip ?? null]
    );

    return token;
  },

  /**
   * Token'ni tekshirish — userId qaytaradi yoki null
   */
  async verify(token: string): Promise<{ userId: string; tokenId: string } | null> {
    const tokenHash = hashToken(token);

    const rows = await query<{ id: string; user_id: string; expires_at: Date; used_at: Date | null }>(
      `SELECT id, user_id, expires_at, used_at
       FROM password_reset_tokens
       WHERE token_hash = $1`,
      [tokenHash]
    );

    const record = rows[0];
    if (!record)                        return null;
    if (record.used_at)                 return null; // Allaqachon ishlatilgan
    if (record.expires_at < new Date()) return null; // 1 soatdan o'tgan

    return { userId: record.user_id, tokenId: record.id };
  },

  /**
   * Tokenni ishlatilgan deb belgilash
   */
  async markUsed(tokenId: string): Promise<void> {
    await query(
      'UPDATE password_reset_tokens SET used_at = now() WHERE id = $1',
      [tokenId]
    );
  },
};

// ─── Login Attempts (brute-force tracking) ───────────────────────────────────

const MAX_ATTEMPTS  = 5;   // Bloklanishga olib keladigan urinishlar soni
const WINDOW_MIN    = 15;  // Necha daqiqa ichida hisoblanadi
const LOCKOUT_MIN   = 15;  // Necha daqiqa bloklanadi

export const LoginAttemptModel = {

  /**
   * Login urinishini qayd etish
   */
  async record(email: string, ip: string, success: boolean): Promise<void> {
    await query(
      `INSERT INTO login_attempts (id, email, ip_address, success)
       VALUES ($1, $2, $3, $4)`,
      [uuidv4(), email.toLowerCase().trim(), ip, success]
    );

    if (success) {
      // Muvaffaqiyatli login — counter reset
      await query(
        'UPDATE users SET failed_login_count = 0, locked_until = NULL, last_login_at = now(), last_login_ip = $2 WHERE email = $1',
        [email.toLowerCase().trim(), ip]
      );
    } else {
      // Muvaffaqiyatsiz — counter oshirish
      await query(
        `UPDATE users
         SET failed_login_count = failed_login_count + 1,
             locked_until = CASE
               WHEN failed_login_count + 1 >= $2
               THEN now() + interval '${LOCKOUT_MIN} minutes'
               ELSE locked_until
             END
         WHERE email = $1`,
        [email.toLowerCase().trim(), MAX_ATTEMPTS]
      );
    }
  },

  /**
   * Email/IP bloklanganmi tekshirish
   */
  async isBlocked(email: string, ip: string): Promise<{ blocked: boolean; reason?: string; unlocksAt?: Date }> {
    // Users jadvalida lock tekshirish
    const userRows = await query<{ locked_until: Date | null; failed_login_count: number }>(
      'SELECT locked_until, failed_login_count FROM users WHERE email = $1',
      [email.toLowerCase().trim()]
    );

    const user = userRows[0];
    if (user?.locked_until && user.locked_until > new Date()) {
      return {
        blocked:   true,
        reason:    `${MAX_ATTEMPTS} marta noto'g'ri parol — hisob vaqtincha bloklangan`,
        unlocksAt: user.locked_until,
      };
    }

    // IP asosida ham tekshirish (turli emaillar bilan urinish)
    const ipRows = await query<{ count: string }>(
      `SELECT COUNT(*) as count FROM login_attempts
       WHERE ip_address = $1
         AND success = false
         AND created_at > now() - interval '${WINDOW_MIN} minutes'`,
      [ip]
    );

    const ipCount = parseInt(ipRows[0]?.count ?? '0', 10);
    if (ipCount >= MAX_ATTEMPTS * 3) {
      // IP dan juda ko'p urinish — IP bloklanadi
      return {
        blocked: true,
        reason:  'Ushbu IP manzildan juda ko\'p muvaffaqiyatsiz urinish',
      };
    }

    return { blocked: false };
  },
};

// ─── Audit Log ────────────────────────────────────────────────────────────────

export type AuditAction =
  | 'login' | 'logout' | 'login_failed' | 'password_change' | 'password_reset_request'
  | 'password_reset_done' | 'api_key_rotated' | 'anthropic_key_saved'
  | 'scan_started' | 'scan_deleted' | 'account_suspended'
  | 'terms_accepted' | 'onboarding_done' | 'ai_mode_changed';

export const AuditLog = {
  async write(
    action: AuditAction,
    userId: string | null,
    meta: { ip?: string; userAgent?: string; resource?: string; metadata?: Record<string, any> } = {}
  ): Promise<void> {
    try {
      await query(
        `INSERT INTO audit_logs (id, user_id, action, resource, ip_address, user_agent, metadata)
         VALUES ($1, $2, $3, $4, $5, $6, $7)`,
        [
          uuidv4(),
          userId,
          action,
          meta.resource ?? null,
          meta.ip ?? null,
          meta.userAgent ?? null,
          JSON.stringify(meta.metadata ?? {}),
        ]
      );
    } catch {
      // Audit log xatosi asosiy oqimni to'xtatmasin
    }
  },
};

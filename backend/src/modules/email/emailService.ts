/**
 * Email Service — Password reset va notificationlar uchun
 * nodemailer ishlatiladi. SMTP sozlamasi .env orqali.
 */

import { aiLogger as logger } from '../../config/logger';

interface EmailOptions {
  to: string; subject: string; html: string; text?: string;
}

async function getTransporter() {
  const nodemailer = await import('nodemailer').catch(() => null);
  if (!nodemailer) throw new Error('nodemailer o\'rnatilmagan: npm install nodemailer');
  const host = process.env.SMTP_HOST;
  const user = process.env.SMTP_USER;
  const pass = process.env.SMTP_PASS;
  if (!host || !user || !pass) throw new Error('SMTP sozlamalari to\'liq emas');
  return nodemailer.createTransport({
    host, port: parseInt(process.env.SMTP_PORT ?? '587', 10),
    secure: process.env.SMTP_SECURE === 'true',
    auth: { user, pass },
  });
}

export const EmailService = {

  async send(opts: EmailOptions): Promise<boolean> {
    try {
      const transporter = await getTransporter();
      const from = process.env.SMTP_FROM ?? '"AI Security Copilot" <noreply@securitycopilot.uz>';
      await transporter.sendMail({ from, ...opts });
      logger.info({ to: opts.to, subject: opts.subject }, 'Email yuborildi');
      return true;
    } catch (err) {
      logger.warn({ err, to: opts.to }, 'Email yuborishda xato');
      return false;
    }
  },

  async sendPasswordReset(to: string, resetToken: string, name?: string): Promise<boolean> {
    const baseUrl  = process.env.FRONTEND_URL ?? 'http://localhost:5173';
    const resetUrl = `${baseUrl}/reset-password?token=${resetToken}`;
    const userName = name ?? 'Foydalanuvchi';
    return EmailService.send({
      to,
      subject: 'AI Security Copilot — Parolni tiklash',
      text: `Assalomu alaykum, ${userName}!\n\nParolingizni tiklash:\n${resetUrl}\n\nHavola 1 soat amal qiladi.`,
      html: `<!DOCTYPE html><html><body style="font-family:Arial,sans-serif;background:#f5f5f5;padding:20px">
<div style="background:#fff;border-radius:8px;padding:32px;max-width:480px;margin:0 auto">
  <h2 style="color:#1a1a1a;margin-bottom:16px">Parolni tiklash</h2>
  <p style="color:#555;line-height:1.6">Assalomu alaykum, <strong>${userName}</strong>!<br>Parolingizni tiklash uchun:</p>
  <a href="${resetUrl}" style="display:inline-block;background:#1D9E75;color:#fff;text-decoration:none;padding:12px 28px;border-radius:6px;font-size:15px;margin:16px 0">Parolni tiklash</a>
  <p style="font-size:13px;color:#888">Havola <strong>1 soat</strong> amal qiladi.<br>Bu so'rovni siz yubormagan bo'lsangiz, e'tiborsiz qoldiring.</p>
  <p style="font-size:12px;color:#bbb;word-break:break-all">${resetUrl}</p>
</div></body></html>`,
    });
  },

  async sendScanComplete(
    to: string, scanId: string, targetUrl: string,
    counts: { critical: number; high: number; medium: number; low: number }
  ): Promise<boolean> {
    const baseUrl   = process.env.FRONTEND_URL ?? 'http://localhost:5173';
    const scanUrl   = `${baseUrl}/scans/${scanId}`;
    const total     = counts.critical + counts.high + counts.medium + counts.low;
    const riskColor = counts.critical > 0 ? '#E24B4A' : counts.high > 0 ? '#EF9F27' : '#1D9E75';
    const riskText  = counts.critical > 0 ? 'KRITIK' : counts.high > 0 ? 'YUQORI' : 'PAST';
    return EmailService.send({
      to,
      subject: `Skan tugadi — ${targetUrl} (${total} ta zaiflik)`,
      text: `Skan tugadi! Maqsad: ${targetUrl}\nKritik: ${counts.critical}, Yuqori: ${counts.high}, O'rta: ${counts.medium}\nBatafsil: ${scanUrl}`,
      html: `<!DOCTYPE html><html><body style="font-family:Arial,sans-serif;background:#f5f5f5;padding:20px">
<div style="background:#fff;border-radius:8px;padding:32px;max-width:480px;margin:0 auto">
  <span style="background:${riskColor}22;color:${riskColor};padding:4px 12px;border-radius:20px;font-size:13px;font-weight:600">${riskText}</span>
  <h2 style="color:#1a1a1a;margin:16px 0 4px">Skan tugadi</h2>
  <p style="color:#888;font-size:14px;margin-bottom:20px">${targetUrl}</p>
  <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:20px">
    <div style="background:#f8f8f8;border-radius:6px;padding:12px;text-align:center">
      <div style="font-size:24px;font-weight:700;color:#E24B4A">${counts.critical}</div>
      <div style="font-size:12px;color:#888">Kritik</div>
    </div>
    <div style="background:#f8f8f8;border-radius:6px;padding:12px;text-align:center">
      <div style="font-size:24px;font-weight:700;color:#EF9F27">${counts.high}</div>
      <div style="font-size:12px;color:#888">Yuqori</div>
    </div>
  </div>
  <a href="${scanUrl}" style="display:inline-block;background:#1a1a1a;color:#fff;text-decoration:none;padding:12px 28px;border-radius:6px">Batafsil ko'rish</a>
</div></body></html>`,
    });
  },
};

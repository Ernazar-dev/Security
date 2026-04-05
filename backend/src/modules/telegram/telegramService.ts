/**
 * Telegram Service — Foydalanuvchilarga notification
 *
 * Ishlatish:
 * 1. TELEGRAM_BOT_TOKEN env ga qo'yiladi
 * 2. Foydalanuvchi botni topadi va /start yozadi
 * 3. Chat ID Settings sahifasida saqlanadi
 * 4. Scan tugasa yoki kritik zaiflik topilsa — xabar keladi
 *
 * Nima uchun Telegram?
 * O'zbekistonda Telegram eng keng tarqalgan messenger.
 * Push notification analog — foydalanuvchi qaytib keladi.
 */

import { logger } from '../../config/logger';

const BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN ?? '';
const API_URL   = `https://api.telegram.org/bot${BOT_TOKEN}`;

async function sendMessage(chatId: string, text: string, parseMode: 'HTML' | 'Markdown' = 'HTML'): Promise<boolean> {
  if (!BOT_TOKEN) {
    logger.debug('TELEGRAM_BOT_TOKEN sozlanmagan — xabar yuborilmadi');
    return false;
  }

  try {
    const res = await fetch(`${API_URL}/sendMessage`, {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({
        chat_id:    chatId,
        text,
        parse_mode: parseMode,
        disable_web_page_preview: true,
      }),
    });

    const data = await res.json() as any;
    if (!data.ok) {
      logger.warn({ chatId, error: data.description }, 'Telegram xabar yuborishda xato');
      return false;
    }
    return true;
  } catch (err) {
    logger.warn({ err, chatId }, 'Telegram API xatosi');
    return false;
  }
}

export const TelegramService = {

  /**
   * Skan tugashi bildirishnomasi
   */
  async sendScanComplete(
    chatId:   string,
    scanId:   string,
    targetUrl: string,
    counts:   { critical: number; high: number; medium: number; low: number; info: number },
    durationMs: number
  ): Promise<boolean> {
    const baseUrl   = process.env.FRONTEND_URL ?? 'http://localhost';
    const scanUrl   = `${baseUrl}/scans/${scanId}`;
    const total     = counts.critical + counts.high + counts.medium + counts.low;
    const duration  = durationMs < 60000
      ? `${Math.round(durationMs / 1000)}s`
      : `${Math.round(durationMs / 60000)}m`;

    const riskEmoji = counts.critical > 0 ? '🔴' :
                      counts.high     > 0 ? '🟠' :
                      total           > 0 ? '🟡' : '🟢';

    const text = `${riskEmoji} <b>Skan tugadi!</b>

🌐 <b>Maqsad:</b> <code>${escapeHtml(targetUrl)}</code>
⏱ <b>Vaqt:</b> ${duration}

<b>Topilgan zaifliklar (${total} ta):</b>
${counts.critical > 0 ? `🔴 Kritik: <b>${counts.critical}</b>\n` : ''}${counts.high > 0 ? `🟠 Yuqori: <b>${counts.high}</b>\n` : ''}${counts.medium > 0 ? `🟡 O'rta: <b>${counts.medium}</b>\n` : ''}${counts.low > 0 ? `🔵 Past: <b>${counts.low}</b>\n` : ''}${total === 0 ? '✅ Zaiflik topilmadi\n' : ''}
<a href="${scanUrl}">📊 Batafsil ko'rish →</a>`;

    return sendMessage(chatId, text);
  },

  /**
   * Kritik zaiflik topilganda darhol xabar
   */
  async sendCriticalVuln(
    chatId:   string,
    scanId:   string,
    targetUrl: string,
    vulnTitle: string,
    vulnType:  string
  ): Promise<boolean> {
    const baseUrl = process.env.FRONTEND_URL ?? 'http://localhost';
    const scanUrl = `${baseUrl}/scans/${scanId}`;

    const text = `🚨 <b>KRITIK ZAIFLIK TOPILDI!</b>

🌐 <b>Sayt:</b> <code>${escapeHtml(targetUrl)}</code>
⚠️ <b>Tur:</b> ${escapeHtml(vulnType.toUpperCase())}
📝 <b>Tavsif:</b> ${escapeHtml(vulnTitle)}

<a href="${scanUrl}">🔍 Batafsil →</a>`;

    return sendMessage(chatId, text);
  },

  /**
   * Bot token'ni tekshirish va bot ma'lumotlarini olish
   */
  async getBotInfo(): Promise<{ username: string; name: string } | null> {
    if (!BOT_TOKEN) return null;
    try {
      const res  = await fetch(`${API_URL}/getMe`);
      const data = await res.json() as any;
      if (data.ok) {
        return {
          username: data.result.username,
          name:     data.result.first_name,
        };
      }
    } catch {}
    return null;
  },

  /**
   * Chat ID ni tekshirish (foydalanuvchi to'g'ri kiritganmi)
   */
  async validateChatId(chatId: string): Promise<boolean> {
    return sendMessage(
      chatId,
      '✅ <b>AI Security Copilot</b> bilan muvaffaqiyatli ulandi!\n\nEndi skan natijalari shu yerga yuboriladi.'
    );
  },

  /**
   * Haftalik xavfsizlik hisoboti
   */
  async sendWeeklyReport(
    chatId:  string,
    stats: {
      totalScans:      number;
      totalVulns:      number;
      criticalFixed:   number;
      mostRiskyDomain: string;
    }
  ): Promise<boolean> {
    const text = `📊 <b>Haftalik Xavfsizlik Hisoboti</b>

🔍 Jami skanlar: <b>${stats.totalScans}</b>
⚠️ Topilgan zaifliklar: <b>${stats.totalVulns}</b>
✅ Tuzatilgan kritiklar: <b>${stats.criticalFixed}</b>
${stats.mostRiskyDomain ? `🎯 Eng xavfli domen: <code>${escapeHtml(stats.mostRiskyDomain)}</code>` : ''}

Xavfsiz qoling! 🛡️`;

    return sendMessage(chatId, text);
  },
};

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

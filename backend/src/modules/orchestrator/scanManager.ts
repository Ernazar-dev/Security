/**
 * Scan Manager — scan holati boshqaruvi
 *
 * Yangi: har holat o'zgarishida Redis Pub/Sub orqali event publish qilinadi
 * → Socket.io server qabul qiladi → Browser real-time yangilanadi
 */

import { ScanModel, ScanStatus } from '../../db/models/scan';
import { scanLogger } from '../../config/logger';
import { publishEvent, CHANNELS } from '../realtime/eventBus';

const PHASE_PROGRESS: Record<ScanStatus, number> = {
  queued:       0,
  discovering:  10,
  interacting:  30,
  scanning:     50,
  analyzing:    75,
  reporting:    90,
  done:         100,
  failed:       0,
};

const PHASE_LABELS: Partial<Record<ScanStatus, string>> = {
  discovering: 'Sahifalar skanlanmoqda...',
  interacting: 'Formalar sinab ko\'rilmoqda...',
  scanning:    'Zaifliklar izlanmoqda...',
  analyzing:   'AI tahlil qilinmoqda...',
  reporting:   'Hisobot tayyorlanmoqda...',
  done:        'Skan tugadi',
  failed:      'Xato yuz berdi',
};

export class ScanManager {
  private startedAt: number;

  constructor(
    private scanId: string,
    private userId: string = ''
  ) {
    this.startedAt = Date.now();
  }

  async setPhase(status: ScanStatus, errorMessage?: string): Promise<void> {
    const progress = PHASE_PROGRESS[status];

    // DB yangilash
    await ScanModel.updateStatus(this.scanId, status, { progress, errorMessage });

    scanLogger.info({ scanId: this.scanId, status, progress }, `Phase: ${status}`);

    // WebSocket orqali real-time push
    await publishEvent(CHANNELS.SCAN_PROGRESS, {
      scanId:   this.scanId,
      userId:   this.userId,
      status,
      progress,
      phase:    PHASE_LABELS[status] ?? status,
    });
  }

  async fail(error: Error): Promise<void> {
    scanLogger.error({ scanId: this.scanId, err: error }, 'Scan failed');
    await ScanModel.updateStatus(this.scanId, 'failed', { errorMessage: error.message });

    await publishEvent(CHANNELS.SCAN_FAILED, {
      scanId: this.scanId,
      userId: this.userId,
      error:  error.message,
    });
  }

  async complete(
    targetUrl: string,
    counts: { critical: number; high: number; medium: number; low: number; info: number }
  ): Promise<void> {
    await publishEvent(CHANNELS.SCAN_DONE, {
      scanId:    this.scanId,
      userId:    this.userId,
      targetUrl,
      counts,
      duration:  Date.now() - this.startedAt,
    });
  }

  async publishVuln(vulnType: string, severity: string, title: string): Promise<void> {
    // Faqat kritik va yuqori zaifliklar real-time ko'rsatiladi
    if (severity !== 'critical' && severity !== 'high') return;

    await publishEvent(CHANNELS.VULN_FOUND, {
      scanId:   this.scanId,
      userId:   this.userId,
      vulnType,
      severity,
      title,
    });
  }
}

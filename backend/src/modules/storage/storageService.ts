/**
 * Storage Service — MinIO / AWS S3
 *
 * Muammo: report PDF va JSON fayllar hozir fayl tizimida saqlanadi.
 *   - Server restart'da yo'qolishi mumkin
 *   - Ikki server bo'lsa biri yaratgan faylni boshqasi ko'rmaydi
 *   - Docker volume'da saqlash kerak (bu zaif yondashuv)
 *
 * Yechim: MinIO (self-hosted S3-compatible) yoki AWS S3.
 *   - Barcha serverlar bir joydan o'qiydi
 *   - Pre-signed URL — xavfsiz vaqtinchalik yuklab olish havolasi
 *   - Lifecycle policy — eski fayllarni avtomatik o'chirish
 *
 * Sozlash:
 *   LOCAL:      STORAGE_TYPE=local  (fayl tizimi, dev uchun)
 *   MinIO:      STORAGE_TYPE=minio, MINIO_ENDPOINT, MINIO_ACCESS_KEY, MINIO_SECRET_KEY
 *   AWS S3:     STORAGE_TYPE=s3, AWS_REGION, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY
 */

import * as fs from 'fs';
import * as path from 'path';
import { logger } from '../../config/logger';

export type StorageType = 'local' | 'minio' | 's3';

export interface UploadResult {
  key:      string;   // Object key (fayl yo'li)
  url?:     string;   // Public URL (agar bucket public bo'lsa)
  size:     number;
}

export interface PresignedUrl {
  url:       string;
  expiresAt: Date;
}

// ─── Storage Interface ────────────────────────────────────────────────────────

interface StorageDriver {
  upload(key: string, data: Buffer, contentType: string): Promise<UploadResult>;
  download(key: string): Promise<Buffer>;
  getPresignedUrl(key: string, expiresSeconds?: number): Promise<PresignedUrl>;
  delete(key: string): Promise<void>;
  exists(key: string): Promise<boolean>;
}

// ─── Local Storage (development) ─────────────────────────────────────────────

class LocalStorage implements StorageDriver {
  private basePath: string;

  constructor() {
    this.basePath = process.env.LOCAL_STORAGE_PATH ?? path.join(process.cwd(), 'storage');
    fs.mkdirSync(this.basePath, { recursive: true });
  }

  async upload(key: string, data: Buffer, _contentType: string): Promise<UploadResult> {
    const filePath = path.join(this.basePath, key);
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    fs.writeFileSync(filePath, data);
    return { key, size: data.length };
  }

  async download(key: string): Promise<Buffer> {
    return fs.readFileSync(path.join(this.basePath, key));
  }

  async getPresignedUrl(key: string, expiresSeconds = 3600): Promise<PresignedUrl> {
    // Local'da haqiqiy pre-signed URL yo'q — API orqali serve qilinadi
    const baseUrl = process.env.FRONTEND_URL ?? 'http://localhost:3000';
    return {
      url:       `${baseUrl}/api/reports/download/${encodeURIComponent(key)}`,
      expiresAt: new Date(Date.now() + expiresSeconds * 1000),
    };
  }

  async delete(key: string): Promise<void> {
    const filePath = path.join(this.basePath, key);
    if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
  }

  async exists(key: string): Promise<boolean> {
    return fs.existsSync(path.join(this.basePath, key));
  }
}

// ─── MinIO Storage ────────────────────────────────────────────────────────────

class MinIOStorage implements StorageDriver {
  private client: any = null;
  private bucket: string;
  private ready = false;

  constructor() {
    this.bucket = process.env.MINIO_BUCKET ?? 'security-copilot';
  }

  private async getClient() {
    if (this.client) return this.client;

    const { Client } = await import('minio');
    this.client = new Client({
      endPoint:  process.env.MINIO_ENDPOINT ?? 'localhost',
      port:      parseInt(process.env.MINIO_PORT ?? '9000', 10),
      useSSL:    process.env.MINIO_USE_SSL === 'true',
      accessKey: process.env.MINIO_ACCESS_KEY ?? '',
      secretKey: process.env.MINIO_SECRET_KEY ?? '',
    });

    // Bucket yaratish (mavjud emas bo'lsa)
    if (!this.ready) {
      try {
        const exists = await this.client.bucketExists(this.bucket);
        if (!exists) {
          await this.client.makeBucket(this.bucket, process.env.MINIO_REGION ?? 'us-east-1');
          logger.info({ bucket: this.bucket }, 'MinIO bucket yaratildi');
        }
        this.ready = true;
      } catch (err) {
        logger.warn({ err }, 'MinIO bucket tekshirishda xato');
      }
    }

    return this.client;
  }

  async upload(key: string, data: Buffer, contentType: string): Promise<UploadResult> {
    const client = await this.getClient();
    await client.putObject(this.bucket, key, data, data.length, {
      'Content-Type': contentType,
    });
    logger.debug({ bucket: this.bucket, key, size: data.length }, 'MinIO upload');
    return { key, size: data.length };
  }

  async download(key: string): Promise<Buffer> {
    const client = await this.getClient();
    return new Promise((resolve, reject) => {
      const chunks: Buffer[] = [];
      client.getObject(this.bucket, key, (err: any, stream: any) => {
        if (err) return reject(err);
        stream.on('data', (chunk: Buffer) => chunks.push(chunk));
        stream.on('end',  () => resolve(Buffer.concat(chunks)));
        stream.on('error', reject);
      });
    });
  }

  async getPresignedUrl(key: string, expiresSeconds = 3600): Promise<PresignedUrl> {
    const client = await this.getClient();
    const url    = await client.presignedGetObject(this.bucket, key, expiresSeconds);
    return {
      url,
      expiresAt: new Date(Date.now() + expiresSeconds * 1000),
    };
  }

  async delete(key: string): Promise<void> {
    const client = await this.getClient();
    await client.removeObject(this.bucket, key);
  }

  async exists(key: string): Promise<boolean> {
    const client = await this.getClient();
    try {
      await client.statObject(this.bucket, key);
      return true;
    } catch {
      return false;
    }
  }
}

// ─── Storage Factory ──────────────────────────────────────────────────────────

let _storage: StorageDriver | null = null;

export function getStorage(): StorageDriver {
  if (_storage) return _storage;

  const type = (process.env.STORAGE_TYPE ?? 'local') as StorageType;

  switch (type) {
    case 'minio':
    case 's3':
      _storage = new MinIOStorage();
      logger.info({ type }, 'Storage driver: MinIO/S3');
      break;
    default:
      _storage = new LocalStorage();
      logger.info({ type: 'local' }, 'Storage driver: Local filesystem');
  }

  return _storage;
}

// ─── Report Storage Helpers ───────────────────────────────────────────────────

export const ReportStorage = {
  /**
   * Scan report JSON saqlash
   */
  async saveJson(scanId: string, data: object): Promise<string> {
    const key    = `reports/${scanId}/report.json`;
    const buffer = Buffer.from(JSON.stringify(data, null, 2));
    await getStorage().upload(key, buffer, 'application/json');
    return key;
  },

  /**
   * PDF saqlash (kelajakda PDF generator qo'shilganda)
   */
  async savePdf(scanId: string, pdfBuffer: Buffer): Promise<string> {
    const key = `reports/${scanId}/report.pdf`;
    await getStorage().upload(key, pdfBuffer, 'application/pdf');
    return key;
  },

  /**
   * Yuklab olish URL'i olish (1 soat amal qiladi)
   */
  async getDownloadUrl(key: string, expiresSeconds = 3600): Promise<PresignedUrl> {
    return getStorage().getPresignedUrl(key, expiresSeconds);
  },

  /**
   * Report JSON o'qish
   */
  async readJson(key: string): Promise<object | null> {
    try {
      const buffer = await getStorage().download(key);
      return JSON.parse(buffer.toString());
    } catch {
      return null;
    }
  },

  /**
   * Report fayllarini o'chirish (scan o'chirilganda)
   */
  async deleteReport(scanId: string): Promise<void> {
    await Promise.allSettled([
      getStorage().delete(`reports/${scanId}/report.json`),
      getStorage().delete(`reports/${scanId}/report.pdf`),
    ]);
  },
};

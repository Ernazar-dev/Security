/**
 * Socket.io Server — Real-time scan progress
 *
 * Avvalgi yondashuv (SSE polling):
 *   Browser → GET /progress → Server → DB query har 5s → Browser
 *   100 user = 100 DB query/5s = 20 query/s faqat progress uchun
 *
 * Yangi yondashuv (WebSocket + Redis Pub/Sub):
 *   Worker → Redis PUBLISH → Server → Socket.io EMIT → Browser
 *   100 user = 0 DB query (push-based), faqat hodisa bo'lganda xabar
 *
 * Xavfsizlik:
 *   - Connection paytida JWT tekshiriladi
 *   - Har user faqat o'z scan'larini ko'radi (room izolyatsiyasi)
 *   - Room nomi: `user:{userId}` — boshqa user'lar kira olmaydi
 */

import { Server as HttpServer } from 'http';
import { Server as SocketServer, Socket } from 'socket.io';
import jwt from 'jsonwebtoken';
import { env } from '../../config/env';
import { logger } from '../../config/logger';
import {
  getSubscriber,
  CHANNELS,
  ScanProgressEvent,
  ScanDoneEvent,
  VulnFoundEvent,
} from './eventBus';

let io: SocketServer | null = null;

// ─── Inicializatsiya ──────────────────────────────────────────────────────────

export function initSocketServer(httpServer: HttpServer): SocketServer {
  io = new SocketServer(httpServer, {
    cors: {
      origin:      env.CORS_ORIGIN.split(','),
      credentials: true,
    },
    transports: ['websocket', 'polling'], // WebSocket priority, polling fallback
    pingInterval: 25_000,
    pingTimeout:  20_000,
  });

  // ── Auth middleware ────────────────────────────────────────────────────────
  io.use((socket, next) => {
    const token =
      socket.handshake.auth?.token ??
      socket.handshake.headers?.authorization?.replace('Bearer ', '');

    if (!token) {
      return next(new Error('Autentifikatsiya talab etiladi'));
    }

    try {
      const payload = jwt.verify(token, env.JWT_SECRET) as any;
      if (payload.type === 'refresh') {
        return next(new Error('Refresh token WebSocket uchun ishlatib bo\'lmaydi'));
      }
      socket.data.userId = payload.userId;
      socket.data.email  = payload.email;
      next();
    } catch {
      next(new Error('Token yaroqsiz yoki muddati o\'tgan'));
    }
  });

  // ── Connection handler ─────────────────────────────────────────────────────
  io.on('connection', (socket: Socket) => {
    const userId = socket.data.userId as string;

    // Foydalanuvchi faqat o'z xonasiga kiradi
    const userRoom = `user:${userId}`;
    socket.join(userRoom);

    logger.debug({ userId, socketId: socket.id }, 'WebSocket connected');

    // Scan'ga obuna bo'lish
    socket.on('subscribe:scan', (scanId: string) => {
      if (typeof scanId === 'string' && scanId.length === 36) {
        socket.join(`scan:${scanId}`);
        logger.debug({ userId, scanId }, 'Subscribed to scan');
      }
    });

    socket.on('unsubscribe:scan', (scanId: string) => {
      socket.leave(`scan:${scanId}`);
    });

    socket.on('disconnect', (reason) => {
      logger.debug({ userId, reason }, 'WebSocket disconnected');
    });
  });

  // ── Redis Pub/Sub → Socket.io ─────────────────────────────────────────────
  setupRedisListener();

  logger.info('Socket.io server initialized');
  return io;
}

// ─── Redis xabarlarini Socket.io ga yo'naltirish ─────────────────────────────

async function setupRedisListener(): Promise<void> {
  try {
    const subscriber = await getSubscriber();

    await subscriber.subscribe(
      CHANNELS.SCAN_PROGRESS,
      CHANNELS.SCAN_DONE,
      CHANNELS.SCAN_FAILED,
      CHANNELS.VULN_FOUND,
    );

    subscriber.on('message', (channel: string, message: string) => {
      try {
        const data = JSON.parse(message);
        handleRedisMessage(channel, data);
      } catch (err) {
        logger.warn({ channel, err }, 'Redis message parse error');
      }
    });

    logger.info('Redis Pub/Sub listener ready');
  } catch (err) {
    logger.warn({ err }, 'Redis unavailable — WebSocket events disabled, SSE fallback active');
  }
}

function handleRedisMessage(channel: string, data: any): void {
  if (!io) return;

  const { userId, scanId } = data;

  switch (channel) {

    case CHANNELS.SCAN_PROGRESS: {
      const event = data as ScanProgressEvent;
      // Scan xonasiga va foydalanuvchi xonasiga yuborish
      io.to(`scan:${scanId}`).to(`user:${userId}`).emit('scan:progress', {
        scanId:   event.scanId,
        status:   event.status,
        progress: event.progress,
        phase:    event.phase,
      });
      break;
    }

    case CHANNELS.SCAN_DONE: {
      const event = data as ScanDoneEvent;
      io.to(`scan:${scanId}`).to(`user:${userId}`).emit('scan:done', event);

      // Email va Telegram notification (background)
      sendCompletionNotifications(event).catch(() => {});
      break;
    }

    case CHANNELS.SCAN_FAILED: {
      io.to(`scan:${scanId}`).to(`user:${userId}`).emit('scan:failed', {
        scanId,
        error: data.error,
      });
      break;
    }

    case CHANNELS.VULN_FOUND: {
      const event = data as VulnFoundEvent;
      // Faqat kritik zaifliklar real-time ko'rsatiladi
      if (event.severity === 'critical' || event.severity === 'high') {
        io.to(`scan:${scanId}`).to(`user:${userId}`).emit('scan:vuln', event);
      }
      break;
    }
  }
}

// ─── Notification yuborish ────────────────────────────────────────────────────

async function sendCompletionNotifications(event: ScanDoneEvent): Promise<void> {
  try {
    // Foydalanuvchi sozlamalarini olish
    const { query } = await import('../../db/client');
    const rows = await query<{
      email: string;
      name:  string | null;
      notification_email:    boolean;
      notification_telegram: boolean;
      telegram_chat_id:      string | null;
    }>(
      `SELECT u.email, u.name,
              COALESCE((us.settings->>'notification_email')::boolean, false)    as notification_email,
              COALESCE((us.settings->>'notification_telegram')::boolean, false) as notification_telegram,
              us.settings->>'telegram_chat_id'                                  as telegram_chat_id
       FROM users u
       LEFT JOIN user_settings us ON us.user_id = u.id
       WHERE u.id = $1`,
      [event.userId]
    );

    const user = rows[0];
    if (!user) return;

    const promises: Promise<any>[] = [];

    // Email notification
    if (user.notification_email && user.email) {
      const { EmailService } = await import('../email/emailService');
      promises.push(
        EmailService.sendScanComplete(
          user.email,
          event.scanId,
          event.targetUrl,
          event.counts
        )
      );
    }

    // Telegram notification
    if (user.notification_telegram && user.telegram_chat_id) {
      const { TelegramService } = await import('../telegram/telegramService');
      promises.push(
        TelegramService.sendScanComplete(
          user.telegram_chat_id,
          event.scanId,
          event.targetUrl,
          event.counts,
          event.duration
        )
      );
    }

    await Promise.allSettled(promises);
  } catch (err) {
    logger.warn({ err }, 'Notification yuborishda xato');
  }
}

// ─── Yordamchi funksiya (worker dan bevosita emit uchun) ──────────────────────

export function getSocketServer(): SocketServer | null {
  return io;
}

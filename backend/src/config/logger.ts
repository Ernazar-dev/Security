import pino from 'pino';
import { env } from './env';

export const logger = pino({
  level: env.NODE_ENV === 'production' ? 'info' : 'debug',
  transport: env.NODE_ENV !== 'production'
    ? { target: 'pino-pretty', options: { colorize: true, translateTime: 'HH:MM:ss' } }
    : undefined,
  base: { service: 'ai-security-copilot' },
});

export const dbLogger        = logger.child({ module: 'db' });
export const queueLogger     = logger.child({ module: 'queue' });
export const scanLogger      = logger.child({ module: 'scanner' });
export const aiLogger        = logger.child({ module: 'ai' });
export const apiLogger       = logger.child({ module: 'api' });

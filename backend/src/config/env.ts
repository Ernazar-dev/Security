import { cleanEnv, str, num, bool } from 'envalid';

export const env = cleanEnv(process.env, {
  // Server
  NODE_ENV:     str({ choices: ['development', 'production', 'test'], default: 'development' }),
  PORT:         num({ default: 3000 }),

  // Database
  DATABASE_URL: str({ docs: 'PostgreSQL connection string' }),

  // Redis
  REDIS_URL:    str({ default: 'redis://localhost:6379' }),

  // Auth
  JWT_SECRET:        str({ docs: 'Secret key for JWT signing — use a long random string in production' }),
  JWT_EXPIRES_IN:    str({ default: '1h' }),           // Qisqartildi: 7d → 1h (xavfsizroq)
  REFRESH_SECRET:    str({ default: '' }),              // Refresh token uchun alohida secret
  REFRESH_EXPIRES_IN: str({ default: '30d' }),

  // AI
  ANTHROPIC_API_KEY: str({ docs: 'Anthropic API key for vulnerability analysis' }),

  // Security
  CORS_ORIGIN:          str({ default: 'http://localhost:5173' }),
  RATE_LIMIT_WINDOW_MS: num({ default: 15 * 60 * 1000 }),
  RATE_LIMIT_MAX:       num({ default: 100 }),

  // Scan limits
  MAX_SCAN_DEPTH:    num({ default: 3 }),
  MAX_PAGES_PER_SCAN: num({ default: 50 }),
  SCAN_TIMEOUT_MS:   num({ default: 5 * 60 * 1000 }),

  // Worker
  WORKER_CONCURRENCY: num({ default: 1 }),   // Production'da 2-3 qilish mumkin

  // Callback server (OOB: SSRF, Blind XSS, XXE uchun)
  CALLBACK_HOST: str({ default: '127.0.0.1' }),
  CALLBACK_PORT: num({ default: 8899 }),
  CALLBACK_PUBLIC_URL: str({ default: '' }),

  // Email (password reset va notifications)
  SMTP_HOST:    str({ default: '' }),
  SMTP_PORT:    num({ default: 587 }),
  SMTP_USER:    str({ default: '' }),
  SMTP_PASS:    str({ default: '' }),
  SMTP_SECURE:  str({ default: 'false' }),
  SMTP_FROM:    str({ default: '"AI Security Copilot" <noreply@securitycopilot.uz>' }),
  FRONTEND_URL: str({ default: 'http://localhost:5173' }),

  ENCRYPTION_KEY: str({ default: '' }),

  TELEGRAM_BOT_TOKEN: str({ default: '' }),

  STORAGE_TYPE:       str({ choices: ['local', 'minio', 's3'], default: 'local' }),
  LOCAL_STORAGE_PATH: str({ default: '' }),
  MINIO_ENDPOINT:     str({ default: 'localhost' }),
  MINIO_PORT:         num({ default: 9000 }),
  MINIO_USE_SSL:      str({ default: 'false' }),
  MINIO_ACCESS_KEY:   str({ default: '' }),
  MINIO_SECRET_KEY:   str({ default: '' }),
  MINIO_BUCKET:       str({ default: 'security-copilot' }),
  MINIO_REGION:       str({ default: 'us-east-1' }),
});

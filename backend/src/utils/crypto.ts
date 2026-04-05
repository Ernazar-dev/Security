
import * as crypto from 'crypto';

const ALGO     = 'aes-256-gcm';
const IV_LEN   = 12;  // GCM recommended IV size
const TAG_LEN  = 16;

function getKey(): Buffer {
  const secret = process.env.ENCRYPTION_KEY || process.env.JWT_SECRET || '';
  if (!secret) throw new Error('ENCRYPTION_KEY yoki JWT_SECRET sozlanmagan');
  // 32 byte key uchun SHA-256
  return crypto.createHash('sha256').update(secret).digest();
}

/**
 * Matnni shifrlash → base64 string
 * Format: iv(12b) + tag(16b) + ciphertext — barchasi base64
 */
export function encrypt(plaintext: string): string {
  const key = getKey();
  const iv  = crypto.randomBytes(IV_LEN);
  const cipher = crypto.createCipheriv(ALGO, key, iv) as crypto.CipherGCM;

  const encrypted = Buffer.concat([
    cipher.update(plaintext, 'utf8'),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();

  // iv + tag + ciphertext → base64
  return Buffer.concat([iv, tag, encrypted]).toString('base64');
}

/**
 * base64 stringni eshifrlash → asl matn
 */
export function decrypt(ciphertext: string): string {
  const key  = getKey();
  const buf  = Buffer.from(ciphertext, 'base64');

  const iv         = buf.subarray(0, IV_LEN);
  const tag        = buf.subarray(IV_LEN, IV_LEN + TAG_LEN);
  const encrypted  = buf.subarray(IV_LEN + TAG_LEN);

  const decipher = crypto.createDecipheriv(ALGO, key, iv) as crypto.DecipherGCM;
  decipher.setAuthTag(tag);

  return decipher.update(encrypted) + decipher.final('utf8');
}

/**
 * Scan config dagi credentials ni shifrlash/eshifrlash
 * Faqat password field shifrlangdi — username ochiq qoladi (log uchun)
 */
export function encryptCredentials(config: Record<string, any>): Record<string, any> {
  if (!config.credentials?.password) return config;

  return {
    ...config,
    credentials: {
      ...config.credentials,
      password:   encrypt(config.credentials.password),
      _encrypted: true,   // flag — keyinchalik eshifrlash uchun
    },
  };
}

export function decryptCredentials(config: Record<string, any>): Record<string, any> {
  if (!config.credentials?._encrypted || !config.credentials?.password) return config;

  try {
    return {
      ...config,
      credentials: {
        ...config.credentials,
        password:   decrypt(config.credentials.password),
        _encrypted: false,
      },
    };
  } catch {
    // Eshifrlash xatosi — parol buzilgan yoki kalit o'zgargan
    return {
      ...config,
      credentials: {
        ...config.credentials,
        password: '',  // xavfsiz default
      },
    };
  }
}

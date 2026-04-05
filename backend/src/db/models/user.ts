import { query } from '../client';
import bcrypt from 'bcryptjs';
import { v4 as uuidv4 } from 'uuid';

export interface User {
  id: string;
  email: string;
  name?: string;
  password_hash: string;
  plan: 'free' | 'pro' | 'enterprise';
  api_key: string;
  anthropic_key?: string | null;
  ai_mode: 'free' | 'byok' | 'premium';
  onboarding_done: boolean;
  terms_accepted_at?: string | null;
  is_suspended: boolean;
  created_at: Date;
  updated_at: Date;
}

export interface PublicUser extends Omit<User, 'password_hash'> {}

export const UserModel = {

  async create(email: string, password: string, name?: string): Promise<PublicUser> {
    const password_hash = await bcrypt.hash(password, 12);
    const rows = await query<User>(
      `INSERT INTO users (id, email, name, password_hash)
       VALUES ($1, $2, $3, $4)
       RETURNING *`,
      [uuidv4(), email.toLowerCase().trim(), name ?? null, password_hash]
    );
    return UserModel.toPublic(rows[0]);
  },

  async findById(id: string): Promise<PublicUser | null> {
    const rows = await query<User>('SELECT * FROM users WHERE id = $1', [id]);
    return rows[0] ? UserModel.toPublic(rows[0]) : null;
  },

  async findByEmail(email: string): Promise<User | null> {
    const rows = await query<User>(
      'SELECT * FROM users WHERE email = $1',
      [email.toLowerCase().trim()]
    );
    return rows[0] ?? null;
  },

  async findByApiKey(apiKey: string): Promise<PublicUser | null> {
    const rows = await query<User>(
      'SELECT * FROM users WHERE api_key = $1',
      [apiKey]
    );
    return rows[0] ? UserModel.toPublic(rows[0]) : null;
  },

  async verifyPassword(user: User, password: string): Promise<boolean> {
    return bcrypt.compare(password, user.password_hash);
  },

  async setAiMode(userId: string, mode: 'free' | 'byok' | 'premium'): Promise<void> {
    await query('UPDATE users SET ai_mode = $1 WHERE id = $2', [mode, userId]);
  },

  async acceptTerms(userId: string, clientIp?: string): Promise<void> {
    await query(
      'UPDATE users SET terms_accepted_at = now(), terms_ip = $2 WHERE id = $1',
      [userId, clientIp ?? null]
    );
  },

  async suspend(userId: string, reason: string): Promise<void> {
    await query(
      'UPDATE users SET is_suspended = true, suspension_reason = $2 WHERE id = $1',
      [userId, reason]
    );
  },

  async setOnboardingDone(userId: string): Promise<void> {
    await query('UPDATE users SET onboarding_done = true WHERE id = $1', [userId]);
  },

  async saveAnthropicKey(userId: string, key: string | null): Promise<void> {
    await query(
      'UPDATE users SET anthropic_key = $1 WHERE id = $2',
      [key, userId]
    );
  },

  async getAnthropicKey(userId: string): Promise<string | null> {
    const rows = await query<{ anthropic_key: string | null }>(
      'SELECT anthropic_key FROM users WHERE id = $1',
      [userId]
    );
    const stored = rows[0]?.anthropic_key ?? null;
    if (!stored) return null;
    // Shifrlangan kalitni eshifrlash
    try {
      const { decrypt } = await import('../../utils/crypto');
      return decrypt(stored);
    } catch {
      return null; // Eski shifrsiz kalit yoki xato — null qaytaramiz
    }
  },

  async rotateApiKey(userId: string): Promise<string> {
    const rows = await query<{ api_key: string }>(
      `UPDATE users
       SET api_key = encode(gen_random_bytes(32), 'hex')
       WHERE id = $1
       RETURNING api_key`,
      [userId]
    );
    return rows[0].api_key;
  },

  // Never return password_hash to the API layer
  toPublic(user: User): PublicUser {
    const { password_hash, ...publicUser } = user;
    return publicUser;
  },
};

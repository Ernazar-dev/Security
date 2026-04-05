import { query, withTransaction } from '../client';
import { v4 as uuidv4 } from 'uuid';

// ─── Types ────────────────────────────────────────────────────────────────────

export type ScanStatus =
  | 'queued' | 'discovering' | 'interacting'
  | 'scanning' | 'analyzing' | 'reporting'
  | 'done' | 'failed';

export interface Scan {
  id: string;
  user_id: string;
  target_type: 'url' | 'git';
  target_url?: string;
  target_repo?: string;
  status: ScanStatus;
  config: Record<string, any>;
  error_message?: string;
  progress: number;
  started_at?: Date;
  completed_at?: Date;
  created_at: Date;
}

export interface CreateScanInput {
  userId: string;
  targetType: 'url' | 'git';
  targetUrl?: string;
  targetRepo?: string;
  config?: Record<string, any>;
}

// ─── Model ────────────────────────────────────────────────────────────────────

export const ScanModel = {

  async create(input: CreateScanInput): Promise<Scan> {
    const rows = await query<Scan>(
      `INSERT INTO scans (id, user_id, target_type, target_url, target_repo, config)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING *`,
      [
        uuidv4(),
        input.userId,
        input.targetType,
        input.targetUrl ?? null,
        input.targetRepo ?? null,
        JSON.stringify(input.config ?? {}),
      ]
    );
    return rows[0];
  },

  async findById(id: string): Promise<Scan | null> {
    const rows = await query<Scan>(
      'SELECT * FROM scans WHERE id = $1',
      [id]
    );
    return rows[0] ?? null;
  },

  // Enforce user ownership — never expose other users' scans
  async findByIdAndUser(id: string, userId: string): Promise<Scan | null> {
    const rows = await query<Scan>(
      'SELECT * FROM scans WHERE id = $1 AND user_id = $2',
      [id, userId]
    );
    return rows[0] ?? null;
  },

  async findByUser(
    userId: string,
    limit = 20,
    offset = 0
  ): Promise<{ scans: Scan[]; total: number }> {
    const [scans, countRows] = await Promise.all([
      query<Scan>(
        `SELECT * FROM scans WHERE user_id = $1
         ORDER BY created_at DESC LIMIT $2 OFFSET $3`,
        [userId, limit, offset]
      ),
      query<{ count: string }>(
        'SELECT COUNT(*) FROM scans WHERE user_id = $1',
        [userId]
      ),
    ]);
    return { scans, total: parseInt(countRows[0].count, 10) };
  },

  async updateStatus(
    id: string,
    status: ScanStatus,
    extra: { progress?: number; errorMessage?: string } = {}
  ): Promise<Scan> {
    const rows = await query<Scan>(
      `UPDATE scans
       SET status = $2,
           progress = COALESCE($3, progress),
           error_message = COALESCE($4, error_message),
           started_at = CASE WHEN $2 = 'discovering' THEN now() ELSE started_at END,
           completed_at = CASE WHEN $2 IN ('done','failed') THEN now() ELSE completed_at END
       WHERE id = $1
       RETURNING *`,
      [id, status, extra.progress ?? null, extra.errorMessage ?? null]
    );
    return rows[0];
  },

  async delete(id: string, userId: string): Promise<boolean> {
    const rows = await query<{ id: string }>(
      'DELETE FROM scans WHERE id = $1 AND user_id = $2 RETURNING id',
      [id, userId]
    );
    return rows.length > 0;
  },
};

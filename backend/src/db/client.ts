import { Pool, PoolClient } from 'pg';
import { env } from '../config/env';
import { dbLogger } from '../config/logger';

// Single pool shared across the entire application
const pool = new Pool({
  connectionString: env.DATABASE_URL,
  max: 20,               // max connections in pool
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 2_000,
});

pool.on('error', (err) => {
  dbLogger.error({ err }, 'Unexpected PostgreSQL pool error');
});

pool.on('connect', () => {
  dbLogger.debug('New DB connection established');
});

export async function query<T = any>(
  sql: string,
  params?: any[]
): Promise<T[]> {
  const start = Date.now();
  try {
    const result = await pool.query(sql, params);
    dbLogger.debug({ sql: sql.slice(0, 80), ms: Date.now() - start }, 'Query executed');
    return result.rows as T[];
  } catch (err) {
    dbLogger.error({ err, sql: sql.slice(0, 80) }, 'Query failed');
    throw err;
  }
}

export async function withTransaction<T>(
  fn: (client: PoolClient) => Promise<T>
): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK');
    dbLogger.error({ err }, 'Transaction rolled back');
    throw err;
  } finally {
    client.release();
  }
}

export async function checkDbConnection(): Promise<void> {
  const rows = await query<{ now: Date }>('SELECT NOW()');
  dbLogger.info({ time: rows[0].now }, 'Database connection verified');
}

export default pool;

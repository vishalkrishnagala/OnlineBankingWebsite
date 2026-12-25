import fs from 'node:fs';
import pg from 'pg';
import { PGlite } from '@electric-sql/pglite';

const schema = fs.readFileSync(new URL('./schema.sql', import.meta.url), 'utf8');
const url = process.env.DATABASE_URL;
if (!url && process.env.NODE_ENV === 'production') throw new Error('DATABASE_URL is required in production');

let run, transaction;
if (url) {
  // Real Postgres (Supabase: use the "Session pooler" connection string).
  const local = ['localhost', '127.0.0.1'].includes(new URL(url).hostname);
  const ca = process.env.DATABASE_CA && fs.readFileSync(process.env.DATABASE_CA, 'utf8');
  const pool = new pg.Pool({ connectionString: url, ssl: local ? false : { rejectUnauthorized: true, ca },
    onConnect: c => c.query('SET search_path = paylum') });
  await pool.query(`SELECT pg_advisory_xact_lock(1); ${schema}`); // servers starting together take turns
  run = (sql, params) => pool.query(sql, params);
  transaction = async fn => {
    const c = await pool.connect();
    try {
      await c.query('BEGIN');
      const out = await fn((sql, params) => c.query(sql, params));
      await c.query('COMMIT');
      return out;
    } catch (e) { await c.query('ROLLBACK'); throw e; } finally { c.release(); }
  };
} else {
  // Embedded Postgres, stored in ./data. No setup needed for local use.
  const dir = process.env.DATA_DIR ?? 'data';
  fs.mkdirSync(dir, { recursive: true });
  const lite = await PGlite.create(`${dir}/pg`);
  await lite.exec(schema);
  run = (sql, params) => lite.query(sql, params);
  transaction = fn => lite.transaction(t => fn((sql, params) => t.query(sql, params)));
  for (const s of ['SIGINT', 'SIGTERM']) process.on(s, async () => { await lite.close(); process.exit(0); });
}

/** Run one query and return its rows. Inside tx(), use the function you are handed, never this one. */
export const query = async (sql, params) => (await run(sql, params)).rows;
export const tx = fn => transaction(q => fn(async (sql, params) => (await q(sql, params)).rows));

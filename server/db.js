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
  const lost = e => console.error('Database connection lost:', e.message); // unhandled, this would stop the server; the pool reconnects
  const pool = new pg.Pool({ connectionString: url, connectionTimeoutMillis: 10_000, ssl: local ? false : { rejectUnauthorized: true, ca },
    onConnect: c => { c.on('error', lost); return c.query('SET search_path = paylum'); } });
  pool.on('error', lost);
  await pool.query(`SELECT pg_advisory_xact_lock(1); ${schema}`); // servers starting together take turns
  run = (sql, params) => pool.query(sql, params);
  transaction = async fn => {
    const c = await pool.connect();
    let broken;
    try {
      await c.query('BEGIN');
      const out = await fn((sql, params) => c.query(sql, params));
      await c.query('COMMIT');
      return out;
    } catch (e) { await c.query('ROLLBACK').catch(err => { broken = err; }); throw e; } finally { c.release(broken); }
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
export async function tx(fn) {
  const committed = []; // work that must not happen if the transaction is rolled back
  const out = await transaction(q => {
    const run = async (sql, params) => (await q(sql, params)).rows;
    run.afterCommit = job => committed.push(job);
    return fn(run);
  });
  for (const job of committed) {
    try { job(); } catch (e) { console.error('After-commit work failed:', e.message); } // already committed, so do not report failure
  }
  return out;
}

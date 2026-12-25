import { query } from './db.js';

/** express-rate-limit store in the database, so limits survive a restart and are shared by every server. */
export class DbStore {
  constructor(name) { this.prefix = `${name}:`; }
  init({ windowMs }) { this.windowMs = windowMs; }
  async increment(key) {
    const [r] = await query(`INSERT INTO rate_limits AS r (key,hits,reset_at) VALUES($1,1,now() + $2 * interval '1 millisecond')
      ON CONFLICT (key) DO UPDATE SET hits=CASE WHEN r.reset_at <= now() THEN 1 ELSE r.hits+1 END,
        reset_at=CASE WHEN r.reset_at <= now() THEN EXCLUDED.reset_at ELSE r.reset_at END
      RETURNING hits, reset_at`, [this.prefix + key, this.windowMs]);
    return { totalHits: r.hits, resetTime: r.reset_at };
  }
  async decrement(key) { await query('UPDATE rate_limits SET hits=hits-1 WHERE key=$1 AND hits > 0', [this.prefix + key]); }
  async resetKey(key) { await query('DELETE FROM rate_limits WHERE key=$1', [this.prefix + key]); }
}

const sweep = async () => {
  await query('DELETE FROM rate_limits WHERE reset_at < now()');
  await query('DELETE FROM captchas WHERE expires_at < now()');
  await query("DELETE FROM trusted_devices WHERE last_used < now() - interval '180 days'");
};
setInterval(() => sweep().catch(e => console.error('Cleanup failed:', e.message)), 60 * 60_000).unref();

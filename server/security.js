import fs from 'node:fs';
import { createCipheriv, createDecipheriv, createHash, createHmac, hkdfSync, randomBytes, randomInt,
  randomUUID, scrypt as scryptCb, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { query, tx } from './db.js';
import { passkeyChallenge, verifyPasskey } from './passkeys.js';
import { copiedHashes, copyAudit } from './witness.js';

export const PROD = process.env.NODE_ENV === 'production';
const scrypt = promisify(scryptCb);

export class HttpError extends Error {
  constructor(status, message, extra) { super(message); this.status = status; this.extra = extra; }
}
export const fail = (message, status = 400) => { throw new HttpError(status, message); };

/* ---------- keys: one master key, one derived key per use ---------- */
function masterKey() {
  if (process.env.APP_KEY) {
    if (!/^[0-9a-f]{64}$/i.test(process.env.APP_KEY)) throw new Error('APP_KEY must be 64 hex characters');
    return process.env.APP_KEY;
  }
  if (PROD || process.env.DATABASE_URL) throw new Error('APP_KEY is required with a real database');
  const file = `${process.env.DATA_DIR ?? 'data'}/dev.key`;
  if (!fs.existsSync(file)) fs.writeFileSync(file, randomBytes(32).toString('hex'), { mode: 0o600 });
  return fs.readFileSync(file, 'utf8');
}
const master = Buffer.from(masterKey(), 'hex');
const derive = label => Buffer.from(hkdfSync('sha256', master, '', `paylum:${label}`, 32));
const keys = { data: derive('data'), otp: derive('otp'), audit: derive('audit'), lookup: derive('lookup') };

const hmac = (key, text) => createHmac('sha256', key).update(text).digest('hex');
const same = (a, b) => timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
export const lookupHash = text => hmac(keys.lookup, text);

/* ---------- AES-256-GCM for Aadhaar and PAN; `context` ties a value to its owner and column ---------- */
export function encrypt(text, context) {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', keys.data, iv).setAAD(Buffer.from(context));
  const body = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), body]).toString('base64');
}
export function decrypt(value, context) {
  const b = Buffer.from(value, 'base64');
  const d = createDecipheriv('aes-256-gcm', keys.data, b.subarray(0, 12), { authTagLength: 16 })
    .setAAD(Buffer.from(context)).setAuthTag(b.subarray(12, 28));
  return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8');
}

/* ---------- passwords ---------- */
const COST = { N: 2 ** 17, r: 8, p: 1, maxmem: 256 * 1024 * 1024 };
export async function hashPassword(password) {
  const salt = randomBytes(16);
  return `${salt.toString('hex')}:${(await scrypt(password, salt, 32, COST)).toString('hex')}`;
}
const dummy = await hashPassword(randomUUID());
/** Always does the same work, so response time does not reveal whether the user exists. */
export async function checkPassword(password, stored) {
  const [salt, hash] = (stored ?? dummy).split(':');
  const ok = same((await scrypt(password, Buffer.from(salt, 'hex'), 32, COST)).toString('hex'), hash);
  return ok && Boolean(stored);
}
export async function requireStrongPassword(password) {
  if (typeof password !== 'string' || password.length < 10 || password.length > 128)
    fail('Password must be 10 to 128 characters.');
  // Have I Been Pwned: only the first 5 characters of the SHA-1 leave this server.
  const sha = createHash('sha1').update(password).digest('hex').toUpperCase();
  let list = '';
  try {
    const r = await fetch(`https://api.pwnedpasswords.com/range/${sha.slice(0, 5)}`,
      { headers: { 'Add-Padding': 'true' }, signal: AbortSignal.timeout(2500) });
    if (r.ok) list = await r.text();
  } catch { /* service down: the length rule still applies */ }
  const hit = list.split('\r\n').find(l => l.startsWith(sha.slice(5)));
  if (hit && Number(hit.split(':')[1]) > 0)
    fail('This password has appeared in a known data breach. Please choose another.');
}

/* ---------- audit log: each row's hash covers the row before it ---------- */
const auditHash = (prev, r) =>
  hmac(keys.audit, JSON.stringify([prev, r.user_id, r.event, r.detail, r.ip, r.device, new Date(r.at).toISOString()]));

export async function audit(q, req, userId, event, detail = '') {
  await q('SELECT pg_advisory_xact_lock(hashtext($1))', [userId]);
  const [last] = await q('SELECT hash FROM audit_log WHERE user_id=$1 ORDER BY seq DESC LIMIT 1', [userId]);
  const row = { user_id: userId, event, detail, ip: req.ip, device: device(req), at: new Date().toISOString() };
  const hash = auditHash(last?.hash ?? '', row);
  await q('INSERT INTO audit_log(user_id,event,detail,ip,device,at,hash) VALUES($1,$2,$3,$4,$5,$6,$7)',
    [userId, event, detail, row.ip, row.device, row.at, hash]);
  q.afterCommit(() => copyAudit({ ...row, hash }));
}
// shortcut: re-checks the user's whole chain on each view, add checkpoints if histories reach ~100k rows
export async function auditIntact(userId) {
  let prev = '';
  const missing = new Set(copiedHashes(userId)); // read first, so an entry added meanwhile is not reported
  for (const r of await query('SELECT * FROM audit_log WHERE user_id=$1 ORDER BY seq', [userId])) {
    if (r.hash !== auditHash(prev, r)) return false;
    prev = r.hash;
    missing.delete(prev);
  }
  return missing.size === 0; // the chain alone cannot show that its newest entries were deleted, the copy can
}
export const device = req => (req.get('user-agent') ?? 'unknown').slice(0, 200);
export const addAlert = (q, userId, message) => q('INSERT INTO alerts(user_id,message) VALUES($1,$2)', [userId, message]);

/* ---------- sessions ---------- */
const COOKIE = PROD ? '__Host-paylum' : 'paylum';
const cookieOptions = { httpOnly: true, sameSite: 'strict', secure: PROD, path: '/' };
const readCookie = (req, name) => req.headers.cookie?.split('; ').find(c => c.startsWith(`${name}=`))?.slice(name.length + 1);
const sha256 = t => createHash('sha256').update(t).digest('hex');

export async function startSession(q, req, res, { userId = null, walletId = null }) {
  const token = randomBytes(32).toString('base64url');
  await q('DELETE FROM sessions WHERE created_at < now() - interval \'8 hours\'');
  await q('INSERT INTO sessions(id,user_id,wallet_id,ip,user_agent) VALUES($1,$2,$3,$4,$5)',
    [sha256(token), userId, walletId, req.ip, device(req)]);
  res.cookie(COOKIE, token, cookieOptions);
}
export async function endSession(req, res) {
  if (req.session) await query('DELETE FROM sessions WHERE id=$1', [req.session.id]);
  res.clearCookie(COOKIE, cookieOptions);
}
/** 15 minutes idle, 8 hours in total. */
export async function loadSession(req, _res, next) {
  const token = readCookie(req, COOKIE);
  if (token) [req.session] = await query(
    `UPDATE sessions SET last_seen=now() WHERE id=$1 AND last_seen > now() - interval '15 minutes'
       AND created_at > now() - interval '8 hours' RETURNING *`, [sha256(token)]);
  next();
}
export const requireUser = (req, _res, next) =>
  next(req.session?.user_id ? undefined : new HttpError(401, 'Session expired. Please login again.'));

/* ---------- trusted devices: a browser that has completed a full login before ---------- */
const DEVICE_COOKIE = `${COOKIE}-device`;
export async function trustedDevice(req, userId = null) {
  const token = readCookie(req, DEVICE_COOKIE);
  return token && (await query('SELECT id, locked_until > now() AS locked FROM trusted_devices WHERE id=$1 AND user_id=$2', [sha256(token), userId]))[0];
}
export async function trustDevice(q, req, res, userId) {
  const old = readCookie(req, DEVICE_COOKIE);
  const known = old && (await q('SELECT 1 FROM trusted_devices WHERE id=$1', [sha256(old)])).length; // two customers can share a browser
  const token = known ? old : randomBytes(32).toString('base64url');
  await q(`INSERT INTO trusted_devices(id,user_id) VALUES($1,$2)
    ON CONFLICT (id,user_id) DO UPDATE SET failed_logins=0, locked_until=NULL, last_used=now()`, [sha256(token), userId]);
  res.cookie(DEVICE_COOKIE, token, { ...cookieOptions, maxAge: 180 * 24 * 60 * 60_000 });
}

/* ---------- one-time passwords ---------- */
export const OTP_SECONDS = 120;
const newCode = () => String(randomInt(1_000_000)).padStart(6, '0');
const codeHash = (id, code) => hmac(keys.otp, `${id}:${code}`);

async function deliver(email, code) {
  if (!PROD) console.log(`[dev] OTP for ${email}: ${code}`);
  const { EMAILJS_PUBLIC_KEY, EMAILJS_PRIVATE_KEY, EMAILJS_SERVICE_ID, EMAILJS_TEMPLATE_ID, EMAIL_OFF } = process.env;
  if (!EMAILJS_PUBLIC_KEY || EMAIL_OFF) return;
  const r = await fetch('https://api.emailjs.com/api/v1.0/email/send', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, signal: AbortSignal.timeout(10_000),
    body: JSON.stringify({ service_id: EMAILJS_SERVICE_ID, template_id: EMAILJS_TEMPLATE_ID, user_id: EMAILJS_PUBLIC_KEY,
      accessToken: EMAILJS_PRIVATE_KEY, template_params: { passcode: code, time: `${OTP_SECONDS} seconds`, email } }),
  });
  if (!r.ok) throw new Error(`EmailJS ${r.status}: ${await r.text()}`);
}
// Not awaited: waiting would make "address exists" slower than "address unknown".
const send = (email, code) => deliver(email, code).catch(e => console.error('OTP email failed:', e.message));

/** `real: false` creates a challenge nobody can pass, so unknown addresses look the same as known ones. */
export async function startOtp(req, purpose, email, payload, real = true) {
  await query("DELETE FROM otps WHERE created_at < now() - interval '1 hour'");
  // Mostly counted per sender, so a stranger cannot use up a customer's requests.
  const [n] = await query(`SELECT count(*)::int AS total, count(*) FILTER (WHERE ip=$3)::int AS mine
    FROM otps WHERE email=$1 AND purpose=$2 AND created_at > now() - interval '15 minutes'`, [email, purpose, req.ip]);
  if (n.mine >= (purpose === 'stepup' ? 15 : 5) || n.total >= 20) fail('Too many OTP requests. Please wait 15 minutes.', 429);
  const id = randomUUID(), code = newCode();
  await query(`INSERT INTO otps(id,purpose,email,code_hash,payload,deliver,expires_at,ip)
    VALUES($1,$2,$3,$4,$5,$6,now() + $7 * interval '1 second',$8)`,
    [id, purpose, email, codeHash(id, code), JSON.stringify(payload), real, OTP_SECONDS, req.ip]);
  if (real) send(email, code);
  return id;
}
/** Ask a known customer for proof: their passkey if they have one, otherwise an emailed OTP. Never a choice, or a phisher would pick the OTP. */
export async function startProof(req, purpose, { id, email }, payload) {
  const passkey = await passkeyChallenge(id);
  const otpId = await startOtp(req, purpose, email, { ...payload, userId: id, challenge: passkey?.challenge }, !passkey);
  return { otpId, passkey };
}
export const uuid = v => (typeof v === 'string' && /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(v) ? v : fail('Invalid request.'));

export async function resendOtp(id) {
  const code = newCode();
  const [o] = await query(`UPDATE otps SET code_hash=$2, sends=sends+1, expires_at=now() + $3 * interval '1 second'
    WHERE id=$1 AND sends < 3 AND created_at > now() - interval '15 minutes' RETURNING email, deliver`,
    [uuid(id), codeHash(id, code), OTP_SECONDS]);
  if (!o) fail('Too many OTP requests. Please start again.', 429);
  if (o.deliver) send(o.email, code);
}
const PROOF = { login: 'login', stepup: 'approval', reset: 'password reset', kid: 'child login' };
const logWrongOtp = (req, { purpose, payload }) => tx(async q => {
  await audit(q, req, payload.userId, 'OTP_FAILED', PROOF[purpose]);
  const [{ n }] = await q(`SELECT count(*)::int n FROM audit_log WHERE user_id=$1 AND event='OTP_FAILED' AND at > now() - interval '15 minutes'`, [payload.userId]);
  if (n % 3 === 0) await addAlert(q, payload.userId, `${n} wrong OTPs in 15 minutes (${PROOF[purpose]}). If this was not you, change your password and freeze your account.`);
}).catch(e => console.error('Could not log a wrong OTP:', e.message));

/** Five guesses in total (resending does not reset them), then the challenge is dead. */
export async function useOtp(req, id, purposes, code) {
  const [o] = await query(`UPDATE otps SET attempts=attempts+1
    WHERE id=$1 AND purpose = ANY($2) AND attempts < 5 AND expires_at > now() RETURNING *`, [uuid(id), purposes]);
  const ok = o && (o.payload.challenge ? await verifyPasskey(o.payload.userId, o.payload.challenge, code)
    : o.deliver && typeof code === 'string' && same(o.code_hash, codeHash(id, code)));
  // DELETE ... RETURNING makes it single-use even if two requests arrive together.
  if (!ok || !(await query('DELETE FROM otps WHERE id=$1 RETURNING id', [id])).length) {
    const logged = o?.payload.userId && logWrongOtp(req, o);
    if (o?.purpose === 'login' || o?.purpose === 'stepup') await logged; // elsewhere, waiting would reveal that the account exists
    fail(o?.payload.challenge ? 'Passkey not accepted. Please try again.' : 'Incorrect or expired OTP.');
  }
  return o;
}

/* ---------- step-up: an OTP that approves one exact request ---------- */
const actionOf = req => {
  const { otpId, otp, ...body } = req.body;
  return lookupHash(JSON.stringify([req.session.user_id, req.method, req.path, body]));
};
export async function otpApproved(req) {
  if (!req.body.otpId) return false;
  const o = await useOtp(req, req.body.otpId, ['stepup'], req.body.otp);
  if (o.payload.action !== actionOf(req)) fail('This OTP was issued for a different request.');
  return true;
}
export async function askStepUp(req, reason) {
  const [u] = await query('SELECT id, email FROM users WHERE id=$1', [req.session.user_id]);
  const { otpId, passkey } = await startProof(req, 'stepup', u, { action: actionOf(req) });
  throw new HttpError(403, reason, { stepUp: otpId, passkey });
}
/** Continue only if this exact request has been approved. */
export async function needApproval(req, reason) {
  if (!await otpApproved(req)) await askStepUp(req, reason);
}

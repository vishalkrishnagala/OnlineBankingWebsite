import { randomInt, randomUUID } from 'node:crypto';
import { Router } from 'express';
import { rateLimit } from 'express-rate-limit';
import svgCaptcha from 'svg-captcha';
import { query, tx } from './db.js';
import { DbStore } from './limits.js';
import { OTP_SECONDS, PROD, addAlert, audit, checkPassword, encrypt, endSession, fail, hashPassword, lookupHash,
  requireStrongPassword, resendOtp, startOtp, startProof, startSession, trustDevice, trustedDevice, useOtp, uuid } from './security.js';

export const auth = Router();
auth.use(rateLimit({
  store: new DbStore('auth'), windowMs: 15 * 60_000, limit: Number(process.env.AUTH_LIMIT ?? 40), standardHeaders: true, legacyHeaders: false,
  skip: req => req.method === 'GET' || req.path === '/logout',
  message: { error: 'Too many attempts. Please try again in 15 minutes.' },
}));

/* ---------- CAPTCHA: drawn on the server, answer never sent to the browser ---------- */
const captchaHash = (id, answer) => lookupHash(`captcha:${id}:${String(answer).trim().toLowerCase()}`);
auth.get('/captcha', async (_req, res) => {
  const { data, text } = svgCaptcha.create({ size: 6, noise: 2, color: true, inverse: true, width: 170, height: 44,
    fontSize: 46, ignoreChars: '0oO1iIlL', background: 'transparent' });
  const id = randomUUID();
  await query("INSERT INTO captchas(id,answer_hash,expires_at) VALUES($1,$2,now() + interval '5 minutes')", [id, captchaHash(id, text)]);
  if (!PROD) console.log(`[dev] CAPTCHA ${id}: ${text}`);
  res.json({ id, svg: data });
});
async function checkCaptcha({ captchaId, captcha }) {
  const [c] = await query('DELETE FROM captchas WHERE id=$1 RETURNING answer_hash, expires_at > now() AS live', [uuid(captchaId)]); // one try each
  if (!c?.live || captchaHash(captchaId, captcha) !== c.answer_hash) fail('Incorrect CAPTCHA.');
}

const match = (v, re, message) => (typeof v === 'string' && re.test(v.trim()) ? v.trim() : fail(message));
export const NAME = /^[\p{L}][\p{L}\p{M} .'-]{1,59}$/u;
export const emailOf = v => match(v, /^[^\s@<>"]{1,64}@[^\s@<>"]+\.[^\s@<>"]{2,}$/, 'Invalid email.').toLowerCase();
export const newAccountNumber = () => `201${randomInt(1e9, 1e10)}`;
export { match };

/* ---------- sign up ---------- */
auth.post('/signup', async (req, res) => {
  const b = req.body;
  await checkCaptcha(b);
  const id = randomUUID();
  const dob = match(b.dob, /^\d{4}-\d{2}-\d{2}$/, 'DOB required.');
  const adult = new Date(); adult.setFullYear(adult.getFullYear() - 18);
  if (!(new Date(dob) <= adult) || dob < '1900') fail('You must be 18+.');
  const aadhaar = match(b.aadhaar, /^[2-9]\d{11}$/, 'Aadhaar must be 12 digits and cannot start with 0 or 1.');
  const user = {
    id, dob,
    full_name: match(b.full_name, NAME, 'Invalid name.'),
    email: emailOf(b.email),
    phone: match(b.phone, /^[6-9]\d{9}$/, 'Phone must be 10 digits.'),
    gender: match(b.gender, /^(Male|Female|Other)$/, 'Gender required.'),
    account_type: match(b.account_type, /^(Savings|Current|Salary|Joint|Student)$/, 'Please select account type.'),
    aadhaar_enc: encrypt(aadhaar, `${id}:aadhaar`),
  };
  await requireStrongPassword(b.password);
  user.password_hash = await hashPassword(b.password);
  res.json({ otpId: await startOtp(req, 'signup', user.email, user), seconds: OTP_SECONDS });
});

/* ---------- sign in: password, then OTP ---------- */
auth.post('/login', async (req, res) => {
  await checkCaptcha(req.body);
  const email = emailOf(req.body.email), password = String(req.body.password ?? '').slice(0, 128);
  const [u] = await query('SELECT id, email, password_hash, locked_until > now() AS locked FROM users WHERE email=$1', [email]);
  const ok = await checkPassword(password, u?.password_hash);
  // Known browsers and all other devices are counted and locked separately, so a stranger cannot lock the owner out.
  const known = await trustedDevice(req, u?.id), locked = known ? known.locked : u?.locked;
  if (!ok || locked) {
    if (u && !locked) await tx(async q => {
      const [table, where, args] = known ? ['trusted_devices', 'user_id=$1 AND id=$2', [u.id, known.id]] : ['users', 'id=$1', [u.id]];
      const [r] = await q(`UPDATE ${table} SET failed_logins=failed_logins+1 WHERE ${where} RETURNING failed_logins n`, args);
      await audit(q, req, u.id, 'LOGIN_FAILED');
      if (!r || r.n < 5) return;
      await q(`UPDATE ${table} SET failed_logins=0, locked_until=now() + interval '15 minutes' WHERE ${where}`, args);
      await audit(q, req, u.id, 'ACCOUNT_LOCKED', `5 failed logins, ${known ? 'one known device' : 'all new devices'}`);
      await addAlert(q, u.id, `Login from ${known ? 'one of your devices' : 'new devices'} locked for 15 minutes after 5 failed attempts.`);
    });
    // One message for every case: wrong email, wrong password and locked must look the same.
    fail('Invalid email or password, or the account is temporarily locked.', 401);
  }
  res.json({ ...await startProof(req, 'login', u, {}), seconds: OTP_SECONDS });
});

/* ---------- children sign in with an OTP only ---------- */
auth.post('/kid', async (req, res) => {
  const email = emailOf(req.body.email);
  const [w] = await query('SELECT wallet_id, parent_user_id FROM kiddy_wallets WHERE child_email=$1', [email]);
  res.json({ otpId: await startOtp(req, 'kid', email, { walletId: w?.wallet_id, userId: w?.parent_user_id }, Boolean(w)), seconds: OTP_SECONDS });
});

auth.post('/otp/resend', async (req, res) => {
  await resendOtp(req.body.otpId);
  res.json({ seconds: OTP_SECONDS });
});

auth.post('/otp/verify', async (req, res) => {
  const { purpose, payload: p } = await useOtp(req, req.body.otpId, ['signup', 'login', 'kid'], req.body.otp);
  if (purpose === 'signup') {
    const accountNumber = newAccountNumber();
    await tx(async q => {
      const [created] = await q(`INSERT INTO users(id,full_name,email,phone,dob,gender,aadhaar_enc,password_hash)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT (email) DO NOTHING RETURNING id`,
        [p.id, p.full_name, p.email, p.phone, p.dob, p.gender, p.aadhaar_enc, p.password_hash]);
      // Safe to say here: the caller has just proved they own this inbox.
      if (!created) fail('This email already has a Paylum account. Please login.', 409);
      await q('INSERT INTO accounts(user_id,account_type,account_number) VALUES($1,$2,$3)', [p.id, p.account_type, accountNumber]);
      await audit(q, req, p.id, 'SIGNUP');
    });
    return res.json({ accountNumber });
  }
  if (purpose === 'kid') {
    await tx(q => startSession(q, req, res, { walletId: p.walletId }));
    return res.json({ ok: true });
  }
  const known = await trustedDevice(req, p.userId);
  await tx(async q => {
    const [before] = await q("SELECT 1 FROM audit_log WHERE user_id=$1 AND event='LOGIN' LIMIT 1", [p.userId]);
    await q('UPDATE users SET failed_logins=0, previous_login=last_login, last_login=now() WHERE id=$1', [p.userId]);
    await audit(q, req, p.userId, 'LOGIN');
    if (before && !known) await addAlert(q, p.userId, `New device login from ${req.ip}. If this was not you, freeze your account.`);
    await trustDevice(q, req, res, p.userId);
    await startSession(q, req, res, { userId: p.userId });
  });
  res.json({ ok: true });
});

/* ---------- forgot password ---------- */
auth.post('/reset', async (req, res) => {
  await checkCaptcha(req.body);
  const email = emailOf(req.body.email);
  const [u] = await query(`SELECT u.id FROM users u JOIN accounts a ON a.user_id=u.id
    WHERE u.email=$1 AND a.account_number=$2`, [email, String(req.body.account ?? '').trim()]);
  res.json({ otpId: await startOtp(req, 'reset', email, { userId: u?.id }, Boolean(u)), seconds: OTP_SECONDS });
});
auth.post('/reset/confirm', async (req, res) => {
  await requireStrongPassword(req.body.password);
  const { payload } = await useOtp(req, req.body.otpId, ['reset'], req.body.otp);
  const hash = await hashPassword(req.body.password);
  await tx(async q => {
    await q('UPDATE users SET password_hash=$2, failed_logins=0, locked_until=NULL WHERE id=$1', [payload.userId, hash]);
    await q('DELETE FROM sessions WHERE user_id=$1', [payload.userId]);
    await q('DELETE FROM trusted_devices WHERE user_id=$1', [payload.userId]);
    await audit(q, req, payload.userId, 'PASSWORD_RESET', 'all sessions signed out');
    await addAlert(q, payload.userId, 'Your password was reset and all devices were signed out.');
  });
  res.json({ ok: true });
});

auth.post('/logout', async (req, res) => {
  await endSession(req, res);
  res.json({ ok: true });
});

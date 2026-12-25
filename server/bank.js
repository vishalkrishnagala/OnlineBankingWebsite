import { randomInt } from 'node:crypto';
import { Router } from 'express';
import PDFDocument from 'pdfkit';
import { query, tx } from './db.js';
import { NAME, emailOf, match, newAccountNumber } from './auth.js';
import { checkNewPasskey, newPasskeyOptions } from './passkeys.js';
import { HttpError, addAlert, askStepUp, audit, auditIntact, checkPassword, decrypt, encrypt, fail, hashPassword,
  lookupHash, needApproval, otpApproved, requireStrongPassword, requireUser, startOtp, uuid } from './security.js';

export const bank = Router();
const OTP_ABOVE = 10_000;
const RATES = { USD: 82, GBP: 103, JPY: 0.55 };
const CARDS = { 'Gold Card': 500, 'Platinum Card': 1000, 'Signature Card': 2500 }; // joining fee
const LOANS = ['Personal Loan', 'Home Loan', 'Car Loan'];
const LOAN_RATE = 10.5, LOAN_MAX = 1_000_000;

/* ---------- input ---------- */
const id = v => match(v, /^[0-9a-f-]{36}$/, 'Invalid account.');
const text = (v, label) => match(v, /^[\p{L}\p{N}][\p{L}\p{N} .&'-]{1,59}$/u, `Invalid ${label}.`);
function money(v, label = 'amount') {
  if (typeof v !== 'number' || !(v > 0) || v > 1e8 || Math.abs(v * 100 - Math.round(v * 100)) > 1e-6) fail(`Enter a valid ${label}.`);
  return Math.round(v * 100) / 100;
}
const inr = n => `₹${Number(n).toLocaleString('en-IN')}`;
const mask = n => `****${n.slice(-4)}`;

/* ---------- the only two functions that move money ---------- */
async function credit(q, accountId, amount, type, description, counterparty = null) {
  const [a] = await q('UPDATE accounts SET balance=balance+$2 WHERE account_id=$1 RETURNING balance', [accountId, amount]);
  await q(`INSERT INTO transactions(account_id,type,credit,amount,balance_after,description,counterparty)
    VALUES($1,$2,true,$3,$4,$5,$6)`, [accountId, type, amount, a.balance, description, counterparty]);
}

class NeedOtp extends Error {}

/**
 * Take money out of one of the caller's accounts. Everything happens in one transaction with the user
 * row locked, so parallel requests cannot overspend or slip past the daily limit.
 * `amount` may be a function when the total has to be read under that lock.
 */
async function debit(req, { accountId, amount, type, description, counterparty = null, spending = true, then }) {
  id(accountId);
  const approved = await otpApproved(req), userId = req.session.user_id;
  try {
    return await tx(async q => {
      const [u] = await q('SELECT * FROM users WHERE id=$1 FOR UPDATE', [userId]);
      if (u.frozen) fail('Your account is frozen. Unfreeze it in the Security Center first.', 403);
      const total = typeof amount === 'function' ? await amount(q) : amount;
      const [acc] = await q("SELECT * FROM accounts WHERE account_id=$1 AND user_id=$2 AND status='Active'", [accountId, userId]);
      if (!acc) fail('Account not found.', 404);
      if (Number(acc.balance) < total) fail('Insufficient balance.');

      if (spending) {
        const [s] = await q(`SELECT coalesce(sum(t.amount),0) AS today, coalesce(sum(t.amount) FILTER (WHERE NOT otp_verified),0) AS unverified,
            count(*) FILTER (WHERE transaction_date > now() - interval '10 minutes')::int AS recent,
            coalesce(bool_or(counterparty=$2),false) AS known_payee
          FROM transactions t JOIN accounts a USING (account_id)
          WHERE a.user_id=$1 AND counts_to_limit AND transaction_date > now() - interval '24 hours'`, [userId, counterparty]);
        if (Number(s.today) + total > Number(u.transaction_limit))
          fail(`This exceeds your 24-hour limit of ${inr(u.transaction_limit)} (already used ${inr(s.today)}).`);
        const paidBefore = !counterparty || s.known_payee || (await q(
          'SELECT 1 FROM transactions JOIN accounts a USING (account_id) WHERE a.user_id=$1 AND counterparty=$2 LIMIT 1', [userId, counterparty])).length;
        // Counting unverified spend stops one large payment being split into small ones.
        const risks = [
          Number(s.unverified) + total >= OTP_ABOVE && `payments of ${inr(OTP_ABOVE)} or more in 24 hours`,
          !paidBefore && 'a new payee',
          s.recent >= 5 && 'many payments in 10 minutes',
        ].filter(Boolean);
        if (risks.length && !approved) throw new NeedOtp(`OTP needed: ${risks.join(', ')}.`);
        if (risks.length) await addAlert(q, userId, `${inr(total)} ${type} approved with OTP (${risks.join(', ')}).`);
      }

      const [after] = await q('UPDATE accounts SET balance=balance-$2 WHERE account_id=$1 AND balance >= $2 RETURNING balance', [accountId, total]);
      if (!after) fail('Insufficient balance.');
      await q(`INSERT INTO transactions(account_id,type,credit,amount,balance_after,description,counterparty,counts_to_limit,otp_verified)
        VALUES($1,$2,false,$3,$4,$5,$6,$7,$8)`, [accountId, type, total, after.balance, description, counterparty, spending, approved]);
      await then?.(q, total, u);
      await audit(q, req, userId, 'DEBIT', `${type} ${total} from ${mask(acc.account_number)}`);
      if (u.transaction_alerts) await addAlert(q, userId, `${inr(total)} debited from ${mask(acc.account_number)}: ${description}`);
      if (u.balance_alerts && Number(after.balance) < 1000) await addAlert(q, userId, `Low balance in ${mask(acc.account_number)}: ${inr(after.balance)}`);
      return total;
    });
  } catch (e) {
    if (e instanceof NeedOtp) await askStepUp(req, e.message);
    throw e;
  }
}

/* ---------- children's wallet: open to the child, or to the parent who owns it ---------- */
async function wallet(req, q = query, lock = '') {
  if (!req.session) throw new HttpError(401, 'Session expired. Please login again.');
  const [w] = req.session.wallet_id
    ? await q(`SELECT * FROM kiddy_wallets WHERE wallet_id=$1 ${lock}`, [req.session.wallet_id])
    : await q(`SELECT * FROM kiddy_wallets WHERE wallet_id=$1 AND parent_user_id=$2 ${lock}`,
      [id(req.query.wallet ?? req.body?.wallet), req.session.user_id]);
  return w ?? fail('Wallet not found.', 404);
}
const kidSpent = async (q, walletId) => Number((await q(`SELECT coalesce(sum(amount),0) AS s FROM kiddy_transactions
  WHERE wallet_id=$1 AND txn_date >= date_trunc('month', now())`, [walletId]))[0].s);

bank.get('/kiddy/wallet', async (req, res) => {
  const w = await wallet(req);
  res.json({ child_name: w.child_name, balance: w.balance, monthly_limit: w.monthly_limit, is_active: w.is_active,
    spent: await kidSpent(query, w.wallet_id), kid: Boolean(req.session.wallet_id),
    history: await query('SELECT type,amount,txn_date FROM kiddy_transactions WHERE wallet_id=$1 ORDER BY seq DESC LIMIT 10', [w.wallet_id]) });
});
bank.post('/kiddy/spend', async (req, res) => {
  const amount = money(req.body.amount), type = match(req.body.type, /^(Recharge|Utility|Games)$/, 'Invalid type.');
  await tx(async q => {
    const w = await wallet(req, q, 'FOR UPDATE');
    if (!w.is_active) fail('This wallet is frozen by your parent.', 403);
    if (Number(w.balance) < amount) fail('Insufficient balance.');
    if (await kidSpent(q, w.wallet_id) + amount > Number(w.monthly_limit)) fail('Monthly spending limit exceeded!');
    await q('UPDATE kiddy_wallets SET balance=balance-$2 WHERE wallet_id=$1', [w.wallet_id, amount]);
    await q('INSERT INTO kiddy_transactions(wallet_id,type,amount) VALUES($1,$2,$3)', [w.wallet_id, type, amount]);
    await addAlert(q, w.parent_user_id, `${w.child_name} spent ${inr(amount)} on ${type}.`);
  });
  res.json({ ok: true });
});

/* ========== everything below needs a full user session ========== */
bank.use(requireUser);

bank.get('/me', async (req, res) => {
  const [u] = await query('SELECT * FROM users WHERE id=$1', [req.session.user_id]);
  res.json({
    full_name: u.full_name, email: u.email, phone: u.phone, address: u.address, previous_login: u.previous_login, frozen: u.frozen,
    pan: u.pan_enc && decrypt(u.pan_enc, `${u.id}:pan`).replace(/^.{5}/, 'XXXXX'),
    transaction_limit: u.transaction_limit, balance_alerts: u.balance_alerts,
    transaction_alerts: u.transaction_alerts, offers_alerts: u.offers_alerts,
    accounts: await query(`SELECT account_id,account_type,account_number,balance,status FROM accounts
      WHERE user_id=$1 AND status='Active' ORDER BY created_at`, [u.id]),
  });
});

/* ---------- accounts ---------- */
bank.post('/accounts', async (req, res) => {
  const type = match(req.body.type, /^(Savings|Current)$/, 'Invalid Account Type!');
  await tx(async q => {
    await q('SELECT 1 FROM users WHERE id=$1 FOR UPDATE', [req.session.user_id]);
    const [{ n }] = await q("SELECT count(*)::int n FROM accounts WHERE user_id=$1 AND status='Active'", [req.session.user_id]);
    if (n >= 5) fail('You can have at most 5 accounts.');
    await q('INSERT INTO accounts(user_id,account_type,account_number) VALUES($1,$2,$3)', [req.session.user_id, type, newAccountNumber()]);
    await audit(q, req, req.session.user_id, 'ACCOUNT_OPENED', type);
  });
  res.json({ ok: true });
});
bank.post('/accounts/close', async (req, res) => {
  await tx(async q => {
    await q('SELECT 1 FROM users WHERE id=$1 FOR UPDATE', [req.session.user_id]);
    const open = await q("SELECT * FROM accounts WHERE user_id=$1 AND status='Active'", [req.session.user_id]);
    const acc = open.find(a => a.account_number === String(req.body.account_number).trim()) ?? fail('Account not found.', 404);
    if (open.length === 1) fail('You cannot delete your only account.');
    if (Number(acc.balance) > 0) fail('Move the balance out before deleting this account.');
    await q("UPDATE accounts SET status='Closed' WHERE account_id=$1", [acc.account_id]);
    await audit(q, req, req.session.user_id, 'ACCOUNT_CLOSED', mask(acc.account_number));
  });
  res.json({ ok: true });
});

const ownAccount = async req => (await query('SELECT * FROM accounts WHERE account_id=$1 AND user_id=$2',
  [id(req.params.id), req.session.user_id]))[0] ?? fail('Account not found.', 404);
const ledger = accountId => query(`SELECT type,credit,amount,balance_after,description,transaction_date
  FROM transactions WHERE account_id=$1 ORDER BY seq DESC`, [accountId]);

bank.get('/accounts/:id/transactions', async (req, res) => {
  const { account_number, account_type, balance } = await ownAccount(req);
  res.json({ account_number, account_type, balance, transactions: await ledger(req.params.id) });
});

bank.get('/accounts/:id/statement.pdf', async (req, res) => {
  const acc = await ownAccount(req);
  const from = new Date(req.query.from ?? 0), to = new Date(req.query.to ?? Date.now());
  if (isNaN(from) || isNaN(to)) fail('Invalid date range.');
  const rows = (await ledger(req.params.id)).filter(t => t.transaction_date >= from && t.transaction_date <= to).reverse();
  const [u] = await query('SELECT full_name, dob::text AS dob FROM users WHERE id=$1', [req.session.user_id]);
  // Password: first 4 letters of the name in capitals + birth date as DDMM.
  const password = u.full_name.replace(/[^\p{L}]/gu, '').slice(0, 4).toUpperCase() + u.dob.slice(8, 10) + u.dob.slice(5, 7);
  const amount = n => Number(n).toLocaleString('en-IN', { minimumFractionDigits: 2 });
  const doc = new PDFDocument({ size: 'A4', margin: 40, pdfVersion: '1.7ext3', userPassword: password, ownerPassword: lookupHash(acc.account_id),
    permissions: { printing: 'highResolution' } });
  res.attachment(`Statement_${acc.account_number.slice(-4)}.pdf`).type('pdf');
  doc.pipe(res);
  doc.fontSize(18).text('Paylum Bank').fontSize(11).text('Account Statement').moveDown()
    .text(`Account Holder: ${u.full_name}`).text(`Account Number: ${acc.account_number} (${acc.account_type})`)
    .text(`Statement Date: ${new Date().toLocaleString('en-IN')}`).moveDown();
  const line = (cells, y = doc.y) => {
    [[40, 95], [140, 70], [215, 190], [410, 70], [485, 70]].forEach(([x, width], i) =>
      doc.text(cells[i], x, y, { width, height: 22, ellipsis: true, align: i > 2 ? 'right' : 'left' }));
    doc.y = y + 26;
    if (doc.y > 760) doc.addPage();
  };
  doc.fontSize(9);
  line(['Date', 'Type', 'Description', 'Amount (INR)', 'Balance']);
  for (const t of rows) line([t.transaction_date.toLocaleString('en-IN'), t.type, t.description,
    (t.credit ? '+' : '-') + amount(t.amount), amount(t.balance_after)]);
  if (!rows.length) doc.text('No transactions in this period.', 40);
  doc.end();
});

/* ---------- payments ---------- */
bank.post('/transfers/internal', async (req, res) => {
  const { from, to } = req.body, amount = money(req.body.amount);
  if (id(from) === id(to)) fail('Cannot transfer to the same account.');
  await debit(req, { accountId: from, amount, type: 'Transfer', description: 'To own account', spending: false,
    then: async q => {
      const [t] = await q("SELECT 1 FROM accounts WHERE account_id=$1 AND user_id=$2 AND status='Active'", [to, req.session.user_id]);
      if (!t) fail('Account not found.', 404);
      await credit(q, to, amount, 'Transfer', 'From own account');
    } });
  res.json({ ok: true });
});
bank.post('/transfers/external', async (req, res) => {
  const b = req.body, name = match(b.name, NAME, 'Invalid recipient name.');
  const number = match(b.number, /^\d{9,18}$/, 'Account number must be 9 to 18 digits.');
  const ifsc = match(b.ifsc, /^[A-Z]{4}0[A-Z0-9]{6}$/, 'Invalid IFSC code.');
  const via = match(b.via, /^(NEFT|RTGS|IMPS)$/, 'Invalid transfer type.');
  await debit(req, { accountId: b.from, amount: money(b.amount), type: via, counterparty: lookupHash(`${ifsc}:${number}`),
    description: `To ${name}, ${text(b.bank, 'bank name')} ${mask(number)}` });
  res.json({ ok: true });
});
bank.post('/transfers/international', async (req, res) => {
  const b = req.body, name = match(b.name, NAME, 'Invalid recipient name.'), amount = money(b.amount);
  const account = match(String(b.account ?? '').replace(/\s/g, '').toUpperCase(), /^[A-Z0-9]{6,34}$/, 'Enter a valid account number or IBAN.');
  const rate = Object.hasOwn(RATES, b.currency) ? RATES[b.currency] : fail('Invalid country.'); // the rate is ours, never the browser's
  const received = (amount / rate).toFixed(2);
  await debit(req, { accountId: b.from, amount, type: 'Remittance', counterparty: lookupHash(`${b.currency}:${account}`),
    description: `To ${name} ${mask(account)}, ${received} ${b.currency}` });
  res.json({ received });
});
bank.post('/bills', async (req, res) => {
  const b = req.body, service = match(b.service, /^(Electricity|Water|Gas|Internet|Mobile Recharge|Mobile|DTH)$/, 'Invalid service.');
  const number = match(b.number, /^[A-Za-z0-9-]{4,20}$/, 'Invalid number.');
  if (service === 'Mobile') match(number, /^[6-9]\d{9}$/, 'Mobile number must be 10 digits.');
  const recharge = service === 'Mobile' || service === 'DTH';
  const provider = recharge ? '' : text(b.provider, 'provider name');
  await debit(req, { accountId: b.from, amount: money(b.amount), type: recharge ? 'Recharge' : 'Utility',
    counterparty: lookupHash(`bill:${service}:${provider}:${number}`.toLowerCase()),
    description: recharge ? `${service} recharge for ${number}` : `${service}: ${provider} (${number})` });
  res.json({ ok: true });
});

/* ---------- cards, loans, dues ---------- */
const needKyc = async userId => {
  const [u] = await query('SELECT pan_enc, address FROM users WHERE id=$1', [userId]);
  if (!u.pan_enc || !u.address) fail('PAN Card & Address are required. Please update your KYC first.');
};
const record = (q, userId, type, amount, status) =>
  q('INSERT INTO applications(user_id,type,amount_requested,status) VALUES($1,$2,$3,$4)', [userId, type, amount, status]);

bank.post('/applications/card', async (req, res) => {
  const userId = req.session.user_id, income = money(req.body.income, 'income');
  const fee = Object.hasOwn(CARDS, req.body.type) ? CARDS[req.body.type] : fail('Invalid card type.');
  await needKyc(userId);
  if (income < 30_000) fail('Minimum income ₹30,000 required.');
  await needApproval(req, 'OTP needed to issue a credit card.');
  const number = `4${String(randomInt(1e14)).padStart(14, '0')}`;
  const sum = [...number].reverse().reduce((s, d, i) => s + (i % 2 ? +d : d * 2 > 9 ? d * 2 - 9 : d * 2), 0);
  const card = number + ((10 - (sum % 10)) % 10); // Luhn check digit
  await tx(async q => {
    await q('SELECT 1 FROM users WHERE id=$1 FOR UPDATE', [userId]);
    if ((await q('SELECT 1 FROM cards WHERE user_id=$1 AND card_type=$2', [userId, req.body.type])).length) fail(`You already have a ${req.body.type}.`);
    await q('INSERT INTO cards(user_id,card_type,number_hash,last4,credit_limit,due) VALUES($1,$2,$3,$4,$5,$6)',
      [userId, req.body.type, lookupHash(card), card.slice(-4), income * 3, fee]);
    await record(q, userId, 'Credit Card', income * 3, 'Approved');
    await audit(q, req, userId, 'CARD_ISSUED', `${req.body.type} ${mask(card)}`);
  });
  res.json({ card, fee });
});
bank.post('/applications/loan', async (req, res) => {
  const userId = req.session.user_id, amount = money(req.body.amount), years = req.body.years;
  if (!LOANS.includes(req.body.type)) fail('Invalid loan type.');
  if (amount < 50_000) fail('Minimum loan amount is ₹50,000.');
  if (!Number.isInteger(years) || years < 1 || years > 30) fail('Tenure must be between 1 and 30 years.');
  id(req.body.account);
  await needKyc(userId);
  await needApproval(req, 'OTP needed to take a loan.');
  const r = LOAN_RATE / 1200, n = years * 12, growth = (1 + r) ** n;
  const emi = Math.round((amount * r * growth) / (growth - 1) * 100) / 100, loanId = `LN${randomInt(1e7, 1e8)}`;
  const approved = await tx(async q => {
    await q('SELECT 1 FROM users WHERE id=$1 FOR UPDATE', [userId]);
    const [a] = await q("SELECT 1 FROM accounts WHERE account_id=$1 AND user_id=$2 AND status='Active'", [req.body.account, userId]);
    if (!a) fail('Account not found.', 404);
    const [{ owed }] = await q('SELECT coalesce(sum(principal),0) AS owed FROM loans WHERE user_id=$1 AND outstanding>0', [userId]);
    const ok = Number(owed) + amount <= LOAN_MAX;
    await record(q, userId, 'Loan', amount, ok ? 'Approved' : 'Rejected');
    await audit(q, req, userId, ok ? 'LOAN_APPROVED' : 'LOAN_REJECTED', `${req.body.type} ${amount}`);
    if (!ok) return false;
    await q('INSERT INTO loans(loan_id,user_id,loan_type,principal,emi_amount,outstanding) VALUES($1,$2,$3,$4,$5,$6)',
      [loanId, userId, req.body.type, amount, emi, Math.round(emi * n * 100) / 100]);
    await credit(q, req.body.account, amount, 'Deposit', `${req.body.type} ${loanId} disbursed`);
    return true;
  });
  res.json(approved ? { approved, loanId, emi } : { approved, max: LOAN_MAX });
});
bank.get('/applications', async (req, res) => res.json(await query(
  'SELECT application_id,type,amount_requested,status,submitted_date FROM applications WHERE user_id=$1 ORDER BY submitted_date DESC', [req.session.user_id])));

const EMI_DUE = "CASE WHEN last_paid >= date_trunc('month', now()) THEN 0 ELSE least(emi_amount, outstanding) END";
async function dues(q, userId) {
  const cards = await q('SELECT card_id,card_type,last4,due FROM cards WHERE user_id=$1 AND due>0', [userId]);
  const loans = await q(`SELECT loan_id,loan_type,outstanding,emi_amount,${EMI_DUE} AS due FROM loans WHERE user_id=$1 AND outstanding>0`, [userId]);
  const sum = rows => Math.round(rows.reduce((s, r) => s + Number(r.due) * 100, 0)) / 100;
  return { cards, loans, card: sum(cards), emi: sum(loans), total: Math.round((sum(cards) + sum(loans)) * 100) / 100 };
}
bank.get('/dues', async (req, res) => res.json(await dues(query, req.session.user_id)));
bank.post('/dues/pay-all', async (req, res) => {
  const userId = req.session.user_id;
  const paid = await debit(req, { accountId: req.body.from, type: 'Payment', description: 'All dues', spending: false,
    amount: async q => (await dues(q, userId)).total || fail('No dues to pay.'),
    then: async q => {
      await q('UPDATE cards SET due=0 WHERE user_id=$1', [userId]);
      await q(`UPDATE loans SET outstanding=outstanding-(${EMI_DUE}), last_paid=now() WHERE user_id=$1 AND ${EMI_DUE} > 0`, [userId]);
    } });
  res.json({ paid });
});
bank.post('/cards/pay', async (req, res) => {
  const card = match(req.body.card, /^\d{16}$/, 'Invalid card number!'), amount = money(req.body.amount);
  await debit(req, { accountId: req.body.from, amount, type: 'Payment', description: `Credit card ${mask(card)} bill`, spending: false,
    then: async q => {
      const [c] = await q('UPDATE cards SET due=due-$3 WHERE number_hash=$1 AND user_id=$2 AND due >= $3 RETURNING due', [lookupHash(card), req.session.user_id, amount]);
      if (!c) fail('Card not found, or the amount is more than the bill.');
    } });
  res.json({ ok: true });
});
bank.post('/loans/pay', async (req, res) => {
  const loan = match(req.body.loan, /^LN\d{8}$/, 'Invalid Loan ID!'), amount = money(req.body.amount);
  await debit(req, { accountId: req.body.from, amount, type: 'Payment', description: `EMI for ${loan}`, spending: false,
    then: async q => {
      const [l] = await q(`UPDATE loans SET outstanding=outstanding-$3, last_paid=now() WHERE loan_id=$1 AND user_id=$2
        AND $3 BETWEEN least(emi_amount,outstanding) AND outstanding RETURNING 1`, [loan, req.session.user_id, amount]);
      if (!l) fail('Loan not found, or the amount is less than one EMI or more than the loan.');
    } });
  res.json({ ok: true });
});

/* ---------- profile and settings ---------- */
bank.post('/profile', async (req, res) => {
  const b = req.body, userId = req.session.user_id;
  const pan = b.pan && !b.pan.startsWith?.('XXXXX') ? match(b.pan, /^[A-Z]{5}\d{4}[A-Z]$/, 'Invalid PAN. Example: ABCDE1234F') : null;
  const values = [userId, match(b.full_name, NAME, 'Invalid name.'), match(b.phone, /^[6-9]\d{9}$/, 'Phone must be 10 digits.'),
    match(b.address, /^[^<>]{5,200}$/, 'Address must be 5 to 200 characters.'), pan && encrypt(pan, `${userId}:pan`)];
  await tx(async q => {
    await q('UPDATE users SET full_name=$2, phone=$3, address=$4, pan_enc=coalesce($5,pan_enc) WHERE id=$1', values);
    await audit(q, req, userId, 'PROFILE_UPDATED');
    await addAlert(q, userId, 'Your profile details were updated.');
  });
  res.json({ ok: true });
});
bank.post('/password', async (req, res) => {
  const userId = req.session.user_id;
  // Counted before the check, so parallel guesses cannot slip through. Five wrong guesses end the session that made them.
  const [s] = await query(`UPDATE sessions SET wrong_passwords=wrong_passwords+1 WHERE id=$1 AND wrong_passwords < 5
    RETURNING wrong_passwords, (SELECT password_hash FROM users WHERE id=$2)`, [req.session.id, userId]);
  if (!s) fail('Too many wrong passwords. Please login again.', 401);
  if (!await checkPassword(String(req.body.old ?? '').slice(0, 128), s.password_hash)) {
    await tx(async q => {
      await audit(q, req, userId, 'PASSWORD_CHECK_FAILED', 'change password');
      if (s.wrong_passwords < 5) return;
      await q('DELETE FROM sessions WHERE id=$1', [req.session.id]);
      await audit(q, req, userId, 'SESSION_ENDED', '5 wrong old passwords');
      await addAlert(q, userId, 'A device was signed out after 5 wrong passwords on the change password page. If this was not you, change your password and freeze your account.');
    });
    if (s.wrong_passwords >= 5) fail('Too many wrong passwords. Please login again.', 401);
    fail('Old password is incorrect.');
  }
  await query('UPDATE sessions SET wrong_passwords=0 WHERE id=$1', [req.session.id]);
  await requireStrongPassword(req.body.password);
  const hash = await hashPassword(req.body.password);
  await tx(async q => {
    await q('UPDATE users SET password_hash=$2 WHERE id=$1', [userId, hash]);
    await q('DELETE FROM sessions WHERE user_id=$1 AND id<>$2', [userId, req.session.id]);
    await audit(q, req, userId, 'PASSWORD_CHANGED', 'other devices signed out');
    await addAlert(q, userId, 'Your password was changed and other devices were signed out.');
  });
  res.json({ ok: true });
});
bank.post('/limit', async (req, res) => {
  const limit = money(req.body.limit, 'limit'), userId = req.session.user_id;
  if (limit < 1000 || limit > 100_000) fail('Limit must be between ₹1,000 and ₹1,00,000.');
  const [u] = await query('SELECT transaction_limit FROM users WHERE id=$1', [userId]);
  if (limit > Number(u.transaction_limit)) await needApproval(req, 'OTP needed to raise your limit.');
  await tx(async q => {
    await q('UPDATE users SET transaction_limit=$2 WHERE id=$1', [userId, limit]);
    await audit(q, req, userId, 'LIMIT_CHANGED', String(limit));
  });
  res.json({ ok: true });
});
bank.post('/preferences', async (req, res) => {
  const userId = req.session.user_id, [balance, transaction, offers] = ['balance', 'transaction', 'offers'].map(k => req.body[k] === true);
  const [u] = await query('SELECT balance_alerts, transaction_alerts FROM users WHERE id=$1', [userId]);
  if ((u.balance_alerts && !balance) || (u.transaction_alerts && !transaction)) await needApproval(req, 'OTP needed to turn off alerts.');
  await tx(async q => {
    await q('UPDATE users SET balance_alerts=$2, transaction_alerts=$3, offers_alerts=$4 WHERE id=$1', [userId, balance, transaction, offers]);
    const now = `balance ${balance ? 'on' : 'off'}, transaction ${transaction ? 'on' : 'off'}`;
    await audit(q, req, userId, 'ALERTS_CHANGED', now);
    await addAlert(q, userId, `Your alert settings were changed: ${now}. Security alerts are always on.`);
  });
  res.json({ ok: true });
});
bank.get('/alerts', async (req, res) => res.json(await query(
  'SELECT message,created_at FROM alerts WHERE user_id=$1 ORDER BY seq DESC LIMIT 10', [req.session.user_id])));

/* ---------- security center ---------- */
bank.get('/security', async (req, res) => {
  const userId = req.session.user_id;
  const [u] = await query('SELECT frozen FROM users WHERE id=$1', [userId]);
  const sessions = await query(`SELECT id,ip,user_agent,last_seen FROM sessions WHERE user_id=$1
    AND last_seen > now() - interval '15 minutes' ORDER BY last_seen DESC`, [userId]);
  res.json({ frozen: u.frozen, intact: await auditIntact(userId),
    passkeys: await query('SELECT id,created_at FROM passkeys WHERE user_id=$1 ORDER BY created_at', [userId]),
    sessions: sessions.map(({ id: sid, ...s }) => ({ ...s, ref: sid.slice(0, 16), current: sid === req.session.id })),
    activity: await query('SELECT event,detail,ip,at FROM audit_log WHERE user_id=$1 ORDER BY seq DESC LIMIT 15', [userId]) });
});
bank.post('/security/signout', async (req, res) => {
  const ref = match(req.body.ref, /^([0-9a-f]{16}|others)$/, 'Invalid session.'), userId = req.session.user_id;
  await tx(async q => {
    await q("DELETE FROM sessions WHERE user_id=$1 AND id<>$2 AND ($3='others' OR left(id,16)=$3)", [userId, req.session.id, ref]);
    await audit(q, req, userId, 'DEVICE_SIGNED_OUT', ref === 'others' ? 'all other devices' : 'one device');
  });
  res.json({ ok: true });
});
bank.post('/security/freeze', async (req, res) => {
  const frozen = req.body.frozen === true, userId = req.session.user_id;
  if (!frozen) await needApproval(req, 'OTP needed to unfreeze your account.'); // freezing is instant
  await tx(async q => {
    await q('UPDATE users SET frozen=$2 WHERE id=$1', [userId, frozen]);
    await audit(q, req, userId, frozen ? 'ACCOUNT_FROZEN' : 'ACCOUNT_UNFROZEN');
  });
  res.json({ ok: true });
});

/* ---------- passkeys: once a customer has one, it replaces the emailed OTP ---------- */
bank.post('/security/passkeys/start', async (req, res) => {
  const [u] = await query('SELECT id, email, full_name FROM users WHERE id=$1', [req.session.user_id]);
  await needApproval(req, 'OTP needed to add a passkey.');
  const options = await newPasskeyOptions(u);
  res.json({ options, passkeyId: await startOtp(req, 'passkey', u.email, { userId: u.id, challenge: options.challenge }, false) });
});
bank.post('/security/passkeys', async (req, res) => {
  const userId = req.session.user_id;
  const [o] = await query(`DELETE FROM otps WHERE id=$1 AND purpose='passkey' AND payload->>'userId'=$2 AND expires_at > now() RETURNING payload`,
    [uuid(req.body.passkeyId), userId]);
  const key = o && await checkNewPasskey(o.payload.challenge, req.body.credential);
  if (!key) fail('The passkey could not be added. Please try again.');
  await tx(async q => {
    const added = await q(`INSERT INTO passkeys(id,user_id,public_key,counter,transports) VALUES($1,$2,$3,$4,$5)
      ON CONFLICT (id) DO NOTHING RETURNING id`, [key.id, userId, key.publicKey, key.counter, JSON.stringify(key.transports)]);
    if (!added.length) fail('This passkey is already in use.');
    await q('DELETE FROM sessions WHERE user_id=$1 AND id<>$2', [userId, req.session.id]); // they signed in with something weaker
    await audit(q, req, userId, 'PASSKEY_ADDED', 'other devices signed out');
    await addAlert(q, userId, 'A passkey was added. It now replaces emailed OTPs for login and approvals.');
  });
  res.json({ ok: true });
});
bank.post('/security/passkeys/remove', async (req, res) => {
  const key = match(req.body.id, /^[\w-]{16,1400}$/, 'Invalid passkey.'), userId = req.session.user_id;
  await needApproval(req, 'Approval needed to remove a passkey.');
  await tx(async q => {
    if (!(await q('DELETE FROM passkeys WHERE id=$1 AND user_id=$2 RETURNING id', [key, userId])).length) fail('Passkey not found.', 404);
    await audit(q, req, userId, 'PASSKEY_REMOVED');
    await addAlert(q, userId, 'A passkey was removed from your account.');
  });
  res.json({ ok: true });
});

/* ---------- kiddy bank, parent side ---------- */
bank.get('/kiddy/wallets', async (req, res) => res.json(await query(`SELECT w.wallet_id,child_name,child_email,child_phone,balance,monthly_limit,is_active,
    coalesce((SELECT sum(amount) FROM kiddy_transactions t WHERE t.wallet_id=w.wallet_id AND txn_date >= date_trunc('month', now())),0) AS spent
  FROM kiddy_wallets w WHERE parent_user_id=$1 ORDER BY child_name`, [req.session.user_id])));
bank.post('/kiddy/wallets', async (req, res) => {
  const b = req.body, amount = money(b.amount), limit = money(b.limit, 'monthly limit'), name = match(b.name, NAME, 'Invalid child name.');
  const email = emailOf(b.email), phone = match(b.phone, /^[6-9]\d{9}$/, 'Phone must be 10 digits.');
  // The child's inbox opens the wallet, so a new one is a payment to a new payee and needs an OTP.
  await debit(req, { accountId: b.from, amount, type: 'Kiddy Wallet', counterparty: lookupHash(`kiddy:${email}`), description: `Wallet for ${name}`,
    then: async q => {
      const [w] = await q(`INSERT INTO kiddy_wallets(parent_user_id,child_name,child_email,child_phone,balance,monthly_limit)
        VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT (child_email) DO NOTHING RETURNING wallet_id`, [req.session.user_id, name, email, phone, amount, limit]);
      if (!w) fail('A wallet cannot be created for this email.');
    } });
  res.json({ ok: true });
});
bank.post('/kiddy/update', async (req, res) => {
  const w = await wallet(req);
  const limit = req.body.limit === undefined ? w.monthly_limit : money(req.body.limit, 'limit');
  const active = typeof req.body.active === 'boolean' ? req.body.active : w.is_active;
  if (Number(limit) > Number(w.monthly_limit) || (active && !w.is_active)) await needApproval(req, 'OTP needed to raise the limit or unfreeze a wallet.');
  await query('UPDATE kiddy_wallets SET monthly_limit=$2, is_active=$3 WHERE wallet_id=$1', [w.wallet_id, limit, active]);
  if (!active) await query('DELETE FROM sessions WHERE wallet_id=$1', [w.wallet_id]);
  res.json({ ok: true });
});

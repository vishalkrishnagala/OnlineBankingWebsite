# Paylum Bank

An online banking demo built to show secure web development: every decision is made on the server, and an
attack suite written in Python tries to break it.

**Stack:** HTML, CSS, JavaScript, Bootstrap 5 · Node.js, Express · PostgreSQL · Python (security tests)

## Run it

Needs Node.js 22.9 or newer. No database setup: a PostgreSQL engine runs inside the app and stores data in `data/`.

```bash
npm install
npm start
```

On Windows, double-click `start-paylum.bat` instead: it starts the server and opens the app.

Open http://localhost:3000. Until email is configured, OTPs are printed in the terminal (development only).

A new account starts at ₹0. To get demo money: **Update Profile** (add PAN and address), then **Apply Loans**.

## Test it

```bash
npm test
```

Starts private copies of the app and runs 116 checks: broken access control, injection, CSRF, OTP replay, passkey
phishing, race conditions, brute force, audit log tampering and more.

## Security features

- Passwords hashed with scrypt and checked against known breaches; email OTP on every login
- Passkeys (WebAuthn): fingerprint, face or PIN instead of emailed OTPs, and useless to a phishing site
- Step-up approval tied to the exact request: new payees, billers and child wallets, ₹10,000+ in 24 hours, rapid payments,
  loans, cards, raising limits, turning off alerts
- Aadhaar and PAN encrypted with AES-256-GCM; card numbers never stored
- HttpOnly, SameSite=Strict sessions; 15-minute idle and 8-hour absolute timeout
- Strict Content-Security-Policy with no inline scripts and no CDNs
- Rate limits and server-side CAPTCHAs that survive a restart; lockout that a stranger cannot use against the owner
- Row-locked transactions, append-only ledger, hash-chained audit log with a second copy outside the database
- Security Center: devices, activity log, emergency freeze

## Layout

| Path | What it is |
|---|---|
| `public/` | Pages, styles and browser scripts (the only folder the web can see) |
| `server/security.js` | Encryption, passwords, sessions, OTPs, audit log |
| `server/auth.js` | Sign up, login, password reset |
| `server/passkeys.js` | Passkey checks |
| `server/witness.js`, `server/limits.js` | Second copy of the audit log, shared rate limits |
| `server/bank.js` | Accounts, payments, loans, cards, Kiddy Bank |
| `server/schema.sql` | Database tables and rules |
| `security/attack_test.py` | The attack suite |
| `SECURITY-REVIEW.md` | Threat model, findings, fixes and open risks |

## Production

Set the values described in `.env.example` and serve over HTTPS. The app refuses to start without `DATABASE_URL`, `APP_KEY` and `ORIGIN`.
If you used the first version with Supabase, also run `security/lock-old-supabase-tables.sql`.

This is an educational project, not a real bank.

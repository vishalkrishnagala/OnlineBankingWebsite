# Security review: Paylum Bank

**Date:** 25 December 2026 · **Scope:** the code in this repository, run locally with test data

## Summary

The first version of Paylum let the browser decide who was logged in and how much money they had. Anyone could take over
any account. This version makes those decisions on a server.

A manual review then found three more gaps that the automated tests had missed. The most serious let someone with a
hijacked session send up to ₹9,999 to a stranger without an OTP. All three are fixed, and each has an attack test.

No critical or high risk is known to be open. Eight lower risks are listed under [Still open](#still-open). This review
was done within the project. It is not an independent penetration test.

**How severity is rated:** by what an attacker gains and what they need first. *Critical* needs no login. *High* moves
money past a control. *Medium* weakens a control or hides an attack. *Low* has limited effect.

## Threat model

**What needs protecting:** customers' money, Aadhaar and PAN numbers, passwords and sessions, and the ledger and audit log.

**Who might attack:** a stranger on the internet, another customer, a child using a parent's account, someone holding a
stolen session, and someone with a stolen copy of the database.

**Where trust changes:** browser to server, server to database, and server to the email and breached-password services.
Nothing sent by a browser is trusted.

| STRIDE threat | Example | Main defence |
|---|---|---|
| Spoofing | Logging in with a stolen password | Email OTP, lockout, new-device alert |
| Tampering | Changing the amount after approval | OTP tied to the exact request |
| Repudiation | "I never made that payment" | Append-only ledger, hash-chained audit log |
| Information disclosure | Reading another customer's statement | Ownership check in every query, encryption |
| Denial of service | Flooding the login page | Limits per IP address, small request size |
| Elevation of privilege | A child reaching the parent's account | Child sessions open only their own wallet |

## Findings in this version (fixed)

### 1. OTP bypass through Kiddy Bank: High

- **Problem:** creating a child's wallet moved money without the new-payee check. The "child" is whoever owns the email
  address, so it could be anyone.
- **Attack:** with a logged-in session, create a ₹9,000 wallet for a stranger's email. No OTP is asked for. The stranger logs
  in with an OTP sent to their own inbox and spends the money.
- **Cause:** `POST /api/kiddy/wallets` called `debit` without a `counterparty`, so the payment was not treated as going to
  another person.
- **Fix:** the child's email is now the payee, so a new wallet always needs the parent's OTP.
- **Tests:** "New child wallet needs an OTP" and the two checks after it.

### 2. International payee matched by name only: Medium

- **Problem:** a payee counted as known if the name and currency matched. Many people share a name.
- **Attack:** once a customer has paid one "John Smith", send ₹5,000 to a different John Smith with no OTP.
- **Fix:** an account number or IBAN is now required, and the payee is identified by that and the currency. Spaces and
  letter case are ignored. The number's format is checked, but not whether the account exists.
- **Tests:** "Same name with another account needs a new OTP" and the two checks before it.

### 3. Silent password guessing: Medium

- **Problem:** wrong "old password" attempts on the change-password page were counted, and five locked the page, but nothing
  was logged and the customer was not told.
- **Attack:** someone with a stolen session guesses the password without leaving a trace.
- **Fix:** every wrong attempt goes in the audit log. The fifth is logged as a lock and alerts the customer.
- **Tests:** "Wrong old passwords are logged" and "Fifth wrong old password locks, logs and alerts".

**Why the tests missed these:** they checked that each defence worked where it was used, not that it was used everywhere it
was needed. The first version of the test for finding 2 also passed for the wrong reason: earlier spending had triggered a
different OTP rule. The tests now check the reason for the OTP as well.

## Flaws in the first version (fixed)

| Flaw | Severity | Fix |
|---|---|---|
| Login state was an email address in browser storage, so editing it opened any account | Critical | Random server session in an HttpOnly cookie |
| The browser set account balances | Critical | Balances change only inside server transactions |
| Password reset was checked in the browser | Critical | Single-use OTP checked on the server |
| OTPs were created and checked in the browser | Critical | Created, stored as a keyed hash and checked on the server |
| An account could be linked by typing its number | Critical | Feature removed |
| Aadhaar and PAN were stored as plain text | High | AES-256-GCM, masked on screen |
| Unsalted SHA-256 password hashes were sent to the browser | High | scrypt with a salt; hashes never leave the server |
| Names were inserted into pages as HTML (stored XSS) | High | Escaping, input checks, strict Content-Security-Policy |
| Parallel payments could spend the same money twice | High | Row locks and a database rule against negative balances |

## Still open

The first four were found while checking for problems similar to findings 1 to 3.

| Risk | Severity | Suggested fix |
|---|---|---|
| Bills and recharges under ₹10,000 a day need no OTP, even for a number never used before | Medium | Treat a new consumer or phone number as a new payee |
| A hijacked session can turn off payment alerts with no log entry | Medium | Log the change and always send security alerts |
| Loans are approved without an OTP | Medium | Ask for a step-up OTP |
| Wrong payment OTPs are limited to five per code, but not logged | Low | Log each failure and alert on repeats |
| Email OTPs can be phished | Medium | Passkeys (WebAuthn) |
| Knowing a customer's email is enough to lock their login for 15 minutes | Low | Slow down by device and IP address before locking |
| Someone with both the database and the server's key could rebuild the audit log, and deleting only the newest entries is not detected | Medium | Copy entries to a separate system |
| CAPTCHAs and rate limits are kept in memory, so they do not work across several servers | Low | Move them to the database |

## How it was tested

| Check | Result on 25 December 2026 |
|---|---|
| Attack suite on the embedded database | 82 of 82 passed |
| Attack suite on a full PostgreSQL server | 82 of 82 passed |
| Main forms in a real browser | 35 of 35 passed |
| `npm audit` | 0 known vulnerabilities |

The tests for findings 1 to 3 were run before the fixes, and the ones for each gap failed. Run the suite with `npm test`.

**Not tested:** Supabase, a public deployment, heavy load, and outside scanners such as ZAP or Burp Suite.

# Security review: Paylum Bank

**Date:** 25 December 2026 · **Scope:** the code in this repository, run locally with test data

## Summary

The first version of Paylum let the browser decide who was logged in and how much money they had. Anyone could take over
any account. This version makes those decisions on a server.

A manual review then found three more gaps that the automated tests had missed. The most serious let someone with a
hijacked session send up to ₹9,999 to a stranger without an OTP. All three are fixed, and each has an attack test.

That review also listed eight lower risks. All eight now have a fix and attack tests, though two of them depend on a choice
made by the customer or the operator. What remains is under [Still open](#still-open). No critical or high risk is known to be
open. This review was done within the project. It is not an independent penetration test.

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
| Spoofing | Logging in with a stolen password | Passkey or email OTP, lockout, new-device alert |
| Tampering | Changing the amount after approval | OTP tied to the exact request |
| Repudiation | "I never made that payment" | Append-only ledger, hash-chained audit log with a second copy |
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
- **Fix:** every wrong attempt goes in the audit log. The fifth signs that device out and alerts the customer.
- **Tests:** "Wrong old passwords are logged" and "Fifth wrong old password ends the session", with the check after it.

**Why the tests missed these:** they checked that each defence worked where it was used, not that it was used everywhere it
was needed. The first version of the test for finding 2 also passed for the wrong reason: earlier spending had triggered a
different OTP rule. The tests now check the reason for the OTP as well.

### 4 to 11. The eight risks left open by the first review

| # | Risk | Severity | Fix |
|---|---|---|---|
| 4 | Email OTPs can be phished | Medium | Passkeys (WebAuthn). Once a customer adds one, login and approvals require it, with no way back to an OTP |
| 5 | Bills and recharges to a new number needed no OTP | Medium | Each new consumer or phone number counts as a new payee |
| 6 | Loans needed no OTP | Medium | Loans and credit cards need approval |
| 7 | Payment alerts could be turned off without a trace | Medium | Needs approval, is logged, and sends an alert |
| 8 | Deleting the newest audit entries was not detected, and the log could be rebuilt by someone with the database and the key | Medium | Each entry is copied to a file outside the database and, if `AUDIT_URL` is set, to another system. The app reports any copied entry missing from the database |
| 9 | Wrong payment OTPs were not logged | Low | Each is logged, and every third in 15 minutes sends an alert |
| 10 | Knowing an email was enough to lock its owner out | Low | Browsers that have logged in before are counted and locked separately from new devices |
| 11 | CAPTCHAs and rate limits were kept in memory | Low | Kept in the database, so they survive a restart and can be shared by several servers |

Raising a child's limit and unfreezing a child's wallet now need approval too, for the same reason as findings 5 to 7.

### 12. A database outage stopped the server: Medium

- **Problem:** losing the connection to a PostgreSQL server raised an error that nothing handled, so the whole app shut down.
  It was found while testing the fixes above. The embedded database was not affected.
- **Fix:** the app logs the problem, answers with a general error, and reconnects by itself. Connecting gives up after 10 seconds.
- **Test:** done by hand, by cutting and restoring the connection. It is not part of the attack suite.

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

| Risk | Severity | What would close it |
|---|---|---|
| Customers who have not added a passkey still use email OTPs, which can be phished | Medium | Make passkeys compulsory. That needs a safe way to recover a lost one |
| A customer who loses every passkey cannot log in | Low | A recovery process with an identity check. The app advises adding a second passkey |
| Without `AUDIT_URL`, both copies of the audit log are on the same server. Someone who controls it could change both | Medium | Set `AUDIT_URL` to a separate system with its own login |
| A stranger can still block login from *new* devices for 15 minutes, or use up a customer's OTP requests from several addresses | Low | Bot detection in front of the app |
| Simple CAPTCHAs can be solved by a script | Low | The lockout and rate limits are the stronger defence |
| The statement PDF password can be guessed by someone who knows the customer's name and birthday | Low | A random password shown in the app |

## How it was tested

| Check | Result on 25 December 2026 |
|---|---|
| Attack suite on the embedded database | 116 of 116 passed |
| Attack suite on a full PostgreSQL server | 111 of 111 passed. The five log tampering checks edit the embedded database's files, so they run only there |
| Main forms in a real browser, including passkeys with a virtual authenticator | 40 of 40 passed |
| Opening a database made by the previous version | Login, balance and audit log carried over |
| Two servers sharing one PostgreSQL database | A limit of 5 requests applied to both together |
| Database connection cut and restored | The app kept running and recovered |
| `npm audit` | 0 known vulnerabilities |

Run the suite with `npm test`.

**Not tested:** a physical security key or fingerprint reader, Supabase, a public deployment, heavy load, and
outside scanners such as ZAP or Burp Suite.

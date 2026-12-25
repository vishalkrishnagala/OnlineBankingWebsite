-- Everything lives in a private schema. Supabase only publishes "public" through its REST API,
-- so nothing here is reachable with the anon key.
CREATE SCHEMA IF NOT EXISTS paylum;
SET search_path = paylum;

CREATE TABLE IF NOT EXISTS users (
  id uuid PRIMARY KEY,
  full_name text NOT NULL,
  email text NOT NULL UNIQUE,
  phone text NOT NULL,
  dob date NOT NULL,
  gender text NOT NULL,
  address text,
  aadhaar_enc text NOT NULL,
  pan_enc text,
  password_hash text NOT NULL,
  failed_logins int NOT NULL DEFAULT 0,
  locked_until timestamptz,
  last_login timestamptz,
  previous_login timestamptz,
  frozen boolean NOT NULL DEFAULT false,
  transaction_limit numeric(14,2) NOT NULL DEFAULT 50000 CHECK (transaction_limit BETWEEN 1000 AND 100000),
  balance_alerts boolean NOT NULL DEFAULT true,
  transaction_alerts boolean NOT NULL DEFAULT true,
  offers_alerts boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS accounts (
  account_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES users(id),
  account_type text NOT NULL,
  account_number text NOT NULL UNIQUE,
  balance numeric(14,2) NOT NULL DEFAULT 0 CHECK (balance >= 0),
  status text NOT NULL DEFAULT 'Active' CHECK (status IN ('Active','Closed')),
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS accounts_user ON accounts(user_id);

CREATE TABLE IF NOT EXISTS transactions (
  seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  account_id uuid NOT NULL REFERENCES accounts(account_id),
  type text NOT NULL,
  credit boolean NOT NULL,
  amount numeric(14,2) NOT NULL CHECK (amount > 0),
  balance_after numeric(14,2) NOT NULL,
  description text NOT NULL,
  counterparty text,                          -- keyed hash of the payee, never the raw number
  counts_to_limit boolean NOT NULL DEFAULT false,
  otp_verified boolean NOT NULL DEFAULT false,
  transaction_date timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS transactions_account ON transactions(account_id, seq);

CREATE TABLE IF NOT EXISTS cards (
  card_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES users(id),
  card_type text NOT NULL,
  number_hash text NOT NULL UNIQUE,           -- the full number is shown once and never stored
  last4 text NOT NULL,
  credit_limit numeric(14,2) NOT NULL,
  due numeric(14,2) NOT NULL CHECK (due >= 0)
);

CREATE TABLE IF NOT EXISTS loans (
  loan_id text PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id),
  loan_type text NOT NULL,
  principal numeric(14,2) NOT NULL,
  emi_amount numeric(14,2) NOT NULL,
  outstanding numeric(14,2) NOT NULL CHECK (outstanding >= 0),
  last_paid timestamptz
);

CREATE TABLE IF NOT EXISTS applications (
  application_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES users(id),
  type text NOT NULL,
  amount_requested numeric(14,2) NOT NULL,
  status text NOT NULL,
  submitted_date timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS alerts (
  seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id),
  message text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS kiddy_wallets (
  wallet_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  parent_user_id uuid NOT NULL REFERENCES users(id),
  child_name text NOT NULL,
  child_email text NOT NULL UNIQUE,
  child_phone text NOT NULL,
  balance numeric(14,2) NOT NULL CHECK (balance >= 0),
  monthly_limit numeric(14,2) NOT NULL CHECK (monthly_limit > 0),
  is_active boolean NOT NULL DEFAULT true
);

CREATE TABLE IF NOT EXISTS kiddy_transactions (
  seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  wallet_id uuid NOT NULL REFERENCES kiddy_wallets(wallet_id),
  type text NOT NULL,
  amount numeric(14,2) NOT NULL CHECK (amount > 0),
  txn_date timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS sessions (
  id text PRIMARY KEY,                        -- SHA-256 of the cookie, so a leaked table cannot be replayed
  user_id uuid REFERENCES users(id),
  wallet_id uuid REFERENCES kiddy_wallets(wallet_id),
  ip text,
  user_agent text,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_seen timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE sessions ADD COLUMN IF NOT EXISTS wrong_passwords int NOT NULL DEFAULT 0;

-- Browsers that have completed a full login. A stranger's wrong passwords lock new devices, never these.
CREATE TABLE IF NOT EXISTS trusted_devices (
  id text NOT NULL,                           -- SHA-256 of a long-lived cookie
  user_id uuid NOT NULL REFERENCES users(id),
  failed_logins int NOT NULL DEFAULT 0,
  locked_until timestamptz,
  last_used timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (id, user_id)
);

CREATE TABLE IF NOT EXISTS passkeys (
  id text PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id),
  public_key text NOT NULL,                   -- the private key never leaves the customer's device
  counter bigint NOT NULL,
  transports jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS passkeys_user ON passkeys(user_id);

CREATE TABLE IF NOT EXISTS captchas (
  id uuid PRIMARY KEY,
  answer_hash text NOT NULL,
  expires_at timestamptz NOT NULL
);

CREATE TABLE IF NOT EXISTS rate_limits (
  key text PRIMARY KEY,
  hits int NOT NULL,
  reset_at timestamptz NOT NULL
);

CREATE TABLE IF NOT EXISTS otps (
  id uuid PRIMARY KEY,
  purpose text NOT NULL,
  email text NOT NULL,
  code_hash text NOT NULL,
  payload jsonb NOT NULL,
  deliver boolean NOT NULL,
  attempts int NOT NULL DEFAULT 0,
  sends int NOT NULL DEFAULT 1,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE otps ADD COLUMN IF NOT EXISTS ip text;

CREATE TABLE IF NOT EXISTS audit_log (
  seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id),
  event text NOT NULL,
  detail text NOT NULL,
  ip text,
  device text,
  at timestamptz NOT NULL,
  hash text NOT NULL                          -- HMAC over this row plus the previous row's hash
);
CREATE INDEX IF NOT EXISTS audit_user ON audit_log(user_id, seq);

CREATE OR REPLACE FUNCTION forbid_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION '% is append-only', TG_TABLE_NAME; END $$;
CREATE OR REPLACE TRIGGER audit_append_only BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION forbid_change();
CREATE OR REPLACE TRIGGER ledger_append_only BEFORE UPDATE OR DELETE ON transactions
  FOR EACH ROW EXECUTE FUNCTION forbid_change();

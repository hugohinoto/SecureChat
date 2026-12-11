-- Render-only staging schema for end-to-end Christmas Fair referral and credit tests.
-- This migration is intentionally separate from Cloudflare D1 migrations.
CREATE TABLE IF NOT EXISTS registration_invites (
  code_hash CHAR(64) PRIMARY KEY,
  created_by_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at BIGINT NOT NULL,
  used_at BIGINT,
  expires_at BIGINT NOT NULL,
  CHECK (code_hash ~ '^[a-f0-9]{64}$'),
  CHECK (expires_at > created_at)
);
CREATE INDEX IF NOT EXISTS registration_invites_inviter_idx
  ON registration_invites(created_by_user_id, created_at);

CREATE TABLE IF NOT EXISTS christmas_referrals (
  invitee_user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  inviter_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  registration_invite_code_hash CHAR(64) NOT NULL UNIQUE REFERENCES registration_invites(code_hash) ON DELETE RESTRICT,
  referred_at BIGINT NOT NULL,
  CHECK (invitee_user_id <> inviter_user_id)
);
CREATE INDEX IF NOT EXISTS christmas_referrals_inviter_idx
  ON christmas_referrals(inviter_user_id, referred_at);

CREATE TABLE IF NOT EXISTS secure_drop_credit_accounts (
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  month_key CHAR(7) NOT NULL,
  granted_credits INTEGER NOT NULL DEFAULT 100 CHECK (granted_credits >= 0),
  balance INTEGER NOT NULL DEFAULT 100 CHECK (balance >= 0),
  christmas_granted_credits INTEGER NOT NULL DEFAULT 0 CHECK (christmas_granted_credits IN (0,100)),
  christmas_balance INTEGER NOT NULL DEFAULT 0 CHECK (christmas_balance >= 0 AND christmas_balance <= christmas_granted_credits),
  christmas_expires_at BIGINT,
  christmas_awarded_at BIGINT,
  updated_at BIGINT NOT NULL,
  PRIMARY KEY (user_id, month_key)
);

CREATE TABLE IF NOT EXISTS secure_drop_credit_ledger (
  id UUID PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  month_key CHAR(7) NOT NULL,
  delta INTEGER NOT NULL,
  reason TEXT NOT NULL,
  reference_id TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  UNIQUE (user_id, reason, reference_id)
);
CREATE INDEX IF NOT EXISTS secure_drop_credit_ledger_user_idx
  ON secure_drop_credit_ledger(user_id, month_key, created_at);

CREATE TABLE IF NOT EXISTS christmas_credit_ledger (
  id UUID PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  delta INTEGER NOT NULL,
  reason TEXT NOT NULL CHECK (reason IN ('referral_award','upload_debit','download_debit','refund','expiry')),
  reference_id TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  UNIQUE (user_id, reason, reference_id)
);
CREATE INDEX IF NOT EXISTS christmas_credit_ledger_user_idx
  ON christmas_credit_ledger(user_id, created_at);

CREATE TABLE IF NOT EXISTS staging_credit_operations (
  request_id UUID PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  operation_type TEXT NOT NULL CHECK (operation_type IN ('upload','paid_download')),
  requested_credits INTEGER NOT NULL CHECK (requested_credits > 0),
  christmas_used INTEGER NOT NULL CHECK (christmas_used >= 0),
  monthly_used INTEGER NOT NULL CHECK (monthly_used >= 0),
  created_at BIGINT NOT NULL
);

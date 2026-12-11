-- Christmas Fair 2026 referral rewards and expiring SecureDrop credits.
-- Campaign window: 2026-12-11 00:00 JST (2026-12-10T15:00:00Z)
-- through 2027-01-01 00:00 JST (2026-12-31T15:00:00Z), exclusive.
ALTER TABLE secure_drop_credit_accounts
  ADD COLUMN christmas_granted_credits INTEGER NOT NULL DEFAULT 0
  CHECK (christmas_granted_credits BETWEEN 0 AND 100);

ALTER TABLE secure_drop_credit_accounts
  ADD COLUMN christmas_balance INTEGER NOT NULL DEFAULT 0
  CHECK (christmas_balance BETWEEN 0 AND 100);

ALTER TABLE secure_drop_credit_accounts
  ADD COLUMN christmas_expires_at INTEGER;

ALTER TABLE secure_drop_credit_accounts
  ADD COLUMN christmas_awarded_at INTEGER;

CREATE TABLE IF NOT EXISTS christmas_referrals (
  invitee_user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  inviter_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  registration_invite_id TEXT NOT NULL UNIQUE REFERENCES registration_invites(id) ON DELETE CASCADE,
  registered_at INTEGER NOT NULL,
  CHECK (inviter_user_id <> invitee_user_id)
);

CREATE INDEX IF NOT EXISTS christmas_referrals_inviter_idx
  ON christmas_referrals(inviter_user_id, registered_at);

CREATE TABLE IF NOT EXISTS christmas_credit_ledger (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  delta INTEGER NOT NULL CHECK (delta <> 0),
  reason TEXT NOT NULL CHECK (reason IN ('christmas_award', 'christmas_upload_debit', 'christmas_download_debit', 'christmas_refund', 'christmas_expire')),
  reference_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE(user_id, reason, reference_id)
);

CREATE INDEX IF NOT EXISTS christmas_credit_ledger_user_idx
  ON christmas_credit_ledger(user_id, created_at);

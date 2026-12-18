-- Christmas Fair 2026 referral rewards and idempotent SecureDrop download operations.
-- Campaign: 2026-12-11 00:00 JST through 2027-01-01 00:00 JST (exclusive).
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
  -- No FK to registration_invites: used invites are purged after 7 days,
  -- and referral progress must survive that cleanup for the whole campaign.
  registration_invite_id TEXT NOT NULL UNIQUE,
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

-- One logical download operation is charged at most once, even after a lost
-- response or a repeated browser request. The record is removed with its transfer.
CREATE TABLE IF NOT EXISTS secure_drop_download_requests (
  request_id TEXT PRIMARY KEY CHECK (length(request_id) = 36),
  transfer_id TEXT NOT NULL REFERENCES secure_drop_transfers(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  month_key TEXT NOT NULL,
  download_count_after INTEGER NOT NULL CHECK (download_count_after >= 1),
  paid_download_count_after INTEGER NOT NULL CHECK (paid_download_count_after >= 0),
  attempt_count INTEGER NOT NULL DEFAULT 1 CHECK (attempt_count BETWEEN 1 AND 2),
  christmas_credits INTEGER NOT NULL DEFAULT 0 CHECK (christmas_credits BETWEEN 0 AND 100),
  monthly_credits INTEGER NOT NULL DEFAULT 0 CHECK (monthly_credits BETWEEN 0 AND 100),
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS secure_drop_download_requests_transfer_idx
  ON secure_drop_download_requests(transfer_id, created_at);

-- Group conversations (Crypto v2 only). Additive only: existing direct
-- conversations keep kind='direct' and behave exactly as before.
-- Storage-conscious: no new tables, no history/system-message storage.
-- member_state reuses conversation_members rows for invites:
--   active  = joined member (key distribution target)
--   invited = invite pending; not a key distribution target until accepted
--   left    = left/removed/declined; no read/write access
ALTER TABLE conversations ADD COLUMN kind TEXT NOT NULL DEFAULT 'direct'
  CHECK (kind IN ('direct', 'group'));
ALTER TABLE conversations ADD COLUMN title TEXT;
ALTER TABLE conversations ADD COLUMN client_request_id TEXT;
ALTER TABLE conversation_members ADD COLUMN role TEXT NOT NULL DEFAULT 'member'
  CHECK (role IN ('owner', 'member'));
ALTER TABLE conversation_members ADD COLUMN member_state TEXT NOT NULL DEFAULT 'active'
  CHECK (member_state IN ('active', 'invited', 'left'));

-- Idempotent group creation: one group per (creator, client request id).
-- NULL client_request_id rows (all direct conversations) never collide.
CREATE UNIQUE INDEX IF NOT EXISTS idx_conversations_client_request
  ON conversations(created_by, client_request_id);

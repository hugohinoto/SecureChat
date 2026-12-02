-- Conversation-scoped revocation epochs make device invalidation state-based.
-- A missed notification cannot leave a stale Megolm session usable: the Worker
-- compares each registered session against the current epoch on key delivery
-- and message insertion.
CREATE TABLE IF NOT EXISTS crypto_conversation_epochs (
  conversation_id TEXT PRIMARY KEY REFERENCES conversations(id) ON DELETE CASCADE,
  epoch INTEGER NOT NULL CHECK (epoch >= 1),
  updated_at INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS crypto_megolm_sessions (
  conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  sender_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  sender_device_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  epoch INTEGER NOT NULL CHECK (epoch >= 1),
  registered_at INTEGER NOT NULL,
  PRIMARY KEY (conversation_id, sender_user_id, sender_device_id, session_id),
  FOREIGN KEY (sender_user_id, sender_device_id) REFERENCES crypto_devices(user_id, device_id) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS crypto_megolm_sessions_epoch_idx
  ON crypto_megolm_sessions(conversation_id, epoch);

CREATE INDEX IF NOT EXISTS crypto_megolm_sessions_registered_idx
  ON crypto_megolm_sessions(registered_at);

-- Seed conversations that already exist. New conversations are initialized
-- lazily by the registration and sync routes.
INSERT OR IGNORE INTO crypto_conversation_epochs (conversation_id, epoch, updated_at)
SELECT id, 1, CAST(strftime('%s', 'now') AS INTEGER) * 1000
FROM conversations;

-- Retire the old fan-out control events. Revocation is now represented by
-- monotonically increasing conversation state, not permanent inbox rows.
DELETE FROM crypto_to_device_inbox
WHERE event_type = 'org.securechat.device_revoked';

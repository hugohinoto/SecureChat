-- Permanently reserve every sender-device Megolm session ID at first registration.
-- Active registrations may expire or be deleted on revocation/send, but this
-- ledger intentionally survives those events and conversation deletion.
CREATE TABLE IF NOT EXISTS crypto_megolm_session_ids (
  sender_user_id TEXT NOT NULL,
  sender_device_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  conversation_id TEXT NOT NULL,
  first_registered_at INTEGER NOT NULL,
  registration_token TEXT NOT NULL,
  PRIMARY KEY (sender_user_id, sender_device_id, session_id),
  FOREIGN KEY (sender_user_id, sender_device_id)
    REFERENCES crypto_devices(user_id, device_id) ON DELETE CASCADE
) WITHOUT ROWID;

-- Preserve all IDs still visible in the active registry and all IDs that have
-- already sent a message. Older IDs deleted before this migration cannot be
-- reconstructed; all new registrations are permanently recorded.
INSERT OR IGNORE INTO crypto_megolm_session_ids (
  sender_user_id, sender_device_id, session_id, conversation_id,
  first_registered_at, registration_token
)
SELECT sender_user_id, sender_device_id, session_id, conversation_id,
       registered_at, lower(hex(randomblob(16)))
FROM crypto_megolm_sessions;

INSERT OR IGNORE INTO crypto_megolm_session_ids (
  sender_user_id, sender_device_id, session_id, conversation_id,
  first_registered_at, registration_token
)
SELECT sender_user_id, sender_device_id, session_id, conversation_id,
       created_at, lower(hex(randomblob(16)))
FROM crypto_used_megolm_sessions;

-- If any pre-existing Megolm session IDs were recorded, advance every
-- conversation epoch once. This forces already-open clients to invalidate
-- locally cached outbound sessions before V2 is allowed to resume.
UPDATE crypto_conversation_epochs
SET epoch = epoch + 1, updated_at = CAST(strftime('%s','now') AS INTEGER) * 1000
WHERE EXISTS (SELECT 1 FROM crypto_megolm_session_ids);

-- No pre-migration active registration is allowed to survive the cutover.
-- Its ID has already been tombstoned above, and the epoch bump makes clients
-- create fresh outbound sessions after their next sync.
DELETE FROM crypto_megolm_sessions
WHERE EXISTS (SELECT 1 FROM crypto_megolm_session_ids);

UPDATE crypto_schema_versions
SET version = 27, updated_at = CAST(strftime('%s','now') AS INTEGER) * 1000
WHERE id = 1;

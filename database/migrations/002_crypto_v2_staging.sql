-- Render-only PostgreSQL schema for the Worker-compatible crypto API.
-- IDs and timestamps retain the Worker contract (opaque text IDs, epoch ms).
ALTER TABLE users ADD COLUMN IF NOT EXISTS password_iterations INTEGER NOT NULL DEFAULT 100000;
ALTER TABLE users ADD COLUMN IF NOT EXISTS is_admin BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS password_changed_at BIGINT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS locale TEXT NOT NULL DEFAULT 'en';
ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_key TEXT NOT NULL DEFAULT 'blue';

CREATE TABLE IF NOT EXISTS user_keys (
  user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  identity_public_key TEXT NOT NULL,
  signed_prekey TEXT NOT NULL,
  signed_prekey_signature TEXT NOT NULL,
  key_version INTEGER NOT NULL DEFAULT 1,
  updated_at BIGINT NOT NULL,
  identity_signing_public_key TEXT,
  identity_key_signature TEXT,
  identity_transition_from TEXT,
  identity_transition_signature TEXT,
  identity_backup_version INTEGER,
  identity_backup_salt TEXT,
  identity_backup_iv TEXT,
  identity_backup_ciphertext TEXT
);

CREATE TABLE IF NOT EXISTS verified_contact_pairs (
  user_a_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  user_b_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  verified_at BIGINT NOT NULL,
  PRIMARY KEY (user_a_id, user_b_id),
  CHECK (user_a_id < user_b_id)
);

CREATE TABLE IF NOT EXISTS conversations (
  id TEXT PRIMARY KEY,
  created_by UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at BIGINT NOT NULL,
  expires_in_seconds INTEGER NOT NULL DEFAULT 3600 CHECK (expires_in_seconds = 3600)
);

CREATE TABLE IF NOT EXISTS conversation_members (
  conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  joined_at BIGINT NOT NULL,
  PRIMARY KEY (conversation_id, user_id)
);

CREATE TABLE IF NOT EXISTS conversation_crypto_modes (
  conversation_id TEXT PRIMARY KEY REFERENCES conversations(id) ON DELETE CASCADE,
  protocol_version INTEGER NOT NULL CHECK (protocol_version = 2),
  enabled_by_user_id UUID NOT NULL REFERENCES users(id),
  enabled_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS conversation_crypto_approvals (
  conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  approved_at BIGINT NOT NULL,
  PRIMARY KEY (conversation_id, user_id)
);

CREATE TABLE IF NOT EXISTS encrypted_messages (
  id TEXT PRIMARY KEY,
  conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  sender_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  ciphertext TEXT NOT NULL,
  nonce TEXT NOT NULL DEFAULT '',
  algorithm TEXT NOT NULL DEFAULT 'MATRIX-MEGOLM-V1',
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  protocol_version INTEGER NOT NULL DEFAULT 1 CHECK (protocol_version IN (1,2)),
  sender_device_id TEXT,
  CHECK (expires_at = created_at + 3600000)
);

CREATE TABLE IF NOT EXISTS crypto_devices (
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id TEXT NOT NULL,
  device_keys_json TEXT NOT NULL,
  account_authorization_signature TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  last_seen_at BIGINT NOT NULL,
  revoked_at BIGINT,
  approved_at BIGINT,
  approved_by_device_id TEXT,
  device_auth_token_hash TEXT,
  revocation_token TEXT,
  PRIMARY KEY (user_id, device_id),
  CHECK (length(device_id) BETWEEN 8 AND 64),
  CHECK (length(device_keys_json) BETWEEN 2 AND 16000)
);

CREATE TABLE IF NOT EXISTS crypto_one_time_keys (
  id TEXT PRIMARY KEY,
  user_id UUID NOT NULL,
  device_id TEXT NOT NULL,
  key_id TEXT NOT NULL,
  algorithm TEXT NOT NULL,
  key_json TEXT NOT NULL,
  is_fallback INTEGER NOT NULL DEFAULT 0 CHECK (is_fallback IN (0,1)),
  created_at BIGINT NOT NULL,
  claimed_at BIGINT,
  claimed_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  claimed_by_device_id TEXT,
  FOREIGN KEY (user_id, device_id) REFERENCES crypto_devices(user_id, device_id) ON DELETE CASCADE,
  UNIQUE (user_id, device_id, key_id)
);

CREATE TABLE IF NOT EXISTS crypto_to_device_inbox (
  id TEXT PRIMARY KEY,
  recipient_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  recipient_device_id TEXT NOT NULL,
  sender_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  sender_device_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  content_json TEXT NOT NULL,
  transaction_id TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  UNIQUE (sender_user_id, sender_device_id, transaction_id, recipient_user_id, recipient_device_id),
  CHECK (expires_at > created_at)
);

CREATE TABLE IF NOT EXISTS crypto_conversation_epochs (
  conversation_id TEXT PRIMARY KEY REFERENCES conversations(id) ON DELETE CASCADE,
  epoch BIGINT NOT NULL CHECK (epoch >= 1),
  updated_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS crypto_megolm_sessions (
  conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  sender_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  sender_device_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  epoch BIGINT NOT NULL,
  registered_at BIGINT NOT NULL,
  PRIMARY KEY (conversation_id, sender_user_id, sender_device_id, session_id)
);

ALTER TABLE crypto_megolm_sessions ADD COLUMN IF NOT EXISTS operation_hash TEXT;\nALTER TABLE crypto_megolm_sessions ADD COLUMN IF NOT EXISTS session_key_commitment TEXT;\n\nCREATE TABLE IF NOT EXISTS crypto_used_megolm_sessions (
  conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  sender_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  sender_device_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  message_id TEXT NOT NULL UNIQUE,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (sender_user_id, sender_device_id, session_id)
);

-- Unlike the old SQLite prototype, do not cascade-delete permanent session-ID
-- tombstones when a device row is removed. Deletion must be explicit and audited.
CREATE TABLE IF NOT EXISTS crypto_megolm_session_ids (
  sender_user_id UUID NOT NULL,
  sender_device_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  conversation_id TEXT NOT NULL,
  first_registered_at BIGINT NOT NULL,
  registration_token TEXT NOT NULL,
  PRIMARY KEY (sender_user_id, sender_device_id, session_id),
  FOREIGN KEY (sender_user_id, sender_device_id)
    REFERENCES crypto_devices(user_id, device_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS crypto_schema_versions (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  version INTEGER NOT NULL,
  updated_at BIGINT NOT NULL
);
INSERT INTO crypto_schema_versions (id, version, updated_at)
VALUES (1, 28, (EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT)
ON CONFLICT (id) DO UPDATE SET version = GREATEST(crypto_schema_versions.version, EXCLUDED.version),
  updated_at = EXCLUDED.updated_at;

CREATE INDEX IF NOT EXISTS crypto_devices_user_active_idx
  ON crypto_devices(user_id, revoked_at, updated_at);
CREATE INDEX IF NOT EXISTS crypto_one_time_keys_claim_idx
  ON crypto_one_time_keys(user_id, device_id, algorithm, is_fallback, claimed_at);
CREATE INDEX IF NOT EXISTS crypto_to_device_inbox_poll_idx
  ON crypto_to_device_inbox(recipient_user_id, recipient_device_id, created_at);
CREATE INDEX IF NOT EXISTS crypto_used_megolm_sessions_created_idx
  ON crypto_used_megolm_sessions(created_at);

-- Experimental signed operation-chain state. It is deliberately separate from
-- the Megolm tables until atomic client/API integration is complete.
CREATE TABLE IF NOT EXISTS crypto_operation_chains (
  chain_id TEXT PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id TEXT NOT NULL,
  generation BIGINT NOT NULL CHECK (generation >= 1),
  head_index BIGINT NOT NULL CHECK (head_index >= 0),
  head_hash TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active','revoked','exhausted')),
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  FOREIGN KEY (user_id, device_id) REFERENCES crypto_devices(user_id, device_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS crypto_operation_chain_events (
  chain_id TEXT NOT NULL REFERENCES crypto_operation_chains(chain_id) ON DELETE RESTRICT,
  generation BIGINT NOT NULL,
  operation_index BIGINT NOT NULL,
  operation_hash TEXT NOT NULL,
  operation_json JSONB NOT NULL,
  signature TEXT NOT NULL,
  accepted_at BIGINT NOT NULL,
  PRIMARY KEY (chain_id, generation, operation_index)
);

-- Newly registered devices require approval by an already approved device.
-- Existing devices retain their previous trusted state.
ALTER TABLE crypto_devices ADD COLUMN approved_at INTEGER;
ALTER TABLE crypto_devices ADD COLUMN approved_by_device_id TEXT;

UPDATE crypto_devices
SET approved_at = created_at
WHERE revoked_at IS NULL AND approved_at IS NULL;

CREATE INDEX IF NOT EXISTS crypto_devices_approval_idx
  ON crypto_devices(user_id, approved_at, revoked_at);

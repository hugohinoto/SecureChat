-- Bind each device ID to a secret held by that device.
-- Only the hash is stored server-side; clients derive the token from their
-- existing encrypted device-vault secret and prove possession with the
-- device's Ed25519 signing key.
ALTER TABLE crypto_devices ADD COLUMN device_auth_token_hash TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS crypto_devices_auth_token_hash_unique
  ON crypto_devices(device_auth_token_hash)
  WHERE device_auth_token_hash IS NOT NULL;

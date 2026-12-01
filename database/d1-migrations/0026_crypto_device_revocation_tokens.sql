-- Give each revocation attempt a unique transaction identity. A millisecond timestamp alone is not unique enough to gate concurrent duplicate revocations.
ALTER TABLE crypto_devices ADD COLUMN revocation_token TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS crypto_devices_revocation_token_unique
  ON crypto_devices(revocation_token)
  WHERE revocation_token IS NOT NULL;

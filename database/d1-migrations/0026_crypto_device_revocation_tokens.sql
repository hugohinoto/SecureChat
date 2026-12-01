-- Give each revocation attempt a unique transaction identity. A millisecond timestamp alone is not unique enough to gate concurrent duplicate revocations.
ALTER TABLE crypto_devices ADD COLUMN revocation_token TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS crypto_devices_revocation_token_unique
  ON crypto_devices(revocation_token)
  WHERE revocation_token IS NOT NULL;

-- Mark the complete revocation-epoch/device-auth schema as ready. The Worker
-- refuses V2 requests until this marker exists, preventing partial migrations
-- from being mistaken for a usable forward-secrecy deployment.
CREATE TABLE IF NOT EXISTS crypto_schema_versions (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  version INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

INSERT OR REPLACE INTO crypto_schema_versions (id, version, updated_at)
VALUES (1, 26, CAST(strftime('%s','now') AS INTEGER) * 1000);

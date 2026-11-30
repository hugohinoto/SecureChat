-- Store only a short preset identifier. Avatar artwork is shipped as shared static assets.
ALTER TABLE users
  ADD COLUMN avatar_key TEXT NOT NULL DEFAULT 'blue'
  CHECK (avatar_key IN ('blue', 'violet', 'mint', 'amber', 'rose', 'graphite'));

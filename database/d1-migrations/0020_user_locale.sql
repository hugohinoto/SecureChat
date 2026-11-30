-- Store each account's browser locale for display to mutually approved contacts.
ALTER TABLE users
  ADD COLUMN locale TEXT
  CHECK (locale IS NULL OR (length(locale) BETWEEN 2 AND 35));

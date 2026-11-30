-- identkit D1 schema, version 5: device sessions. It holds the same data as the PostgreSQL
-- migration 0007. Additive: new nullable columns, one column with a constant default and new
-- indexes, so the previous Worker version runs on this schema.
-- A device session is a row of identkit_sessions with kind 'device'. Its token has a prefix, so
-- the shape check of the previous Worker version refuses it before any read: after a rollback,
-- device sessions are unusable, never usable as interactive sessions.
-- Times are INTEGER milliseconds. device_public_key holds a public JWK as JSON.
-- discarded_token_digest holds the digest of the unused token that a lost-response refresh
-- replaced; presenting that token later counts as reuse. The challenge
-- table has no CHECK on purpose, so 'device_proof' needs no change there.
-- Unlike PostgreSQL, these indexes are not UNIQUE: a UNIQUE index on an existing table is not
-- additive under this repository's rule. D1 runs each batch as one transaction, one after
-- another, and the store inserts a device session only in a batch that first revokes the
-- earlier session of the same account and device, so one unrevoked session per account and
-- device holds without a backstop index.

ALTER TABLE identkit_sessions ADD COLUMN kind TEXT NOT NULL DEFAULT 'interactive';

ALTER TABLE identkit_sessions ADD COLUMN device_id TEXT;

ALTER TABLE identkit_sessions ADD COLUMN device_name TEXT;

ALTER TABLE identkit_sessions ADD COLUMN device_platform TEXT;

ALTER TABLE identkit_sessions ADD COLUMN device_public_key TEXT;

ALTER TABLE identkit_sessions ADD COLUMN device_key_algorithm TEXT;

ALTER TABLE identkit_sessions ADD COLUMN chain_started_at INTEGER;

ALTER TABLE identkit_sessions ADD COLUMN previous_token_digest TEXT;

ALTER TABLE identkit_sessions ADD COLUMN token_used_at INTEGER;

ALTER TABLE identkit_sessions ADD COLUMN refreshed_at INTEGER;

ALTER TABLE identkit_sessions ADD COLUMN discarded_token_digest TEXT;

CREATE INDEX identkit_sessions_device_live_idx
  ON identkit_sessions (account_id, device_id) WHERE revoked_at IS NULL AND kind = 'device';

CREATE INDEX identkit_sessions_device_id_idx
  ON identkit_sessions (device_id) WHERE revoked_at IS NULL AND kind = 'device';

CREATE INDEX identkit_sessions_previous_digest_idx
  ON identkit_sessions (previous_token_digest) WHERE previous_token_digest IS NOT NULL;

CREATE INDEX identkit_sessions_discarded_digest_idx
  ON identkit_sessions (discarded_token_digest) WHERE discarded_token_digest IS NOT NULL;

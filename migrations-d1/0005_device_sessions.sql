-- identkit D1 schema, version 5: device sessions. It holds the same data as the PostgreSQL
-- migration 0007. Additive: new nullable columns, one column with a constant default, new
-- indexes and a new table, so the previous Worker version runs on this schema.
-- A device session is a row of identkit_sessions with kind 'device'. Its token has a prefix, so
-- the shape check of the previous Worker version refuses it before any read: after a rollback,
-- device sessions are unusable, never usable as interactive sessions.
-- Times are INTEGER milliseconds. device_public_key holds a public JWK as JSON.
-- identkit_device_retired_digests holds every token digest that a device session gave up at a
-- refresh, keyed by digest for one indexed read; presenting such a token later counts as reuse.
-- The rows go with their session: the foreign key deletes them with the session row. The
-- challenge table has no CHECK on purpose, so 'device_proof' needs no change there.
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

CREATE INDEX identkit_sessions_device_live_idx
  ON identkit_sessions (account_id, device_id) WHERE revoked_at IS NULL AND kind = 'device';

CREATE INDEX identkit_sessions_device_id_idx
  ON identkit_sessions (device_id) WHERE revoked_at IS NULL AND kind = 'device';

CREATE INDEX identkit_sessions_previous_digest_idx
  ON identkit_sessions (previous_token_digest) WHERE previous_token_digest IS NOT NULL;

CREATE TABLE identkit_device_retired_digests (
  digest TEXT NOT NULL PRIMARY KEY,
  session_id TEXT NOT NULL REFERENCES identkit_sessions (id) ON DELETE CASCADE,
  retired_at INTEGER NOT NULL
);

CREATE INDEX identkit_device_retired_digests_session_idx
  ON identkit_device_retired_digests (session_id);

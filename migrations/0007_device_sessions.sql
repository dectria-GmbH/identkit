-- identkit schema, version 7: device sessions. Additive: new nullable columns, one column with a
-- constant default (metadata only in PostgreSQL 11 and later, no table rewrite), new partial
-- indexes, a new table and a wider challenge purpose check, so the previous release runs on this
-- schema.
-- A device session is a row of identkit_sessions with kind 'device'. Its token has a prefix, so
-- the shape check of the previous release refuses it before any read: after a rollback of the
-- code, device sessions are unusable, never usable as interactive sessions. The previous release
-- inserts rows with the default kind and revokes device rows in its revoke-all, which is the
-- safe direction.
-- kind and device_key_algorithm have no CHECK constraint, so a later value needs no constraint
-- change; the store checks each value it reads. device_public_key holds a public JWK as JSON.
-- identkit_device_retired_digests holds every token digest that a device session gave up at a
-- refresh (the token before the previous one, or the unused token that a lost-response refresh
-- replaced), keyed by digest for one indexed read. Presenting such a token later counts as
-- reuse. The rows go with their session: the foreign key deletes them with the session row.
-- The unique partial indexes match no existing row (every existing row has kind 'interactive'
-- and no previous digest), so building them cannot fail. Each index build on identkit_sessions
-- reads the whole table and blocks writes to it while it runs; run this migration at a quiet
-- time.

ALTER TABLE identkit_sessions
  ADD COLUMN kind text NOT NULL DEFAULT 'interactive',
  ADD COLUMN device_id text,
  ADD COLUMN device_name text,
  ADD COLUMN device_platform text,
  ADD COLUMN device_public_key text,
  ADD COLUMN device_key_algorithm text,
  ADD COLUMN chain_started_at timestamptz,
  ADD COLUMN previous_token_digest text,
  ADD COLUMN token_used_at timestamptz,
  ADD COLUMN refreshed_at timestamptz;

-- At most one unrevoked device session per account and device id; the guarded insert keeps
-- it, and this index is the backstop.
CREATE UNIQUE INDEX identkit_sessions_device_live_idx
  ON identkit_sessions (account_id, device_id) WHERE revoked_at IS NULL AND kind = 'device';

CREATE INDEX identkit_sessions_device_id_idx
  ON identkit_sessions (device_id) WHERE revoked_at IS NULL AND kind = 'device';

CREATE UNIQUE INDEX identkit_sessions_previous_digest_idx
  ON identkit_sessions (previous_token_digest) WHERE previous_token_digest IS NOT NULL;

CREATE TABLE identkit_device_retired_digests (
  digest text PRIMARY KEY,
  session_id text NOT NULL REFERENCES identkit_sessions (id) ON DELETE CASCADE,
  retired_at timestamptz NOT NULL
);

CREATE INDEX identkit_device_retired_digests_session_idx
  ON identkit_device_retired_digests (session_id);

ALTER TABLE identkit_challenges DROP CONSTRAINT identkit_challenges_purpose_check;

ALTER TABLE identkit_challenges ADD CONSTRAINT identkit_challenges_purpose_check
  CHECK (purpose IN ('registration', 'sign_in', 'second_factor', 'step_up', 'approval',
    'approval_code', 'device_proof'));

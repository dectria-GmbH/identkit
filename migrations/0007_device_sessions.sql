-- identkit schema, version 7: device sessions. Additive: new nullable columns, one column with a
-- constant default (metadata only in PostgreSQL 11 and later, no table rewrite), new partial
-- indexes and a wider challenge purpose check, so the previous release runs on this schema.
-- A device session is a row of identkit_sessions with kind 'device'. Its token has a prefix, so
-- the shape check of the previous release refuses it before any read: after a rollback of the
-- code, device sessions are unusable, never usable as interactive sessions. The previous release
-- inserts rows with the default kind and revokes device rows in its revoke-all, which is the
-- safe direction.
-- kind and device_key_algorithm have no CHECK constraint, so a later value needs no constraint
-- change; the store checks each value it reads. device_public_key holds a public JWK as JSON.
-- discarded_token_digest holds the digest of the unused token that a lost-response refresh
-- replaced; presenting that token later counts as reuse.
-- The unique partial indexes match no existing row (every existing row has kind 'interactive'
-- and no previous or discarded digest), so building them cannot fail. Each index build reads
-- the whole table and blocks writes to it while it runs; run this migration at a quiet time.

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
  ADD COLUMN refreshed_at timestamptz,
  ADD COLUMN discarded_token_digest text;

-- At most one unrevoked device session per account and device id; the guarded insert keeps
-- it, and this index is the backstop.
CREATE UNIQUE INDEX identkit_sessions_device_live_idx
  ON identkit_sessions (account_id, device_id) WHERE revoked_at IS NULL AND kind = 'device';

CREATE INDEX identkit_sessions_device_id_idx
  ON identkit_sessions (device_id) WHERE revoked_at IS NULL AND kind = 'device';

CREATE UNIQUE INDEX identkit_sessions_previous_digest_idx
  ON identkit_sessions (previous_token_digest) WHERE previous_token_digest IS NOT NULL;

CREATE UNIQUE INDEX identkit_sessions_discarded_digest_idx
  ON identkit_sessions (discarded_token_digest) WHERE discarded_token_digest IS NOT NULL;

ALTER TABLE identkit_challenges DROP CONSTRAINT identkit_challenges_purpose_check;

ALTER TABLE identkit_challenges ADD CONSTRAINT identkit_challenges_purpose_check
  CHECK (purpose IN ('registration', 'sign_in', 'second_factor', 'step_up', 'approval',
    'approval_code', 'device_proof'));

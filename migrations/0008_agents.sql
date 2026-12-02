-- identkit schema, version 8: delegated agents. Additive: a new table only, so the previous
-- release runs on this schema.
-- An agent acts for its account (the principal) with its own token. Its id stays when the token
-- rotates. The token is stored only as a digest of the whole token, never in plain text.
-- digest_algorithm names how: hmac-sha256 (keyed, for every token identkit creates) or sha256
-- (unkeyed, only for tokens imported from an earlier system). The digest is unique, so validate
-- is one indexed read. Revoked rows stay until agents.purge deletes them.
-- digest_algorithm, source and scopes have no CHECK constraint, so a later value needs no
-- constraint change; the store checks each value it reads.

CREATE TABLE identkit_agents (
  id text PRIMARY KEY,
  account_id text NOT NULL REFERENCES identkit_accounts (id) ON DELETE CASCADE,
  name text NOT NULL,
  scopes text[] NOT NULL,
  ref text,
  token_digest text NOT NULL UNIQUE,
  digest_algorithm text NOT NULL,
  source text NOT NULL,
  created_by_session_id text,
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  last_used_at timestamptz,
  revoked_at timestamptz,
  revoke_reason text
);

CREATE INDEX identkit_agents_account_idx ON identkit_agents (account_id);

CREATE INDEX identkit_agents_account_live_idx ON identkit_agents (account_id)
  WHERE revoked_at IS NULL;

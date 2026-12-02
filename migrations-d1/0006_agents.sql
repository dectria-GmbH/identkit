-- identkit D1 schema, version 6: delegated agents. It holds the same data as the PostgreSQL
-- migration 0008. Additive: a new table only, so the previous Worker version runs on this
-- schema.
-- An agent acts for its account (the principal) with its own token. Its id stays when the token
-- rotates. The token is stored only as a digest of the whole token, never in plain text.
-- digest_algorithm names how: hmac-sha256 (keyed, for every token identkit creates) or sha256
-- (unkeyed, only for tokens imported from an earlier system). The digest is unique, so validate
-- is one indexed read. Revoked rows stay until agents.purge deletes them. scopes is TEXT with a
-- JSON array of strings.

CREATE TABLE identkit_agents (
  id TEXT NOT NULL PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES identkit_accounts (id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  scopes TEXT NOT NULL,
  ref TEXT,
  token_digest TEXT NOT NULL UNIQUE,
  digest_algorithm TEXT NOT NULL,
  source TEXT NOT NULL,
  created_by_session_id TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  last_used_at INTEGER,
  revoked_at INTEGER,
  revoke_reason TEXT
);

CREATE INDEX identkit_agents_account_idx ON identkit_agents (account_id);

CREATE INDEX identkit_agents_account_live_idx ON identkit_agents (account_id)
  WHERE revoked_at IS NULL;

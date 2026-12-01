-- identkit D1 schema, version 8: invitations. It holds the same data as the PostgreSQL migration
-- 0010. Additive: a new table only, so the previous Worker version runs on this schema. D1 has
-- no check on the flow purpose, so sign_in_link needs no change. Times are in milliseconds.
-- The token is stored only as a keyed digest. One open invitation (not accepted, not ended) per
-- address and ref, which the partial unique index enforces. end_reason has no CHECK constraint;
-- the store checks each value it reads.

CREATE TABLE identkit_invitations (
  id TEXT NOT NULL PRIMARY KEY,
  email TEXT NOT NULL,
  address_digest TEXT NOT NULL,
  display_name TEXT,
  ref TEXT,
  token_digest TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  last_sent_at INTEGER NOT NULL,
  accepted_at INTEGER,
  accepted_account_id TEXT REFERENCES identkit_accounts (id) ON DELETE SET NULL,
  ended_at INTEGER,
  end_reason TEXT
);

CREATE UNIQUE INDEX identkit_invitations_open_idx
  ON identkit_invitations (address_digest, coalesce(ref, ''))
  WHERE accepted_at IS NULL AND ended_at IS NULL;

CREATE INDEX identkit_invitations_email_idx ON identkit_invitations (email)
  WHERE accepted_at IS NULL AND ended_at IS NULL;

CREATE INDEX identkit_invitations_ref_idx ON identkit_invitations (ref, created_at);

-- One index per end time, so purge finds its rows (accepted, ended or expired) without a scan.
CREATE INDEX identkit_invitations_accepted_idx ON identkit_invitations (accepted_at);

CREATE INDEX identkit_invitations_ended_idx ON identkit_invitations (ended_at);

CREATE INDEX identkit_invitations_expires_idx ON identkit_invitations (expires_at);

-- identkit D1 schema, version 10: recovery codes. It holds the same data as the PostgreSQL
-- migration 0013. Additive: a new table only, so the previous Worker version runs on this
-- schema.
-- A recovery code is stored only as a keyed digest of the account id and the normalized code,
-- never in plain text. The digest is unique, so a redemption is one indexed update. All codes of
-- an account form one set (set_id); generating a new set deletes the earlier one. used_at is set
-- once, when the code is redeemed. An account delete removes its codes.

CREATE TABLE identkit_recovery_codes (
  id TEXT NOT NULL PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES identkit_accounts (id) ON DELETE CASCADE,
  set_id TEXT NOT NULL,
  code_digest TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  used_at INTEGER
);

CREATE INDEX identkit_recovery_codes_account_idx ON identkit_recovery_codes (account_id);

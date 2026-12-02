-- identkit schema, version 10: invitations, and the flow purpose sign_in_link. Additive except
-- the purpose check, which now also allows sign_in_link, so the previous release runs on this
-- schema. It selects open flows by purpose and never by sign_in_link; only a link id passed to
-- its code check reads a link row, and that read throws.
-- An invitation is not an account: it holds the address until an accept or a first sign-in
-- creates the account. The token is stored only as a keyed digest, never in plain text. Open
-- means not accepted, not ended and not expired; one open invitation per address and ref, which
-- the partial unique index enforces (an expired unended one is ended as replaced before the
-- insert of the next). end_reason has no CHECK constraint, so a later value needs no constraint
-- change; the store checks each value it reads. Accepted, ended and expired rows stay until
-- invitations.purge deletes them.
-- The purpose check is added NOT VALID: a brief lock and no table scan. Migration 0011
-- validates it in its own transaction.

CREATE TABLE identkit_invitations (
  id text PRIMARY KEY,
  email text NOT NULL,
  address_digest text NOT NULL,
  display_name text,
  ref text,
  token_digest text NOT NULL,
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  last_sent_at timestamptz NOT NULL,
  accepted_at timestamptz,
  accepted_account_id text REFERENCES identkit_accounts (id) ON DELETE SET NULL,
  ended_at timestamptz,
  end_reason text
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

ALTER TABLE identkit_otp_flows DROP CONSTRAINT identkit_otp_flows_purpose_check;

ALTER TABLE identkit_otp_flows ADD CONSTRAINT identkit_otp_flows_purpose_check
  CHECK (purpose IN ('sign_in', 'step_up', 'sign_in_link')) NOT VALID;

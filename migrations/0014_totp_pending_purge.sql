-- identkit schema, version 14: an index for the purge of expired pending TOTP enrolments.
-- Additive: one partial index only, so the previous release runs on this schema.

CREATE INDEX identkit_totp_factors_pending_idx ON identkit_totp_factors (created_at)
  WHERE activated_at IS NULL;

-- identkit D1 schema, version 11: an index for the purge of expired pending TOTP enrolments. It
-- holds the same index as the PostgreSQL migration 0014. Additive: one partial index only, so
-- the previous Worker version runs on this schema.

CREATE INDEX identkit_totp_factors_pending_idx ON identkit_totp_factors (created_at)
  WHERE activated_at IS NULL;

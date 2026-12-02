-- identkit schema, version 12: the client that requested a sign-in code or link. Additive: a
-- nullable column, so the previous release runs on this schema and its rows read as null. The
-- open-flow index (address_digest, purpose) stays: supersede filters the few open flows of one
-- address by client_digest after the index lookup, and a new index would need a lock or
-- CREATE INDEX CONCURRENTLY, which a migration file cannot run (one transaction per file).

ALTER TABLE identkit_otp_flows ADD COLUMN client_digest text;

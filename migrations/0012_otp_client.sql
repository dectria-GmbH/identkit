-- identkit schema, version 12: the client that requested a sign-in code or link, and indexes for
-- the purge by age. Additive: a nullable column and two indexes, so the previous release runs on
-- this schema and its rows read as null. The open-flow index (address_digest, purpose) stays:
-- supersede filters the few open flows of one address by client_digest after the index lookup,
-- and a new index on the large flow table would need a lock or CREATE INDEX CONCURRENTLY, which a
-- migration file cannot run (one transaction per file).

-- emailSignIn.purge deletes send gates and sign-in counters by age. Without these indexes each
-- call reads the whole table. Each build holds a SHARE lock on its table until the commit:
-- reads go on, writes wait. The indexes come first, so the exclusive lock of the ALTER below
-- is not held while they build.
CREATE INDEX identkit_otp_send_gates_last_sent_idx ON identkit_otp_send_gates (last_sent_at);
CREATE INDEX identkit_throttles_window_start_idx ON identkit_throttles (window_start);

-- A nullable column without a default changes only the catalog. Its ACCESS EXCLUSIVE lock on
-- identkit_otp_flows is held from here to the commit, which follows at once.
ALTER TABLE identkit_otp_flows ADD COLUMN client_digest text;

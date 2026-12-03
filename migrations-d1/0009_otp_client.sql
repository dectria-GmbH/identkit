-- identkit D1 schema, version 9: the client that requested a sign-in code or link, and an index
-- for the purge of send gates by age. It holds the same data as the PostgreSQL migration 0012.
-- Additive: a nullable column and an index, so the previous Worker version runs on this schema
-- and its rows read as null. The open-flow index stays, as in 0012. The counter purge needs no
-- index here: it reads a key range of the primary key.

ALTER TABLE identkit_otp_flows ADD COLUMN client_digest TEXT;

-- emailSignIn.purge deletes send gates by age; without the index each call reads every row.
CREATE INDEX identkit_otp_send_gates_last_sent_idx ON identkit_otp_send_gates (last_sent_at);

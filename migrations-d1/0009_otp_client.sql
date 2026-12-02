-- identkit D1 schema, version 9: the client that requested a sign-in code or link. It holds the
-- same data as the PostgreSQL migration 0012. Additive: a nullable column, so the previous Worker
-- version runs on this schema and its rows read as null. The open-flow index stays, as in 0012.

ALTER TABLE identkit_otp_flows ADD COLUMN client_digest TEXT;

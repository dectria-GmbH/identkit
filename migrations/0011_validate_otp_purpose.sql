-- identkit schema, version 11: validates the flow purpose check of migration 0010. Its own file,
-- because each migration runs in one transaction: in the file of the ALTER, its ACCESS EXCLUSIVE
-- lock would last through the full scan of identkit_otp_flows. VALIDATE alone takes a lock that
-- does not block reads and writes. If you apply the files with your own tool, run 0010 and 0011
-- in separate transactions.

ALTER TABLE identkit_otp_flows VALIDATE CONSTRAINT identkit_otp_flows_purpose_check;

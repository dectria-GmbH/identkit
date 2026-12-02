-- identkit D1 schema, version 7: fixed-window counters for send limits. It holds the same data as
-- the PostgreSQL migration 0009. Additive: a new table only, so the previous Worker version runs
-- on this schema. One row per key: a new window replaces the old count. Keys are namespaced and
-- hold no address or IP in plain text (keyed hashes). window_start is in milliseconds.

CREATE TABLE identkit_window_counts (
  key TEXT NOT NULL PRIMARY KEY,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL CHECK (count >= 0)
);
CREATE INDEX identkit_window_counts_window_idx ON identkit_window_counts (window_start);

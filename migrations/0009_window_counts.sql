-- identkit schema, version 9: fixed-window counters for send limits. Additive: a new table only,
-- so the previous release runs on this schema. One row per key: a new window replaces the old
-- count. Keys are namespaced and hold no address or IP in plain text (keyed hashes).

CREATE TABLE identkit_window_counts (
  key text PRIMARY KEY,
  window_start timestamptz NOT NULL,
  count integer NOT NULL CHECK (count >= 0)
);
CREATE INDEX identkit_window_counts_window_idx ON identkit_window_counts (window_start);

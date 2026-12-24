-- Events for integrations (docs/spec/integrations-v1.md §4): where they
-- go, the keys that sign them, and the queue.
CREATE TABLE webhooks (
  id INTEGER PRIMARY KEY AUTOINCREMENT, -- shown as wh<id>, never given again
  kind TEXT NOT NULL CHECK (kind IN ('url', 'poll')),
  audience TEXT NOT NULL CHECK (audience IN ('admin', 'billing', 'support')),
  url TEXT NOT NULL,                    -- '' for poll; may hold a token of the receiver's
  label TEXT NOT NULL,
  events TEXT NOT NULL,                 -- patterns, comma-separated; '': the default ones
  names INTEGER NOT NULL,               -- names in the events, not IDs only
  pin TEXT NOT NULL,                    -- SPKI SHA-256 of the receiver's certificate, '': the node's roots
  pq_only INTEGER NOT NULL,
  allow_nets TEXT NOT NULL,             -- root's: private networks it may be in, space-separated
  device_id TEXT NOT NULL,              -- the integration's device; its revocation turns the webhook off
  enabled INTEGER NOT NULL,
  gone INTEGER NOT NULL DEFAULT 0,      -- the receiver answered 410
  created_at INTEGER NOT NULL,
  verified_at INTEGER,                  -- NULL: not verified, no events (a poll is from the start)
  verify_from INTEGER,                  -- when the trying began; NULL: only by hand
  verify_next INTEGER,
  verify_tries INTEGER NOT NULL DEFAULT 0,
  seq INTEGER NOT NULL DEFAULT 0,       -- the last number given
  queued INTEGER NOT NULL DEFAULT 0,    -- messages that wait, and their bytes
  queued_bytes INTEGER NOT NULL DEFAULT 0,
  dropped INTEGER NOT NULL DEFAULT 0,   -- since the queue was full; 0: it takes events
  drop_first INTEGER NOT NULL DEFAULT 0,
  drop_last INTEGER NOT NULL DEFAULT 0,
  drop_since INTEGER NOT NULL DEFAULT 0,
  fails INTEGER NOT NULL DEFAULT 0,     -- tries in a row the receiver did not take
  fail_since INTEGER NOT NULL DEFAULT 0,
  hold_until INTEGER NOT NULL DEFAULT 0,
  last_ok INTEGER NOT NULL DEFAULT 0,   -- when the last message was taken
  last_result TEXT NOT NULL DEFAULT ''  -- of the last try: 204, timeout, tls, …
);
CREATE TABLE webhook_keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  webhook_id INTEGER NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
  scheme TEXT NOT NULL CHECK (scheme IN ('v2a', 'v1')),
  secret BLOB NOT NULL,                 -- v2a: the Ed25519 seed; v1: the HMAC secret
  created_at INTEGER NOT NULL,
  until INTEGER                         -- a key replaced signs until then
);
CREATE INDEX webhook_keys_of ON webhook_keys(webhook_id);
CREATE TABLE webhook_outbox (
  webhook_id INTEGER NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
  seq INTEGER NOT NULL,
  msg_id TEXT NOT NULL,
  type TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  aside INTEGER NOT NULL DEFAULT 0,     -- the receiver refused this one: it holds up no other
  tries INTEGER NOT NULL DEFAULT 0,     -- of one aside
  next_at INTEGER NOT NULL DEFAULT 0,
  undelivered_at INTEGER,               -- given up; kept for retry
  PRIMARY KEY (webhook_id, seq)
) WITHOUT ROWID;
-- The bodies are in the table: whoever looks for the next message, the
-- oldest, or those given up goes by these.
CREATE INDEX webhook_outbox_next ON webhook_outbox(webhook_id, aside, seq) WHERE undelivered_at IS NULL;
CREATE INDEX webhook_outbox_aside ON webhook_outbox(webhook_id, next_at) WHERE undelivered_at IS NULL AND aside = 1;
CREATE INDEX webhook_outbox_age ON webhook_outbox(webhook_id, created_at) WHERE undelivered_at IS NULL;
CREATE INDEX webhook_outbox_given_up ON webhook_outbox(webhook_id, undelivered_at) WHERE undelivered_at IS NOT NULL;
-- What a loop of rayd has said once: a version that is out, a service down.
CREATE TABLE event_marks (
  name TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  at INTEGER NOT NULL
) WITHOUT ROWID;
-- The expiry (its time) for which user.expired was said, and the hours
-- before it at which user.expiring was. Who has expired already is not news.
ALTER TABLE users ADD COLUMN expired_said INTEGER;
ALTER TABLE users ADD COLUMN expiring_said TEXT;
UPDATE users SET expired_said = expires_at WHERE expires_at <= CAST(strftime('%s', 'now') AS INTEGER);

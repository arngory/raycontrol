-- relay-entry-v1 §5 (v0.37.6): a user's secret of the relays' entries, one
-- for every relay; each relay's password is derived from it by the exit
-- (HMAC with the relay's node_id and name). Its rotation is the
-- credentials' (R4-1: the next one published a lead before the switch,
-- the previous one accepted for the grace), and a revocation renews or
-- rotates it as it does them (R4-36, R4-43): the columns are those of
-- credentials, service_id always 0. A table of its own and not a service
-- of a kind of its own: a rollback to an older rayd meets no kind it does
-- not know, and ignores the table.
CREATE TABLE relay_entry_credentials (
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    service_id  INTEGER NOT NULL DEFAULT 0 CHECK (service_id = 0),
    secret      TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    rotated_at  INTEGER,
    next_secret TEXT,
    next_from   INTEGER,
    prev_secret TEXT,
    prev_until  INTEGER,
    PRIMARY KEY (user_id, service_id)
);

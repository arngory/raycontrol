-- The keys of app-attest-v1 (docs/spec/app-attest-v1.md §3.7): what the
-- node keeps of a device's registration for at most 7 days: the key's
-- public half (SPKI), its SHA-256 (the proof frame's key_id) and the
-- verdict. Not the chain. The table is empty in a backup (R4-13): Snapshot
-- clears it, and the clients register again.
--
-- device_id is no foreign key: 0014 made the devices table again, and a
-- table that refers to it would lose its rows with it. A revocation
-- deletes the device's keys itself (RevokeDevice), the user's go with the
-- user (the cascade) or when the user is disabled (SetUserEnabled).
CREATE TABLE attest_keys (
    key_id        BLOB PRIMARY KEY CHECK (length(key_id) = 32),
    device_id     TEXT NOT NULL,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    spki          BLOB NOT NULL,
    level         TEXT NOT NULL CHECK (level IN ('tee', 'strongbox')),
    rkp           INTEGER NOT NULL CHECK (rkp IN (0, 1)),
    os_patch      INTEGER NOT NULL,
    vendor_patch  INTEGER NOT NULL,
    boot          TEXT NOT NULL,
    boot_key      BLOB CHECK (boot_key IS NULL OR length(boot_key) = 32),
    registered_at INTEGER NOT NULL,
    until         INTEGER NOT NULL
);
CREATE INDEX attest_keys_device ON attest_keys (device_id);
CREATE INDEX attest_keys_user ON attest_keys (user_id);

-- The users the administrator trusts without attestation (the exempt
-- users of app-attest-v1). A table, not a part of the setting: a deleted
-- user's ID goes to the next user (SQLite), and the exemption must not,
-- which the cascade makes certain of.
CREATE TABLE attest_exempt (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE
);

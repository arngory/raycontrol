-- relay-entry-v1 §7.1 (v0.38.0): 1 when a confirmed app at a relay's entry
-- goes to the relay's destinations only, as an unconfirmed one (rayctl
-- relay set -entry-attested filtered); 0: whole, to any address.
ALTER TABLE relays ADD COLUMN entry_attested_filtered INTEGER NOT NULL DEFAULT 0 CHECK (entry_attested_filtered IN (0, 1));

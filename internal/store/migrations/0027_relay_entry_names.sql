-- relay-entry-v1 §9.2 (v0.38.0): 1 when an unconfirmed client at a relay's
-- entry reaches a name of the inside-only sets at the addresses of its
-- record and its CDN providers too, outside the country (rayctl relay set
-- -entry-names on); 0: at the relay's destinations only.
ALTER TABLE relays ADD COLUMN entry_names INTEGER NOT NULL DEFAULT 0 CHECK (entry_names IN (0, 1));

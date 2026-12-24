-- relay-entry-v1 (v0.37.6): the exit's consent to a relay's entry, and
-- what the relay needs of a registration to check the device itself
-- (app-attest-v1 §3.7, §7.2).
--
-- relays.entry: 1 when the exit lets the relay run an entry (rayctl relay
-- set -entry on). Off by default.
ALTER TABLE relays ADD COLUMN entry INTEGER NOT NULL DEFAULT 0 CHECK (entry IN (0, 1));

-- The chain of a registration (its certificates' DER one after the other,
-- leaf first) and its context (the challenge, the exit's node_id and the
-- subscription port's pin: 32 + 16 + 32 bytes), kept only while a relay
-- has its entry on and the attest mode is not off; NULL otherwise.
-- chain_digest is SHA-256 over the context and the chain: what the relay's
-- feed carries and FetchEntryChains is asked by (relay-entry-v1 §11.3).
-- A backup has none of them: Snapshot empties attest_keys (R4-13).
ALTER TABLE attest_keys ADD COLUMN chain BLOB CHECK (chain IS NULL OR length(chain) BETWEEN 1 AND 16384);
ALTER TABLE attest_keys ADD COLUMN chain_context BLOB CHECK (chain_context IS NULL OR length(chain_context) = 80);
ALTER TABLE attest_keys ADD COLUMN chain_digest BLOB CHECK (chain_digest IS NULL OR length(chain_digest) = 32);
CREATE INDEX attest_keys_chain_digest ON attest_keys (chain_digest) WHERE chain_digest IS NOT NULL;

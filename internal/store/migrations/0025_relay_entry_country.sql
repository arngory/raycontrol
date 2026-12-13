-- relay-entry-v1 §7.3 (v0.37.6): the country the exit expects of a relay's
-- entry (rayctl relay set -country CC): two lower-case letters, '' none.
-- The relay keeps its entry shut while its address is in another
-- country's set; it never takes the exit's word for its country.
ALTER TABLE relays ADD COLUMN entry_country TEXT NOT NULL DEFAULT '' CHECK (entry_country = '' OR entry_country GLOB '[a-z][a-z]');

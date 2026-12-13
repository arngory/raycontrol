-- relay-entry-v1 §4.1 (v0.37.6): the port of a relay's entry, as its last
-- report names it (ReportEntry); 0: none. The exit counts it as taken, as
-- the probe endpoint's: a service of the exit's on that port is not
-- forwarded through the relay there (provision.RelayPorts), and the
-- relay's perimeter opens it as the local service 65534.
ALTER TABLE relays ADD COLUMN entry_port INTEGER NOT NULL DEFAULT 0 CHECK (entry_port BETWEEN 0 AND 65535);

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Relay is a relay in front of this node (relay-v1): one address.
type Relay struct {
	ID        int64
	Name      string
	Address   netip.Addr
	CreatedAt time.Time
	// SPA is the relay's own SPA parameters (JSON of node.SPAParams), empty
	// until the exit makes them (relay-v1 §3).
	SPA []byte
	// SSHPort is the relay host's SSH, which the admin addresses reach.
	SSHPort uint16
	// CertPin names the client certificate the exit made for the relay,
	// empty until then: with it the relay takes its perimeter.
	CertPin string
	// Admin are the prefixes that reach the relay host's SSH without SPA.
	Admin []string
	// ProbePort and ProbePin are the relay's probe-v1 endpoint (relay-v1
	// §9.1): TCP and UDP on one port, and the pin of its certificate. Zero
	// and empty for a bundle that had none.
	ProbePort uint16
	ProbePin  string
	// Users are the IDs of the users the relay is for (relay-v1 §4.1),
	// sorted; nil: every user.
	Users []int64
	// Entry is the exit's consent to the relay's entry (relay-entry-v1,
	// rayctl relay set -entry on): off by default.
	Entry bool
	// EntryPort is the port of its entry, its last report's (relay-entry-v1
	// §4.1); 0: none. Taken while Entry is on, as ProbePort is.
	EntryPort uint16
	// EntryCountry is the country the exit expects of its entry
	// (relay-entry-v1 §7.3, rayctl relay set -country): two lower-case
	// letters, "" none. The relay checks it against its own finding.
	EntryCountry string
	// EntryAttestedFiltered: a confirmed app goes to the relay's
	// destinations only, as an unconfirmed one (relay-entry-v1 §7.1,
	// rayctl relay set -entry-attested filtered).
	EntryAttestedFiltered bool
	// EntryNames: listed names are reached at their records' addresses too,
	// outside the country (relay-entry-v1 §9.2, rayctl relay set
	// -entry-names on).
	EntryNames bool
}

// For reports whether the relay is for the user with this ID.
func (r Relay) For(user int64) bool {
	return r.Users == nil || slices.Contains(r.Users, user)
}

// CreateRelay adds a relay: a name and one public address.
func (s *Store) CreateRelay(ctx context.Context, name string, addr netip.Addr) (Relay, error) {
	if err := checkName("relay", name); err != nil {
		return Relay{}, err
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr.IsPrivate() || addr.IsLinkLocalUnicast() {
		return Relay{}, fmt.Errorf("%w relay address %s: a public address", ErrInvalid, addr)
	}
	r := Relay{Name: name, Address: addr, CreatedAt: s.now().Truncate(time.Second)}
	res, err := s.db.ExecContext(ctx, `INSERT INTO relays (name, address, created_at) VALUES (?, ?, ?)`,
		name, addr.String(), r.CreatedAt.Unix())
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return Relay{}, fmt.Errorf("%w: a relay %s or with address %s exists", ErrInvalid, name, addr)
		}
		return Relay{}, err
	}
	r.ID, err = res.LastInsertId()
	return r, err
}

// ListRelays returns the relays by name.
func (s *Store) ListRelays(ctx context.Context) ([]Relay, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, address, created_at, COALESCE(spa_json, ''), ssh_port, COALESCE(cert_pin, ''), COALESCE(admin_json, ''),
		COALESCE(probe_port, 0), COALESCE(probe_pin, ''), COALESCE(users_json, ''), entry, entry_port, entry_country, entry_attested_filtered, entry_names FROM relays ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Relay
	for rows.Next() {
		var r Relay
		var addr, spaJSON, adminJSON, usersJSON string
		var created int64
		if err := rows.Scan(&r.ID, &r.Name, &addr, &created, &spaJSON, &r.SSHPort, &r.CertPin, &adminJSON, &r.ProbePort, &r.ProbePin, &usersJSON, &r.Entry, &r.EntryPort, &r.EntryCountry, &r.EntryAttestedFiltered, &r.EntryNames); err != nil {
			return nil, err
		}
		if usersJSON != "" {
			r.Users = []int64{}
			if err := json.Unmarshal([]byte(usersJSON), &r.Users); err != nil {
				return nil, fmt.Errorf("relay %s users: %w", r.Name, err)
			}
		}
		if adminJSON != "" {
			if err := json.Unmarshal([]byte(adminJSON), &r.Admin); err != nil {
				return nil, fmt.Errorf("relay %s admin: %w", r.Name, err)
			}
		}
		if spaJSON != "" {
			r.SPA = []byte(spaJSON)
		}
		if r.Address, err = netip.ParseAddr(addr); err != nil {
			return nil, err
		}
		r.CreatedAt = time.Unix(created, 0)
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteRelay removes a relay: its address loses the service ports.
// RelayByName returns one relay, or ErrNotFound.
func (s *Store) RelayByName(ctx context.Context, name string) (Relay, error) {
	rs, err := s.ListRelays(ctx)
	if err != nil {
		return Relay{}, err
	}
	for _, r := range rs {
		if r.Name == name {
			return r, nil
		}
	}
	return Relay{}, fmt.Errorf("relay %q: %w", name, ErrNotFound)
}

// SetRelaySPA stores a relay's SPA parameters once: a relay that has them
// keeps them (its devices' knocks depend on them), and false says so.
func (s *Store) SetRelaySPA(ctx context.Context, name string, spaJSON []byte) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE relays SET spa_json = ? WHERE name = ? AND spa_json IS NULL`, string(spaJSON), name)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ReplaceRelaySPA replaces a relay's SPA parameters: its devices' keys for
// it change with them (relay-v1 §3).
func (s *Store) ReplaceRelaySPA(ctx context.Context, name string, spaJSON []byte) error {
	return s.affectOne(ctx, "relay", name, `UPDATE relays SET spa_json = ? WHERE name = ?`, string(spaJSON), name)
}

// SetRelayCertPin replaces the pin of a relay's client certificate: the one
// before stops working.
func (s *Store) SetRelayCertPin(ctx context.Context, name, pin string) error {
	if pin == "" {
		return fmt.Errorf("%w relay certificate pin empty", ErrInvalid)
	}
	return s.affectOne(ctx, "relay", name, `UPDATE relays SET cert_pin = ? WHERE name = ?`, pin, name)
}

// RelayByCertPin returns the relay whose client certificate has this pin,
// or ErrNotFound.
func (s *Store) RelayByCertPin(ctx context.Context, pin string) (Relay, error) {
	if pin == "" {
		return Relay{}, ErrNotFound
	}
	rs, err := s.ListRelays(ctx)
	if err != nil {
		return Relay{}, err
	}
	for _, r := range rs {
		if r.CertPin == pin {
			return r, nil
		}
	}
	return Relay{}, ErrNotFound
}

// RelayIssue is what a new bundle sets for a relay, all at once.
type RelayIssue struct {
	SPA       []byte // JSON of node.SPAParams
	SSHPort   uint16
	Admin     []string
	CertPin   string
	ProbePort uint16
	ProbePin  string
}

// IssueRelay sets a relay's SPA, SSH port, admin list, certificate pin and
// probe endpoint in one statement: a bundle refused halfway changes none of
// them.
func (s *Store) IssueRelay(ctx context.Context, name string, ri RelayIssue) error {
	if ri.CertPin == "" || ri.SSHPort == 0 || len(ri.SPA) == 0 || ri.ProbePort == 0 || ri.ProbePin == "" {
		return fmt.Errorf("%w relay issue: SPA, SSH port, pin and probe endpoint needed", ErrInvalid)
	}
	if ri.ProbePort == ri.SSHPort {
		return fmt.Errorf("%w relay issue: the probe endpoint on the SSH port %d", ErrInvalid, ri.SSHPort)
	}
	admin, err := json.Marshal(ri.Admin)
	if err != nil {
		return err
	}
	return s.affectOne(ctx, "relay", name, `UPDATE relays SET spa_json = ?, ssh_port = ?, admin_json = ?, cert_pin = ?, probe_port = ?, probe_pin = ? WHERE name = ?`,
		string(ri.SPA), ri.SSHPort, string(admin), ri.CertPin, ri.ProbePort, ri.ProbePin, name)
}

// SetRelayAccess sets the relay host's SSH port and admin list, keeping its
// SPA and certificate: the running relay takes them with its next snapshot.
func (s *Store) SetRelayAccess(ctx context.Context, name string, sshPort uint16, admin []string) error {
	if sshPort == 0 {
		return fmt.Errorf("%w relay SSH port 0", ErrInvalid)
	}
	b, err := json.Marshal(admin)
	if err != nil {
		return err
	}
	return s.affectOne(ctx, "relay", name, `UPDATE relays SET ssh_port = ?, admin_json = ? WHERE name = ?`, sshPort, string(b), name)
}

// SetRelayUsers sets the users a relay is for (relay-v1 §4.1): nil for
// every user; else the IDs, each of a user that exists, at least one.
func (s *Store) SetRelayUsers(ctx context.Context, name string, users []int64) error {
	if users == nil {
		return s.affectOne(ctx, "relay", name, `UPDATE relays SET users_json = NULL WHERE name = ?`, name)
	}
	if len(users) == 0 {
		return fmt.Errorf("%w relay users: none (every user is all)", ErrInvalid)
	}
	ids := slices.Clone(users)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	for _, id := range ids {
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id = ?`, id).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("%w relay users: no user %d", ErrNotFound, id)
		}
	}
	b, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	return s.affectOne(ctx, "relay", name, `UPDATE relays SET users_json = ? WHERE name = ?`, string(b), name)
}

// SetRelayAdmin replaces the prefixes that reach the relay host's SSH
// without SPA (validated by the caller).
func (s *Store) SetRelayAdmin(ctx context.Context, name string, prefixes []string) error {
	b, err := json.Marshal(prefixes)
	if err != nil {
		return err
	}
	return s.affectOne(ctx, "relay", name, `UPDATE relays SET admin_json = ? WHERE name = ?`, string(b), name)
}

// SetRelaySSHPort sets the port of the relay host's SSH.
func (s *Store) SetRelaySSHPort(ctx context.Context, name string, port uint16) error {
	if port == 0 {
		return fmt.Errorf("%w relay SSH port 0", ErrInvalid)
	}
	return s.affectOne(ctx, "relay", name, `UPDATE relays SET ssh_port = ? WHERE name = ?`, port, name)
}

func (s *Store) DeleteRelay(ctx context.Context, name string) error {
	return s.relayEntryTx(ctx, name, `DELETE FROM relays WHERE name = ?`, name)
}

// SetRelayEntry sets the exit's consent to a relay's entry; it reports
// whether it changed. The last entry off forgets the registrations' kept
// chains in the same transaction (app-attest-v1 §3.7).
func (s *Store) SetRelayEntry(ctx context.Context, name string, on bool) (bool, error) {
	r, err := s.RelayByName(ctx, name)
	if err != nil {
		return false, err
	}
	if r.Entry == on {
		return false, nil
	}
	return true, s.relayEntryTx(ctx, name, `UPDATE relays SET entry = ? WHERE name = ?`, on, name)
}

// SetRelayEntryPort keeps the port of relay name's entry, as its report
// names it (0: none); changed: it was another.
func (s *Store) SetRelayEntryPort(ctx context.Context, name string, port uint16) (changed bool, err error) {
	r, err := s.RelayByName(ctx, name)
	if err != nil {
		return false, err
	}
	if r.EntryPort == port {
		return false, nil
	}
	return true, s.affectOne(ctx, "relay", name, `UPDATE relays SET entry_port = ? WHERE name = ?`, port, name)
}

// SetRelayEntryCountry keeps the country the exit expects of relay name's
// entry (relay-entry-v1 §7.3): two lower-case letters, "" none; changed:
// it was another.
func (s *Store) SetRelayEntryCountry(ctx context.Context, name, cc string) (changed bool, err error) {
	if cc != "" && !validCountry(cc) {
		return false, fmt.Errorf("country %q: two lower-case letters: %w", cc, ErrInvalid)
	}
	r, err := s.RelayByName(ctx, name)
	if err != nil {
		return false, err
	}
	if r.EntryCountry == cc {
		return false, nil
	}
	return true, s.affectOne(ctx, "relay", name, `UPDATE relays SET entry_country = ? WHERE name = ?`, cc, name)
}

// SetRelayEntryAttested keeps whether a confirmed app at relay name's entry
// is filtered (Relay.EntryAttestedFiltered); changed: it was not so.
func (s *Store) SetRelayEntryAttested(ctx context.Context, name string, filtered bool) (changed bool, err error) {
	r, err := s.RelayByName(ctx, name)
	if err != nil {
		return false, err
	}
	if r.EntryAttestedFiltered == filtered {
		return false, nil
	}
	return true, s.affectOne(ctx, "relay", name, `UPDATE relays SET entry_attested_filtered = ? WHERE name = ?`, filtered, name)
}

// SetRelayEntryNames keeps whether listed names at relay name's entry are
// reached outside the country (Relay.EntryNames); changed: it was not so.
func (s *Store) SetRelayEntryNames(ctx context.Context, name string, on bool) (changed bool, err error) {
	r, err := s.RelayByName(ctx, name)
	if err != nil {
		return false, err
	}
	if r.EntryNames == on {
		return false, nil
	}
	return true, s.affectOne(ctx, "relay", name, `UPDATE relays SET entry_names = ? WHERE name = ?`, on, name)
}

func validCountry(cc string) bool {
	return len(cc) == 2 && cc[0] >= 'a' && cc[0] <= 'z' && cc[1] >= 'a' && cc[1] <= 'z'
}

// relayEntryTx runs a change of one relay and forgets the kept chains if
// no relay has its entry on after it.
func (s *Store) relayEntryTx(ctx context.Context, name, query string, args ...any) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, query, args...)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return fmt.Errorf("relay %q: %w", name, ErrNotFound)
		}
		return clearAttestChains(ctx, tx, true)
	})
}

// EntryCredentials are the secrets of the relays' entries (relay-entry-v1
// §5) of these users, made for those that have none yet (gen: a new
// secret), with their rotation state: one a user, for every relay. They
// rotate, and a revocation renews or rotates them, as the services'
// credentials do (credentialTables).
func (s *Store) EntryCredentials(ctx context.Context, userIDs []int64, gen func() (string, error)) (map[int64]Credential, error) {
	out := map[int64]Credential{}
	err := s.tx(ctx, func(tx *sql.Tx) error {
		now := s.now().Unix()
		// A secret is made only for a user without one: the feed asks
		// every minute, and almost always all have theirs.
		have := map[int64]bool{}
		rows, err := tx.QueryContext(ctx, `SELECT user_id FROM relay_entry_credentials`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			have[id] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range userIDs {
			if have[id] {
				continue
			}
			secret, err := gen()
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO relay_entry_credentials (user_id, secret, created_at, rotated_at)
				SELECT id, ?, ?, ? FROM users WHERE id = ? ON CONFLICT DO NOTHING`, secret, now, now, id); err != nil {
				return err
			}
		}
		rows, err = tx.QueryContext(ctx, `SELECT user_id, secret, coalesce(next_secret, ''), coalesce(next_from, 0),
			coalesce(prev_secret, ''), coalesce(prev_until, 0) FROM relay_entry_credentials`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, nextFrom, prevUntil int64
			var c Credential
			if err := rows.Scan(&id, &c.Current, &c.Next, &nextFrom, &c.Prev, &prevUntil); err != nil {
				return err
			}
			if nextFrom != 0 {
				c.NextFrom = time.Unix(nextFrom, 0)
			}
			if prevUntil != 0 {
				c.PrevUntil = time.Unix(prevUntil, 0)
			}
			if slices.Contains(userIDs, id) {
				out[id] = c
			}
		}
		return rows.Err()
	})
	return out, err
}

package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"time"
)

// AttestMaxLife is the longest a registered key lives (docs/spec/app-attest-v1.md
// §3.7): the store refuses a key that would outlive it.
const AttestMaxLife = 7 * 24 * time.Hour

// AttestKey is what the node keeps of a device's registration (§3.7): the
// attested key and the verdict, not the chain.
type AttestKey struct {
	KeyID  [32]byte // SHA-256 of SPKI
	Device string
	UserID int64
	SPKI   []byte
	// Level is tee or strongbox; RKP says whether the chain was an RKP one.
	Level string
	RKP   bool
	// OSPatch and VendorPatch are the levels the certificate carried.
	OSPatch, VendorPatch int64
	// Boot is "verified" or the name of the administrator's boot key;
	// BootKey is that key's SHA-256, nil for "verified".
	Boot       string
	BootKey    []byte
	Registered time.Time
	Until      time.Time
	// Chain and Context are the registration's chain (the certificates'
	// DER one after the other, leaf first) and its context (the challenge,
	// the exit's node_id, the subscription port's pin: ContextSize bytes),
	// which a relay's entry checks the device by (app-attest-v1 §3.7,
	// §7.2). PutAttestKey keeps them only while a relay has its entry on;
	// AttestKeys does not read them back (EntryChains does).
	Chain, Context []byte
	// ChainDigest is SHA-256 over Context and Chain, zero for a key kept
	// without its chain (AttestKeys sets it).
	ChainDigest [32]byte
}

// Bounds of a kept chain (app-attest-v1 §3.7): an RKP chain of five
// certificates is ~3 KiB, and 16 KiB holds any the check passes.
const (
	MaxChain    = 16384
	ContextSize = 32 + 16 + 32
)

// HasChain reports whether the key was kept with its chain.
func (k AttestKey) HasChain() bool { return k.ChainDigest != [32]byte{} }

// ChainDigest is SHA-256 over a registration's context and its chain: what
// a relay's feed carries of it (relay-entry-v1 §11.3).
func ChainDigest(context, chain []byte) [32]byte {
	h := sha256.New()
	h.Write(context)
	h.Write(chain)
	var d [32]byte
	h.Sum(d[:0])
	return d
}

// OnAttestGone sets f to run after a call that deleted registered keys
// (a revocation, a user disabled or deleted) has committed: rayd's index of
// the keys is rebuilt then, so that an open connection loses its
// confirmation at the next look and not at the next registration. f must
// not call the store from inside a transaction; the calls run it after.
func (s *Store) OnAttestGone(f func(context.Context)) { s.attestGone.Store(&f) }

func (s *Store) notifyAttestGone(ctx context.Context) {
	if f := s.attestGone.Load(); f != nil {
		(*f)(ctx)
	}
}

// PutAttestKey stores a registration of a device. The device must exist,
// not be revoked, and belong to an enabled user; k.UserID is the device's.
// The new key replaces the device's: the key before it stays until its own
// Until, and the ones before that go (§3.7). Keys past their Until go with
// it, of any device. A key that lives more than AttestMaxLife is refused.
func (s *Store) PutAttestKey(ctx context.Context, k AttestKey) (AttestKey, error) {
	if k.Until.Sub(k.Registered) > AttestMaxLife || !k.Until.After(k.Registered) {
		return k, fmt.Errorf("%w: a key lives up to %v after its registration", ErrInvalid, AttestMaxLife)
	}
	if k.Level != "tee" && k.Level != "strongbox" || len(k.SPKI) == 0 || k.Boot == "" || len(k.BootKey) != 0 && len(k.BootKey) != 32 {
		return k, fmt.Errorf("%w: an attestation key with no level, key or boot", ErrInvalid)
	}
	if len(k.Chain) > MaxChain || len(k.Chain) > 0 != (len(k.Context) > 0) || len(k.Context) > 0 && len(k.Context) != ContextSize {
		return k, fmt.Errorf("%w: a chain up to %d bytes with a context of %d", ErrInvalid, MaxChain, ContextSize)
	}
	gone := false
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var enabled bool
		var revoked sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT d.user_id, u.enabled, d.revoked_at FROM devices d JOIN users u ON u.id = d.user_id WHERE d.id = ?`, k.Device).
			Scan(&k.UserID, &enabled, &revoked)
		if errors.Is(err, sql.ErrNoRows) || err == nil && (revoked.Valid || !enabled) {
			return fmt.Errorf("device %q: %w", k.Device, ErrNotFound)
		}
		if err != nil {
			return err
		}
		var boot any
		if len(k.BootKey) == 32 {
			boot = k.BootKey
		}
		// The chain only while a relay has its entry on, decided in the
		// same transaction as its switch (SetRelayEntry, DeleteRelay).
		var chain, cctx, digest any
		k.ChainDigest = [32]byte{}
		if len(k.Chain) > 0 {
			var entry bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM relays WHERE entry = 1)`).Scan(&entry); err != nil {
				return err
			}
			if entry {
				k.ChainDigest = ChainDigest(k.Context, k.Chain)
				chain, cctx, digest = k.Chain, k.Context, k.ChainDigest[:]
			}
		}
		// The same key again (a retried call) is one row: this device's.
		res, err := tx.ExecContext(ctx, `INSERT INTO attest_keys (key_id, device_id, user_id, spki, level, rkp, os_patch, vendor_patch, boot, boot_key, registered_at, until,
				chain, chain_context, chain_digest)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (key_id) DO UPDATE SET spki = excluded.spki, level = excluded.level, rkp = excluded.rkp, os_patch = excluded.os_patch,
				vendor_patch = excluded.vendor_patch, boot = excluded.boot, boot_key = excluded.boot_key, registered_at = excluded.registered_at, until = excluded.until,
				chain = excluded.chain, chain_context = excluded.chain_context, chain_digest = excluded.chain_digest
				WHERE attest_keys.device_id = excluded.device_id`,
			k.KeyID[:], k.Device, k.UserID, k.SPKI, k.Level, k.RKP, k.OSPatch, k.VendorPatch, k.Boot, boot, k.Registered.Unix(), k.Until.Unix(),
			chain, cctx, digest)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return fmt.Errorf("%w: that key is another device's", ErrInvalid)
		}
		now := s.now().Unix()
		// This one and the newest other that is still good stay.
		res, err = tx.ExecContext(ctx, `DELETE FROM attest_keys WHERE until <= ?1 OR device_id = ?2 AND key_id != ?3 AND key_id != COALESCE(
			(SELECT p.key_id FROM attest_keys p WHERE p.device_id = ?2 AND p.key_id != ?3 AND p.until > ?1 ORDER BY p.registered_at DESC, p.until DESC LIMIT 1), x'')`,
			now, k.Device, k.KeyID[:])
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		gone = n > 0
		return err
	})
	if err != nil {
		return k, err
	}
	if gone {
		s.notifyAttestGone(ctx)
	}
	return k, nil
}

// AttestKeys are the keys that are not past their Until at now, by device
// and registration.
func (s *Store) AttestKeys(ctx context.Context, now time.Time) ([]AttestKey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT key_id, device_id, user_id, spki, level, rkp, os_patch, vendor_patch, boot, boot_key, registered_at, until, chain_digest
		FROM attest_keys WHERE until > ? ORDER BY device_id, registered_at, key_id`, now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AttestKey
	for rows.Next() {
		var k AttestKey
		var id, boot, digest []byte
		var reg, until int64
		if err := rows.Scan(&id, &k.Device, &k.UserID, &k.SPKI, &k.Level, &k.RKP, &k.OSPatch, &k.VendorPatch, &k.Boot, &boot, &reg, &until, &digest); err != nil {
			return nil, err
		}
		if len(id) != 32 {
			continue
		}
		copy(k.KeyID[:], id)
		copy(k.ChainDigest[:], digest) // 32 bytes or none (the table's CHECK)
		k.BootKey = boot
		k.Registered, k.Until = time.Unix(reg, 0), time.Unix(until, 0)
		out = append(out, k)
	}
	return out, rows.Err()
}

// EntryChain is a kept chain as a relay asks for it (relay-entry-v1 §11.3).
type EntryChain struct {
	Digest         [32]byte
	UserID         int64
	Chain, Context []byte
	Until          time.Time
}

// MaxEntryChains bounds the digests one EntryChains call takes.
const MaxEntryChains = 64

// EntryChains returns the kept chains with these digests of keys not past
// their Until at now, in the order asked; a digest with none is left out.
// The caller says whose a relay may have.
func (s *Store) EntryChains(ctx context.Context, digests [][32]byte, now time.Time) ([]EntryChain, error) {
	if len(digests) > MaxEntryChains {
		return nil, fmt.Errorf("%w: up to %d chains a call", ErrInvalid, MaxEntryChains)
	}
	var out []EntryChain
	for _, d := range digests {
		c := EntryChain{Digest: d}
		var until int64
		err := s.db.QueryRowContext(ctx, `SELECT user_id, chain, chain_context, until FROM attest_keys WHERE chain_digest = ? AND until > ? AND chain IS NOT NULL`,
			d[:], now.Unix()).Scan(&c.UserID, &c.Chain, &c.Context, &until)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		c.Until = time.Unix(until, 0)
		out = append(out, c)
	}
	return out, nil
}

// AttestChainKept reports whether a device's newest key, of those not past
// their Until at now, was kept with its chain: without it no relay's entry
// takes its proof. One registered while no relay had its entry on has none
// (PutAttestKey), nor has any once the last entry went off or app-attest
// did (ClearAttestChains). Of two of the same second, the one with its
// chain counts.
func (s *Store) AttestChainKept(ctx context.Context, device string, now time.Time) (bool, error) {
	var kept bool
	err := s.db.QueryRowContext(ctx, `SELECT chain_digest IS NOT NULL FROM attest_keys WHERE device_id = ? AND until > ?
		ORDER BY registered_at DESC, chain_digest IS NULL LIMIT 1`, device, now.Unix()).Scan(&kept)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return kept, err
}

// ClearAttestChains forgets every kept chain (the attest mode off): the
// keys stay, without them.
func (s *Store) ClearAttestChains(ctx context.Context) error {
	return s.tx(ctx, func(tx *sql.Tx) error { return clearAttestChains(ctx, tx, false) })
}

// clearAttestChains forgets the kept chains; unlessEntry: only if no relay
// has its entry on any more.
func clearAttestChains(ctx context.Context, tx *sql.Tx, unlessEntry bool) error {
	q := `UPDATE attest_keys SET chain = NULL, chain_context = NULL, chain_digest = NULL WHERE chain IS NOT NULL`
	if unlessEntry {
		q += ` AND NOT EXISTS (SELECT 1 FROM relays WHERE entry = 1)`
	}
	_, err := tx.ExecContext(ctx, q)
	return err
}

// attestUserKeys deletes a user's keys inside a transaction; it reports
// whether there were any.
func attestUserKeys(ctx context.Context, tx *sql.Tx, userID int64) (bool, error) {
	res, err := tx.ExecContext(ctx, `DELETE FROM attest_keys WHERE user_id = ?`, userID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// attestUserGone deletes what app-attest-v1 holds of a user that is
// deleted: the keys and the exemption; it reports whether there was any.
func attestUserGone(ctx context.Context, tx *sql.Tx, userID int64) (bool, error) {
	keys, err := attestUserKeys(ctx, tx, userID)
	if err != nil {
		return false, err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM attest_exempt WHERE user_id = ?`, userID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return keys || n > 0, err
}

// stripAttestKeys empties the keys of the database file at path and
// compacts it, so that no key is left in its free pages: a snapshot is
// the input of a backup, which does not carry them (R4-13).
func stripAttestKeys(ctx context.Context, path string) error {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, `DELETE FROM attest_keys`); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `VACUUM`); err != nil {
		return err
	}
	return db.Close()
}

// removeSnapshot removes the files of a snapshot copy: the database and the
// journal files SQLite may have left.
func removeSnapshot(path string) {
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		_ = os.Remove(path + suffix)
	}
}

// PruneAttestKeys deletes the keys past their end, of any device.
func (s *Store) PruneAttestKeys(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM attest_keys WHERE until <= ?`, now.Unix())
	return err
}

// AttestExemptUser is a user the administrator trusts without attestation.
type AttestExemptUser struct {
	ID   int64
	Name string
}

// AttestExempt lists the exempt users, by name.
func (s *Store) AttestExempt(ctx context.Context) ([]AttestExemptUser, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT u.id, u.name FROM attest_exempt e JOIN users u ON u.id = e.user_id ORDER BY u.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AttestExemptUser
	for rows.Next() {
		var u AttestExemptUser
		if err := rows.Scan(&u.ID, &u.Name); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// SetAttestExempt makes the named users exempt, or not. A name that is no
// user is ErrNotFound and nothing changes; a user of an integration's
// device is no user here.
func (s *Store) SetAttestExempt(ctx context.Context, names []string, exempt bool) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, name := range names {
			var id int64
			err := tx.QueryRowContext(ctx, `SELECT u.id FROM users u WHERE u.name = ? AND NOT (? AND u.id IN (`+serviceUserIDs+`))`, name, regularOnly(ctx)).Scan(&id)
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("user %q: %w", name, ErrNotFound)
			}
			if err != nil {
				return err
			}
			if exempt {
				_, err = tx.ExecContext(ctx, `INSERT INTO attest_exempt (user_id) VALUES (?) ON CONFLICT DO NOTHING`, id)
			} else {
				_, err = tx.ExecContext(ctx, `DELETE FROM attest_exempt WHERE user_id = ?`, id)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
}

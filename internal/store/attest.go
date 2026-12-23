package store

import (
	"context"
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
		// The same key again (a retried call) is one row: this device's.
		res, err := tx.ExecContext(ctx, `INSERT INTO attest_keys (key_id, device_id, user_id, spki, level, rkp, os_patch, vendor_patch, boot, boot_key, registered_at, until)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (key_id) DO UPDATE SET spki = excluded.spki, level = excluded.level, rkp = excluded.rkp, os_patch = excluded.os_patch,
				vendor_patch = excluded.vendor_patch, boot = excluded.boot, boot_key = excluded.boot_key, registered_at = excluded.registered_at, until = excluded.until
				WHERE attest_keys.device_id = excluded.device_id`,
			k.KeyID[:], k.Device, k.UserID, k.SPKI, k.Level, k.RKP, k.OSPatch, k.VendorPatch, k.Boot, boot, k.Registered.Unix(), k.Until.Unix())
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
	rows, err := s.db.QueryContext(ctx, `SELECT key_id, device_id, user_id, spki, level, rkp, os_patch, vendor_patch, boot, boot_key, registered_at, until
		FROM attest_keys WHERE until > ? ORDER BY device_id, registered_at, key_id`, now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AttestKey
	for rows.Next() {
		var k AttestKey
		var id, boot []byte
		var reg, until int64
		if err := rows.Scan(&id, &k.Device, &k.UserID, &k.SPKI, &k.Level, &k.RKP, &k.OSPatch, &k.VendorPatch, &k.Boot, &boot, &reg, &until); err != nil {
			return nil, err
		}
		if len(id) != 32 {
			continue
		}
		copy(k.KeyID[:], id)
		k.BootKey = boot
		k.Registered, k.Until = time.Unix(reg, 0), time.Unix(until, 0)
		out = append(out, k)
	}
	return out, rows.Err()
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

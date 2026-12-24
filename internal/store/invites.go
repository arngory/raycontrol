package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/arngory/raycontrol/internal/spa"
)

// Invite lets a client register a device itself through the API (R3-3).
type Invite struct {
	ID        string
	UserName  string
	Name      string // of the device it becomes
	Role      string
	CreatedAt time.Time
	ExpiresAt time.Time
	UsedAt    *time.Time
	DeviceID  string // the device it became
	// PinProof is what Register must bring with the invite's PIN
	// (api-v1 §3), nil without one; PinTries the wrong PINs still allowed.
	PinProof []byte
	PinTries int
	// ByIntegration: an integration made it (integrations-v1 §2.2). It
	// does not register once its user is a service user, and its device
	// reaches the user's data services only.
	ByIntegration bool
	// Allow: the addresses the device it becomes calls from
	// (integrations-v1 §3.2); it registers from one of them.
	Allow []netip.Prefix
}

// InvitePinTries is how many wrong PINs an invite takes: the last one
// withdraws it.
const InvitePinTries = 5

// InvitePIN gives the proof an invite's PIN makes, from the invite's key:
// the store keeps the proof, never the PIN.
type InvitePIN func(key [spa.KeySize]byte) []byte

// MaxInviteTTL bounds how long an invite stays valid.
const MaxInviteTTL = 7 * 24 * time.Hour

func newID() (string, error) {
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(id[:]), nil
}

// CreateInvite makes a one-time invite for a device of a user and returns
// its SPA key. It replaces an unused invite for the same device: a retry
// leaves one.
//
// With pin, the invite also needs a PIN (api-v1 §3): pin makes the proof
// from the key, and the invite takes InvitePinTries wrong ones.
func (s *Store) CreateInvite(ctx context.Context, userName, name, role string, ttl time.Duration, pin ...InvitePIN) (Invite, [spa.KeySize]byte, error) {
	var p InvitePIN
	if len(pin) > 0 {
		p = pin[0]
	}
	return s.CreateInviteAllow(ctx, userName, name, role, ttl, nil, p)
}

// CreateInviteAllow is CreateInvite of an integration's device in the mode
// of addresses (integrations-v1 §3.2): allow, checked with CheckAllow, goes
// to the device; none is CreateInvite's.
func (s *Store) CreateInviteAllow(ctx context.Context, userName, name, role string, ttl time.Duration, allow []netip.Prefix, pin InvitePIN) (Invite, [spa.KeySize]byte, error) {
	var key [spa.KeySize]byte
	if err := checkName("device", name); err != nil {
		return Invite{}, key, err
	}
	if !validRole(role) {
		return Invite{}, key, fmt.Errorf("%w role %q: use user, admin, billing or support", ErrInvalid, role)
	}
	if len(allow) > 0 && !IntegrationRole(role) {
		return Invite{}, key, fmt.Errorf("role %q: %w", role, ErrAllowRole)
	}
	if len(allow) > MaxAllowPerDevice {
		return Invite{}, key, fmt.Errorf("%w: %d addresses, at most %d a device", ErrInvalid, len(allow), MaxAllowPerDevice)
	}
	if ttl <= 0 || ttl > MaxInviteTTL {
		return Invite{}, key, fmt.Errorf("%w invite lifetime %v: up to %v", ErrInvalid, ttl, MaxInviteTTL)
	}
	u, err := s.UserByName(ctx, userName)
	if err != nil {
		return Invite{}, key, err
	}
	id, err := newID()
	if err != nil {
		return Invite{}, key, err
	}
	if _, err := rand.Read(key[:]); err != nil {
		return Invite{}, key, err
	}
	now := s.now().Truncate(time.Second)
	inv := Invite{ID: id, UserName: u.Name, Name: name, Role: role, CreatedAt: now, ExpiresAt: now.Add(ttl), ByIntegration: regularOnly(ctx),
		Allow: allow}
	if pin != nil {
		inv.PinProof, inv.PinTries = pin(key), InvitePinTries
	}
	err = s.tx(ctx, func(tx *sql.Tx) error {
		// The user once more, in the transaction: a caller of RegularOnly
		// gives invites to regular users only, and a user with services
		// gets no integration's invite (integrations-v1 §2.1).
		var services bool
		err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM user_services WHERE user_id = u.id) FROM users u
			WHERE u.id = ? AND NOT (? AND u.id IN (`+serviceUserIDs+`))`, u.ID, regularOnly(ctx)).Scan(&services)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("user %q: %w", userName, ErrNotFound)
		}
		if err != nil {
			return err
		}
		if services && IntegrationRole(role) {
			return fmt.Errorf("user %q: %w", u.Name, ErrIntegrationUser)
		}
		var taken int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM devices WHERE user_id = ? AND name = ? AND revoked_at IS NULL`, u.ID, name).Scan(&taken); err != nil {
			return err
		}
		if taken > 0 {
			return fmt.Errorf("%w device %q of %s: the name is taken", ErrInvalid, name, u.Name)
		}
		// An unused invite for the same device is replaced: only one of
		// them could ever register (the name), and the earlier one is
		// usually a retry's whose answer was lost.
		var old, oldRole string
		err = tx.QueryRowContext(ctx, `DELETE FROM invites WHERE user_id = ? AND name = ? AND used_at IS NULL RETURNING id, role`, u.ID, name).Scan(&old, &oldRole)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil {
			if err := s.inviteWithdrawn(ctx, tx, u.ID, old, oldRole, "replaced"); err != nil {
				return err
			}
		}
		if len(allow) > 0 {
			n, err := countAllow(ctx, tx, now, "")
			if err != nil {
				return err
			}
			if n+len(allow) > MaxAllowPerNode {
				return errAllowFull(n, len(allow))
			}
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO invites (id, user_id, name, role, spa_key, created_at, expires_at, pin_proof, pin_tries, by_integration, allow)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			inv.ID, u.ID, inv.Name, inv.Role, key[:], now.Unix(), inv.ExpiresAt.Unix(), inv.PinProof, inv.PinTries, inv.ByIntegration, allowText(allow))
		return err
	})
	return inv, key, err
}

// FailInvitePIN counts a wrong PIN against an active invite and returns
// the tries left. The last one withdraws the invite: its row goes, as a
// revoked invite's does, and it is ErrNotFound from then on.
func (s *Store) FailInvitePIN(ctx context.Context, id string) (left int, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE invites SET pin_tries = pin_tries - 1
			WHERE id = ? AND used_at IS NULL AND pin_proof IS NOT NULL AND pin_tries > 0`, id)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return fmt.Errorf("invite %q: %w", id, ErrNotFound)
		}
		var user int64
		var role string
		if err := tx.QueryRowContext(ctx, `SELECT pin_tries, user_id, role FROM invites WHERE id = ?`, id).Scan(&left, &user, &role); err != nil {
			return err
		}
		if left > 0 {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM invites WHERE id = ?`, id); err != nil {
			return err
		}
		return s.inviteWithdrawn(ctx, tx, user, id, role, "pin")
	})
	return left, err
}

// ListInvites returns the invites not yet used, expired ones included;
// to a caller of RegularOnly, those of regular users only.
func (s *Store) ListInvites(ctx context.Context) ([]Invite, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT i.id, u.name, i.name, i.role, i.created_at, i.expires_at, i.pin_proof, i.pin_tries, i.allow
		FROM invites i JOIN users u ON u.id = i.user_id WHERE i.used_at IS NULL AND NOT (? AND u.id IN (`+serviceUserIDs+`)) ORDER BY u.name, i.name`, regularOnly(ctx))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Invite
	for rows.Next() {
		var inv Invite
		var created, expires int64
		var allow sql.NullString
		if err := rows.Scan(&inv.ID, &inv.UserName, &inv.Name, &inv.Role, &created, &expires, &inv.PinProof, &inv.PinTries, &allow); err != nil {
			return nil, err
		}
		inv.CreatedAt, inv.ExpiresAt, inv.Allow = time.Unix(created, 0), time.Unix(expires, 0), parseAllowText(allow)
		out = append(out, inv)
	}
	return out, rows.Err()
}

// DeleteInvite withdraws an unused invite, of a regular user only for a
// caller of RegularOnly.
func (s *Store) DeleteInvite(ctx context.Context, id string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var user int64
		var role string
		err := tx.QueryRowContext(ctx, `DELETE FROM invites AS i WHERE i.id = ? AND i.used_at IS NULL
			AND NOT (? AND i.user_id IN (`+serviceUserIDs+`)) RETURNING user_id, role`, id, regularOnly(ctx)).Scan(&user, &role)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("invite %q: %w", id, ErrNotFound)
		}
		if err != nil {
			return err
		}
		return s.inviteWithdrawn(ctx, tx, user, id, role, "revoked")
	})
}

// PruneInvites removes invites used or expired before the given time.
func (s *Store) PruneInvites(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM invites WHERE expires_at < ? OR used_at < ?`, before.Unix(), before.Unix())
	return err
}

// ActiveInvite returns an invite and its SPA key if it may still be used:
// unused, unexpired, of an enabled and unexpired user; an integration's,
// of a user who is not a service user (integrations-v1 §2.2).
func (s *Store) ActiveInvite(ctx context.Context, id string) (Invite, [spa.KeySize]byte, error) {
	var inv Invite
	var key [spa.KeySize]byte
	var raw []byte
	var created, expires int64
	now := s.now().Unix()
	var allow sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT i.id, u.name, i.name, i.role, i.spa_key, i.created_at, i.expires_at, i.pin_proof, i.pin_tries, i.by_integration, i.allow
		FROM invites i JOIN users u ON u.id = i.user_id
		WHERE i.id = ? AND i.used_at IS NULL AND i.expires_at > ? AND u.enabled = 1 AND (u.expires_at IS NULL OR u.expires_at > ?)
			AND NOT (i.by_integration AND i.user_id IN (`+serviceUserIDs+`))`,
		id, now, now).Scan(&inv.ID, &inv.UserName, &inv.Name, &inv.Role, &raw, &created, &expires, &inv.PinProof, &inv.PinTries, &inv.ByIntegration, &allow)
	inv.Allow = parseAllowText(allow)
	if errors.Is(err, sql.ErrNoRows) {
		return inv, key, fmt.Errorf("invite %q: %w", id, ErrNotFound)
	}
	if err != nil {
		return inv, key, err
	}
	copy(key[:], raw)
	inv.CreatedAt, inv.ExpiresAt = time.Unix(created, 0), time.Unix(expires, 0)
	return inv, key, nil
}

// UseInvite turns an active invite into a device known by the key of its
// TLS client certificate, once. It returns the new device and its SPA key.
func (s *Store) UseInvite(ctx context.Context, id, certPin string) (Device, [spa.KeySize]byte, error) {
	var d Device
	var key [spa.KeySize]byte
	if certPin == "" {
		return d, key, fmt.Errorf("%w: no client certificate", ErrInvalid)
	}
	inv, _, err := s.ActiveInvite(ctx, id)
	if err != nil {
		return d, key, err
	}
	devID, err := newID()
	if err != nil {
		return d, key, err
	}
	if _, err := rand.Read(key[:]); err != nil {
		return d, key, err
	}
	now := s.now().Truncate(time.Second)
	d = Device{ID: devID, UserName: inv.UserName, Name: inv.Name, Role: inv.Role, CreatedAt: now, CertPin: certPin, ByIntegration: inv.ByIntegration,
		Allow: inv.Allow}
	err = s.tx(ctx, func(tx *sql.Tx) error {
		// An integration's invite once more: its user may have turned into
		// a service user since ActiveInvite.
		res, err := tx.ExecContext(ctx, `UPDATE invites AS i SET used_at = ?, device_id = ? WHERE i.id = ? AND i.used_at IS NULL
			AND NOT (i.by_integration AND i.user_id IN (`+serviceUserIDs+`))`, now.Unix(), devID, id)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return fmt.Errorf("invite %q: %w", id, ErrNotFound)
		}
		var user int64
		if err := tx.QueryRowContext(ctx, `INSERT INTO devices (id, user_id, name, role, spa_key, created_at, cert_pin, by_integration, allow)
			SELECT ?, user_id, name, role, ?, ?, ?, by_integration, allow FROM invites WHERE id = ? RETURNING user_id`, devID, key[:], now.Unix(), certPin, id).Scan(&user); err != nil {
			return err
		}
		eu, err := eventUser(ctx, tx, user)
		if err != nil || eu == nil {
			return err
		}
		return s.emit(ctx, tx, Event{Type: "device.registered", User: eu, Device: &d, Data: map[string]any{"invite_id": id}})
	})
	return d, key, err
}

// InviteReplayWindow is how long after its use an invite still answers a
// repeated Register from the same client certificate with the same
// device (api-v1 §4.1): the client lost the first answer.
const InviteReplayWindow = 15 * time.Minute

// ReplayInvite returns what UseInvite gave for an invite used less than
// InviteReplayWindow ago by the client certificate certPin: the invite
// with its key (to check the request's proofs again) and the device it
// became with its SPA key, read back from the store, nothing new. The
// device must still be active and still have that certificate; otherwise,
// as for any other certificate or a later time, it is ErrNotFound.
func (s *Store) ReplayInvite(ctx context.Context, id, certPin string) (Invite, [spa.KeySize]byte, Device, [spa.KeySize]byte, error) {
	var inv Invite
	var key, devKey [spa.KeySize]byte
	var d Device
	if certPin == "" {
		return inv, key, d, devKey, fmt.Errorf("invite %q: %w", id, ErrNotFound)
	}
	var raw []byte
	var created, expires, used int64
	err := s.db.QueryRowContext(ctx, `SELECT i.id, u.name, i.name, i.role, i.spa_key, i.created_at, i.expires_at, i.used_at,
			i.device_id, i.pin_proof, i.pin_tries
		FROM invites i JOIN users u ON u.id = i.user_id JOIN devices d ON d.id = i.device_id
		WHERE i.id = ? AND i.used_at > ? AND d.cert_pin = ? AND NOT (i.by_integration AND i.user_id IN (`+serviceUserIDs+`))`,
		id, s.now().Add(-InviteReplayWindow).Unix(), certPin).Scan(&inv.ID, &inv.UserName, &inv.Name, &inv.Role, &raw,
		&created, &expires, &used, &inv.DeviceID, &inv.PinProof, &inv.PinTries)
	if errors.Is(err, sql.ErrNoRows) {
		return inv, key, d, devKey, fmt.Errorf("invite %q: %w", id, ErrNotFound)
	}
	if err != nil {
		return inv, key, d, devKey, err
	}
	copy(key[:], raw)
	u := time.Unix(used, 0)
	inv.CreatedAt, inv.ExpiresAt, inv.UsedAt = time.Unix(created, 0), time.Unix(expires, 0), &u
	if d, devKey, err = s.ActiveDevice(ctx, inv.DeviceID); err != nil {
		return inv, key, d, devKey, err
	}
	d.CertPin = certPin
	return inv, key, d, devKey, nil
}

// DeviceByCertPin returns the active device registered with the client
// certificate key.
func (s *Store) DeviceByCertPin(ctx context.Context, pin string) (Device, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT id FROM devices WHERE cert_pin = ?`, pin).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) || pin == "" {
		return Device{}, fmt.Errorf("device with certificate %q: %w", pin, ErrNotFound)
	}
	if err != nil {
		return Device{}, err
	}
	d, _, err := s.ActiveDevice(ctx, id)
	if err == nil {
		d.CertPin = pin
	}
	return d, err
}

// SetCertPin replaces the client certificate key of an active device that
// already has one (the device rotates its key).
func (s *Store) SetCertPin(ctx context.Context, id, oldPin, newPin string) error {
	if newPin == "" {
		return fmt.Errorf("%w: no certificate", ErrInvalid)
	}
	if _, err := s.DeviceByCertPin(ctx, oldPin); err != nil {
		return err
	}
	return s.affectOne(ctx, "device", id, `UPDATE devices SET cert_pin = ? WHERE id = ? AND cert_pin = ? AND revoked_at IS NULL`, newPin, id, oldPin)
}

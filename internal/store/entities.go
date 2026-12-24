package store

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/arngory/raycontrol/internal/spa"
)

// ServiceKinds lists the services a node can run (docs/design/protocols.md).
var ServiceKinds = []string{
	"reality", "xhttp-reality", "xhttp-cdn", "hy2-masq", "hy2-obfs", "naive", "doh", "yggdrasil",
	"dnstt", "masterdns", "slipstream", "olcrtc", "openflux", "inner", "site",
	"subscription", "api", "ssh",
}

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ErrInvalid wraps validation failures.
var ErrInvalid = errors.New("store: invalid")

// ErrPrecondition wraps a change refused in the current state, which the
// caller may wait out or force.
var ErrPrecondition = errors.New("not now")

func checkName(kind, name string) error {
	if !nameRE.MatchString(name) {
		return fmt.Errorf("%w %s name %q: use 1-64 of a-z 0-9 . _ - starting with a letter or digit", ErrInvalid, kind, name)
	}
	return nil
}

// User is a person who may connect through the node.
type User struct {
	ID           int64
	Name         string
	Enabled      bool
	ExpiresAt    *time.Time
	TrafficLimit *int64 // bytes
	Note         string
	CreatedAt    time.Time
	Services     []int64 // allowed service IDs
	// The limit's period (traffic-limit-v1 §3.4): PeriodMonthly from
	// TrafficResetDay, or PeriodNone; kept whether or not there is a limit.
	TrafficPeriod   string
	TrafficResetDay int
	// The current period's count as rayd last wrote it, with a limit only:
	// its start (zero without a limit) and its bytes at the destinations'
	// side. Used and the methods beside it read them at a moment.
	TrafficStart           time.Time
	TrafficUp, TrafficDown int64
	// TrafficCountedFrom is when the limit was set: rayd counts the bytes
	// of the processes it read after that, not before.
	TrafficCountedFrom time.Time
	// LAN: the administrator lets the user's devices see each other over
	// Yggdrasil (lan-v1 §1.1); each device decides for itself too
	// (Device.LAN).
	LAN bool
}

// CreateUser inserts u with its services (u.Services, IDs), all or
// nothing, and returns it with its ID. A limit counts from now.
func (s *Store) CreateUser(ctx context.Context, u User) (User, error) {
	if err := checkName("user", u.Name); err != nil {
		return u, err
	}
	u.TrafficPeriod = cmp.Or(u.TrafficPeriod, PeriodMonthly)
	u.TrafficResetDay = cmp.Or(u.TrafficResetDay, 1)
	if err := CheckTrafficPeriod(u.TrafficPeriod, u.TrafficResetDay); err != nil {
		return u, err
	}
	if u.TrafficLimit != nil && *u.TrafficLimit <= 0 {
		return u, fmt.Errorf("%w traffic limit %d: more than 0 bytes, or none", ErrInvalid, *u.TrafficLimit)
	}
	u.CreatedAt = s.now().Truncate(time.Second)
	err := s.tx(ctx, func(tx *sql.Tx) error {
		limited, err := limitedUsers(ctx, tx)
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO users (name, enabled, expires_at, traffic_limit_bytes, note, created_at, traffic_period, traffic_reset_day)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			u.Name, u.Enabled, nullTime(u.ExpiresAt), u.TrafficLimit, u.Note, u.CreatedAt.Unix(), u.TrafficPeriod, u.TrafficResetDay)
		if err != nil {
			return err
		}
		if u.ID, err = res.LastInsertId(); err != nil {
			return err
		}
		for _, id := range u.Services {
			if _, err := tx.ExecContext(ctx, `INSERT INTO user_services (user_id, service_id) VALUES (?, ?)`, u.ID, id); err != nil {
				return fmt.Errorf("service %d: %w", id, err)
			}
		}
		if u.TrafficLimit != nil {
			u.TrafficStart, u.TrafficCountedFrom = u.CreatedAt, u.CreatedAt
			if _, err := tx.ExecContext(ctx, `INSERT INTO user_traffic (user_id, period_start, counted_from) VALUES (?, ?, ?)`,
				u.ID, u.CreatedAt.Unix(), u.CreatedAt.Unix()); err != nil {
				return err
			}
		}
		if err := s.userCreated(ctx, tx, u); err != nil {
			return err
		}
		return checkCounting(ctx, tx, limited)
	})
	return u, err
}

// userSelect reads users with their count, in scanUser's order.
const userSelect = `SELECT u.id, u.name, u.enabled, u.expires_at, u.traffic_limit_bytes, u.note, u.created_at,
	u.traffic_period, u.traffic_reset_day, t.period_start, t.counted_from, coalesce(t.up, 0), coalesce(t.down, 0), u.lan
	FROM users u LEFT JOIN user_traffic t ON t.user_id = u.id`

func scanUser(row interface{ Scan(...any) error }) (User, error) {
	var u User
	var exp, limit, start, from sql.NullInt64
	var created int64
	if err := row.Scan(&u.ID, &u.Name, &u.Enabled, &exp, &limit, &u.Note, &created,
		&u.TrafficPeriod, &u.TrafficResetDay, &start, &from, &u.TrafficUp, &u.TrafficDown, &u.LAN); err != nil {
		return u, err
	}
	u.ExpiresAt = timePtr(exp)
	switch {
	case !limit.Valid:
		u.TrafficUp, u.TrafficDown = 0, 0
	case start.Valid:
		u.TrafficLimit = &limit.Int64
		u.TrafficStart, u.TrafficCountedFrom = time.Unix(start.Int64, 0), time.Unix(from.Int64, 0)
	default:
		u.TrafficLimit = &limit.Int64
	}
	u.CreatedAt = time.Unix(created, 0)
	return u, nil
}

// querier is what reads take: the database or a transaction.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// UserByName returns a user with its allowed services; a service user is
// ErrNotFound to a caller of RegularOnly. One read: the user and its
// services as of one moment, the filter's too.
func (s *Store) UserByName(ctx context.Context, name string) (User, error) {
	var u User
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var err error
		u, err = scanUser(tx.QueryRowContext(ctx, userSelect+` WHERE u.name = ? AND NOT (? AND u.id IN (`+serviceUserIDs+`))`, name, regularOnly(ctx)))
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("user %q: %w", name, ErrNotFound)
		}
		if err != nil {
			return err
		}
		u.Services, err = userServices(ctx, tx, u.ID)
		return err
	})
	return u, err
}

// ListUsers returns all users ordered by name, the regular ones only to
// a caller of RegularOnly; as UserByName, in one read.
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	var out []User
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var err error
		out, err = listUsers(ctx, tx)
		return err
	})
	return out, err
}

func listUsers(ctx context.Context, q querier) ([]User, error) {
	rows, err := q.QueryContext(ctx, userSelect+` WHERE NOT (? AND u.id IN (`+serviceUserIDs+`)) ORDER BY u.name`, regularOnly(ctx))
	if err != nil {
		return nil, err
	}
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, u)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Every user's services in one query, not one a user: rayd lists the
	// users at every apply and every traffic round.
	byID := make(map[int64]int, len(out))
	for i := range out {
		byID[out[i].ID] = i
	}
	rows, err = q.QueryContext(ctx, `SELECT user_id, service_id FROM user_services ORDER BY user_id, service_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var user, svc int64
		if err := rows.Scan(&user, &svc); err != nil {
			return nil, err
		}
		if i, ok := byID[user]; ok {
			out[i].Services = append(out[i].Services, svc)
		}
	}
	return out, rows.Err()
}

// HasTrafficLimits reports whether some user has a traffic limit: the
// traffic loop reads nothing otherwise.
func (s *Store) HasTrafficLimits(ctx context.Context) (bool, error) {
	var any bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE traffic_limit_bytes IS NOT NULL)`).Scan(&any)
	return any, err
}

func userServices(ctx context.Context, q querier, userID int64) ([]int64, error) {
	rows, err := q.QueryContext(ctx, `SELECT service_id FROM user_services WHERE user_id = ? ORDER BY service_id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// SetUserEnabled enables or disables a user.
// A user disabled loses its registered attestation keys with it
// (docs/spec/app-attest-v1.md §3.7); enabled again, it registers anew.
func (s *Store) SetUserEnabled(ctx context.Context, name string, enabled bool) error {
	gone := false
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var id int64
		var was bool
		err := tx.QueryRowContext(ctx, `SELECT u.id, u.enabled FROM users u WHERE u.name = ? AND NOT (? AND u.id IN (`+serviceUserIDs+`))`,
			name, regularOnly(ctx)).Scan(&id, &was)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("user %q: %w", name, ErrNotFound)
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET enabled = ? WHERE id = ?`, enabled, id); err != nil {
			return err
		}
		if was != enabled {
			eu, err := eventUser(ctx, tx, id)
			if err != nil {
				return err
			}
			typ := "user.disabled"
			if enabled {
				typ = "user.enabled"
			}
			if err := s.emitUser(ctx, tx, eu, typ, nil); err != nil {
				return err
			}
		}
		if enabled {
			return nil
		}
		gone, err = attestUserKeys(ctx, tx, id)
		return err
	})
	if err == nil && gone {
		s.notifyAttestGone(ctx)
	}
	return err
}

// DeleteUser removes a user and, by cascade, its devices.
func (s *Store) DeleteUser(ctx context.Context, name string) error {
	gone := false
	err := s.tx(ctx, func(tx *sql.Tx) error {
		limited, err := limitedUsers(ctx, tx)
		if err != nil {
			return err
		}
		var id int64
		err = tx.QueryRowContext(ctx, `SELECT u.id FROM users u WHERE u.name = ? AND NOT (? AND u.id IN (`+serviceUserIDs+`))`, name, regularOnly(ctx)).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("user %q: %w", name, ErrNotFound)
		}
		if err != nil {
			return err
		}
		eu, err := eventUser(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := s.emitUser(ctx, tx, eu, "user.deleted", nil); err != nil {
			return err
		}
		// Its devices go with it, and with them the sign that one knowing
		// a hy2-obfs's S is gone (spec/salamander-device-v1.md §5).
		var devices bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM devices WHERE user_id = ? AND revoked_at IS NULL)`, id).Scan(&devices); err != nil {
			return err
		}
		if devices {
			if err := closeSalamanderShared(ctx, tx, id, s.now().Unix()); err != nil {
				return err
			}
		}
		// Its attestation keys and its exemption go too (the cascade would
		// take them; the delete tells whether the node's copies are to be
		// made again).
		if gone, err = attestUserGone(ctx, tx, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id); err != nil {
			return err
		}
		// Its ID leaves the relays it was given (relay-v1 §4.1): SQLite gives
		// a deleted row's ID to the next user, who would get those relays.
		// A relay left with none is for no one, not for every user.
		if _, err := tx.ExecContext(ctx, `UPDATE relays SET users_json =
			(SELECT json_group_array(value) FROM json_each(relays.users_json) WHERE value != ?)
			WHERE users_json IS NOT NULL AND EXISTS (SELECT 1 FROM json_each(relays.users_json) WHERE value = ?)`, id, id); err != nil {
			return err
		}
		return checkCounting(ctx, tx, limited)
	})
	if err == nil && gone {
		s.notifyAttestGone(ctx)
	}
	return err
}

// SetUserServices replaces the services a user may reach; for a caller of
// RegularOnly, the data services, the user's site and subscription kept.
// The user of an integration's device or invite has none
// (ErrIntegrationUser).
func (s *Store) SetUserServices(ctx context.Context, name string, serviceIDs []int64) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var id int64
		var integration bool
		err := tx.QueryRowContext(ctx, `SELECT u.id FROM users u WHERE u.name = ? AND NOT (? AND u.id IN (`+serviceUserIDs+`))`, name, regularOnly(ctx)).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("user %q: %w", name, ErrNotFound)
		}
		if err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT `+hasIntegration, id).Scan(&integration); err != nil {
			return err
		}
		if integration && len(serviceIDs) > 0 {
			return fmt.Errorf("user %q: %w", name, ErrIntegrationUser)
		}
		// An integration names data services only: a site or the
		// subscription the administrator gave stays (integrations-v1 §2.2).
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_services WHERE user_id = ?
			AND NOT (? AND service_id IN (SELECT id FROM services WHERE kind IN ('site', 'subscription')))`, id, regularOnly(ctx)); err != nil {
			return err
		}
		for _, svc := range serviceIDs {
			if _, err := tx.ExecContext(ctx, `INSERT INTO user_services (user_id, service_id) VALUES (?, ?)`, id, svc); err != nil {
				return fmt.Errorf("service %d: %w", svc, err)
			}
		}
		return nil
	})
}

// Service is one data-plane service of the node.
type Service struct {
	ID        int64 // also the SPA scope ID
	Kind      string
	Name      string
	Enabled   bool
	Settings  string // JSON
	UID       int    // system user of its process, 0 if it has none
	CreatedAt time.Time
	// Secrets are stored with a new service; they are not loaded back by
	// ListServices (use ServiceSecrets).
	Secrets map[string][]byte
}

// processNameRE keeps "niko-<name>" a valid system user name (32 chars).
var processNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,26}$`)

// CheckServiceName checks the name of a service as CreateService does.
func CheckServiceName(name string) error { return checkName("service", name) }

// CheckProcessName checks the name of a service with a process of its own
// (HasProcess) as CreateService does. The name goes into its user, its
// unit and its runtime directories: rayctl apply checks the services rayd
// reports with it too (spec/apply-plan-v1.md).
func CheckProcessName(name string) error {
	if !processNameRE.MatchString(name) {
		return fmt.Errorf("%w service name %q: services with a process need 1-27 of a-z 0-9 -", ErrInvalid, name)
	}
	// A process's runtime directories are <name>, <name>-in (what the front
	// passes) and <name>-api (Xray's API), its user niko-<name>: "x-in"
	// would take x's, "front" the front's.
	if name == "front" || strings.HasSuffix(name, "-in") || strings.HasSuffix(name, "-api") {
		return fmt.Errorf("%w service name %q: front and names ending in -in or -api are taken", ErrInvalid, name)
	}
	return nil
}

// CreateService inserts svc. IDs are never reused: clients refer to them
// in SPA scopes, so a deleted ID must not start meaning another service.
func (s *Store) CreateService(ctx context.Context, svc Service) (Service, error) {
	if !slices.Contains(ServiceKinds, svc.Kind) {
		return svc, fmt.Errorf("%w service kind %q", ErrInvalid, svc.Kind)
	}
	if err := CheckServiceName(svc.Name); err != nil {
		return svc, err
	}
	if svc.Settings == "" {
		svc.Settings = "{}"
	}
	if _, err := svc.Ports(); err != nil {
		return svc, err
	}
	if HasProcess(svc.Kind) {
		if err := CheckProcessName(svc.Name); err != nil {
			return svc, err
		}
	}
	svc.CreatedAt = s.now().Truncate(time.Second)
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var uid any
		if HasProcess(svc.Kind) {
			if err := tx.QueryRowContext(ctx, `
				WITH RECURSIVE r(u) AS (SELECT ? UNION ALL SELECT u + 1 FROM r WHERE u < ?)
				SELECT min(u) FROM r WHERE u NOT IN (SELECT uid FROM services WHERE uid IS NOT NULL)`,
				FirstServiceUID, LastServiceUID).Scan(&uid); err != nil {
				return err
			}
			if uid == nil {
				return fmt.Errorf("%w: no free service UID in %d-%d", ErrInvalid, FirstServiceUID, LastServiceUID)
			}
			svc.UID = int(uid.(int64))
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO services (kind, name, enabled, settings_json, uid, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
			svc.Kind, svc.Name, svc.Enabled, svc.Settings, uid, svc.CreatedAt.Unix())
		if err != nil {
			return err
		}
		if svc.ID, err = res.LastInsertId(); err != nil {
			return err
		}
		for name, value := range svc.Secrets {
			if _, err := tx.ExecContext(ctx, `INSERT INTO service_secrets (service_id, name, value) VALUES (?, ?, ?)`, svc.ID, name, value); err != nil {
				return err
			}
		}
		return nil
	})
	svc.Secrets = nil
	return svc, err
}

// ServiceSecrets returns the secrets of a service.
func (s *Store) ServiceSecrets(ctx context.Context, serviceID int64) (map[string][]byte, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, value FROM service_secrets WHERE service_id = ?`, serviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]byte{}
	for rows.Next() {
		var name string
		var value []byte
		if err := rows.Scan(&name, &value); err != nil {
			return nil, err
		}
		out[name] = value
	}
	return out, rows.Err()
}

// InitServiceSecret stores value unless the service has that secret, and
// returns the one stored: of two callers making it at once, both get the
// first.
func (s *Store) InitServiceSecret(ctx context.Context, serviceID int64, name string, value []byte) ([]byte, error) {
	if _, err := s.db.ExecContext(ctx, `INSERT INTO service_secrets (service_id, name, value) VALUES (?, ?, ?)
		ON CONFLICT(service_id, name) DO NOTHING`, serviceID, name, value); err != nil {
		return nil, err
	}
	var v []byte
	err := s.db.QueryRowContext(ctx, `SELECT value FROM service_secrets WHERE service_id = ? AND name = ?`, serviceID, name).Scan(&v)
	return v, err
}

// SetServiceSecret stores or replaces one secret of a service.
func (s *Store) SetServiceSecret(ctx context.Context, serviceID int64, name string, value []byte) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO service_secrets (service_id, name, value) VALUES (?, ?, ?)
		ON CONFLICT(service_id, name) DO UPDATE SET value = excluded.value`, serviceID, name, value)
	return err
}

// ServiceUpdate changes a service in one transaction: its settings (unless
// empty) and secrets, set and deleted, so that a key and what goes with it
// (a certificate and its chain, a set of REALITY keys) never mix.
type ServiceUpdate struct {
	Settings string
	Set      map[string][]byte
	Delete   []string
}

// UpdateService applies u to the service with this ID.
func (s *Store) UpdateService(ctx context.Context, id int64, u ServiceUpdate) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if u.Settings != "" {
			var kind string
			if err := tx.QueryRowContext(ctx, `SELECT kind FROM services WHERE id = ?`, id).Scan(&kind); errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("service %d: %w", id, ErrNotFound)
			} else if err != nil {
				return err
			}
			if _, err := (Service{Kind: kind, Settings: u.Settings}).Ports(); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE services SET settings_json = ? WHERE id = ?`, u.Settings, id); err != nil {
				return err
			}
		}
		for _, name := range slices.Sorted(maps.Keys(u.Set)) {
			if _, err := tx.ExecContext(ctx, `INSERT INTO service_secrets (service_id, name, value) VALUES (?, ?, ?)
				ON CONFLICT(service_id, name) DO UPDATE SET value = excluded.value`, id, name, u.Set[name]); err != nil {
				return err
			}
		}
		for _, name := range u.Delete {
			if _, err := tx.ExecContext(ctx, `DELETE FROM service_secrets WHERE service_id = ? AND name = ?`, id, name); err != nil {
				return err
			}
		}
		return nil
	})
}

// Credentials returns the credential of every user for a service, creating
// missing ones with gen for the given users. Credentials of users not in
// userIDs are returned as they are.
func (s *Store) Credentials(ctx context.Context, serviceID int64, userIDs []int64, gen func() (string, error)) (map[int64]string, error) {
	out := map[int64]string{}
	created := false
	err := s.tx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT user_id, secret FROM credentials WHERE service_id = ?`, serviceID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id int64
			var secret string
			if err := rows.Scan(&id, &secret); err != nil {
				rows.Close()
				return err
			}
			out[id] = secret
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range userIDs {
			if _, ok := out[id]; ok {
				continue
			}
			secret, err := gen()
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO credentials (user_id, service_id, secret, created_at, rotated_at) VALUES (?, ?, ?, ?, ?)`,
				id, serviceID, secret, s.now().Unix(), s.now().Unix()); err != nil {
				return err
			}
			out[id] = secret
			created = true
		}
		return nil
	})
	if f := s.newCreds.Load(); err == nil && created && f != nil {
		(*f)()
	}
	return out, err
}

// Credential is a user's secret for a service with its rotation state: the
// next secret is accepted from when it is published and becomes current at
// NextFrom; the previous one is accepted until PrevUntil.
type Credential struct {
	Current   string
	Next      string
	NextFrom  time.Time
	Prev      string
	PrevUntil time.Time
}

// Accepted returns the secrets a server takes now, current first.
func (c Credential) Accepted(now time.Time) []string {
	out := []string{c.Current}
	if c.Next != "" {
		out = append(out, c.Next)
	}
	if c.Prev != "" && now.Before(c.PrevUntil) {
		out = append(out, c.Prev)
	}
	return out
}

// credentialPrint is the bytes of a credential's fingerprint in its name.
const credentialPrint = 8

// CredentialName is the name a credential goes by in the data plane: the
// email of an Xray user (inner, REALITY), the name in the users files of
// Hysteria2 and naive. The processes count bytes by it (traffic-limit-v1
// §1), and Xray and niko-server cut the connections of a name that goes
// or changes its secret. It is the user's u<id>, a dash and a fingerprint
// of the secret: 16 hex digits of a SHA-256 under a label of its own, so
// it tells nothing of the secret. The secret is the credential for its
// whole life, current, next and previous alike, so its name stays when
// the roles move at a switch, and nothing is cut (rayd before v0.23.0
// named them by the role, u5, u5-n and u5-p, and every switch renamed
// two). A different secret of the user never gets the name, unless 64
// bits of SHA-256 collide; another user's name has another u<id>. Nothing
// is stored: rollback and the store need no new column.
func CredentialName(userID int64, secret string) string {
	sum := sha256.Sum256([]byte("raycontrol credential name\x00" + secret))
	return "u" + strconv.FormatInt(userID, 10) + "-" + hex.EncodeToString(sum[:credentialPrint])
}

// isCredentialPrint reports whether s is a fingerprint as CredentialName
// writes it: 16 lowercase hex digits.
func isCredentialPrint(s string) bool {
	return len(s) == 2*credentialPrint && strings.Trim(s, "0123456789abcdef") == ""
}

// CredentialSets is Credentials with the rotation state.
// With no userIDs it only reads: no transaction, nothing made.
func (s *Store) CredentialSets(ctx context.Context, serviceID int64, userIDs []int64, gen func() (string, error)) (map[int64]Credential, error) {
	if len(userIDs) > 0 {
		if _, err := s.Credentials(ctx, serviceID, userIDs, gen); err != nil {
			return nil, err
		}
	}
	rows, err := s.db.QueryContext(ctx, `SELECT user_id, secret, coalesce(next_secret, ''), coalesce(next_from, 0),
		coalesce(prev_secret, ''), coalesce(prev_until, 0) FROM credentials WHERE service_id = ?`, serviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]Credential{}
	for rows.Next() {
		var id, nextFrom, prevUntil int64
		var c Credential
		if err := rows.Scan(&id, &c.Current, &c.Next, &nextFrom, &c.Prev, &prevUntil); err != nil {
			return nil, err
		}
		if nextFrom != 0 {
			c.NextFrom = time.Unix(nextFrom, 0)
		}
		if prevUntil != 0 {
			c.PrevUntil = time.Unix(prevUntil, 0)
		}
		out[id] = c
	}
	return out, rows.Err()
}

// Rotation is the schedule of credential rotation.
type Rotation struct {
	Period time.Duration // a secret is current this long
	Lead   time.Duration // the next one is published this long before the switch
	Grace  time.Duration // the previous one is accepted this long after it
}

// RotateCredentials advances every credential's rotation at now: publishes
// next secrets that are due, switches to them at their time and drops
// previous secrets past their grace. With no period (rayd -cred-period 0)
// nothing is due, but the switches and drops still run: a revocation with
// overlap publishes a next secret whatever the schedule (R4-43). It
// returns how many rows changed.
func (s *Store) RotateCredentials(ctx context.Context, now time.Time, r Rotation, gen func() (string, error)) (int, error) {
	changed := 0
	err := s.tx(ctx, func(tx *sql.Tx) error {
		for _, table := range credentialTables {
			n, err := rotateIn(ctx, tx, table, now, r, gen)
			if err != nil {
				return err
			}
			changed += n
		}
		return nil
	})
	return changed, err
}

// rotateIn is RotateCredentials in one of credentialTables.
func rotateIn(ctx context.Context, tx *sql.Tx, table string, now time.Time, r Rotation, gen func() (string, error)) (int, error) {
	changed := 0
	t := now.Unix()
	// The previous secret is accepted for the grace after this round,
	// as R4-1 has it: clients that could not fetch while rayd was down
	// keep it that long. Not a rotation a revocation with overlap
	// began (a device of the user revoked since the current secret
	// became current, revokedSinceCurrent; never DoH's): the grace
	// after the switch's time, so that a round late after rayd's
	// downtime does not lengthen what the revocation announced
	// (R4-43). Clients moved at next_from on their own.
	res, err := tx.ExecContext(ctx, inTable(table, `UPDATE {table} AS c SET prev_secret = secret,
		prev_until = CASE WHEN coalesce((SELECT s.kind FROM services s WHERE s.id = c.service_id), '') != 'doh'
		    AND EXISTS (SELECT 1 FROM devices d WHERE d.user_id = c.user_id AND `)+revokedSinceCurrent+`)
		  THEN next_from + ?1 ELSE ?2 + ?1 END,
		secret = next_secret, next_secret = NULL, next_from = NULL, rotated_at = next_from
		WHERE next_secret IS NOT NULL AND next_from <= ?2`, int64(r.Grace/time.Second), t)
	if err != nil {
		return changed, err
	}
	n, _ := res.RowsAffected()
	changed += int(n)
	res, err = tx.ExecContext(ctx, inTable(table, `UPDATE {table} SET prev_secret = NULL, prev_until = NULL
		WHERE prev_secret IS NOT NULL AND prev_until <= ?`), t)
	if err != nil {
		return changed, err
	}
	n, _ = res.RowsAffected()
	changed += int(n)
	if r.Period <= 0 {
		return changed, nil
	}

	rows, err := tx.QueryContext(ctx, inTable(table, `SELECT user_id, service_id, coalesce(rotated_at, created_at) FROM {table}
		WHERE next_secret IS NULL AND coalesce(rotated_at, created_at) + ? <= ?`),
		int64((r.Period-r.Lead)/time.Second), t)
	if err != nil {
		return changed, err
	}
	type due struct{ user, service, rotated int64 }
	var dues []due
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.user, &d.service, &d.rotated); err != nil {
			rows.Close()
			return changed, err
		}
		dues = append(dues, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return changed, err
	}
	for _, d := range dues {
		secret, err := gen()
		if err != nil {
			return changed, err
		}
		// The switch is a full lead away at least, so clients see the
		// next secret in time even after a long pause of the node.
		from := max(d.rotated+int64(r.Period/time.Second), t+int64(r.Lead/time.Second))
		if _, err := tx.ExecContext(ctx, inTable(table, `UPDATE {table} SET next_secret = ?, next_from = ? WHERE user_id = ? AND service_id = ?`),
			secret, from, d.user, d.service); err != nil {
			return changed, err
		}
		changed++
	}
	return changed, nil
}

// ListServices returns all services ordered by ID.
func (s *Store) ListServices(ctx context.Context) ([]Service, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, kind, name, enabled, settings_json, coalesce(uid, 0), created_at FROM services ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Service
	for rows.Next() {
		var svc Service
		var created int64
		if err := rows.Scan(&svc.ID, &svc.Kind, &svc.Name, &svc.Enabled, &svc.Settings, &svc.UID, &created); err != nil {
			return nil, err
		}
		svc.CreatedAt = time.Unix(created, 0)
		out = append(out, svc)
	}
	return out, rows.Err()
}

// ServiceByName looks a service up by name.
func (s *Store) ServiceByName(ctx context.Context, name string) (Service, error) {
	all, err := s.ListServices(ctx)
	if err != nil {
		return Service{}, err
	}
	for _, svc := range all {
		if svc.Name == name {
			return svc, nil
		}
	}
	return Service{}, fmt.Errorf("service %q: %w", name, ErrNotFound)
}

// SetServiceEnabled enables or disables a service.
func (s *Store) SetServiceEnabled(ctx context.Context, name string, enabled bool) error {
	return s.affectOne(ctx, "service", name, `UPDATE services SET enabled = ? WHERE name = ?`, enabled, name)
}

// DeleteService removes a service.
func (s *Store) DeleteService(ctx context.Context, name string) error {
	return s.affectOne(ctx, "service", name, `DELETE FROM services WHERE name = ?`, name)
}

// Device is an enrolled client device. Its SPA key is returned only once, by
// CreateDevice.
type Device struct {
	ID        string
	UserName  string
	Name      string
	Role      string // user | admin
	CreatedAt time.Time
	RevokedAt *time.Time
	CertPin   string // TLS client key of a device registered through the API
	// LAN: the device shows itself to the user's other devices, as its
	// X-Raycontrol-LAN header last said (lan-v1 §1.1).
	LAN bool
	// Client is what its X-Raycontrol-Client last said, "niko/1.59.0", and
	// when the node saw it (client-min-v1 §5); "" and nil: never.
	Client   string
	ClientAt *time.Time
	// ByIntegration: the device came of an integration's invite
	// (Invite.ByIntegration): it reaches its user's data services only.
	ByIntegration bool
	// Allow: an integration's device in the mode of addresses
	// (integrations-v1 §3.2) calls from these, without a knock; nil: it
	// knocks. LastCall: its last call through the remote API, to the
	// hour; nil: none.
	Allow    []netip.Prefix
	LastCall *time.Time
}

// CreateDevice enrolls a device for a user and returns its fresh SPA key.
func (s *Store) CreateDevice(ctx context.Context, userName, name, role string) (Device, [spa.KeySize]byte, error) {
	var key [spa.KeySize]byte
	if err := checkName("device", name); err != nil {
		return Device{}, key, err
	}
	// An integration's device comes by invite only: it gets into the API
	// with its client certificate, which a device made here has not
	// (integrations-v1 §2.1).
	if role != "user" && role != "admin" {
		return Device{}, key, fmt.Errorf("%w role %q: use user or admin (billing and support by invite)", ErrInvalid, role)
	}
	u, err := s.UserByName(ctx, userName)
	if err != nil {
		return Device{}, key, err
	}
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		return Device{}, key, err
	}
	if _, err := rand.Read(key[:]); err != nil {
		return Device{}, key, err
	}
	d := Device{ID: hex.EncodeToString(id[:]), UserName: u.Name, Name: name, Role: role, CreatedAt: s.now().Truncate(time.Second)}
	err = s.tx(ctx, func(tx *sql.Tx) error {
		eu, err := eventUser(ctx, tx, u.ID)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("user %q: %w", userName, ErrNotFound) // deleted since
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO devices (id, user_id, name, role, spa_key, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
			d.ID, u.ID, d.Name, d.Role, key[:], d.CreatedAt.Unix()); err != nil || eu == nil {
			return err
		}
		return s.emit(ctx, tx, Event{Type: "device.added", User: eu, Device: &d})
	})
	return d, key, err
}

// DeviceSecret is a device and its SPA key, which only it and the node
// hold.
type DeviceSecret struct {
	ID  string
	Key [spa.KeySize]byte
	// LAN: the device shows itself (Device.LAN).
	LAN bool
}

// ActiveDeviceSecrets maps user ID to the user's devices not revoked, in
// order.
func (s *Store) ActiveDeviceSecrets(ctx context.Context) (map[int64][]DeviceSecret, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT user_id, id, spa_key, lan FROM devices WHERE revoked_at IS NULL ORDER BY user_id, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]DeviceSecret{}
	for rows.Next() {
		var user int64
		var d DeviceSecret
		var key []byte
		if err := rows.Scan(&user, &d.ID, &key, &d.LAN); err != nil {
			return nil, err
		}
		copy(d.Key[:], key)
		out[user] = append(out[user], d)
	}
	return out, rows.Err()
}

// ListDevices returns devices, optionally of one user; to a caller of
// RegularOnly, those of regular users only.
func (s *Store) ListDevices(ctx context.Context, userName string) ([]Device, error) {
	return s.listDevices(ctx, userName, "")
}

// listDevices returns the devices of userName and with id, each "" for
// any, of regular users only to a caller of RegularOnly.
func (s *Store) listDevices(ctx context.Context, userName, id string) ([]Device, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT d.id, u.name, d.name, d.role, d.created_at, d.revoked_at, coalesce(d.cert_pin, ''), d.lan,
		coalesce(d.client, ''), d.client_at, d.by_integration, d.allow, d.last_call
		FROM devices d JOIN users u ON u.id = d.user_id
		WHERE (? = '' OR u.name = ?) AND (? = '' OR d.id = ?) AND NOT (? AND u.id IN (`+serviceUserIDs+`)) ORDER BY u.name, d.name`,
		userName, userName, id, id, regularOnly(ctx))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		var d Device
		var created int64
		var revoked, clientAt, lastCall sql.NullInt64
		var allow sql.NullString
		if err := rows.Scan(&d.ID, &d.UserName, &d.Name, &d.Role, &created, &revoked, &d.CertPin, &d.LAN, &d.Client, &clientAt,
			&d.ByIntegration, &allow, &lastCall); err != nil {
			return nil, err
		}
		d.CreatedAt, d.RevokedAt, d.ClientAt, d.LastCall = time.Unix(created, 0), timePtr(revoked), timePtr(clientAt), timePtr(lastCall)
		d.Allow = parseAllowText(allow)
		out = append(out, d)
	}
	return out, rows.Err()
}

// ActiveDevice returns a device and its SPA key if the device may connect
// now: not revoked, with an enabled and unexpired user.
func (s *Store) ActiveDevice(ctx context.Context, id string) (Device, [spa.KeySize]byte, error) {
	var d Device
	var key [spa.KeySize]byte
	var raw []byte
	var created int64
	err := s.db.QueryRowContext(ctx, `SELECT d.id, u.name, d.name, d.role, d.spa_key, d.created_at, d.by_integration
		FROM devices d JOIN users u ON u.id = d.user_id
		WHERE d.id = ? AND d.revoked_at IS NULL AND u.enabled = 1 AND (u.expires_at IS NULL OR u.expires_at > ?)`,
		id, s.now().Unix()).Scan(&d.ID, &d.UserName, &d.Name, &d.Role, &raw, &created, &d.ByIntegration)
	if errors.Is(err, sql.ErrNoRows) {
		return d, key, fmt.Errorf("device %q: %w", id, ErrNotFound)
	}
	if err != nil {
		return d, key, err
	}
	copy(key[:], raw)
	d.CreatedAt = time.Unix(created, 0)
	return d, key, nil
}

// Revocation is what RevokeDevice did.
type Revocation struct {
	User   string // the device's user
	Device string // the device's name
	// Already: the device was revoked before, and nothing changed.
	Already bool
	// Credentials is how many of the user's credentials are new: every
	// row the user has, one for each service the user has or had a
	// credential on (inner's included), but DoH's, which a revocation
	// keeps (R4-37). A count of credentials, not of the services the user
	// has now. With Overlap: how many rotate.
	Credentials int
	// Overlap: a revocation with overlap (RevokeDeviceOverlap), whose
	// credentials rotate. SwitchAt is when the user's devices switch to
	// the next credentials it published (the latest of them), Until when
	// the credentials the revoked device knew stop being accepted:
	// SwitchAt plus the grace. rayd's rotation loop runs every 10 minutes,
	// so each comes up to 10 minutes later. Zero without overlap or with
	// no credentials. For a device revoked Already, Until is when what it
	// knew stops being accepted while a rotation that its revocation with
	// overlap began has not switched (stillAccepted), zero otherwise.
	Overlap         bool
	SwitchAt, Until time.Time
}

// RevokeDevice marks a device revoked. Revocation is permanent. In the same
// transaction every credential of its user is new (docs/decisions.md,
// R4-36): the credentials are the user's, shared by all the user's
// devices, and the revoked one may have kept its lines. Each gets a fresh
// secret with no next and no previous one, so nothing it knew is accepted
// once the data plane has the change: the user's other devices are cut
// until they fetch their subscription, which their own keys still open.
// DoH's is kept (R4-37): no device holds it, each has a token of its own
// from it and its SPA key (DoHDeviceToken), and the revoked device's goes
// with the device; its user's shared token, in its window, goes with the
// revocation too (DoHTokens). So the resolver the other devices fetch
// their subscription by goes on answering them.
// The user's LAN key, when there is one, is new with it (lan-v1 §3): the
// multicast password the device knew is no longer the user's, both at
// once. A device revoked already is no error and changes nothing
// (Revocation.Already); an unknown one is ErrNotFound.
// RevokeDeviceOverlap revokes for a planned replacement instead.
func (s *Store) RevokeDevice(ctx context.Context, id string) (Revocation, error) {
	return s.revokeDevice(ctx, id, false)
}

// RevokeDeviceOverlap is RevokeDevice for a device given away or broken,
// not stolen (rayctl device revoke -overlap; docs/decisions.md, R4-43):
// the user's credentials but DoH's rotate, unscheduled, with the overlap
// of the scheduled rotation (R4-1), instead of being new at once. Each
// gets a fresh next secret, which the user's other devices find in their
// next subscription and the data plane accepts at once; they switch to it
// after the lead, and the secret the revoked device knew is accepted for
// the grace after that, as at a scheduled switch (rotateForRevocation; a
// next already published is replaced). The lead and the grace are rayd's
// (StoredRotation). So the other devices move over without a cut, and the
// revoked device's lines work lead + grace after the revocation (2 × lead
// + grace at most, with revocations in a row). Everything else is as
// RevokeDevice does it: the device's own keys go at once, DoH's secret
// stays, the LAN key is new at once (a multicast interface takes one
// password, and the device may be in the same Wi-Fi).
func (s *Store) RevokeDeviceOverlap(ctx context.Context, id string) (Revocation, error) {
	return s.revokeDevice(ctx, id, true)
}

func (s *Store) revokeDevice(ctx context.Context, id string, overlap bool) (Revocation, error) {
	var r Revocation
	gone := false
	key, err := newLANKey()
	if err != nil {
		return r, err
	}
	err = s.tx(ctx, func(tx *sql.Tx) error {
		var user int64
		var revoked sql.NullInt64
		d := Device{ID: id}
		err := tx.QueryRowContext(ctx, `SELECT d.user_id, u.name, d.name, d.role, d.revoked_at FROM devices d JOIN users u ON u.id = d.user_id
			WHERE d.id = ? AND NOT (? AND u.id IN (`+serviceUserIDs+`))`, id, regularOnly(ctx)).Scan(&user, &r.User, &r.Device, &d.Role, &revoked)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("device %q: %w", id, ErrNotFound)
		}
		if err != nil {
			return err
		}
		if revoked.Valid {
			// Revoked already (a retry): done, nothing changes, and the
			// credentials are not changed again. Revoked with overlap, it
			// may still get in: the caller hears until when.
			r.Already = true
			rot, err := s.revocationRotation(ctx, tx)
			if err != nil {
				return err
			}
			r.Until, err = stillAccepted(ctx, tx, user, revoked.Int64, rot.Grace)
			return err
		}
		d.Name = r.Device
		// Before the change: the last device of an administrator's gone, its
		// user is a regular one.
		eu, err := eventUser(ctx, tx, user)
		if err != nil {
			return err
		}
		now := s.now().Unix()
		if _, err := tx.ExecContext(ctx, `UPDATE devices SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`, now, id); err != nil {
			return err
		}
		// Its attestation keys go at once (docs/spec/app-attest-v1.md §3.7).
		res, err := tx.ExecContext(ctx, `DELETE FROM attest_keys WHERE device_id = ?`, id)
		if err != nil {
			return err
		}
		keys, err := res.RowsAffected()
		if err != nil {
			return err
		}
		gone = keys > 0
		// The device knew its hy2-obfs services' S in the shared window
		// (spec/salamander-device-v1.md §5): it ends for them.
		if err := closeSalamanderShared(ctx, tx, user, now); err != nil {
			return err
		}
		if !overlap {
			if r.Credentials, err = renewUser(ctx, tx, user, now, key, true); err != nil {
				return err
			}
			return s.deviceRevoked(ctx, tx, eu, d, r)
		}
		r.Overlap = true
		rot, err := s.revocationRotation(ctx, tx)
		if err != nil {
			return err
		}
		n, at, err := rotateForRevocation(ctx, tx, user, now, rot.Lead)
		if err != nil {
			return err
		}
		if r.Credentials = n; n > 0 {
			r.SwitchAt = time.Unix(at, 0)
			r.Until = r.SwitchAt.Add(rot.Grace)
		}
		if _, err = tx.ExecContext(ctx, `UPDATE users SET lan_key = ? WHERE lan_key IS NOT NULL AND id = ?`, key, user); err != nil {
			return err
		}
		return s.deviceRevoked(ctx, tx, eu, d, r)
	})
	if err != nil {
		return Revocation{}, err
	}
	if gone {
		s.notifyAttestGone(ctx)
	}
	return r, nil
}

// stillAccepted is until when the current secret that a device of the
// user revoked at revoked knew is still accepted, zero when it is not
// known to be: a rotation that a revocation with overlap began and that
// has not switched yet (a next secret, the current one older than the
// revocation, or of its second after a switch: the chain's rule,
// revokedSinceCurrent) accepts it until its switch plus grace, the latest
// of the user's credentials but DoH's. A revocation without overlap renewed the
// credentials at revoked: nothing then. After the switch the store cannot
// tell which revocation the previous secret outlived, and says nothing.
func stillAccepted(ctx context.Context, tx *sql.Tx, user, revoked int64, grace time.Duration) (time.Time, error) {
	var from sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT max(c.next_from) FROM (SELECT user_id, service_id, next_from, next_secret, rotated_at, created_at, prev_secret FROM credentials
		    UNION ALL SELECT user_id, service_id, next_from, next_secret, rotated_at, created_at, prev_secret FROM relay_entry_credentials) c
		LEFT JOIN services s ON s.id = c.service_id
		WHERE c.user_id = ?1 AND coalesce(s.kind, '') != 'doh' AND c.next_secret IS NOT NULL
		  AND (coalesce(c.rotated_at, c.created_at) < ?2 OR c.rotated_at = ?2 AND c.prev_secret IS NOT NULL)`, user, revoked).Scan(&from)
	if err != nil || !from.Valid {
		return time.Time{}, err
	}
	return time.Unix(from.Int64, 0).Add(grace), nil
}

// renewUser is what a revocation does to the device's user: every
// credential new (renewCredentials) and the LAN key, when there is one,
// replaced by key. It returns how many credentials there were.
func renewUser(ctx context.Context, tx *sql.Tx, user, now int64, key []byte, keepDoH bool) (int, error) {
	n, err := renewCredentials(ctx, tx, user, now, keepDoH)
	if err != nil {
		return 0, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE users SET lan_key = ? WHERE lan_key IS NOT NULL AND id = ?`, key, user)
	return n, err
}

// RenewUser gives a user new credentials at once, as a revocation of one
// of the user's devices does (RevokeDevice): each a fresh secret with no
// next and no previous one, and a new LAN key when the user has one. For
// a device revoked by a node that left the credentials as they were, or
// a credential that leaked otherwise (rayctl user renew). It returns how
// many credentials are new.
func (s *Store) RenewUser(ctx context.Context, name string) (int, error) {
	key, err := newLANKey()
	if err != nil {
		return 0, err
	}
	var n int
	err = s.tx(ctx, func(tx *sql.Tx) error {
		var user int64
		err := tx.QueryRowContext(ctx, `SELECT u.id FROM users u WHERE u.name = ? AND NOT (? AND u.id IN (`+serviceUserIDs+`))`, name, regularOnly(ctx)).Scan(&user)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("user %q: %w", name, ErrNotFound)
		}
		if err != nil {
			return err
		}
		if n, err = renewUser(ctx, tx, user, s.now().Unix(), key, false); err != nil {
			return err
		}
		eu, err := eventUser(ctx, tx, user)
		if err != nil {
			return err
		}
		return s.emitUser(ctx, tx, eu, "user.credentials_rotated", map[string]any{"reason": "renew", "credentials": n})
	})
	return n, err
}

// renewRevokedUsers is the step of schema 14 (v0.27.0, R4-36): every user
// with a device revoked gets new credentials once, as a revocation now
// gives them. A revocation before schema 14 left them as they were, and
// the revoked device may hold them still. Every revocation in a database
// at schema 13 is one of those: no raycontrol that renews wrote one. When
// the credentials rotated since says nothing safe: the current secret was
// in the subscriptions as the next one for the lead before its switch,
// the previous one stays accepted for the grace after it, and the store
// keeps neither the lead nor when a secret was first shown. Each user so
// renewed has an audit line of its own, without the secrets.
//
// A database a rollback brought back to schema 13 from one at 14 or later
// (CarryRevocations) says in settingRenewedRevoked until when its
// revocations are renewed, the earliest such time when it was rolled back
// more than once: then only the users of devices revoked at that time or
// later, by the older rayd, get new credentials, not a second time the
// others. An update that failed before this step ran leaves no mark.
func renewRevokedUsers(ctx context.Context, tx *sql.Tx, now int64) error {
	var since int64 // 0: every revocation
	var mark []byte
	err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, settingRenewedRevoked).Scan(&mark)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return err
	default:
		if t, perr := strconv.ParseInt(string(mark), 10, 64); perr == nil && t > 0 {
			since = t
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, settingRenewedRevoked); err != nil {
			return err
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, name FROM users u
		WHERE EXISTS (SELECT 1 FROM devices d WHERE d.user_id = u.id AND d.revoked_at IS NOT NULL AND d.revoked_at >= ?)
		ORDER BY id`, since)
	if err != nil {
		return err
	}
	type user struct {
		id   int64
		name string
	}
	var users []user
	for rows.Next() {
		var u user
		if err := rows.Scan(&u.id, &u.name); err != nil {
			rows.Close()
			return err
		}
		users = append(users, u)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, u := range users {
		key, err := newLANKey()
		if err != nil {
			return err
		}
		// DoH's too: the revoked device may hold the user's token, which
		// was the line's then (R4-37).
		n, err := renewUser(ctx, tx, u.id, now, key, false)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO audit_log (ts, actor, action, target, result) VALUES (?, ?, ?, ?, ?)`,
			now, "rayd (schema 14)", "user.renew:revoked-before",
			fmt.Sprintf("%s: %d credentials new, a device of the user was revoked before v0.27.0", u.name, n), "ok"); err != nil {
			return err
		}
	}
	return nil
}

// renewCredentials gives every credential of a user a fresh secret, with
// no next and no previous one, its rotation starting over at now, and
// returns how many there were. A credential keeps its row: its service,
// and the user's traffic and connection limits, which go by the user
// (TrafficUser, u<id>), not by the secret's name. With keepDoH those of
// DoH services stay as they are and are not counted (RevokeDevice).
func renewCredentials(ctx context.Context, tx *sql.Tx, user, now int64, keepDoH bool) (int, error) {
	n := 0
	for _, table := range credentialTables {
		// A step of an older migration (schema 14's) runs before the
		// table of the relays' entries exists.
		if has, err := hasTable(ctx, tx, "main", table); err != nil || !has {
			if err != nil {
				return 0, err
			}
			continue
		}
		m, err := renewIn(ctx, tx, table, user, now, keepDoH)
		if err != nil {
			return 0, err
		}
		n += m
	}
	return n, nil
}

// credentialTables are the tables of user credentials with a rotation:
// the services' and the relays' entries' (relay-entry-v1 §5, service_id
// 0, no service), whose rotation, renewal and carry are the same.
var credentialTables = []string{"credentials", "relay_entry_credentials"}

// inTable is query with {table} for table, one of credentialTables: no
// other text ever becomes part of SQL there.
func inTable(table, query string) string {
	if !slices.Contains(credentialTables, table) {
		panic("store: not a table of credentials: " + table)
	}
	return strings.ReplaceAll(query, "{table}", table)
}

// renewIn is renewCredentials in one of credentialTables.
func renewIn(ctx context.Context, tx *sql.Tx, table string, user, now int64, keepDoH bool) (int, error) {
	rows, err := tx.QueryContext(ctx, inTable(table, `SELECT c.service_id FROM {table} c LEFT JOIN services s ON s.id = c.service_id
		WHERE c.user_id = ? AND NOT (? AND coalesce(s.kind, '') = 'doh') ORDER BY c.service_id`), user, keepDoH)
	if err != nil {
		return 0, err
	}
	var services []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		services = append(services, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, svc := range services {
		secret, err := NewUUID()
		if err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, inTable(table, `UPDATE {table} SET secret = ?, next_secret = NULL, next_from = NULL,
			prev_secret = NULL, prev_until = NULL, rotated_at = ? WHERE user_id = ? AND service_id = ?`),
			secret, now, user, svc); err != nil {
			return 0, err
		}
	}
	return len(services), nil
}

// NewUUID makes a random (version 4) UUID: every user credential is one,
// the VLESS UUID of REALITY and inner, and the passwords of Hysteria2,
// naive and DoH (122 random bits).
func NewUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}

// SPADevices returns the devices that may currently pass SPA: not revoked,
// owned by an enabled and unexpired user (User.Live), with the
// subscription service, which every device may reach, the API for admin
// devices registered through it (they have a client certificate), and the
// user's enabled services while the user is Active: one over the traffic
// limit keeps the subscription and the API, no data service
// (traffic-limit-v1 §3.1). An integration's device (billing, support)
// reaches the API only, once registered (integrations-v1 §2.1); one with
// addresses, or its invite, not by SPA at all (§3.2). Active
// invites pass too, to the API only (R3-3),
// and so do invites used less than InviteReplayWindow ago while their
// device is not revoked: a client that lost Register's answer asks again
// with the invite (api-v1 §4.1).
func (s *Store) SPADevices(ctx context.Context) ([]spa.Device, error) {
	now := s.now()
	users, err := s.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	byID := make(map[int64]User, len(users))
	for _, u := range users {
		byID[u.ID] = u
	}
	services, err := s.ListServices(ctx) // by ID
	if err != nil {
		return nil, err
	}
	// allowed is a device's scope, sorted: an invite's and an
	// integration's device's the API only, without the subscription,
	// which an integration has no use for (integrations-v1 §2.1).
	allowed := func(u User, role string, registered, invite, byIntegration bool) []uint16 {
		var ids []uint16
		for _, svc := range services {
			switch {
			case !svc.Enabled:
			case byIntegration && !invite && NotForIntegrationDevices(svc.Kind):
			case invite || IntegrationRole(role):
				if svc.Kind == "api" && (invite || registered) {
					ids = append(ids, uint16(svc.ID)) //nolint:gosec // G115: service IDs fit (CHECK)
				}
			case svc.Kind == "subscription", svc.Kind == "api" && role == "admin" && registered,
				u.Active(now) && slices.Contains(u.Services, svc.ID):
				ids = append(ids, uint16(svc.ID)) //nolint:gosec // G115: service IDs fit (CHECK)
			}
		}
		return ids
	}
	type row struct {
		id         string
		key        []byte
		user       int64
		role       string
		registered bool // with a client certificate
		invite     bool
		byInteg    bool // an integration's invite made it
	}
	var list []row
	rows, err := s.db.QueryContext(ctx, `
		SELECT d.id, d.spa_key, d.user_id, d.role, d.cert_pin IS NOT NULL, 0, d.by_integration
		FROM devices d WHERE d.revoked_at IS NULL AND d.allow IS NULL
		UNION ALL
		SELECT i.id, i.spa_key, i.user_id, i.role, 0, 1, i.by_integration
		FROM invites i WHERE i.allow IS NULL AND ((i.used_at IS NULL AND i.expires_at > ?)
			OR (i.used_at > ? AND EXISTS (SELECT 1 FROM devices d WHERE d.id = i.device_id AND d.revoked_at IS NULL)))
		ORDER BY 1`, now.Unix(), now.Add(-InviteReplayWindow).Unix())
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.key, &r.user, &r.role, &r.registered, &r.invite, &r.byInteg); err != nil {
			rows.Close()
			return nil, err
		}
		list = append(list, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []spa.Device
	for _, r := range list {
		u, ok := byID[r.user]
		if !ok || !u.Live(now) {
			continue
		}
		ids := allowed(u, r.role, r.registered, r.invite, r.byInteg)
		if len(ids) == 0 {
			continue
		}
		d := spa.Device{ID: r.id, Allowed: ids}
		copy(d.Key[:], r.key)
		out = append(out, d)
	}
	return out, nil
}

func (s *Store) affectOne(ctx context.Context, kind, ref, query string, args ...any) error {
	res, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("%s %q: %w", kind, ref, ErrNotFound)
	}
	return nil
}

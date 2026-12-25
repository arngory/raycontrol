package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
)

// MaxChangeUsers is the most users a ServicesChange names (user-services-v1
// §2); more go by All.
const MaxChangeUsers = 1000

// maxChangeServices bounds the services of a ServicesChange: a node has far
// fewer, and their names go to the audit.
const maxChangeServices = 256

// ServicesChange adds services to users' lists and takes services away
// (docs/spec/user-services-v1.md): of the users of Names, or with All of
// every user §3 lets in.
type ServicesChange struct {
	Names       []string
	All         bool
	Add, Remove []string
	// DryRun: the answer only, nothing written.
	DryRun bool
	// Data reports a data service's kind. With All it bounds both the
	// services (no other may be named) and the users (one with none
	// gains nothing); nil lets none through.
	Data func(kind string) bool
}

// SkippedUser is a user All passed over, and why.
type SkippedUser struct{ Name, Reason string }

// Why All passes a user over (user-services-v1 §3).
const (
	skipIntegration = "the user of an integration's device or invite"
	skipNoData      = "no data service"
	skipDisabled    = "no data service that is enabled"
)

// ServicesChanged is what a ServicesChange did, the users by name.
type ServicesChanged struct {
	Changed     []string
	Unchanged   int
	Skipped     []SkippedUser
	LeftWithout []string  // of Changed: no service left
	Added       []Service // the services of Add
}

// Check checks what c says before the store is asked: the shape of the
// request, and each name as one a user or a service may have, so that
// what goes to the audit is names and not any text.
func (c ServicesChange) Check() error {
	switch {
	case c.All == (len(c.Names) > 0):
		return fmt.Errorf("%w: name the users or take all of them, one of the two", ErrInvalid)
	case len(c.Names) > MaxChangeUsers:
		return fmt.Errorf("%w: %d users, at most %d by name", ErrInvalid, len(c.Names), MaxChangeUsers)
	case len(c.Add)+len(c.Remove) == 0:
		return fmt.Errorf("%w: no service to add or to take away", ErrInvalid)
	case len(c.Add)+len(c.Remove) > maxChangeServices:
		return fmt.Errorf("%w: %d services, at most %d", ErrInvalid, len(c.Add)+len(c.Remove), maxChangeServices)
	}
	for _, n := range c.Names {
		if err := checkName("user", n); err != nil {
			return err
		}
	}
	for _, n := range slices.Concat(c.Add, c.Remove) {
		if err := CheckServiceName(n); err != nil {
			return err
		}
		if slices.Contains(c.Add, n) && slices.Contains(c.Remove, n) {
			return fmt.Errorf("%w: service %q both added and taken away", ErrInvalid, n)
		}
	}
	return nil
}

// ChangeUserServices does c in one transaction: every user or none. The
// services are looked up in it, and the users' lists read in it, so that a
// change made meanwhile is neither lost nor undone.
func (s *Store) ChangeUserServices(ctx context.Context, c ServicesChange) (ServicesChanged, error) {
	if err := c.Check(); err != nil {
		return ServicesChanged{}, err
	}
	var out ServicesChanged
	err := s.tx(ctx, func(tx *sql.Tx) error {
		out = ServicesChanged{}
		add, err := c.services(ctx, tx, c.Add)
		if err != nil {
			return err
		}
		out.Added = add
		remove, err := c.services(ctx, tx, c.Remove)
		if err != nil {
			return err
		}
		users, err := c.users(ctx, tx)
		if err != nil {
			return err
		}
		for _, u := range users {
			var gains, loses []int64
			for _, svc := range add {
				if !slices.Contains(u.services, svc.ID) {
					gains = append(gains, svc.ID)
				}
			}
			for _, svc := range remove {
				if slices.Contains(u.services, svc.ID) {
					loses = append(loses, svc.ID)
				}
			}
			left := len(u.services) + len(gains) - len(loses)
			// As SetUserServices with the same list: also for a call that
			// changes nothing of such a user.
			if !c.All && u.integration && left > 0 {
				return fmt.Errorf("user %q: %w", u.name, ErrIntegrationUser)
			}
			if len(gains)+len(loses) == 0 {
				out.Unchanged++
				continue
			}
			// Whoever gains must have been let in already. Passed over
			// whole: what is taken away stays too, or a change of one
			// service for another would leave the user with neither.
			if c.All && len(gains) > 0 {
				if reason := u.skip(); reason != "" {
					out.Skipped = append(out.Skipped, SkippedUser{u.name, reason})
					continue
				}
			}
			out.Changed = append(out.Changed, u.name)
			if left == 0 {
				out.LeftWithout = append(out.LeftWithout, u.name)
			}
			if c.DryRun {
				continue
			}
			for _, id := range gains {
				if _, err := tx.ExecContext(ctx, `INSERT INTO user_services (user_id, service_id) VALUES (?, ?)`, u.id, id); err != nil {
					return fmt.Errorf("user %q, service %d: %w", u.name, id, err)
				}
			}
			for _, id := range loses {
				if _, err := tx.ExecContext(ctx, `DELETE FROM user_services WHERE user_id = ? AND service_id = ?`, u.id, id); err != nil {
					return fmt.Errorf("user %q, service %d: %w", u.name, id, err)
				}
			}
		}
		return nil
	})
	if err != nil {
		return ServicesChanged{}, err
	}
	return out, nil
}

// services looks up the services named, each once; with All, data services
// only: a slip must not give everyone SSH, nor take it from everyone (§3).
func (c ServicesChange) services(ctx context.Context, tx *sql.Tx, names []string) ([]Service, error) {
	out := make([]Service, 0, len(names))
	for _, n := range names {
		if slices.ContainsFunc(out, func(s Service) bool { return s.Name == n }) {
			continue
		}
		svc := Service{Name: n}
		err := tx.QueryRowContext(ctx, `SELECT id, kind, enabled FROM services WHERE name = ?`, n).Scan(&svc.ID, &svc.Kind, &svc.Enabled)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("service %q: %w", n, ErrNotFound)
		}
		if err != nil {
			return nil, err
		}
		if c.All && !c.data(svc.Kind) {
			return nil, fmt.Errorf("%w: service %q (%s) is not a data service: give or take it by the users' names, not for all users at once",
				ErrInvalid, n, svc.Kind)
		}
		out = append(out, svc)
	}
	return out, nil
}

func (c ServicesChange) data(kind string) bool { return c.Data != nil && c.Data(kind) }

// changeUser is a user as ChangeUserServices sees them.
type changeUser struct {
	id          int64
	name        string
	services    []int64
	integration bool
	// data: a data service in the list; enabled: one that is on.
	data, enabled bool
}

// skip says why All gives u nothing, "" when it does (§3).
func (u *changeUser) skip() string {
	switch {
	case u.integration:
		return skipIntegration
	case !u.data:
		return skipNoData
	case !u.enabled:
		// A list without an enabled service is how billing cuts a user
		// off by another name (integrations-v1 §2.4).
		return skipDisabled
	}
	return ""
}

// users are the users c is for, by name, with their lists.
func (c ServicesChange) users(ctx context.Context, tx *sql.Tx) ([]*changeUser, error) {
	rows, err := tx.QueryContext(ctx, `SELECT u.id, u.name, u.id IN (`+integrationUserIDs+`) FROM users u
		WHERE NOT (? AND u.id IN (`+serviceUserIDs+`)) ORDER BY u.name`, regularOnly(ctx))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*changeUser
	byID, byName := map[int64]*changeUser{}, map[string]*changeUser{}
	for rows.Next() {
		u := &changeUser{}
		if err := rows.Scan(&u.id, &u.name, &u.integration); err != nil {
			return nil, err
		}
		out = append(out, u)
		byID[u.id], byName[u.name] = u, u
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	if !c.All {
		for _, n := range c.Names {
			if byName[n] == nil {
				return nil, fmt.Errorf("user %q: %w", n, ErrNotFound)
			}
		}
		out = slices.DeleteFunc(out, func(u *changeUser) bool { return !slices.Contains(c.Names, u.name) })
	}
	lists, err := tx.QueryContext(ctx, `SELECT us.user_id, us.service_id, s.kind, s.enabled FROM user_services us JOIN services s ON s.id = us.service_id`)
	if err != nil {
		return nil, err
	}
	defer lists.Close()
	for lists.Next() {
		var user, svc int64
		var kind string
		var enabled bool
		if err := lists.Scan(&user, &svc, &kind, &enabled); err != nil {
			return nil, err
		}
		u := byID[user]
		if u == nil {
			continue
		}
		u.services = append(u.services, svc)
		if c.data(kind) {
			u.data = true
			u.enabled = u.enabled || enabled
		}
	}
	return out, lists.Err()
}

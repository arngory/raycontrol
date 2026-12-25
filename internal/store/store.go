// Package store keeps the node state in SQLite. It is the single source of
// truth: every engine config is rendered from it.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrations embed.FS

// ErrNotFound is returned when a looked-up row does not exist.
var ErrNotFound = errors.New("store: not found")

// Store is the node database.
type Store struct {
	db   *sql.DB
	now  func() time.Time
	path string
	doh  dohCache // DoHTokens' HMACs (doh.go)
	// newCreds runs after a call that created credentials committed them
	// (OnNewCredentials).
	newCreds atomic.Pointer[func()]
	// rotation is rayd's schedule (SetRotation), for a revocation with
	// overlap.
	rotation atomic.Pointer[Rotation]
	// attestGone runs after a call deleted registered attestation keys
	// (OnAttestGone).
	attestGone atomic.Pointer[func(context.Context)]
	// onEvents runs after a transaction that queued events (OnEvents); txs
	// are the open transactions with what they know of the webhooks.
	onEvents atomic.Pointer[func()]
	txs      sync.Map // *sql.Tx to *eventTx
}

// OnNewCredentials sets f to run after a call that created credentials
// (Credentials, CredentialSets: a user's first secret for a service is made
// when a model is first built for it, by the data plane's apply or a
// subscription) has committed them. rayd's DoH handlers load their tokens
// again then: the change that added the user woke them before the secret
// existed, and the device's token would be unknown until the next load,
// up to 30 s (R4-37). f must not block.
func (s *Store) OnNewCredentials(f func()) { s.newCreds.Store(&f) }

// Open opens (creating if needed) the database at path and applies pending
// migrations. The file is created with mode 0600: it holds device keys.
func Open(ctx context.Context, path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // G304: the path is the operator's choice.
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}

	dsn := "file:" + path + "?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// One writer keeps SQLite simple; reads are cheap at this scale.
	db.SetMaxOpenConns(1)
	s := &Store{db: db, now: time.Now, path: path}
	if err := s.migrate(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// SetClock makes now the store's clock (time.Now by default): for tests
// of what builds on the store's times.
func (s *Store) SetClock(now func() time.Time) { s.now = now }

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)`); err != nil {
		return err
	}
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	// A database a newer raycontrol migrated is not this one's to run: its
	// tables may have changed under the code (Q-2).
	var applied sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT max(version) FROM schema_migrations`).Scan(&applied); err != nil {
		return err
	}
	if known := KnownSchema(); applied.Valid && int(applied.Int64) > known {
		return fmt.Errorf("%w: the database is at schema %d, this raycontrol knows %d: update raycontrol, or rayctl update -rollback puts back the database from before the update",
			ErrNewerSchema, applied.Int64, known)
	}
	for _, name := range names {
		version, err := strconv.Atoi(strings.SplitN(filepath.Base(name), "_", 2)[0])
		if err != nil {
			return fmt.Errorf("store: bad migration name %s", name)
		}
		var applied int
		if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM schema_migrations WHERE version = ?`, version).Scan(&applied); err != nil {
			return err
		}
		if applied > 0 {
			continue
		}
		body, err := migrations.ReadFile(name)
		if err != nil {
			return err
		}
		err = s.tx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, string(body)); err != nil {
				return fmt.Errorf("store: migration %s: %w", name, err)
			}
			if step := migrationSteps[version]; step != nil {
				if err := step(ctx, tx, s.now().Unix()); err != nil {
					return fmt.Errorf("store: migration %s: %w", name, err)
				}
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`, version, s.now().Unix())
			return err
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// migrationSteps are the data changes of a migration that its SQL cannot
// make: each runs after the SQL of its version, in the same transaction,
// so once, as the migration does, also on a database that passes several
// versions in one start. A step runs on the schema of its version: what
// it calls must keep working there, or the step takes its own copy.
var migrationSteps = map[int]func(ctx context.Context, tx *sql.Tx, now int64) error{
	14: renewRevokedUsers,
	15: startDoHShared,
	20: startSalamanderShared,
}

// ErrNewerSchema: the database was migrated by a newer raycontrol.
var ErrNewerSchema = errors.New("store: database from a newer raycontrol")

// KnownSchema is the newest migration this build has.
func KnownSchema() int {
	names, _ := fs.Glob(migrations, "migrations/*.sql")
	known := 0
	for _, name := range names {
		if v, err := strconv.Atoi(strings.SplitN(filepath.Base(name), "_", 2)[0]); err == nil {
			known = max(known, v)
		}
	}
	return known
}

// Schema reads the newest migration applied to the database at path,
// without opening it for writing or migrating it (0: none, or no file).
func Schema(ctx context.Context, path string) (int, error) {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		return 0, err
	}
	defer db.Close()
	var v sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT max(version) FROM schema_migrations`).Scan(&v); err != nil {
		return 0, err
	}
	return int(v.Int64), nil
}

func (s *Store) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	e := &eventTx{}
	s.txs.Store(tx, e)
	defer s.txs.Delete(tx)
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if f := s.onEvents.Load(); e.wake && f != nil {
		(*f)()
	}
	return nil
}

// GetSetting returns a setting value or ErrNotFound.
func (s *Store) GetSetting(ctx context.Context, key string) ([]byte, error) {
	var v []byte
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return v, err
}

// SetSetting stores a setting value.
func (s *Store) SetSetting(ctx context.Context, key string, value []byte) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// InitSetting stores value unless the setting has one, and returns the
// one stored: of two callers choosing at once, both get the first choice.
func (s *Store) InitSetting(ctx context.Context, key string, value []byte) ([]byte, error) {
	if _, err := s.db.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO NOTHING`, key, value); err != nil {
		return nil, err
	}
	return s.GetSetting(ctx, key)
}

// Snapshot returns a consistent copy of the database (VACUUM INTO a file
// next to it, read back and removed): the input of a backup.
func (s *Store) Snapshot(ctx context.Context) ([]byte, error) {
	tmp := fmt.Sprintf("%s.snapshot-%d", s.path, time.Now().UnixNano())
	defer removeSnapshot(tmp)
	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, tmp); err != nil {
		return nil, err
	}
	// The registered keys of app-attest-v1 do not go into a backup (R4-13,
	// docs/spec/app-attest-v1.md §3.7): the clients register again.
	if err := stripAttestKeys(ctx, tmp); err != nil {
		return nil, err
	}
	return os.ReadFile(tmp) //nolint:gosec // G304: our own file
}

// DeleteSetting removes a setting; a missing one is not an error.
func (s *Store) DeleteSetting(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, key)
	return err
}

// Audit appends an entry to the audit log.
func (s *Store) Audit(ctx context.Context, actor, action, target, result string) error {
	return s.audit(ctx, s.db, actor, action, target, result)
}

// execer is the database or a transaction.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func (s *Store) audit(ctx context.Context, x execer, actor, action, target, result string) error {
	_, err := x.ExecContext(ctx, `INSERT INTO audit_log (ts, actor, action, target, result) VALUES (?, ?, ?, ?, ?)`,
		s.now().Unix(), actor, action, target, result)
	return err
}

// AuditEntry is one audit log row.
type AuditEntry struct {
	Time   time.Time
	Actor  string
	Action string
	Target string
	Result string
}

// ListAudit returns the newest entries first.
func (s *Store) ListAudit(ctx context.Context, limit int) ([]AuditEntry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT ts, actor, action, target, result FROM audit_log ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var ts int64
		if err := rows.Scan(&ts, &e.Actor, &e.Action, &e.Target, &e.Result); err != nil {
			return nil, err
		}
		e.Time = time.Unix(ts, 0)
		out = append(out, e)
	}
	return out, rows.Err()
}

// PruneAudit deletes entries older than the cutoff.
func (s *Store) PruneAudit(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM audit_log WHERE ts < ?`, before.Unix())
	return err
}

func nullTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.Unix()
}

func timePtr(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := time.Unix(v.Int64, 0)
	return &t
}

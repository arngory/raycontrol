package appattest

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/store"
)

// Life is how long a registration lives: the most the spec allows
// (§3.7). The client registers daily; a key the next registration
// replaced stays until its own end.
const Life = store.AttestMaxLife

// Service is the node's app-attest state. One per rayd; its zero value
// with a Store is usable (a test, a one-off), Run keeps it up to date.
type Service struct {
	Store *store.Store
	// Dir holds the last good revocation list: rayd's state directory
	// below the database. Empty: none is kept.
	Dir string
	Log *slog.Logger
	Now func() time.Time // time.Now when nil
	// HTTP is the client of the list's fetch: the node's roots and
	// timeouts when nil. URL and AllowHTTP are test seams: rayd sets
	// neither.
	HTTP      *http.Client
	URL       string
	AllowHTTP bool

	cfg atomic.Pointer[Config]
	idx atomic.Pointer[keyIndex]
	// edit serializes the settings' read-modify-write; build serializes
	// the making of the key index, from its read of the store to its swap,
	// so that an older read never replaces a newer.
	edit  sync.Mutex
	build sync.Mutex

	rev      revocation
	clientMu sync.Once
	client   *http.Client

	mu      sync.Mutex
	kick    chan struct{}
	logged  map[string]time.Time
	results map[string]uint64 // registrations by result: ok or a reason
	refused []refusal         // the last 24 h
	fetch   fetchState

	// tooLarge: the size of the last naive state not written (NaiveSnapshot);
	// maxSnapshot its bound, the naive file's less room when 0 (tests set it).
	tooLarge    atomic.Int64
	maxSnapshot int

	// regMu guards callers: the devices' challenges and the counts of
	// their calls (register.go).
	regMu   sync.Mutex
	callers map[string]*caller
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.New(slog.DiscardHandler)
}

// Config is the current settings: one atomic load, no lock, no database
// read. The value is immutable; a caller may keep it. Before Load it is
// the defaults (off).
func (s *Service) Config() *Config {
	if c := s.cfg.Load(); c != nil {
		return c
	}
	return defaultConfig
}

var defaultConfig = newConfig(defaults(), nil)

// Load reads the settings, the keys and the last good revocation list,
// and connects the store's deletions of keys to the index. Run calls it;
// a test or a one-off call it itself. A setting that does not hold leaves
// the node off and is the error.
func (s *Service) Load(ctx context.Context) error {
	s.Store.OnAttestGone(func(ctx context.Context) { s.reloadKeys(ctx); s.reloadExempt(ctx) })
	// Under the lock: rayd starts Run, and so Load, beside the API, and a
	// change made in between must not be overwritten by what Load read
	// before it.
	s.edit.Lock()
	st, err := readStored(ctx, s.Store)
	ex, exErr := s.Store.AttestExempt(ctx)
	if exErr != nil && err == nil {
		err = exErr
	}
	s.cfg.Store(newConfig(st, ex))
	s.edit.Unlock()
	s.reloadKeys(ctx)
	s.loadRevocation()
	return err
}

// change reads the settings, lets fn change them and writes them back,
// all under the lock; the new Config replaces the old at once.
//
// guard, when not nil, sees the settings before and after and may refuse
// the change; it runs under the lock, so what it checks is what is
// written.
func (s *Service) change(ctx context.Context, fn func(*stored) error, guard func(before, after *Config) error) (before, after *Config, err error) {
	s.edit.Lock()
	defer s.edit.Unlock()
	st, err := readStored(ctx, s.Store)
	if err != nil {
		return nil, nil, err
	}
	before = newConfig(st, s.Config().Exempt)
	if err := fn(&st); err != nil {
		return nil, nil, err
	}
	st.sort()
	after = newConfig(st, before.Exempt)
	if guard != nil {
		if err := guard(before, after); err != nil {
			return nil, nil, err
		}
	}
	if err := st.write(ctx, s.Store); err != nil {
		return nil, nil, err
	}
	s.cfg.Store(after)
	return before, after, nil
}

// NoTagsHint is what the refusal of strict with no allowed tag says.
const NoTagsHint = "strict lets through only the tags the administrator allows (and Niko's own): none is allowed yet; " +
	"rayctl attest allow TAG... first"

// SetMode sets the mode. Strict with no allowed tag is refused, with a
// hint (spec §11). The pins and certificates check (§4.2) is the caller's:
// it needs the node's services.
func (s *Service) SetMode(ctx context.Context, mode Mode, guard func(before, after *Config) error) (before, after *Config, err error) {
	if !mode.Valid() {
		return nil, nil, fmt.Errorf("%w: mode %q: want off, consider or strict", store.ErrInvalid, Short(string(mode)))
	}
	before, after, err = s.change(ctx, func(st *stored) error {
		if mode == ModeStrict && len(st.Allow) == 0 {
			return fmt.Errorf("%w: %s", store.ErrInvalid, NoTagsHint)
		}
		st.Mode = mode
		return nil
	}, guard)
	if err != nil {
		return nil, nil, err
	}
	if before.Mode != after.Mode {
		s.log().Info("attest: the mode changed", "from", before.Mode, "to", after.Mode)
		s.Kick()
	}
	if after.Mode == ModeOff {
		// The relays' entries check nothing with the mode off: the kept
		// chains go (spec §3.7). Not an error of the switch, which is made;
		// the next switch to off tries again.
		if err := s.Store.ClearAttestChains(ctx); err != nil {
			s.log().Error("attest: the kept chains not forgotten", "err", err)
		}
	}
	return before, after, nil
}

// Allow adds tags to the allowed ones of strict; Disallow takes them away,
// and is refused when it would leave strict with none.
func (s *Service) Allow(ctx context.Context, tags ...string) (*Config, error) {
	for _, t := range tags {
		if !ValidTag(t) {
			return nil, fmt.Errorf("%w: %q is not the tag of a set (rayctl rules sets) or of a set of the node's own", store.ErrInvalid, Short(t))
		}
	}
	_, after, err := s.change(ctx, func(st *stored) error {
		for _, t := range tags {
			if !slices.Contains(st.Allow, t) {
				st.Allow = append(st.Allow, t)
			}
		}
		if len(st.Allow) > MaxAllow {
			return fmt.Errorf("%w: %d allowed tags, more than the %d a node may", store.ErrInvalid, len(st.Allow), MaxAllow)
		}
		return nil
	}, nil)
	return after, err
}

// Disallow: see Allow.
func (s *Service) Disallow(ctx context.Context, tags ...string) (*Config, error) {
	_, after, err := s.change(ctx, func(st *stored) error {
		st.Allow = slices.DeleteFunc(st.Allow, func(t string) bool { return slices.Contains(tags, t) })
		if st.Mode == ModeStrict && len(st.Allow) == 0 {
			return fmt.Errorf("%w: that leaves strict with no allowed tag: rayctl attest mode consider or off first", store.ErrInvalid)
		}
		return nil
	}, nil)
	return after, err
}

// SetUnattestedDeny sets the switch "unattested deny"; guard as in SetMode.
func (s *Service) SetUnattestedDeny(ctx context.Context, deny bool, guard func(before, after *Config) error) (*Config, error) {
	_, after, err := s.change(ctx, func(st *stored) error { st.UnattestedDeny = deny; return nil }, guard)
	return after, err
}

// SetRKPOnly sets the switch "RKP chains only".
func (s *Service) SetRKPOnly(ctx context.Context, on bool) (*Config, error) {
	_, after, err := s.change(ctx, func(st *stored) error { st.RKPOnly = on; return nil }, nil)
	return after, err
}

// SetPatchAge sets the months, 1-36, a patch level may lag.
func (s *Service) SetPatchAge(ctx context.Context, months int) (*Config, error) {
	if months < MinPatchAge || months > MaxPatchAge {
		return nil, fmt.Errorf("%w: patch age %d months: want %d to %d", store.ErrInvalid, months, MinPatchAge, MaxPatchAge)
	}
	_, after, err := s.change(ctx, func(st *stored) error { st.PatchAge = months; return nil }, nil)
	return after, err
}

// AddBootKey adds a verified-boot key, or renames the one that is there.
func (s *Service) AddBootKey(ctx context.Context, key [32]byte, name string) (*Config, error) {
	if len(name) > maxBootName || strings.ContainsFunc(name, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return nil, fmt.Errorf("%w: a key's name is at most %d characters, no control ones", store.ErrInvalid, maxBootName)
	}
	_, after, err := s.change(ctx, func(st *stored) error {
		id := fmt.Sprintf("%x", key)
		if i := slices.IndexFunc(st.BootKeys, func(b bootKey) bool { return b.SHA256 == id }); i >= 0 {
			st.BootKeys[i].Name = name
			return nil
		}
		if len(st.BootKeys) >= MaxBootKeys {
			return fmt.Errorf("%w: %d verified-boot keys already, the most a node keeps", store.ErrInvalid, len(st.BootKeys))
		}
		st.BootKeys = append(st.BootKeys, bootKey{SHA256: id, Name: name, key: key})
		return nil
	}, nil)
	return after, err
}

// RemoveBootKey removes one; one that is not there is store.ErrNotFound.
func (s *Service) RemoveBootKey(ctx context.Context, key [32]byte) (*Config, error) {
	_, after, err := s.change(ctx, func(st *stored) error {
		id := fmt.Sprintf("%x", key)
		n := len(st.BootKeys)
		st.BootKeys = slices.DeleteFunc(st.BootKeys, func(b bootKey) bool { return b.SHA256 == id })
		if len(st.BootKeys) == n {
			return fmt.Errorf("verified-boot key %s: %w", BootKeyID(key), store.ErrNotFound)
		}
		return nil
	}, nil)
	return after, err
}

// Short is s cut to 64 bytes, for a message that carries what a caller
// sent: the audit keeps the message.
func Short(s string) string {
	if len(s) <= 64 {
		return s
	}
	return strings.ToValidUTF8(s[:64], "") + "..."
}

// Kick makes the loop look at once.
func (s *Service) Kick() {
	s.mu.Lock()
	k := s.kick
	s.mu.Unlock()
	if k != nil {
		select {
		case k <- struct{}{}:
		default:
		}
	}
}

// Params is attest.Params with the node's side filled in: the clock, the
// roots Google publishes, the list of revocations the node holds, the
// switches. The caller adds what it knows of the registration (the
// challenges) and of the app. A zero base gets Google's roots.
func (s *Service) Params(base attest.Params) attest.Params {
	cfg := s.Config()
	if base.Now.IsZero() {
		base.Now = s.now()
	}
	if base.Roots == nil {
		base.Roots = attest.GoogleRoots()
	}
	base.Revocations, _ = s.Revocations()
	base.RKPOnly = cfg.RKPOnly
	base.PatchAgeMonths = cfg.PatchAge
	base.BootKeys = slices.Clone(cfg.BootKeys)
	return base
}

// reloadExempt makes the settings' exempt users again from the store, after
// a user was deleted. A read that fails leaves them as they were.
func (s *Service) reloadExempt(ctx context.Context) {
	s.edit.Lock()
	defer s.edit.Unlock()
	ex, err := s.Store.AttestExempt(ctx)
	if err != nil {
		s.log().Error("attest: the exempt users could not be read", "err", err)
		return
	}
	st, err := readStored(ctx, s.Store)
	if err != nil {
		// The settings are not read: keep the ones in force, all of them
		// (the boot keys too), and change only who is exempt.
		s.cfg.Store(s.Config().withExempt(ex))
		return
	}
	s.cfg.Store(newConfig(st, ex))
}

// Exempt makes the named users exempt from attestation, or not (the
// administrator's trust, by user: the naive password is the user's, so the
// node cannot tell a user's devices apart). A name that is no user is
// store.ErrNotFound and nothing changes. The mode does not matter for
// setting it; while the mode is off it means nothing (Config.Exempts).
func (s *Service) Exempt(ctx context.Context, names []string, exempt bool) (*Config, error) {
	s.edit.Lock()
	defer s.edit.Unlock()
	if len(names) > MaxExempt {
		return nil, fmt.Errorf("%w: %d users at once, more than %d", store.ErrInvalid, len(names), MaxExempt)
	}
	if err := s.Store.SetAttestExempt(ctx, names, exempt); err != nil {
		return nil, err
	}
	ex, err := s.Store.AttestExempt(ctx)
	if err != nil {
		return nil, err
	}
	st, err := readStored(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	after := newConfig(st, ex)
	s.cfg.Store(after)
	return after, nil
}

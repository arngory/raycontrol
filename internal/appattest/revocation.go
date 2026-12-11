package appattest

import (
	"context"
	"errors"
	"time"

	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/statuslist"
)

// StatusURL is Google's list (spec §3.6).
const StatusURL = statuslist.URL

const (
	// RevocationInterval is how often the list is fetched, unless its
	// Cache-Control says sooner.
	RevocationInterval = statuslist.Interval
	// StaleAfter is the age of the list from which the node says so in
	// rayctl status (§3.6).
	StaleAfter = 7 * 24 * time.Hour

	logEvery = time.Hour
)

// revocations is the list's fetcher, with the service's fields as they
// are now (tests point them elsewhere after Load).
func (s *Service) revocations() statuslist.Fetcher {
	return statuslist.Fetcher{State: &s.rev, Dir: s.Dir, Log: s.Log, Event: s.event, Now: s.now,
		HTTP: s.HTTP, URL: s.URL, AllowHTTP: s.AllowHTTP}
}

// Revocations is the list for attest.Params and when it was fetched; nil
// and zero while the node has none (Verify then refuses every chain with
// "revocation-list").
func (s *Service) Revocations() (*attest.RevocationList, time.Time) {
	return s.revocations().List()
}

func (s *Service) listPath() string { return s.revocations().Path() }

// loadRevocation reads the last good list from the disk (statuslist.Load).
func (s *Service) loadRevocation() { s.revocations().Load() }

// errOff is the refusal of a fetch while the mode is off.
var errOff = errors.New("attest: the mode is off")

// FetchRevocations fetches Google's list now. A fetch that fails, or a
// body that is no list, keeps the list the node had. A good one replaces it
// and is written to the disk. No request leaves while the mode is off: the
// call returns at once with an error.
func (s *Service) FetchRevocations(ctx context.Context) error {
	if !s.Config().Enabled() {
		return errOff
	}
	return s.revocations().Fetch(ctx)
}

// Run keeps the service while ctx lasts: it loads, then looks at once and
// at every wait it names: the list is fetched when the mode is on and the
// fetch is due, nothing at all when it is off.
func (s *Service) Run(ctx context.Context) {
	s.mu.Lock()
	if s.kick == nil {
		s.kick = make(chan struct{}, 1)
	}
	kick := s.kick
	s.mu.Unlock()
	if err := s.Load(ctx); err != nil {
		s.log().Error("attest: the settings are not read, the mode is off", "err", err)
	}
	for {
		wait := s.look(ctx)
		select {
		case <-ctx.Done():
			return
		case <-kick:
		case <-time.After(wait):
		}
	}
}

// look is one round: with the mode on, the fetch when it is due and the
// lines for the journal; with it off, nothing. It returns how long to wait.
func (s *Service) look(ctx context.Context) time.Duration {
	if !s.Config().Enabled() {
		return time.Hour
	}
	s.prune(ctx)
	if now := s.now(); !now.Before(s.revocations().DueAt(now)) {
		if err := s.FetchRevocations(ctx); err != nil && ctx.Err() == nil {
			s.event("fetch", "attest: Google's revocation list was not fetched", "err", err)
		}
	}
	now := s.now()
	wait := max(min(s.revocations().DueAt(now).Sub(now), time.Hour), time.Minute)
	s.logWarnings(ctx)
	return wait
}

// prune drops the keys past their end from the store, once a round.
func (s *Service) prune(ctx context.Context) {
	if err := s.Store.PruneAttestKeys(ctx, s.now()); err != nil {
		s.log().Error("attest: the keys past their end were not dropped", "err", err)
	}
}

// event logs a line at most once an hour for its key, as the lists'
// mirror does (rules-v1 §4.4).
func (s *Service) event(key, msg string, args ...any) {
	s.mu.Lock()
	if s.logged == nil {
		s.logged = map[string]time.Time{}
	}
	now := s.now()
	if last, ok := s.logged[key]; ok && now.Sub(last) < logEvery {
		s.mu.Unlock()
		return
	}
	for k, t := range s.logged {
		if now.Sub(t) >= logEvery {
			delete(s.logged, k)
		}
	}
	s.logged[key] = now
	s.mu.Unlock()
	s.log().Warn(msg, args...)
}

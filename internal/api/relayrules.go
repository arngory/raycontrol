package api

import (
	"context"
	"errors"
	"io"
	"slices"
	"time"

	"connectrpc.com/connect"

	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/rules"
)

const (
	// maxRelayFetches bounds the FetchRules calls of one relay at once: it
	// makes one at a time, and those of a relay that restarted end only
	// with their connection.
	maxRelayFetches = 4
	// relayMissedFor is how long a file a relay asked for in vain widens
	// what is kept for it to everything (RelayNeed).
	relayMissedFor = 24 * time.Hour
	// relayLooksEvery bounds the looks at GitHub the relays' need makes.
	relayLooksEvery = time.Hour
)

// rulesPart is the size of a part of FetchRules' answer: a variable for
// tests.
var rulesPart = 32 << 10

// RelayNeed is what the lists' mirror keeps for the relays
// (rules.Mirror.Relays, relay-entry-v1 §8): nothing unless the exit lets
// the entry of one run; then the files of the countries they reported, or
// everything a relay may need while one has not said its country or, for
// relayMissedFor, asked for a file that was not there (its country may
// have changed with a version it cannot install yet).
func (s *Server) RelayNeed(ctx context.Context) (rules.RelayNeed, error) {
	var need rules.RelayNeed
	relays, err := s.Store.ListRelays(ctx)
	if err != nil {
		return need, err
	}
	now := s.NodeUpdate.now()
	for _, r := range relays {
		if !r.Entry {
			continue
		}
		rec, _, err := readEntryReport(ctx, s.Store, r.Name)
		if err != nil {
			return need, err
		}
		if rec.Country == "" || s.relayEntry.missedFile(r.Name, now) {
			return rules.RelayNeed{All: true}, nil
		}
		if !slices.Contains(need.Countries, rec.Country) {
			need.Countries = append(need.Countries, rec.Country)
		}
	}
	return need, nil
}

func (er *relayEntryReports) missedFile(name string, now time.Time) bool {
	er.mu.Lock()
	defer er.mu.Unlock()
	l := er.relays[name]
	return l != nil && !l.missed.IsZero() && now.Sub(l.missed) < relayMissedFor
}

func (er *relayEntryReports) miss(name string, now time.Time) {
	er.mu.Lock()
	er.of(name).missed = now
	er.mu.Unlock()
}

// admitFetch takes a FetchRules call of relay name, or says it is one too
// many.
func (er *relayEntryReports) admitFetch(name string) (done func(), err error) {
	er.mu.Lock()
	defer er.mu.Unlock()
	l := er.of(name)
	if l.fetching >= maxRelayFetches {
		return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("too many files at once"))
	}
	l.fetching++
	return func() {
		er.mu.Lock()
		l.fetching--
		er.mu.Unlock()
	}, nil
}

// relayListsLook makes the mirror look now when it lacks a file the relays
// need, at most once in relayLooksEvery: a relay's reports are no way to
// have the exit knock on GitHub.
func (s *Server) relayListsLook(ctx context.Context, now time.Time) {
	if s.Rules == nil || !s.Rules.Lacks(ctx) {
		return
	}
	er := &s.relayEntry
	er.mu.Lock()
	look := er.lookedAt.IsZero() || now.Sub(er.lookedAt) >= relayLooksEvery
	if look {
		er.lookedAt = now
	}
	er.mu.Unlock()
	if look {
		s.Rules.Kick()
	}
}

// FetchRules sends a relay a file of the lists the exit accepted
// (relay-entry-v1 §8, §11.3): only while the exit lets its entry run.
func (f *relayFeed) FetchRules(ctx context.Context, req *connect.Request[perimeterv1.FetchRulesRequest], out *connect.ServerStream[perimeterv1.FetchRulesResponse]) error {
	relay, err := f.relayFrom(ctx, req.Peer().Addr)
	if err != nil {
		return err
	}
	s := f.r.Server
	if !relay.Entry || s == nil || s.Rules == nil {
		return errNotRelay
	}
	done, err := s.relayEntry.admitFetch(relay.Name)
	if err != nil {
		return err
	}
	defer done()
	file, err := s.Rules.OpenRelayFile(ctx, req.Msg.Name, req.Msg.Version)
	switch {
	case errors.Is(err, rules.ErrNoFile):
		if errors.Is(err, rules.ErrNotKept) {
			now := s.NodeUpdate.now()
			s.relayEntry.miss(relay.Name, now)
			s.relayListsLook(ctx, now)
		}
		return connect.NewError(connect.CodeNotFound, err)
	case err != nil:
		// The error may name a path of the exit's.
		f.r.Log.Warn("relay entry: a file of the lists was not read", "relay", relay.Name, "err", err)
		return connect.NewError(connect.CodeUnavailable, errors.New("try again"))
	}
	defer func() { _ = file.Close() }()
	buf := make([]byte, rulesPart)
	for {
		n, err := io.ReadFull(file, buf)
		if n > 0 {
			if serr := out.Send(&perimeterv1.FetchRulesResponse{Data: buf[:n]}); serr != nil {
				return serr
			}
		}
		switch {
		case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
			return nil
		case err != nil:
			f.r.Log.Warn("relay entry: a file of the lists was not read", "relay", relay.Name, "err", err)
			return connect.NewError(connect.CodeUnavailable, errors.New("try again"))
		}
	}
}

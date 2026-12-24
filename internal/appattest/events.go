package appattest

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Warnings are the lines of rayctl status (spec §12), none while the mode
// is off: the node with the mode off is as it was before this version.
func (s *Service) Warnings(_ context.Context) []string {
	if s == nil {
		return nil
	}
	cfg := s.Config()
	if !cfg.Enabled() {
		return nil
	}
	now := s.now()
	var out []string
	list, fetched := s.Revocations()
	switch {
	case list == nil:
		out = append(out, "attest: no revocation list yet: registrations are refused")
	case now.Sub(fetched) > StaleAfter:
		out = append(out, fmt.Sprintf("attest: Google's revocation list is %d days old (last fetched %s)",
			int(now.Sub(fetched)/(24*time.Hour)), fetched.UTC().Format("2006-01-02")))
	}
	if cfg.Mode == ModeStrict && len(cfg.Allow) == 0 {
		out = append(out, "attest: strict with no allowed tags")
	}
	if line := s.refusedLine(now); line != "" {
		out = append(out, line)
	}
	return out
}

// refusedLine is the line of the refusals of the last 24 hours: how many
// and the reasons by count, no device and no user.
func (s *Service) refusedLine(now time.Time) string {
	s.mu.Lock()
	r := pruneRefused(s.refused, now)
	byReason := map[string]int{}
	for _, x := range r {
		byReason[string(x.reason)]++
	}
	s.mu.Unlock()
	if len(r) == 0 {
		return ""
	}
	type rc struct {
		reason string
		n      int
	}
	var list []rc
	for k, n := range byReason {
		list = append(list, rc{k, n})
	}
	slices.SortFunc(list, func(a, b rc) int {
		if a.n != b.n {
			return b.n - a.n
		}
		return strings.Compare(a.reason, b.reason)
	})
	parts := make([]string, len(list))
	for i, x := range list {
		parts[i] = fmt.Sprintf("%s: %d", x.reason, x.n)
	}
	return fmt.Sprintf("attest: %d registrations refused in 24 h (%s)", len(r), strings.Join(parts, ", "))
}

// logWarnings puts the lines of rayctl status into the journal, each at
// most once an hour per kind, as the lists' mirror does (rules-v1 §4.4).
func (s *Service) logWarnings(ctx context.Context) {
	for _, l := range s.Warnings(ctx) {
		s.event("warn "+warnKey(l), l)
	}
}

// warnKey names the kind of a line, so that a day or a count in it does
// not make each round a new event.
func warnKey(l string) string {
	switch {
	case strings.Contains(l, "no revocation list"):
		return "no-list"
	case strings.Contains(l, "revocation list is"):
		return "stale"
	case strings.Contains(l, "strict with no"):
		return "no-tags"
	}
	return "refused"
}

// Status is what rayctl attest shows of the list and the fetch.
type Status struct {
	Config     *Config
	HaveList   bool
	Fetched    time.Time // of the list in use
	Checked    time.Time // the last try
	FetchErr   string    // the last try's, "" when it went well
	Devices    []DeviceCount
	Refused24h int
	Stale      bool
}

// Status reports the service.
func (s *Service) Status() Status {
	cfg := s.Config()
	list, fetched := s.Revocations()
	last := s.revocations().Last()
	s.mu.Lock()
	st := Status{Config: cfg, HaveList: list != nil, Fetched: fetched, Checked: last.Checked, FetchErr: last.Err,
		Refused24h: len(pruneRefused(s.refused, s.now()))}
	s.mu.Unlock()
	st.Devices = s.DeviceCounts()
	st.Stale = list != nil && s.now().Sub(fetched) > StaleAfter
	return st
}

package appattest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/roots"
)

// StatusURL is Google's list (spec §3.6).
const StatusURL = "https://android.googleapis.com/attestation/status"

const (
	// RevocationInterval is how often the list is fetched, unless its
	// Cache-Control says sooner.
	RevocationInterval = 24 * time.Hour
	// minRevocationInterval keeps a Cache-Control of seconds from making a
	// loop of requests.
	minRevocationInterval = 10 * time.Minute
	// retryNoList and retryWithList are the waits after a fetch that did
	// not give a list: sooner while the node has none and refuses every
	// registration.
	retryNoList   = 5 * time.Minute
	retryWithList = time.Hour
	// StaleAfter is the age of the list from which the node says so in
	// rayctl status (§3.6).
	StaleAfter = 7 * 24 * time.Hour

	listFile = "revocation.json"
	logEvery = time.Hour
)

// revocation is the list the node holds and the fetched time, one value
// swapped whole.
type revocation struct {
	cur atomic.Pointer[revState]
	fmu sync.Mutex // one fetch at a time
}

type revState struct {
	list    *attest.RevocationList
	fetched time.Time
}

// Revocations is the list for attest.Params and when it was fetched; nil
// and zero while the node has none (Verify then refuses every chain with
// "revocation-list").
func (s *Service) Revocations() (*attest.RevocationList, time.Time) {
	r := s.rev.cur.Load()
	if r == nil {
		return nil, time.Time{}
	}
	return r.list, r.fetched
}

func (s *Service) listPath() string { return filepath.Join(s.Dir, listFile) }

// loadRevocation reads the last good list from the disk, so that a restart
// of rayd does not refuse every registration until the next fetch. Its
// fetch time is the file's: the file is written when the list is fetched
// and its time set to that moment. A file that does not parse is not used.
func (s *Service) loadRevocation() {
	if s.Dir == "" {
		return
	}
	// Not through a link: what is at the path is what rayd wrote there. The
	// file opened must be the one Lstat saw, so that a link put in its place
	// between the two is not followed either.
	path := s.listPath()
	li, err := os.Lstat(path)
	if err != nil || !li.Mode().IsRegular() {
		return
	}
	f, err := os.Open(path) //nolint:gosec // G304: rayd's own directory
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || !os.SameFile(li, st) {
		return
	}
	list, err := attest.ParseRevocationList(f)
	if err != nil {
		s.log().Warn("attest: the revocation list on the disk is not used", "err", err)
		return
	}
	s.rev.cur.Store(&revState{list: list, fetched: st.ModTime()})
}

var maxAge = regexp.MustCompile(`(?i)(?:^|[\s,])max-age=([0-9]+)`)

// nextFetch is how long after a fetch the next is due: a day, or the
// answer's Cache-Control max-age when that is shorter (never under ten
// minutes).
func nextFetch(h http.Header) time.Duration {
	d := RevocationInterval
	for _, cc := range h.Values("Cache-Control") {
		if m := maxAge.FindStringSubmatch(cc); m != nil {
			if n, err := strconv.ParseUint(m[1], 10, 32); err == nil && time.Duration(n)*time.Second < d {
				d = time.Duration(n) * time.Second
			}
		}
	}
	return max(d, minRevocationInterval)
}

func (s *Service) httpClient() *http.Client {
	if s.HTTP != nil {
		return s.HTTP
	}
	s.clientMu.Do(func() {
		// The node's own roots and network, as the lists' mirror (R4-41).
		s.client = &http.Client{
			Timeout: 2 * time.Minute,
			Transport: roots.Node.Transport(&http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				DialContext:           (&net.Dialer{Timeout: 30 * time.Second}).DialContext,
				TLSHandshakeTimeout:   30 * time.Second,
				ResponseHeaderTimeout: 60 * time.Second,
				IdleConnTimeout:       90 * time.Second,
				ForceAttemptHTTP2:     true,
			}),
			CheckRedirect: s.redirect,
		}
	})
	return s.client
}

func (s *Service) redirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 3 {
		return errors.New("too many redirects")
	}
	if !s.urlOK(req.URL) {
		return fmt.Errorf("redirect to %s://%s", req.URL.Scheme, req.URL.Hostname())
	}
	return nil
}

// urlOK: Google's hosts over HTTPS (a test's source: its own).
func (s *Service) urlOK(u *url.URL) bool {
	if s.AllowHTTP {
		return u.Scheme == "https" || u.Scheme == "http"
	}
	h := u.Hostname()
	return u.Scheme == "https" && (h == "android.googleapis.com" || strings.HasSuffix(h, ".googleapis.com"))
}

func (s *Service) listURL() string {
	if s.URL != "" {
		return s.URL
	}
	return StatusURL
}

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
	s.rev.fmu.Lock()
	defer s.rev.fmu.Unlock()
	now := s.now()
	next, err := s.fetchOnce(ctx, now)
	list, _ := s.Revocations()
	s.mu.Lock()
	s.fetch.checked, s.fetch.err = now, ""
	switch {
	case err == nil:
		s.fetch.next, s.fetch.retryAt = now.Add(next), time.Time{}
	case list == nil:
		s.fetch.err, s.fetch.retryAt = err.Error(), now.Add(retryNoList)
	default:
		s.fetch.err, s.fetch.retryAt = err.Error(), now.Add(retryWithList)
	}
	s.mu.Unlock()
	return err
}

func (s *Service) fetchOnce(ctx context.Context, now time.Time) (time.Duration, error) {
	u, err := url.Parse(s.listURL())
	if err != nil || !s.urlOK(u) {
		return 0, fmt.Errorf("URL %q", s.listURL())
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "raycontrol")
	req.Header.Set("Accept", "application/json")
	resp, err := s.httpClient().Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("the list's server answered %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, attest.MaxRevocationList+1))
	if err != nil {
		return 0, err
	}
	list, err := attest.ParseRevocationList(bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	// The disk first: a list that is in use and not kept would leave a
	// restart without one. A write that fails is logged, and the list is
	// used all the same.
	if err := s.saveRevocation(body, now); err != nil {
		s.event("save", "attest: the revocation list could not be kept on the disk", "err", err)
	}
	s.rev.cur.Store(&revState{list: list, fetched: now})
	s.log().Info("attest: the revocation list was fetched", "bytes", len(body))
	return nextFetch(resp.Header), nil
}

// saveRevocation replaces the file whole, 0600, with its time the moment
// of the fetch.
func (s *Service) saveRevocation(body []byte, at time.Time) error {
	if s.Dir == "" {
		return nil
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	tmp := s.listPath() + ".tmp"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: rayd's own directory
	if err != nil {
		return err
	}
	_, err = f.Write(body)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chtimes(tmp, at, at)
	}
	if err == nil {
		err = os.Rename(tmp, s.listPath())
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	d, err := os.Open(s.Dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

type fetchState struct {
	checked time.Time // the last try, whatever came of it
	err     string    // its error, "" when it went well
	next    time.Time // when the next is due after a good one
	retryAt time.Time // when the next is due after a bad one
}

// dueAt is when the next fetch is due: after a failure its retry, after a
// good one its Cache-Control's day or less, and before any this run a day
// after the list the disk gave, now when there is none.
func (s *Service) dueAt(now time.Time) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case !s.fetch.retryAt.IsZero():
		return s.fetch.retryAt
	case !s.fetch.next.IsZero():
		return s.fetch.next
	}
	if _, fetched := s.Revocations(); !fetched.IsZero() {
		return fetched.Add(RevocationInterval)
	}
	return now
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
	if now := s.now(); !now.Before(s.dueAt(now)) {
		if err := s.FetchRevocations(ctx); err != nil && ctx.Err() == nil {
			s.event("fetch", "attest: Google's revocation list was not fetched", "err", err)
		}
	}
	now := s.now()
	wait := max(min(s.dueAt(now).Sub(now), time.Hour), time.Minute)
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

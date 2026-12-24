// Package statuslist keeps Google's attestation status list (the
// revocation list of app-attest-v1 §3.6): fetched from Google over HTTPS
// with the node's roots, the last good one kept on the disk and read back
// at start. It needs no store: the exit's appattest.Service uses it, and so
// does a relay host, which has none (relay-entry-v1 §11.3).
package statuslist

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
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

// URL is Google's list (app-attest-v1 §3.6).
const URL = "https://android.googleapis.com/attestation/status"

const (
	// Interval is how often the list is fetched, unless its Cache-Control
	// says sooner.
	Interval = 24 * time.Hour
	// minInterval keeps a Cache-Control of seconds from making a loop of
	// requests.
	minInterval = 10 * time.Minute
	// retryNoList and retryWithList are the waits after a fetch that did
	// not give a list: sooner while there is none and every chain is
	// refused.
	retryNoList   = 5 * time.Minute
	retryWithList = time.Hour

	// FileName is the list's file in Fetcher.Dir.
	FileName = "revocation.json"
)

// State is what a Fetcher keeps between calls: the list in use, the last
// try, the client. Its zero value is ready; one per list.
type State struct {
	cur atomic.Pointer[held]
	fmu sync.Mutex // one fetch at a time

	mu   sync.Mutex
	last Try

	clientMu sync.Once
	client   *http.Client
}

// Set puts a list in use as fetched at that time, without the disk: a
// test, or a list the caller read and checked itself.
func (s *State) Set(list *attest.RevocationList, fetched time.Time) {
	s.cur.Store(&held{list: list, fetched: fetched})
}

type held struct {
	list    *attest.RevocationList
	fetched time.Time
}

// Try is the last fetch: when, its error, when the next is due.
type Try struct {
	Checked time.Time // the last try, whatever came of it
	Err     string    // its error, "" when it went well
	next    time.Time // when the next is due after a good one
	retryAt time.Time // when the next is due after a bad one
}

// Fetcher fetches and keeps one list. Its fields are read at each call:
// the caller may make one for each, over the same State.
type Fetcher struct {
	*State
	// Dir holds the last good list; empty: none is kept. FileMode and
	// DirMode are the list's and Dir's when made: 0600 and 0700 when 0
	// (the exit's); a relay host gives 0640 and 0750, for its entry's
	// helper, which runs as its own user in rayd relay's group.
	Dir      string
	FileMode os.FileMode
	DirMode  os.FileMode
	Log      *slog.Logger
	// Event logs a warning at most once an hour for its key; nil: Log's
	// Warn every time.
	Event func(key, msg string, args ...any)
	Now   func() time.Time // time.Now when nil
	// HTTP is the client: the node's roots and timeouts when nil. URL and
	// AllowHTTP are test seams: rayd sets neither.
	HTTP      *http.Client
	URL       string
	AllowHTTP bool
}

func (f Fetcher) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

func (f Fetcher) log() *slog.Logger {
	if f.Log != nil {
		return f.Log
	}
	return slog.New(slog.DiscardHandler)
}

func (f Fetcher) event(key, msg string, args ...any) {
	if f.Event != nil {
		f.Event(key, msg, args...)
		return
	}
	f.log().Warn(msg, args...)
}

// List is the list and when it was fetched; nil and zero while there is
// none (attest.Verify then refuses every chain with "revocation-list").
func (f Fetcher) List() (*attest.RevocationList, time.Time) {
	r := f.cur.Load()
	if r == nil {
		return nil, time.Time{}
	}
	return r.list, r.fetched
}

// Last is the last try.
func (f Fetcher) Last() Try {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.last
}

// Path is the list's file.
func (f Fetcher) Path() string { return filepath.Join(f.Dir, FileName) }

// Load reads the last good list from the disk, so that a restart does not
// refuse every chain until the next fetch. Its fetch time is the file's:
// the file is written when the list is fetched and its time set to that
// moment. A file that does not parse is not used.
func (f Fetcher) Load() {
	if f.Dir == "" {
		return
	}
	// Not through a link: what is at the path is what rayd wrote there. The
	// file opened must be the one Lstat saw, so that a link put in its place
	// between the two is not followed either.
	path := f.Path()
	li, err := os.Lstat(path)
	if err != nil || !li.Mode().IsRegular() {
		return
	}
	fl, err := os.Open(path) //nolint:gosec // G304: rayd's own directory
	if err != nil {
		return
	}
	defer func() { _ = fl.Close() }()
	st, err := fl.Stat()
	if err != nil || !st.Mode().IsRegular() || !os.SameFile(li, st) {
		return
	}
	list, err := attest.ParseRevocationList(fl)
	if err != nil {
		f.log().Warn("attest: the revocation list on the disk is not used", "err", err)
		return
	}
	f.cur.Store(&held{list: list, fetched: st.ModTime()})
}

var maxAge = regexp.MustCompile(`(?i)(?:^|[\s,])max-age=([0-9]+)`)

// NextFetch is how long after a fetch the next is due: a day, or the
// answer's Cache-Control max-age when that is shorter (never under ten
// minutes).
func NextFetch(h http.Header) time.Duration {
	d := Interval
	for _, cc := range h.Values("Cache-Control") {
		if m := maxAge.FindStringSubmatch(cc); m != nil {
			if n, err := strconv.ParseUint(m[1], 10, 32); err == nil && time.Duration(n)*time.Second < d {
				d = time.Duration(n) * time.Second
			}
		}
	}
	return max(d, minInterval)
}

func (f Fetcher) httpClient() *http.Client {
	if f.HTTP != nil {
		return f.HTTP
	}
	f.clientMu.Do(func() {
		// The node's own roots and network, as the lists' mirror (R4-41).
		allow := f.AllowHTTP
		f.client = &http.Client{
			Timeout: 2 * time.Minute,
			Transport: roots.Node.Transport(&http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				DialContext:           (&net.Dialer{Timeout: 30 * time.Second}).DialContext,
				TLSHandshakeTimeout:   30 * time.Second,
				ResponseHeaderTimeout: 60 * time.Second,
				IdleConnTimeout:       90 * time.Second,
				ForceAttemptHTTP2:     true,
			}),
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 3 {
					return errors.New("too many redirects")
				}
				if !urlOK(req.URL, allow) {
					return fmt.Errorf("redirect to %s://%s", req.URL.Scheme, req.URL.Hostname())
				}
				return nil
			},
		}
	})
	return f.client
}

// URLOK: Google's hosts over HTTPS (a test's source, with AllowHTTP: its
// own).
func (f Fetcher) URLOK(u *url.URL) bool { return urlOK(u, f.AllowHTTP) }

func urlOK(u *url.URL, allowHTTP bool) bool {
	if allowHTTP {
		return u.Scheme == "https" || u.Scheme == "http"
	}
	h := u.Hostname()
	return u.Scheme == "https" && (h == "android.googleapis.com" || strings.HasSuffix(h, ".googleapis.com"))
}

// ListURL is where the list is fetched from.
func (f Fetcher) ListURL() string {
	if f.URL != "" {
		return f.URL
	}
	return URL
}

// Fetch fetches the list now. A fetch that fails, or a body that is no
// list, keeps the list there was. A good one replaces it and is written to
// the disk.
func (f Fetcher) Fetch(ctx context.Context) error {
	f.fmu.Lock()
	defer f.fmu.Unlock()
	now := f.now()
	next, err := f.fetchOnce(ctx, now)
	list, _ := f.List()
	f.mu.Lock()
	f.last.Checked, f.last.Err = now, ""
	switch {
	case err == nil:
		f.last.next, f.last.retryAt = now.Add(next), time.Time{}
	case list == nil:
		f.last.Err, f.last.retryAt = err.Error(), now.Add(retryNoList)
	default:
		f.last.Err, f.last.retryAt = err.Error(), now.Add(retryWithList)
	}
	f.mu.Unlock()
	return err
}

func (f Fetcher) fetchOnce(ctx context.Context, now time.Time) (time.Duration, error) {
	u, err := url.Parse(f.ListURL())
	if err != nil || !f.URLOK(u) {
		return 0, fmt.Errorf("URL %q", f.ListURL())
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "raycontrol")
	req.Header.Set("Accept", "application/json")
	resp, err := f.httpClient().Do(req)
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
	if err := f.save(body, now); err != nil {
		f.event("save", "attest: the revocation list could not be kept on the disk", "err", err)
	}
	f.cur.Store(&held{list: list, fetched: now})
	f.log().Info("attest: the revocation list was fetched", "bytes", len(body))
	return NextFetch(resp.Header), nil
}

// save replaces the file whole, 0600, with its time the moment of the
// fetch.
func (f Fetcher) save(body []byte, at time.Time) error {
	if f.Dir == "" {
		return nil
	}
	fileMode, dirMode := f.FileMode, f.DirMode
	if fileMode == 0 {
		fileMode = 0o600
	}
	if dirMode == 0 {
		dirMode = 0o700
	}
	if err := os.MkdirAll(f.Dir, dirMode); err != nil {
		return err
	}
	if f.DirMode != 0 {
		// Whatever the umask: the helper's group must reach the list.
		if err := os.Chmod(f.Dir, f.DirMode); err != nil {
			return err
		}
	}
	tmp := f.Path() + ".tmp"
	_ = os.Remove(tmp)
	fl, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fileMode) //nolint:gosec // G304: rayd's own directory
	if err != nil {
		return err
	}
	_, err = fl.Write(body)
	if err == nil {
		err = fl.Chmod(fileMode) // whatever the umask
	}
	if err == nil {
		err = fl.Sync()
	}
	if cerr := fl.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chtimes(tmp, at, at)
	}
	if err == nil {
		err = os.Rename(tmp, f.Path())
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	d, err := os.Open(f.Dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// DueAt is when the next fetch is due: after a failure its retry, after a
// good one its Cache-Control's day or less, and before any this run a day
// after the list the disk gave, now when there is none.
func (f Fetcher) DueAt(now time.Time) time.Time {
	f.mu.Lock()
	last := f.last
	f.mu.Unlock()
	switch {
	case !last.retryAt.IsZero():
		return last.retryAt
	case !last.next.IsZero():
		return last.next
	}
	if _, fetched := f.List(); !fetched.IsZero() {
		return fetched.Add(Interval)
	}
	return now
}

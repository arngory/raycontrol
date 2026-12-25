package webhook

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/arngory/raycontrol/internal/store"
)

// atOnce is how many receivers are posted to at a time.
const atOnce = 4

// recentTries is how many tries of a webhook the status shows.
const recentTries = 20

// schedule is how long to wait after the first try that failed, the
// second, …: Standard Webhooks'.
var schedule = []time.Duration{5 * time.Second, 5 * time.Minute, 30 * time.Minute, 2 * time.Hour, 5 * time.Hour,
	10 * time.Hour, 14 * time.Hour, 20 * time.Hour, 24 * time.Hour}

// backoff is the wait after n tries that failed before this one, give or
// take a tenth.
func backoff(n int) time.Duration {
	d := schedule[min(max(n, 0), len(schedule)-1)]
	return d - d/10 + mrand.N(d/5+1) //nolint:gosec // G404: a spread, no secret
}

// Sender posts what the store queues, one message at a time to a receiver,
// and checks new addresses.
type Sender struct {
	Store *store.Store
	Log   *slog.Logger
	// Roots is the pool the receivers' certificates are checked with; nil:
	// the system's.
	Roots func() *x509.CertPool
	// NodeAddrs are the node's own addresses beside its interfaces', as
	// its public one behind a NAT.
	NodeAddrs func(ctx context.Context) ([]netip.Addr, error)
	Now       func() time.Time // time.Now when nil; a test's

	// Resolve is the resolver, a test's; the host's when nil.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)

	once sync.Once
	wake chan struct{}
	sem  chan struct{}

	mu       sync.Mutex
	recent   map[int64][]Try
	counts   map[Count]uint64
	verified map[Count]uint64
	queued   chan struct{}                // closed at the next event
	reading  map[int64]context.CancelFunc // a feed's long read
	reads    map[int64]uint64             // which of a feed's reads that is
}

// Count is a counter's labels: the webhook and a result.
type Count struct {
	Webhook int64
	Result  string
}

func (s *Sender) init() {
	s.once.Do(func() {
		s.wake, s.sem = make(chan struct{}, 1), make(chan struct{}, atOnce)
		s.queued, s.reading, s.reads = make(chan struct{}), map[int64]context.CancelFunc{}, map[int64]uint64{}
		s.recent, s.counts, s.verified = map[int64][]Try{}, map[Count]uint64{}, map[Count]uint64{}
	})
}

func (s *Sender) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Sender) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if s.Resolve != nil {
		return s.Resolve(ctx, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// own are the node's addresses.
func (s *Sender) own(ctx context.Context) ([]netip.Addr, error) {
	ifs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, i := range ifs {
		if n, ok := i.(*net.IPNet); ok {
			if a, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, a.Unmap())
			}
		}
	}
	if s.NodeAddrs == nil {
		return out, nil
	}
	more, err := s.NodeAddrs(ctx)
	return append(out, more...), err
}

// Wake makes Run look at the queue: an event was put in it. It does not
// block.
func (s *Sender) Wake() {
	s.init()
	s.mu.Lock()
	close(s.queued)
	s.queued = make(chan struct{})
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Queued is closed once an event is queued after this call: a feed's long
// read waits for it.
func (s *Sender) Queued() <-chan struct{} {
	s.init()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.queued
}

// Reading makes the caller the one long read of a feed: the one before
// ends. end must be called.
func (s *Sender) Reading(ctx context.Context, id int64) (rctx context.Context, end context.CancelFunc) {
	s.init()
	ctx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if before := s.reading[id]; before != nil {
		before()
	}
	s.reads[id]++
	mine := s.reads[id]
	s.reading[id] = cancel
	return ctx, func() {
		cancel()
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.reads[id] == mine {
			delete(s.reading, id)
		}
	}
}

// Counted is a counter with its labels.
type Counted struct {
	Count
	N uint64
}

// Counts are the tries and the checks by result, since rayd started.
func (s *Sender) Counts() (sent, checked []Counted) {
	s.init()
	s.mu.Lock()
	defer s.mu.Unlock()
	list := func(m map[Count]uint64) []Counted {
		out := make([]Counted, 0, len(m))
		for c, n := range m {
			out = append(out, Counted{c, n})
		}
		slices.SortFunc(out, func(a, b Counted) int {
			return cmp.Or(cmp.Compare(a.Webhook, b.Webhook), strings.Compare(a.Result, b.Result))
		})
		return out
	}
	return list(s.counts), list(s.verified)
}

// Run sends until ctx ends, and returns when the last request has.
func (s *Sender) Run(ctx context.Context) {
	s.init()
	type done struct {
		id int64
		at time.Time // when to look again; zero: at the next event
	}
	ended := make(chan done)
	busy, again, next := map[int64]bool{}, map[int64]bool{}, map[int64]time.Time{}
	var wg sync.WaitGroup
	defer wg.Wait()
	timer := time.NewTimer(0)
	defer timer.Stop()
	all := true // look at every webhook, not only at those whose time it is
	for {
		ws, err := s.Store.DueWebhooks(ctx)
		if err != nil && ctx.Err() == nil {
			s.Log.Warn("webhook: the queue was not read", "err", err)
		}
		now := s.now()
		soon := time.Time{}
		if err != nil {
			soon = now.Add(time.Minute)
		}
		for _, w := range ws {
			// Live, or waiting for a check: a webhook that is off, gone or
			// without its device is neither.
			if w.Poll || !w.Enabled || w.Revoked || w.Gone || w.Verified.IsZero() && w.VerifyNext.IsZero() {
				delete(next, w.ID)
				continue
			}
			if busy[w.ID] {
				again[w.ID] = again[w.ID] || all
				continue
			}
			at, wait := next[w.ID]
			if !all && (!wait || at.After(now)) {
				if wait && (soon.IsZero() || at.Before(soon)) {
					soon = at
				}
				continue
			}
			delete(next, w.ID)
			busy[w.ID] = true
			wg.Go(func() {
				at := s.work(ctx, w)
				select {
				case ended <- done{w.ID, at}:
				case <-ctx.Done():
				}
			})
		}
		// Not read: everything is still to look at.
		all = err != nil
		d := time.Hour
		if !soon.IsZero() {
			d = min(max(soon.Sub(now), 100*time.Millisecond), d)
		}
		hour := d == time.Hour
		timer.Reset(d)
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
			all = true
		case <-timer.C:
			all = all || hour // whatever was missed is not missed for longer
		case e := <-ended:
			delete(busy, e.id)
			if !e.at.IsZero() {
				next[e.id] = e.at
			}
			if again[e.id] {
				delete(again, e.id)
				next[e.id] = time.Time{} // an event came while it ended
			}
		}
	}
}

// work checks w's address if it is due, or sends what waits for it, and
// says when to look again.
func (s *Sender) work(ctx context.Context, w store.Webhook) time.Time {
	if !w.Live() {
		if !w.Enabled || w.Revoked || w.Gone {
			return time.Time{} // ChangeWebhook and WebhookVerified wake Run
		}
		if w.VerifyNext.After(s.now()) {
			return w.VerifyNext
		}
		if _, err := s.verify(ctx, w); err != nil {
			return s.failed(ctx, w, err)
		}
		w, err := s.Store.WebhookByID(ctx, w.ID)
		if err != nil || w.Live() {
			return time.Time{} // WebhookVerified wakes Run
		}
		return w.VerifyNext
	}
	tr := s.transport(w)
	defer tr.CloseIdleConnections()
	for {
		m, ok, at, err := s.Store.NextMessage(ctx, w.ID)
		if err != nil {
			return s.failed(ctx, w, err)
		}
		if !ok {
			return at
		}
		if m.URL != w.URL { // changed under way: this transport is the old one's
			return s.now()
		}
		if err := s.send(ctx, tr, w, m); err != nil {
			return s.failed(ctx, w, err)
		}
	}
}

// failed: the node's own trouble (the database), not the receiver's.
func (s *Sender) failed(ctx context.Context, w store.Webhook, err error) time.Time {
	if ctx.Err() != nil || errors.Is(err, store.ErrNotFound) {
		return time.Time{}
	}
	s.Log.Warn("webhook: not sent", "webhook", w.Name(), "err", err)
	return s.now().Add(time.Minute)
}

// slot waits for one of the requests the node makes at a time.
func (s *Sender) slot(ctx context.Context) (free func(), err error) {
	select {
	case s.sem <- struct{}{}:
		return func() { <-s.sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// send tries a message once and stores what came of it.
func (s *Sender) send(ctx context.Context, tr *http.Transport, w store.Webhook, m store.Message) error {
	keys, err := s.Store.WebhookKeys(ctx, w.ID)
	if err != nil {
		return err
	}
	free, err := s.slot(ctx)
	if err != nil {
		return err
	}
	t := s.post(ctx, tr, w, keys, m.ID, []byte(m.Body), "")
	free()
	if ctx.Err() != nil && t.Code == 0 {
		return ctx.Err() // rayd ends: no failure of the receiver's
	}
	t.Seq, t.Type = m.Seq, m.Type
	s.note(w.ID, t, false)
	// The fails so far are the store's: another run of rayd may have had
	// them.
	now, err := s.Store.WebhookByID(ctx, w.ID)
	if err != nil {
		return err
	}
	o := outcome(t, now.Fails, m.Tries)
	there, err := s.Store.MessageTried(ctx, w.ID, m, o)
	if there && o.Gone {
		s.Log.Warn("webhook: the receiver wants no more (410)", "webhook", w.Name())
	}
	return err
}

// outcome is what a try means (§4.5): fails are the receiver's before it,
// tries the message's own.
func outcome(t Try, fails, tries int) store.Outcome {
	o := store.Outcome{Result: t.Result, OK: t.OK()}
	switch c := t.Code; {
	case o.OK:
	case c == http.StatusGone:
		o.Gone = true
	case c >= 400 && c <= 499 && c != http.StatusRequestTimeout && c != http.StatusTooManyRequests:
		o.Refused, o.Wait = true, backoff(tries)
	default:
		o.Wait = backoff(fails)
		if t.after > 0 && slices.Contains([]int{429, 502, 503, 504}, c) {
			o.Wait = t.after
		}
	}
	return o
}

// note keeps a try for the status and the metrics.
func (s *Sender) note(id int64, t Try, check bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := append(s.recent[id], t)
	s.recent[id] = r[max(0, len(r)-recentTries):]
	if check {
		s.verified[Count{id, t.Class()}]++
	} else {
		s.counts[Count{id, t.Class()}]++
	}
}

// Recent are the last tries of a webhook since rayd started, oldest first.
func (s *Sender) Recent(id int64) []Try {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.recent[id])
}

// Forget drops what is kept of a webhook deleted.
func (s *Sender) Forget(id int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.recent, id)
	for _, m := range []map[Count]uint64{s.counts, s.verified} {
		for c := range m {
			if c.Webhook == id {
				delete(m, c)
			}
		}
	}
}

// Verify checks a webhook's address now (§4.6): it gets events once it has
// answered by its key.
func (s *Sender) Verify(ctx context.Context, id int64) (Try, error) {
	s.init()
	w, err := s.Store.WebhookByID(ctx, id)
	if err != nil {
		return Try{}, err
	}
	if w.Poll || !w.Enabled || w.Revoked {
		return Try{}, fmt.Errorf("%w: %s is a feed, or is off", store.ErrPrecondition, w.Name())
	}
	return s.verify(ctx, w)
}

func (s *Sender) verify(ctx context.Context, w store.Webhook) (Try, error) {
	var c [32]byte
	_, _ = rand.Read(c[:]) // never fails (crypto/rand)
	challenge := base64.StdEncoding.EncodeToString(c[:])
	t, keys, err := s.direct(ctx, w, "webhook.verify", map[string]any{"challenge": challenge}, challenge)
	if err != nil {
		return t, err
	}
	ok := t.OK() && answered(w.Name(), keys, challenge, t.response)
	if t.OK() && !ok {
		t.Result = "mismatch"
		t.Code = 0 // counted and shown as such
	}
	s.note(w.ID, t, true)
	same, err := s.Store.WebhookVerified(ctx, w.ID, w.URL, ok, t.Result, backoff(w.VerifyTries))
	if err == nil && !same {
		err = fmt.Errorf("%w: the address of %s was changed meanwhile", store.ErrPrecondition, w.Name())
	}
	return t, err
}

// Test sends webhook.test at once, beside the queue.
func (s *Sender) Test(ctx context.Context, id int64) (Try, error) {
	s.init()
	w, err := s.Store.WebhookByID(ctx, id)
	if err != nil {
		return Try{}, err
	}
	// Only where the receiver has agreed to the node's events: a test is no
	// way to post to any address.
	if w.Poll || !w.Live() {
		return Try{}, fmt.Errorf("%w: %s is a feed, not verified, or off", store.ErrPrecondition, w.Name())
	}
	t, _, err := s.direct(ctx, w, "webhook.test", map[string]any{}, "")
	if err == nil {
		s.note(w.ID, t, false)
	}
	return t, err
}

// direct posts a message that is not of the queue.
func (s *Sender) direct(ctx context.Context, w store.Webhook, typ string, data map[string]any, challenge string) (Try, []store.WebhookKey, error) {
	keys, err := s.Store.WebhookKeys(ctx, w.ID)
	if err != nil {
		return Try{}, nil, err
	}
	body, err := store.EventBody(w, typ, data, s.now())
	if err != nil {
		return Try{}, nil, err
	}
	free, err := s.slot(ctx)
	if err != nil {
		return Try{}, nil, err
	}
	defer free()
	tr := s.transport(w)
	defer tr.CloseIdleConnections()
	t := s.post(ctx, tr, w, keys, store.NewMessageID(), body, challenge)
	t.Type = typ
	if t.Code == 0 && ctx.Err() != nil {
		return t, nil, ctx.Err()
	}
	return t, keys, nil
}

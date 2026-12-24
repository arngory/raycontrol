package webhook

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/store"
)

// receiver is a server that answers checks by its key and keeps what it
// took.
type receiver struct {
	endpoint atomic.Value // its ID at the node, wh1 unless add gave another
	t        *testing.T
	srv      *httptest.Server
	key      atomic.Pointer[store.WebhookKey]
	answer   atomic.Pointer[func(typ string, seq int64) (int, http.Header)]

	mu   sync.Mutex
	got  []string // "type seq"
	ids  []string
	bad  []string
	conn map[string]bool
}

func newReceiver(t *testing.T, start func(*httptest.Server)) *receiver {
	r := &receiver{t: t, conn: map[string]bool{}}
	r.srv = httptest.NewUnstartedServer(http.HandlerFunc(r.serve))
	r.srv.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, 0)
	if start == nil {
		start = (*httptest.Server).StartTLS
	}
	start(r.srv)
	t.Cleanup(r.srv.Close)
	return r
}

func (r *receiver) serve(w http.ResponseWriter, q *http.Request) {
	body, _ := io.ReadAll(q.Body)
	var b struct {
		Type string
		Seq  int64
	}
	_ = json.Unmarshal(body, &b)
	k := r.key.Load()
	r.mu.Lock()
	r.conn[q.RemoteAddr] = true
	if k == nil || !verifies(*k, r.endpointID(), q.Header, body) {
		r.bad = append(r.bad, b.Type)
	}
	r.mu.Unlock()
	if c := q.Header.Get("webhook-challenge"); c != "" {
		if k != nil && strings.Contains(string(body), `"challenge":"`+c+`"`) {
			w.Header().Set("webhook-challenge-response", ChallengeResponse(k.Scheme, r.endpointID(), receiverKey(*k), c))
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	code := http.StatusNoContent
	if f := r.answer.Load(); f != nil {
		c, h := (*f)(b.Type, b.Seq)
		for k := range h {
			w.Header().Set(k, h.Get(k))
		}
		code = c
	}
	r.mu.Lock()
	r.got = append(r.got, b.Type+" "+strconv.FormatInt(b.Seq, 10)+" "+strconv.Itoa(code))
	r.ids = append(r.ids, q.Header.Get("webhook-id"))
	r.mu.Unlock()
	w.WriteHeader(code)
}

// verifies is a receiver's check, as §4.2 writes it.
func verifies(k store.WebhookKey, endpoint string, h http.Header, body []byte) bool {
	msg := append([]byte(h.Get("webhook-id")+"."+h.Get("webhook-timestamp")+"."), body...)
	for sig := range strings.SplitSeq(h.Get("webhook-signature"), " ") {
		scheme, v, _ := strings.Cut(sig, ",")
		raw, err := base64.StdEncoding.DecodeString(v)
		if err == nil && scheme == Ed25519 && k.Scheme == Ed25519 && verifiesV2a(receiverKey(k), endpoint, msg, raw) {
			return true
		}
		if scheme == HMAC && k.Scheme == HMAC {
			want := http.Header{}
			ts, _ := strconv.ParseInt(h.Get("webhook-timestamp"), 10, 64)
			sign(want, endpoint, []store.WebhookKey{k}, h.Get("webhook-id"), time.Unix(ts, 0), body)
			if want.Get("webhook-signature") == sig {
				return true
			}
		}
	}
	return false
}

func verifiesV2a(key []byte, endpoint string, msg, sig []byte) bool {
	sum := sha256.Sum256(append([]byte(endpoint+"."), msg...))
	return ed25519.Verify(key, sum[:], sig)
}

func (r *receiver) endpointID() string {
	if id, ok := r.endpoint.Load().(string); ok {
		return id
	}
	return "wh1"
}

func (r *receiver) answers(f func(typ string, seq int64) (int, http.Header)) { r.answer.Store(&f) }

func (r *receiver) wait(want ...string) {
	r.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		r.mu.Lock()
		got := slices.Clone(r.got)
		r.mu.Unlock()
		if slices.Equal(got, want) {
			return
		}
		if len(got) > len(want) || time.Now().After(deadline) {
			r.t.Fatalf("got  %v\nwant %v", got, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

type clock struct{ ns atomic.Int64 }

func (c *clock) now() time.Time      { return time.Now().Add(time.Duration(c.ns.Load())) }
func (c *clock) add(d time.Duration) { c.ns.Add(int64(d)) }

func newSender(t *testing.T) (*Sender, *store.Store, *clock) {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	c := &clock{}
	st.SetClock(c.now)
	s := &Sender{Store: st, Log: slog.New(slog.DiscardHandler), Now: c.now}
	st.OnEvents(s.Wake)
	return s, st, c
}

var loopback = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}

func add(t *testing.T, st *store.Store, r *receiver, scheme string, w store.Webhook) store.Webhook {
	t.Helper()
	k, err := NewKey(scheme)
	if err != nil {
		t.Fatal(err)
	}
	r.key.Store(&k)
	if w.URL == "" {
		w.URL = r.srv.URL + "/hook?token=secret"
	}
	if w.AllowNet == nil {
		w.AllowNet = loopback
	}
	w.Audience = "admin"
	if w.Events == nil {
		w.Events = []string{"service.down"}
	}
	w, err = st.AddWebhook(t.Context(), w, k)
	if err != nil {
		t.Fatal(err)
	}
	r.endpoint.Store(w.Name())
	return w
}

func say(t *testing.T, st *store.Store) {
	t.Helper()
	if err := st.Say(t.Context(), store.Event{Type: "service.down"}); err != nil {
		t.Fatal(err)
	}
}

func run(t *testing.T, s *Sender) (stop func()) {
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	var once sync.Once
	stop = func() { once.Do(func() { cancel(); <-done }) }
	t.Cleanup(stop)
	return stop
}

func pinOf(r *receiver) string {
	sum := sha256.Sum256(r.srv.Certificate().RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

func verify(t *testing.T, s *Sender, id int64) {
	t.Helper()
	if got, err := s.Verify(t.Context(), id); err != nil || !got.OK() {
		t.Fatalf("%+v, %v", got, err)
	}
}

func live(t *testing.T, st *store.Store, id int64) store.Webhook {
	t.Helper()
	for range 2000 {
		w, err := st.WebhookByID(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if w.Live() {
			return w
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("not verified")
	return store.Webhook{}
}

// From adding to delivery, with both schemes, over TLS by the pool and by
// a pin: in order, signed, each once, over one connection.
func TestDelivery(t *testing.T) {
	for _, scheme := range []string{Ed25519, HMAC} {
		t.Run(scheme, func(t *testing.T) {
			r := newReceiver(t, nil)
			s, st, _ := newSender(t)
			w := store.Webhook{}
			if scheme == HMAC {
				w.Pin = pinOf(r)
			} else {
				pool := x509.NewCertPool()
				pool.AddCert(r.srv.Certificate())
				s.Roots = func() *x509.CertPool { return pool }
			}
			w = add(t, st, r, scheme, w)
			stop := run(t, s)
			verify(t, s, w.ID)
			for range 3 {
				say(t, st)
			}
			r.wait("service.down 1 204", "service.down 2 204", "service.down 3 204")
			if got, err := s.Test(t.Context(), w.ID); err != nil || got.Code != 204 || got.Group != "X25519MLKEM768" {
				t.Errorf("test %+v, %v", got, err)
			}
			stop()
			r.mu.Lock()
			defer r.mu.Unlock()
			if len(r.bad) != 0 {
				t.Errorf("not signed as they should be: %v", r.bad)
			}
			got, _ := st.WebhookByID(t.Context(), w.ID)
			if got.Queued != 0 || got.QueuedBytes != 0 || got.LastResult != "204" || got.LastOK.IsZero() {
				t.Errorf("%+v", got)
			}
			if rs := s.Recent(w.ID); len(rs) != 5 || rs[0].Type != "webhook.verify" || rs[1].Seq != 1 {
				t.Errorf("recent %+v", rs)
			}
		})
	}
}

// What the receiver answers decides what goes next (§4.5).
func TestAnswers(t *testing.T) {
	r := newReceiver(t, nil)
	s, st, c := newSender(t)
	w := add(t, st, r, Ed25519, store.Webhook{Pin: pinOf(r)})
	run(t, s)
	verify(t, s, w.ID)
	var down atomic.Bool
	r.answers(func(_ string, seq int64) (int, http.Header) {
		switch {
		case down.Load():
			return 503, http.Header{"Retry-After": {"3600"}}
		case seq == 1:
			return 422, nil
		}
		return 200, nil
	})
	say(t, st)
	say(t, st)
	r.wait("service.down 1 422", "service.down 2 200") // the refused one holds up no other
	down.Store(true)
	say(t, st)
	r.wait("service.down 1 422", "service.down 2 200", "service.down 3 503")
	// The answer is stored a moment after the receiver gave it: the clock
	// moves on only then.
	for i := 0; ; i++ {
		if w, _ = st.WebhookByID(t.Context(), w.ID); w.Fails == 1 {
			break
		}
		if i == 3000 {
			t.Fatal("the 503 is not stored")
		}
		time.Sleep(5 * time.Millisecond)
	}
	say(t, st) // not tried: the receiver asked for an hour
	c.add(30 * time.Minute)
	s.Wake()
	time.Sleep(100 * time.Millisecond)
	r.wait("service.down 1 422", "service.down 2 200", "service.down 3 503")
	down.Store(false)
	c.add(31 * time.Minute)
	s.Wake()
	r.wait("service.down 1 422", "service.down 2 200", "service.down 3 503", "service.down 3 200", "service.down 4 200", "service.down 1 422")
	r.mu.Lock()
	if r.ids[2] != r.ids[3] || r.ids[0] != r.ids[5] || r.ids[0] == r.ids[1] {
		t.Errorf("ids %v", r.ids)
	}
	r.mu.Unlock()
	r.answers(func(string, int64) (int, http.Header) { return 410, nil })
	say(t, st)
	for range 1000 {
		if w, _ = st.WebhookByID(t.Context(), w.ID); w.Gone {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !w.Gone {
		t.Error("410 did not end it")
	}
}

func TestOutcomes(t *testing.T) {
	for _, c := range []struct {
		t                 Try
		ok, gone, refused bool
		min, max          time.Duration
	}{
		{t: Try{Code: 200}, ok: true},
		{t: Try{Code: 302}, min: 4 * time.Second, max: 6 * time.Second},
		{t: Try{Code: 404}, refused: true, min: 4 * time.Second, max: 6 * time.Second},
		{t: Try{Code: 408}, min: 4 * time.Second, max: 6 * time.Second},
		{t: Try{Code: 410}, gone: true},
		{t: Try{Code: 429, after: time.Hour}, min: time.Hour, max: time.Hour},
		{t: Try{Code: 500, after: time.Hour}, min: 4 * time.Second, max: 6 * time.Second},
		{t: Try{Result: "timeout"}, min: 4 * time.Second, max: 6 * time.Second},
	} {
		o := outcome(c.t, 0, 0)
		if o.OK != c.ok || o.Gone != c.gone || o.Refused != c.refused || o.Wait < c.min || o.Wait > c.max {
			t.Errorf("%+v: %+v", c.t, o)
		}
	}
	if d := backoff(100); d < 21*time.Hour || d > 27*time.Hour {
		t.Errorf("the last wait: %v", d)
	}
	now := time.Now().Truncate(time.Second)
	for v, want := range map[string]time.Duration{"": 0, "x": 0, "-5": 0, "120": 2 * time.Minute, "999999999": 24 * time.Hour,
		now.Add(time.Minute).UTC().Format(http.TimeFormat): time.Minute, now.Add(-time.Minute).UTC().Format(http.TimeFormat): 0} {
		if got := retryAfter(v, now); got != want {
			t.Errorf("Retry-After %q: %v", v, got)
		}
	}
}

// An address that does not answer by the key gets no event, and is checked
// again; a test is not sent to it either.
func TestVerify(t *testing.T) {
	r := newReceiver(t, nil)
	s, st, _ := newSender(t)
	w := add(t, st, r, Ed25519, store.Webhook{Pin: pinOf(r)})
	other, _ := NewKey(Ed25519)
	right := r.key.Swap(&other)
	if got, err := s.Verify(t.Context(), w.ID); err != nil || got.Result != "mismatch" {
		t.Fatalf("%+v, %v", got, err)
	}
	w, err := st.WebhookByID(t.Context(), w.ID)
	if err != nil || w.Live() || w.VerifyTries != 1 || !w.VerifyNext.After(time.Now()) {
		t.Fatalf("%+v, %v", w, err)
	}
	if _, err := s.Test(t.Context(), w.ID); !errors.Is(err, store.ErrPrecondition) {
		t.Errorf("a test to an address not verified: %v", err)
	}
	say(t, st)
	r.key.Store(right)
	if got, err := s.Verify(t.Context(), w.ID); err != nil || got.Result != "204" {
		t.Fatalf("%+v, %v", got, err)
	}
	if w = live(t, st, w.ID); w.Seq != 0 || w.Queued != 0 {
		t.Errorf("an event from before the check: %+v", w)
	}
}

// The examples of the standard: its text and the endpoint verification
// extension.
func TestStandardVectors(t *testing.T) {
	const endpoint = "ep_2fVZdC8Kx9TR4ZoCqHWt3NnLgRb"
	seed, err := base64.StdEncoding.DecodeString("4uKPjji/dhB8w6GW3YYDnIMYvXcdHrvH6lidTr4Z+EY=")
	if err != nil {
		t.Fatal(err)
	}
	k := store.WebhookKey{Scheme: Ed25519, Secret: seed}
	if got := PublicKey(k); got != "whpk_uWKK13PfwqyOgrqT0OrWKcS2uVD7e89+oUKnkoPjx7w=" {
		t.Errorf("%s", got)
	}
	h := http.Header{}
	sign(h, endpoint, []store.WebhookKey{k}, "msg_2KWPBgLlAfxdpx2AI54pPJ85f4W", time.Unix(1674087231, 0),
		[]byte(`{"type":"contact.created","timestamp":"2022-11-03T20:26:10.344522Z","data":{"id":"1f81eb52-5198-4599-803e-771906343485"}}`))
	if got := h.Get("webhook-signature"); got != "v2a,kG9XaxZjAEpKB8KeQQb5G1Xp73YH5Rf5gxoWe7cg1kYMiyspdtZXe9w+dAwKeOurAwxfqmlOG/QR4m9s37DzAg==" {
		t.Errorf("%s", got)
	}
	if got := ChallengeResponse(Ed25519, endpoint, receiverKey(k), "0njH7N3kV5eXPB+/eh+eoA2Ahvz2JgNp0iC/BLOl6yM="); got != "v2a,t0RDFhzk7OtVzgvMsjuXnodSWuby2BVX+zPqw2/ksUk=" {
		t.Errorf("%s", got)
	}
}

// No request to the node itself or a local network, however it is named.
func TestRefused(t *testing.T) {
	own := []netip.Addr{netip.MustParseAddr("8.8.4.4")}
	for a, want := range map[string]bool{
		"8.8.8.8": true, "2a00:1450::1": true, "8.8.4.4": false, "::ffff:8.8.4.4": false,
		"127.0.0.1": false, "::1": false, "0.0.0.0": false, "::": false, "10.1.2.3": false, "172.16.0.1": false, "192.168.1.1": false, "100.64.0.1": false,
		"169.254.169.254": false, "::ffff:169.254.169.254": false, "64:ff9b::a9fe:a9fe": false, "fe80::1": false, "fe80::1%eth0": false, "fd00::1": false,
		"224.0.0.1": false, "ff02::1": false, "255.255.255.255": false, "198.18.0.1": false, "192.0.2.1": false, "203.0.113.9": false,
		"2001:db8::1": false, "2001::1": false, "2002:7f00:1::": false, "168.63.129.16": false,
	} {
		if got := allowed(netip.MustParseAddr(a), own, nil); got != want {
			t.Errorf("%s: %v", a, got)
		}
	}
	if !allowed(netip.MustParseAddr("::ffff:10.1.2.3"), own, []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}) {
		t.Error("root's network is refused")
	}

	r := newReceiver(t, nil)
	s, st, _ := newSender(t)
	_, port, _ := strings.Cut(strings.TrimPrefix(r.srv.URL, "https://"), ":")
	w := add(t, st, r, Ed25519, store.Webhook{Pin: pinOf(r), URL: "https://hooks.example.com:" + port + "/", AllowNet: []netip.Prefix{}})
	for name, addrs := range map[string][]string{"loopback": {"127.0.0.1"}, "one of two": {"8.8.8.8", "127.0.0.1"}} {
		s.Resolve = func(context.Context, string) ([]netip.Addr, error) {
			var out []netip.Addr
			for _, a := range addrs {
				out = append(out, netip.MustParseAddr(a))
			}
			return out, nil
		}
		if got, err := s.Verify(t.Context(), w.ID); err != nil || got.Result != "refused" {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	s.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return nil, errors.New("lookup hooks.example.com: no")
	}
	if got, _ := s.Verify(t.Context(), w.ID); got.Result != "dns" {
		t.Errorf("%+v", got)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.conn) != 0 {
		t.Error("the receiver was reached")
	}
}

// The certificate counts, and the pin when there is one; -pq-only takes no
// other key exchange; no redirect is followed.
func TestTLS(t *testing.T) {
	r := newReceiver(t, nil)
	s, st, _ := newSender(t)
	s.Roots = x509.NewCertPool
	try := func(w store.Webhook) string {
		t.Helper()
		got, err := s.Verify(t.Context(), add(t, st, r, Ed25519, w).ID)
		if err != nil {
			t.Fatal(err)
		}
		return got.Result
	}
	if got := try(store.Webhook{}); got != "tls" {
		t.Errorf("an unknown issuer: %s", got)
	}
	if got := try(store.Webhook{Pin: strings.Repeat("0", 64)}); got != "pin" {
		t.Errorf("another key: %s", got)
	}
	if got := try(store.Webhook{Pin: pinOf(r), PQOnly: true}); got != "204" {
		t.Errorf("pq-only: %s", got)
	}
	old := newReceiver(t, func(s *httptest.Server) {
		s.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}
		s.StartTLS()
	})
	w := add(t, st, old, Ed25519, store.Webhook{Pin: pinOf(old), PQOnly: true})
	if got, _ := s.Verify(t.Context(), w.ID); got.Result != "tls" {
		t.Errorf("pq-only with a receiver without: %+v", got)
	}
	target := newReceiver(t, func(s *httptest.Server) { s.Start() })
	hop := httptest.NewServer(http.RedirectHandler(target.srv.URL, http.StatusTemporaryRedirect))
	defer hop.Close()
	k, _ := NewKey(Ed25519)
	rw, err := st.AddWebhook(t.Context(), store.Webhook{URL: hop.URL, Audience: "admin", AllowNet: loopback}, k)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Verify(t.Context(), rw.ID); got.Result != "307" {
		t.Errorf("a redirect: %+v", got)
	}
	target.mu.Lock()
	defer target.mu.Unlock()
	if len(target.conn) != 0 {
		t.Error("the redirect was followed")
	}
}

// The node checks an address by itself when whoever added it left; one
// that is off, or whose device is revoked, costs nothing.
func TestCheckedByItself(t *testing.T) {
	r := newReceiver(t, nil)
	s, st, c := newSender(t)
	var looks atomic.Int64
	s.Now = func() time.Time { looks.Add(1); return c.now() }
	run(t, s)
	w := add(t, st, r, Ed25519, store.Webhook{Pin: pinOf(r)})
	other, _ := NewKey(Ed25519)
	right := r.key.Swap(&other)
	if got, _ := s.Verify(t.Context(), w.ID); got.OK() {
		t.Fatal("verified by another key")
	}
	off := func(on bool) {
		t.Helper()
		if _, err := st.ChangeWebhook(t.Context(), w.ID, func(w *store.Webhook) error { w.Enabled = on; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	off(false)
	c.add(time.Hour) // past the next check
	looks.Store(0)
	s.Wake()
	time.Sleep(300 * time.Millisecond)
	if n := looks.Load(); n > 20 {
		t.Errorf("%d looks in 0.3 s at a webhook that is off", n)
	}
	r.key.Store(right)
	off(true)
	live(t, st, w.ID)
}

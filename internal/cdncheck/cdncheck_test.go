package cdncheck

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/xhttpb"
)

const (
	edgeKey = "the-newest-key-of-the-edge"
	oldKey  = "the-previous-key-of-the-edge"
)

// token is a token as the node makes them, of a text.
func token(text string) string { return base64.RawURLEncoding.EncodeToString([]byte(text)) }

var testToken = token("for the check")

// node is a form B service with a check's token: xhttpb's server, an echo in
// Xray's place, and /<token>/edge (§14.5).
type node struct {
	*httptest.Server
	ready atomic.Bool // the token is let in
}

func newNode(t *testing.T, l xhttpb.Limits) *node {
	t.Helper()
	xray, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := xray.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	n := &node{}
	n.ready.Store(true)
	s := &xhttpb.Server{Limits: l, Answer: http.NotFoundHandler(),
		User: func(token string) string {
			if token == testToken && n.ready.Load() {
				return "check"
			}
			return ""
		},
		Dial: func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", xray.Addr().String())
		}}
	n.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/"+testToken+"/edge" && n.ready.Load() {
			key := "wrong"
			switch got := r.Header.Values("X-Edge-Key"); {
			case len(got) == 0:
				key = "missing"
			case len(got) > 1:
			case got[0] == edgeKey:
				key = "ok"
			case got[0] == oldKey:
				key = "old"
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"key": key})
			return
		}
		s.ServeHTTP(w, r)
	}))
	n.EnableHTTP2, n.Config.HTTP2 = true, xhttpb.HTTP2()
	n.Config.ErrorLog = log.New(io.Discard, "", 0)
	n.StartTLS()
	t.Cleanup(func() { xray.Close(); n.CloseClientConnections(); n.Close() })
	return n
}

// cdn is a CDN in front of a node, which adds a key and, by its bend, does
// what CDNs do.
type cdn struct {
	*httptest.Server
	host string
	port uint16
}

type bend func(next http.Handler) http.Handler

func newCDN(t *testing.T, n *node, key string, h1 bool, bends ...bend) *cdn {
	t.Helper()
	to, _ := url.Parse(n.URL)
	tr := n.Client().Transport.(*http.Transport).Clone()
	tr.DisableCompression = true
	var h http.Handler = &httputil.ReverseProxy{Transport: tr, FlushInterval: -1, ErrorLog: log.New(io.Discard, "", 0),
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(to)
			if key != "" {
				r.Out.Header.Set("X-Edge-Key", key)
			}
		}}
	for _, b := range bends {
		h = b(h)
	}
	c := &cdn{Server: httptest.NewUnstartedServer(h)}
	c.EnableHTTP2 = !h1
	c.Config.ErrorLog = log.New(io.Discard, "", 0)
	c.StartTLS()
	t.Cleanup(func() { c.CloseClientConnections(); c.Close(); tr.CloseIdleConnections() })
	_, port, _ := net.SplitHostPort(c.Listener.Addr().String())
	p, _ := strconv.ParseUint(port, 10, 16)
	c.host, c.port = "example.com", uint16(p) // httptest's certificate has the name
	return c
}

// options are a check's of c, some ten times as fast as in earnest.
func (c *cdn) options() Options {
	conf := c.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	conf.NextProtos = nil
	return Options{Host: c.host, Port: c.port, Token: testToken, Key: true, Ready: 10 * time.Second, TLS: conf,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, c.Listener.Addr().String())
		},
		pace: pace{second: 100 * time.Millisecond, patience: 5 * time.Second, most: 4 * time.Second}}
}

// limits have an empty frame come after 2 to 3 of the check's 100 ms.
var limits = xhttpb.Limits{Tick: 100 * time.Millisecond}

func isGET(r *http.Request) bool {
	return r.Method == http.MethodGet && !strings.HasSuffix(r.URL.Path, "/edge")
}

// on applies h to some requests.
func on(which func(*http.Request) bool, h func(w http.ResponseWriter, r *http.Request, next http.Handler)) bend {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if which(r) {
				h(w, r, next)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func isPOST(r *http.Request) bool { return r.Method == http.MethodPost }

func answers(which func(*http.Request) bool, code int, header ...string) bend {
	return on(which, func(w http.ResponseWriter, _ *http.Request, _ http.Handler) {
		for i := 0; i+1 < len(header); i += 2 {
			w.Header().Set(header[i], header[i+1])
		}
		w.WriteHeader(code)
	})
}

// gather is an answer passed on in pieces of size bytes, 0 being all of it
// with its headers.
type gather struct {
	http.ResponseWriter
	size int
	mu   sync.Mutex
	b    bytes.Buffer
	code int
}

func (g *gather) WriteHeader(code int) {
	if g.code = code; g.size > 0 {
		g.ResponseWriter.WriteHeader(code)
		_ = http.NewResponseController(g.ResponseWriter).Flush()
	}
}

func (g *gather) Write(b []byte) (int, error) {
	g.b.Write(b)
	if g.size > 0 && g.b.Len() >= g.size {
		_, _ = g.b.WriteTo(g.ResponseWriter)
		_ = http.NewResponseController(g.ResponseWriter).Flush()
	}
	return len(b), nil
}

func (g *gather) FlushError() error { return nil }

func gathers(size int) bend {
	return on(isGET, func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		g := &gather{ResponseWriter: w, size: size}
		next.ServeHTTP(g, r)
		if size == 0 {
			w.WriteHeader(g.code)
		}
		_, _ = g.b.WriteTo(w)
	})
}

// late passes an answer on in lumps, one each d.
func late(d time.Duration) bend {
	return on(isGET, func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		l := &lumps{gather: gather{ResponseWriter: w, size: 1 << 30}}
		done := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			for {
				select {
				case <-done:
					return
				case <-time.After(d):
				}
				l.mu.Lock()
				_, _ = l.b.WriteTo(w)
				_ = http.NewResponseController(w).Flush()
				l.mu.Unlock()
			}
		})
		defer wg.Wait()
		defer close(done)
		next.ServeHTTP(l, r)
	})
}

type lumps struct{ gather }

func (l *lumps) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.gather.Write(b)
}

// impatient cuts an answer silent for d, cleanly or not.
func impatient(d time.Duration, clean bool) bend {
	return on(isGET, func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		t := time.AfterFunc(d, cancel)
		defer t.Stop()
		// The proxy gives up with a panic when the body breaks off.
		defer func() {
			if v := recover(); v != nil && (!clean || r.Context().Err() != nil) {
				panic(v)
			}
		}()
		next.ServeHTTP(&watched{w, func() { t.Reset(d) }}, r.WithContext(ctx))
	})
}

// brief cuts an answer after d, whatever passes.
func brief(d time.Duration) bend {
	return on(isGET, func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		ctx, cancel := context.WithTimeout(r.Context(), d)
		defer cancel()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type watched struct {
	http.ResponseWriter
	wrote func()
}

func (w *watched) Write(b []byte) (int, error) { w.wrote(); return w.ResponseWriter.Write(b) }
func (w *watched) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// expect runs a check, and wants of each step the state and words in want
// ("state: words"), "ok" where it is not named, and nothing secret said.
func expect(t *testing.T, o Options, want map[string]string) Report {
	t.Helper()
	r := Run(t.Context(), o)
	all := r.String()
	t.Log("\n" + all)
	for _, secret := range []string{testToken, edgeKey, oldKey} {
		if strings.Contains(all, secret) {
			t.Errorf("a secret in the report:\n%s", all)
		}
	}
	names := []string{StepReach, StepKey, StepPost, StepPosts, StepStream, StepSilence, StepTimeout}
	if o.KeyOnly {
		names = names[:2]
	}
	if len(r.Steps) != len(names) {
		t.Fatalf("%d steps, want %v", len(r.Steps), names)
	}
	ok := true
	for i, s := range r.Steps {
		w, named := want[s.Name]
		if !named {
			w = OK
		}
		state, words, _ := strings.Cut(w, ": ")
		if s.Name != names[i] || s.State != state || !strings.Contains(s.Detail, words) || s.Detail == "" {
			t.Errorf("step %s: %s %q, want %s", s.Name, s.State, s.Detail, w)
		}
		ok = ok && s.State != Failed
	}
	if r.OK() != ok {
		t.Errorf("OK %v", r.OK())
	}
	return r
}

// A CDN that does as it should; one that sends requests twice, and out of
// their order, too.
func TestGood(t *testing.T) {
	twice := on(isPOST, func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		b, _ := io.ReadAll(r.Body)
		time.Sleep(time.Duration(len(r.URL.Path)%3) * 5 * time.Millisecond)
		again := r.Clone(r.Context())
		again.Body = io.NopCloser(bytes.NewReader(b))
		next.ServeHTTP(httptest.NewRecorder(), again)
		r.Body = io.NopCloser(bytes.NewReader(b))
		next.ServeHTTP(w, r)
	})
	for name, bends := range map[string][]bend{"plain": nil, "a CDN that repeats a POST": {twice}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o := newCDN(t, newNode(t, limits), edgeKey, false, bends...).options()
			o.Timeout, o.Measure = 2*time.Second, true
			if r := expect(t, o, map[string]string{StepTimeout: "ok: longer"}); r.KeySeen != "ok" {
				t.Errorf("the key: %q", r.KeySeen)
			}
		})
	}
	t.Run("no timeout, no key, not measured", func(t *testing.T) {
		t.Parallel()
		o := newCDN(t, newNode(t, limits), "", false).options()
		o.Key = false
		expect(t, o, map[string]string{StepKey: "skipped: no key", StepTimeout: "skipped"})
	})
}

func TestKey(t *testing.T) {
	n := newNode(t, limits)
	for name, c := range map[string]struct {
		sends      string // the CDN
		none       bool   // the service has none
		seen, want string
		only       string // with KeyOnly
	}{
		"newest":   {edgeKey, false, "ok", "ok: newest", "ok: newest"},
		"previous": {oldKey, false, "old", "ok: previous key", "failed: previous key"},
		"dropped":  {"", false, "missing", "failed: does not come", "failed: does not come"},
		"another":  {"something", false, "wrong", "failed: another value", "failed: another value"},
		"no key":   {"", true, "missing", "skipped: no key", "failed: no key"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o := newCDN(t, n, c.sends, false).options()
			o.Key = !c.none
			if r := expect(t, o, map[string]string{StepKey: c.want, StepTimeout: Skipped}); r.KeySeen != c.seen {
				t.Errorf("seen %q", r.KeySeen)
			}
			o.KeyOnly = true
			if r := expect(t, o, map[string]string{StepKey: c.only}); r.KeySeen != c.seen {
				t.Errorf("alone: seen %q", r.KeySeen)
			}
		})
	}
}

// The service takes a while to learn of the token, and the CDN keeps the
// answer it gave before.
func TestReadyLater(t *testing.T) {
	n := newNode(t, limits)
	n.ready.Store(false)
	var mu sync.Mutex
	kept := map[string]bool{}
	cache := on(func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/edge") }, func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		mu.Lock()
		stale := kept[r.URL.String()]
		kept[r.URL.String()] = !n.ready.Load()
		mu.Unlock()
		if stale {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		next.ServeHTTP(w, r)
	})
	time.AfterFunc(500*time.Millisecond, func() { n.ready.Store(true) })
	o := newCDN(t, n, edgeKey, false, cache).options()
	o.KeyOnly = true
	expect(t, o, nil)
}

// Requests that do not get to the service, and why.
func TestNotReached(t *testing.T) {
	every := func(*http.Request) bool { return true }
	const none = "skipped: do not reach"
	for name, c := range map[string]struct {
		bend   bend
		change func(*Options)
		want   string
	}{
		"the site's answer":  {nil, func(o *Options) { o.Token = token("not the check's") }, "failed: 404"},
		"a bot check":        {answers(every, 403, "Server", "a-cdn"), nil, `failed: 403, from the CDN (it says "a-cdn")`},
		"a page of its own":  {answers(every, 200), nil, "failed: not the service's answer"},
		"a redirect":         {answers(every, 302, "Location", "https://example.com/"+testToken), nil, "failed: redirect"},
		"no way to the node": {answers(every, 522), nil, "failed: whole list of networks"},
		"the node refuses":   {answers(every, 521), nil, "failed: origin's port"},
		"no TLS to the node": {answers(every, 525), nil, "failed: SNI"},
		"it does not answer": {on(every, func(_ http.ResponseWriter, r *http.Request, _ http.Handler) { <-r.Context().Done() }), func(o *Options) { o.pace.patience = 200 * time.Millisecond }, "failed: no answer in time"},
		"no such name": {nil, func(o *Options) {
			o.Dial = func(context.Context, string, string) (net.Conn, error) {
				return nil, &net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: "cdn.example.com", IsNotFound: true}}
			}
		}, "failed: does not resolve"},
		"another's certificate":     {nil, func(o *Options) { o.Host = "cdn.example.net" }, "failed: not for this name"},
		"a certificate of nobody's": {nil, func(o *Options) { o.TLS = nil }, "failed: not valid"},
		"nobody there": {nil, func(o *Options) {
			o.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:1")
			}
		}, "failed: refuses connections"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var bends []bend
			if c.bend != nil {
				bends = append(bends, c.bend)
			}
			o := newCDN(t, newNode(t, limits), edgeKey, false, bends...).options()
			if c.change != nil {
				c.change(&o)
			}
			o.Ready = 300 * time.Millisecond
			begun := time.Now()
			r := expect(t, o, map[string]string{StepReach: c.want, StepKey: none, StepPost: none, StepPosts: none, StepStream: none, StepSilence: none, StepTimeout: none})
			if d := time.Since(begun); r.KeySeen != "" || d < 300*time.Millisecond {
				t.Errorf("the key %q, after %v", r.KeySeen, d)
			}
			o.KeyOnly = true
			expect(t, o, map[string]string{StepReach: c.want, StepKey: none})
		})
	}
	t.Run("HTTP/1.1 only", func(t *testing.T) {
		t.Parallel()
		const none = "skipped: HTTP/2"
		expect(t, newCDN(t, newNode(t, limits), edgeKey, true).options(), map[string]string{StepReach: "failed: turn HTTP/2 on",
			StepPost: none, StepPosts: none, StepStream: none, StepSilence: none, StepTimeout: none})
	})
}

// CDNs that pass a request on, and not as they should.
func TestBent(t *testing.T) {
	var now atomic.Int32
	const none = "skipped: do not pass"
	short := func(o *Options) { o.pace.patience = time.Second }
	for name, c := range map[string]struct {
		bend   bend
		change func(*Options)
		want   map[string]string
	}{
		"no POST": {answers(isPOST, 405), nil, map[string]string{StepPost: "failed: does not pass this method", StepPosts: "failed: 16 of 16",
			StepStream: "failed: a POST of 64 bytes: 405", StepSilence: none, StepTimeout: none}},
		"small bodies": {on(func(r *http.Request) bool { return r.ContentLength > 512<<10 }, func(w http.ResponseWriter, _ *http.Request, _ http.Handler) { w.WriteHeader(413) }),
			nil, map[string]string{StepPost: "failed: 1 MiB at least", StepTimeout: Skipped}},
		"few at once": {on(isPOST, func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			defer now.Add(-1)
			if now.Add(1) > 4 {
				w.WriteHeader(429)
				return
			}
			time.Sleep(20 * time.Millisecond)
			next.ServeHTTP(w, r)
		}), nil, map[string]string{StepPosts: "failed: limits the requests", StepTimeout: Skipped}},
		"a POST it answers itself": {answers(isPOST, 200), short, map[string]string{StepPost: "failed: answers a POST itself", StepPosts: "failed",
			StepStream: "failed: nothing of 512 bytes", StepSilence: none, StepTimeout: none}},
		"a POST changed": {on(isPOST, func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			b, _ := io.ReadAll(r.Body)
			b[len(b)/2] ^= 1
			r.Body = io.NopCloser(bytes.NewReader(b))
			next.ServeHTTP(w, r)
		}), nil, map[string]string{StepPost: "failed: came back changed", StepPosts: "failed", StepSilence: "failed: not what was sent", StepTimeout: Skipped}},
		"answers held whole": {gathers(0), short, map[string]string{StepPost: "ok: not seen back", StepPosts: "ok: not seen back",
			StepStream: "failed: buffering", StepSilence: none, StepTimeout: none}},
		"small pieces gathered": {gathers(4 << 10), short, map[string]string{StepStream: "failed: gathers small pieces", StepPosts: OK,
			StepSilence: none, StepTimeout: none}},
		"held back a while": {late(350 * time.Millisecond), nil, map[string]string{StepStream: "failed: holds the stream back", StepSilence: none, StepTimeout: none}},
		"no GET": {answers(isGET, 503), nil, map[string]string{StepPost: "failed: the GET beside it: 503", StepPosts: "failed", StepStream: "failed: 503",
			StepSilence: none, StepTimeout: none}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o := newCDN(t, newNode(t, limits), edgeKey, false, c.bend).options()
			if c.change != nil {
				c.change(&o)
			}
			if name == "small pieces gathered" {
				// What is left of 1 MiB under 4 KiB does not come.
				c.want[StepPost], c.want[StepPosts] = "failed: bytes came to the node and back", "failed: bytes came to the node and back"
			}
			expect(t, o, c.want)
		})
	}
}

// How long a CDN waits for a silent node: cut cleanly or not, before the
// node's frames or past them.
func TestSilence(t *testing.T) {
	for name, c := range map[string]struct {
		bend    bend
		timeout time.Duration
		tick    time.Duration
		want    map[string]string
	}{
		"a clean cut, the frames too late": {impatient(time.Second, true), 0, 2 * time.Second,
			map[string]string{StepSilence: "failed: cleanly (as if it were whole) after", StepTimeout: "failed: or set timeout="}},
		"an error, the frames too late": {impatient(time.Second, false), 0, 2 * time.Second,
			map[string]string{StepSilence: "failed: with an error", StepTimeout: "failed: with an error"}},
		"the timeout as set": {impatient(1200*time.Millisecond, true), 1200 * time.Millisecond, 240 * time.Millisecond,
			map[string]string{StepTimeout: "ok: the CDN waits 1.2"}},
		"waits less than set, the frames in time": {impatient(1500*time.Millisecond, false), 3 * time.Second, 300 * time.Millisecond,
			map[string]string{StepTimeout: "failed: less than the node counts on (3s)"}},
		"too short for any": {impatient(300*time.Millisecond, true), 0, 2 * time.Second,
			map[string]string{StepSilence: "failed: shorter than any", StepTimeout: "failed: shorter than any"}},
		"a request may last so long": {brief(2 * time.Second), 3 * time.Second, 300 * time.Millisecond,
			map[string]string{StepSilence: "failed: limits how long a request lasts", StepTimeout: "failed: less than"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o := newCDN(t, newNode(t, xhttpb.Limits{Tick: c.tick}), edgeKey, false, c.bend).options()
			o.Timeout, o.Measure = c.timeout, true
			expect(t, o, c.want)
		})
	}
	// Frames that do not come through while larger pieces do.
	t.Run("frames dropped", func(t *testing.T) {
		t.Parallel()
		o := newCDN(t, newNode(t, limits), edgeKey, false, gathers(16)).options()
		o.Timeout = time.Second
		expect(t, o, map[string]string{StepSilence: "failed: holds small pieces back", StepTimeout: Skipped})
	})
}

// A check interrupted fails where it was and says no more.
func TestInterrupted(t *testing.T) {
	o := newCDN(t, newNode(t, limits), edgeKey, false).options()
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	begun := time.Now()
	r := Run(ctx, o)
	if len(r.Steps) != 7 || r.OK() || time.Since(begun) > 5*time.Second {
		t.Fatalf("after %v:\n%s", time.Since(begun), r)
	}
	ctx, cancel = context.WithCancel(t.Context())
	cancel()
	if r := Run(ctx, o); r.OK() || r.KeySeen != "" || r.Steps[0].Detail != "interrupted" {
		t.Fatalf("before it began:\n%s", r)
	}
}

// Whatever an error or an answer says, the token is not in the report, nor
// what a terminal would obey.
func TestNothingSecret(t *testing.T) {
	c := newCDN(t, newNode(t, limits), edgeKey, false, answers(func(*http.Request) bool { return true }, 500, "Server", "x\x1b[31m", "Location", "/"+testToken))
	o := c.options()
	o.Ready, o.KeyOnly = 10*time.Millisecond, true
	expect(t, o, map[string]string{StepReach: "failed: 500, from the CDN:", StepKey: Skipped})
	o.Dial = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("GET https://example.com/" + testToken + "/edge\x1b[2J: no")
	}
	r := expect(t, o, map[string]string{StepReach: "failed: <token>", StepKey: Skipped})
	if strings.ContainsRune(r.String(), 0x1b) {
		t.Fatalf("%q", r.String())
	}
	o.Host, o.TLS = "exa mple/"+testToken, &tls.Config{}
	expect(t, o, map[string]string{StepReach: "failed", StepKey: Skipped})
}

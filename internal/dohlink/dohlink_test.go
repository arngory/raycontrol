package dohlink

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// proc is a DoH process's side in a test: what it was told.
type proc struct {
	*Server
	ln      *net.UnixListener
	forgets atomic.Int64
	mu      sync.Mutex
	applied []*Config
	refuse  error
}

func startProc(t *testing.T, path string) *proc {
	t.Helper()
	return startProcFor(t, path, os.Getuid())
}

// startProcFor hears uid only.
func startProcFor(t *testing.T, path string, uid int) *proc {
	t.Helper()
	p := &proc{}
	p.Server = &Server{UID: uid, Log: slog.New(slog.DiscardHandler), Forget: func() { p.forgets.Add(1) },
		Apply: func(c *Config) error {
			p.mu.Lock()
			defer p.mu.Unlock()
			p.applied = append(p.applied, c)
			return p.refuse
		}}
	p.listen(t, path)
	return p
}

func (p *proc) listen(t *testing.T, path string) {
	t.Helper()
	_ = os.Remove(path)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	p.ln = ln
	go func() { _ = p.Serve(ln) }()
	t.Cleanup(p.stop)
}

// stop ends the process: its socket and its connection.
func (p *proc) stop() {
	_ = p.ln.Close()
	p.Server.mu.Lock()
	c := p.c
	p.Server.mu.Unlock()
	if c != nil {
		c.end()
	}
}

func (p *proc) last() (n int, c *Config) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.applied) == 0 {
		return 0, nil
	}
	return len(p.applied), p.applied[len(p.applied)-1]
}

// daemon is rayd's side, with tokens the test sets.
type daemon struct {
	*Client
	mu     sync.Mutex
	tokens map[string]bool
	err    error
	stop   context.CancelFunc
}

func startDaemon(t *testing.T, path string, tokens ...string) *daemon {
	t.Helper()
	d := &daemon{}
	d.set(nil, tokens...)
	d.Client = &Client{Path: path, UID: os.Getuid(), Log: slog.New(slog.DiscardHandler), Tokens: func(context.Context) (map[string]bool, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.tokens, d.err
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { d.Run(ctx); close(done) }()
	d.stop = func() { cancel(); <-done }
	t.Cleanup(d.stop)
	return d
}

func (d *daemon) set(err error, tokens ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.err, d.tokens = err, map[string]bool{}
	for _, tok := range tokens {
		d.tokens[tok] = true
	}
}

func until(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !f(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not in time: " + what)
		}
	}
}

func (p *proc) linked() bool {
	p.Server.mu.Lock()
	defer p.Server.mu.Unlock()
	return p.c != nil
}

// want asks for the tokens as the handler does.
func (p *proc) want1(t *testing.T, tokens ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	got, err := p.Tokens(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for tok := range got {
		names = append(names, tok)
	}
	slices.Sort(names)
	if !slices.Equal(names, tokens) {
		t.Fatalf("tokens %q, want %q", names, tokens)
	}
}

func (p *proc) wantNone(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if got, err := p.Tokens(ctx); err == nil {
		t.Fatalf("tokens without rayd: %d", len(got))
	}
}

func TestLink(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.sock")
	p := startProc(t, path)
	p.wantNone(t) // rayd has not come
	d := startDaemon(t, path, "a", "b")
	cfg := &Config{Answer: "404", Chain: []byte("chain"), Key: []byte{0, 1, 0xff}, Label: 7, LabelKey: []byte{9}, Roots: []byte("r")}
	d.Set(cfg)
	if _, got := p.last(); got == nil || !bytes.Equal(got.Key, cfg.Key) || got.Answer != "404" || got.Label != 7 {
		t.Fatalf("applied %+v", got)
	}
	p.want1(t, "a", "b")

	// Forget returns with the process's own Forget done, and the next
	// tokens are the new ones.
	n := p.forgets.Load()
	d.set(nil, "b")
	d.Forget()
	if got := p.forgets.Load(); got != n+1 {
		t.Fatalf("%d Forgets, want %d", got, n+1)
	}
	p.want1(t, "b")

	// The same configuration again sends nothing, another one does.
	k, _ := p.last()
	same := *cfg
	d.Set(&same)
	if n, _ := p.last(); n != k {
		t.Error("the same configuration was sent again")
	}
	d.Set(nil)
	if n, c := p.last(); n != k+1 || c != nil {
		t.Errorf("the stop: %d applied, %v", n, c)
	}

	// The database failed: an error, not an empty set.
	d.set(errors.New("locked"))
	if got, err := p.Tokens(context.Background()); err == nil {
		t.Errorf("tokens of a failed read: %v", got)
	}
}

// A configuration the process does not take (a socket not to be had yet) is
// sent again at the next round, though it is the same.
func TestRefusedAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.sock")
	p := startProc(t, path)
	p.refuse = errors.New("no")
	d := startDaemon(t, path)
	cfg := &Config{Answer: "403"}
	d.Set(cfg)
	until(t, "the connection's own", func() bool { _, c := p.last(); return c != nil })
	p.mu.Lock()
	p.refuse = nil
	k := len(p.applied)
	p.mu.Unlock()
	d.Set(cfg)
	if n, _ := p.last(); n != k+1 {
		t.Fatalf("%d applied, want %d", n, k+1)
	}
	d.Set(cfg)
	if n, _ := p.last(); n != k+1 {
		t.Fatal("sent again once taken")
	}
}

// While rayd is away the process has the last tokens; when it comes back
// they count for nothing until read anew.
func TestDaemonAway(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.sock")
	p := startProc(t, path)
	d := startDaemon(t, path, "a", "b")
	until(t, "the connection", p.linked)
	p.want1(t, "a", "b")
	d.stop()
	until(t, "rayd's end", func() bool { return !p.linked() })
	p.want1(t, "a", "b")

	n := p.forgets.Load()
	d = startDaemon(t, path, "b")
	until(t, "the Forget of a new connection", func() bool { return p.forgets.Load() > n })
	p.want1(t, "b")

	// Gone right after a Forget, before the tokens were asked: none.
	d.Forget()
	d.stop()
	until(t, "rayd's end", func() bool { return !p.linked() })
	p.wantNone(t)
}

// Forget reaches a process whose connection rayd does not have, or has lost
// without knowing yet; one that is not running costs no time.
func TestForgetConnects(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.sock")
	d := &Client{Path: path, UID: os.Getuid(), Log: slog.New(slog.DiscardHandler),
		Tokens: func(context.Context) (map[string]bool, error) { return nil, nil }}
	at := time.Now()
	d.Forget()
	if took := time.Since(at); took > time.Second {
		t.Errorf("no process: %v", took)
	}
	p := startProc(t, path) // no Run: only Forget connects
	d.Forget()
	if p.forgets.Load() == 0 {
		t.Fatal("the process was not told")
	}
	p.stop()
	q := startProc(t, path) // a new process at once
	d.Forget()
	if q.forgets.Load() == 0 {
		t.Fatal("the new process was not told")
	}
}

// A Forget that waits for a connection being made sends its own: the one the
// connection begins with may be from before the change.
func TestForgetWhileConnecting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.sock")
	p := startProc(t, path)
	first, goOn := make(chan struct{}), make(chan struct{})
	p.mu.Lock() // the connection's configuration waits in Apply
	d := &Client{Path: path, UID: os.Getuid(), Log: slog.New(slog.DiscardHandler)}
	go func() { close(first); _, _ = d.connect(); close(goOn) }()
	<-first
	until(t, "the connection's Forget", func() bool { return p.forgets.Load() == 2 }) // Serve's and the message's
	done := make(chan struct{})
	go func() { d.Forget(); close(done) }()
	time.Sleep(20 * time.Millisecond)
	p.mu.Unlock()
	<-goOn
	<-done
	if n := p.forgets.Load(); n != 3 {
		t.Errorf("%d Forgets, want one more after the connection's", n)
	}
}

// A process that does not answer holds a change for no longer than the time
// for it, twice.
func TestForgetHung(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	d := &Client{Path: path, UID: os.Getuid(), Log: slog.New(slog.DiscardHandler)}
	at := time.Now()
	d.Forget()
	if took := time.Since(at); took < ackTimeout || took > 2*ackTimeout+time.Second {
		t.Errorf("a hung process: %v", took)
	}
}

// Neither side speaks with another user's process: rayd gives the key to
// none but the service's, the process takes tokens from none but rayd.
func TestPeers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.sock")
	p := startProc(t, path)
	d := &Client{Path: path, UID: os.Getuid() + 1, Log: slog.New(slog.DiscardHandler)}
	d.Set(&Config{Key: []byte("secret")})
	if _, err := d.connect(); err == nil {
		t.Error("rayd spoke with another user's process")
	}
	if n, _ := p.last(); n != 0 {
		t.Error("the configuration went to it")
	}

	other := filepath.Join(t.TempDir(), "c.sock")
	q := startProcFor(t, other, os.Getuid()+1)
	e := &Client{Path: other, UID: os.Getuid(), Log: slog.New(slog.DiscardHandler)}
	e.Set(&Config{Answer: "404"})
	if n, _ := q.last(); n != 0 || q.forgets.Load() != 0 {
		t.Error("the process heard another user")
	}
}

// Changes from many calls at once, with the tokens asked meanwhile: each
// Forget's answer is its own, and after the last one the tokens are the last.
func TestConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.sock")
	p := startProc(t, path)
	d := startDaemon(t, path, "x")
	until(t, "the connection", p.linked)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for range 50 {
				d.Forget()
				if i%2 == 0 {
					d.Set(&Config{Label: i})
				}
			}
		})
	}
	for range 50 {
		p.want1(t, "x")
	}
	wg.Wait()
	d.set(nil, "y")
	d.Forget()
	p.want1(t, "y")
	d.Client.mu.Lock()
	defer d.Client.mu.Unlock()
	if n := len(d.acks); n != 0 {
		t.Errorf("%d answers still waited for", n)
	}
}

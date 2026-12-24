package naive

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/memlimit"
	"github.com/arngory/raycontrol/internal/site"
)

func memLimits(maxBytes, high, total int64) memlimit.Limits {
	return memlimit.Limits{Max: maxBytes, High: high, MemTotal: total}
}

// fakeSignals are a scanner's readings that a test sets.
type fakeSignals struct {
	mu  sync.Mutex
	sig memSignals
}

func (f *fakeSignals) set(fn func(*memSignals)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(&f.sig)
}

func (f *fakeSignals) read() memSignals {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sig
}

// testTunnels is a registry of budget b whose readings the test sets.
func testTunnels(b int64) (*tunnels, *fakeSignals) {
	f := &fakeSignals{}
	return &tunnels{budget: b, read: f.read}, f
}

// cancelled records the tunnels a test's registry reset.
type cancelled struct {
	mu   sync.Mutex
	errs map[string]error
}

func (c *cancelled) fn(name string) context.CancelCauseFunc {
	return func(err error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.errs == nil {
			c.errs = map[string]error{}
		}
		if c.errs[name] == nil {
			c.errs[name] = err
		}
	}
}

func (c *cancelled) evicted(name string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return errors.Is(c.errs[name], errEvicted)
}

func (c *cancelled) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.errs)
}

// settledRun starts a tunnel's copy a tick ago (settled): its window part
// counts by its writes alone from now on.
func settledRun(t *tunnels, tm *tunnelMem, out net.Conn) {
	t.run(tm, out)
	t.mu.Lock()
	defer t.mu.Unlock()
	tm.ran -= int64(settled)
	t.setCountLocked(tm, t.countsLocked(tm, mono()))
}

// blocked makes a running tunnel's write to the destination (up) or to the
// client blocked for d.
func blocked(t *tunnels, tm *tunnelMem, up bool, d time.Duration) {
	settledRun(t, tm, nil)
	since := mono() - int64(d)
	if up {
		tm.up.Store(since)
	} else {
		tm.down.Store(since)
	}
}

// The charge: F a tunnel, its window part while pending or blocked on its
// upload, all of a connection's within the connection's window; a
// download blocked, an idle tunnel and an evicted one charge no window.
func TestTunnelCharge(t *testing.T) {
	tn, _ := testTunnels(1 << 30)
	var c cancelled
	conn := new(int)
	var list []*tunnelMem
	for i := range 6 {
		list = append(list, tn.admit("u5", conn, false, c.fn(string(rune('a'+i)))))
	}
	if got, want := tn.stats().Charge, int64(6*tunnelCost+site.ConnWindow); got != want {
		t.Fatalf("6 pending on one connection: %d, want %d", got, want)
	}
	// On no connection known, each its own.
	alone := tn.admit("u5", nil, false, c.fn("alone"))
	if got, want := tn.stats().Charge, int64(7*tunnelCost+site.ConnWindow+site.StreamWindow); got != want {
		t.Fatalf("one more on its own: %d, want %d", got, want)
	}
	tn.leave(alone)
	// Running over HTTP/2: the window part counted until settled, then
	// by the writes alone.
	for _, tm := range list {
		tn.run(tm, nil)
	}
	if got, want := tn.stats().Charge, int64(6*tunnelCost+site.ConnWindow); got != want {
		t.Fatalf("running, not settled: %d, want %d", got, want)
	}
	for _, tm := range list {
		settledRun(tn, tm, nil)
	}
	if got := tn.stats().Charge; got != 6*tunnelCost {
		t.Fatalf("running, idle: %d", got)
	}
	blocked(tn, list[0], true, time.Millisecond)
	blocked(tn, list[1], false, time.Hour)
	tn.snapshot()
	if got, want := tn.stats().Charge, int64(6*tunnelCost+site.StreamWindow); got != want {
		t.Fatalf("one upload blocked, one download: %d, want %d", got, want)
	}
	tn.evict([]*tunnelMem{list[0]})
	if got := tn.stats().Charge; got != 5*tunnelCost || !c.evicted("a") || tn.stats().Evicted != 1 {
		t.Fatalf("evicted: %d, %+v", got, tn.stats())
	}
	// Not counted again, and its end takes nothing more off.
	tn.snapshot()
	tn.evict([]*tunnelMem{list[0]})
	tn.leave(list[0])
	if got := tn.stats().Charge; got != 5*tunnelCost || tn.stats().Evicted != 1 {
		t.Fatalf("after its end: %d, %+v", got, tn.stats())
	}
	for _, tm := range list[1:] {
		tn.leave(tm)
	}
	if st := tn.stats(); st.Charge != 0 || len(tn.users) != 0 || len(tn.groups) != 0 || len(tn.all) != 0 {
		t.Fatalf("all ended: %+v, %d users, %d groups", st, len(tn.users), len(tn.groups))
	}
}

// HTTP/3: h3Packets times the stream's window within the connection's,
// all of a connection's within h3Packets times its window, the window as
// it grew by the hook; the hook stops at the budget and under pressure,
// and forgets a connection once it ends.
func TestTunnelChargeH3(t *testing.T) {
	tn, _ := testTunnels(64 << 20)
	conn := new(int)
	a := tn.admit("u5", conn, true, func(error) {})
	b := tn.admit("u5", conn, true, func(error) {})
	if got, want := tn.stats().Charge, int64(2*tunnelCost+h3Packets*h3ConnWindow); got != want {
		t.Fatalf("2 pending: %d, want %d", got, want)
	}
	done := make(chan struct{})
	if !tn.grow(conn, done, 1<<20) {
		t.Fatal("under the budget: the window did not grow")
	}
	tn.snapshot()
	win := int64(h3ConnWindow + 1<<20)
	if got, want := tn.stats().Charge, 2*tunnelCost+min(2*h3Packets*min(h3StreamWindowMax, win), h3Packets*win); got != want {
		t.Fatalf("grown: %d, want %d", got, want)
	}
	tn.pressure.Store(true)
	if tn.grow(conn, done, 1<<20) {
		t.Fatal("under pressure: the window grew")
	}
	tn.pressure.Store(false)
	tn.budget = tn.stats().Charge
	if tn.grow(conn, done, 1<<20) {
		t.Fatal("at the budget: the window grew")
	}
	close(done)
	eventually(t, "the ended connection's grant stays", func() bool {
		tn.mu.Lock()
		defer tn.mu.Unlock()
		return len(tn.grants) == 0
	})
	// Its streams' charge comes down with it, not at their next change.
	if got, want := tn.stats().Charge, int64(2*tunnelCost+h3Packets*h3ConnWindow); got != want {
		t.Fatalf("the connection ended: %d, want %d", got, want)
	}
	// Running and idle, their uploads not ended: the connection's window
	// (out of order data, unseen); ended, F alone.
	tn.run(a, nil)
	tn.run(b, nil)
	if got, want := tn.stats().Charge, 2*tunnelCost+int64(h3ConnWindow); got != want {
		t.Fatalf("idle: %d, want %d", got, want)
	}
	tn.uploaded(a)
	if got, want := tn.stats().Charge, 2*tunnelCost+int64(h3ConnWindow); got != want {
		t.Fatalf("one upload ended: %d, want %d", got, want)
	}
	tn.uploaded(b)
	if got := tn.stats().Charge; got != 2*tunnelCost {
		t.Fatalf("both ended: %d", got)
	}
	tn.leave(a)
	tn.leave(b)
}

// The budget's first mark: at B a user at its fair share is refused, one
// under it is not; under B nobody is.
func TestTunnelAdmit(t *testing.T) {
	const b = 16 << 20 // shares of 2 MiB
	tn, _ := testTunnels(b)
	n := 0
	for ; tn.admit("u5", nil, false, func(error) {}) != nil; n++ {
		if n > 100 {
			t.Fatal("never refused")
		}
	}
	// Admitted while the charge was under B: the last one took it over.
	if per := int64(tunnelCost + site.StreamWindow); int64(n) != (b+per-1)/per || tn.stats().Refused != 1 {
		t.Fatalf("%d admitted, %+v", n, tn.stats())
	}
	if tn.admit("u6", nil, false, func(error) {}) == nil {
		t.Fatal("a user under its share refused")
	}
	// Under pressure the same, below B too.
	tn2, _ := testTunnels(b)
	tn2.pressure.Store(true)
	tn2.admit("u5", nil, false, func(error) {})
	if tn2.admit("u5", nil, false, func(error) {}) != nil || tn2.admit("u6", nil, false, func(error) {}) == nil {
		t.Fatal("under pressure: the user at its share admitted, or one under it refused")
	}
}

// The budget of a unit as rayctl apply sizes it: half of what the less of
// memory.high and 15/16 of memory.max leaves past processCost; without a
// limit an eighth of the host, 32 MiB to 2 GiB. The arithmetic for 512
// MiB, 1 GiB and 4 GiB hosts is in TestMemoryBudgetUnits (naive_test,
// with internal/deploy).
func TestMemoryBudgetNoLimit(t *testing.T) {
	for _, c := range []struct{ total, want int64 }{
		{0, 32 << 20}, {128 << 20, 32 << 20}, {1 << 30, 128 << 20}, {64 << 30, 2 << 30},
	} {
		if got := MemoryBudget(memLimits(0, 0, c.total)); got != c.want {
			t.Errorf("host %d MiB: %d MiB, want %d MiB", c.total>>20, got>>20, c.want>>20)
		}
	}
	if got := MemoryBudget(memLimits(100<<20, 0, 64<<30)); got != (100<<20/16*15-processCost)/2 {
		t.Errorf("a small limit on a large host: %d", got)
	}
}

// The floor: a base of processCost or less leaves no budget (none below
// zero), and the node is at it from the start: a user's first tunnel is
// admitted, its second is not, and the charge is no trigger of pressure.
func TestMemoryBudgetFloor(t *testing.T) {
	for _, c := range []struct{ maxBytes, high, want int64 }{
		{0, processCost, 0}, {0, processCost - 1, 0}, {0, 1 << 20, 0},
		{processCost / 15 * 16, 0, 0}, {0, processCost + 2, 1},
	} {
		if got := MemoryBudget(memLimits(c.maxBytes, c.high, 64<<30)); got != c.want {
			t.Errorf("max %d, high %d: %d, want %d", c.maxBytes, c.high, got, c.want)
		}
	}
	tn, _ := testTunnels(0)
	if tn.admit("u5", nil, false, func(error) {}) == nil || tn.admit("u6", nil, false, func(error) {}) == nil {
		t.Fatal("a user's first tunnel refused")
	}
	if tn.admit("u5", nil, false, func(error) {}) != nil || tn.stats().Refused != 1 {
		t.Fatalf("a user's second tunnel admitted: %+v", tn.stats())
	}
	tn.tick()
	if tn.pressure.Load() {
		t.Fatal("pressure from the charge over a budget of 0")
	}
}

// The marks of pressure: each trigger on at its first mark, off at its
// second; a round only while a signal is over its first mark, and as many
// resets as bring it under; after a round of the heap's the next waits for
// a GC cycle, the charge's does not.
func TestPressureMarks(t *testing.T) {
	const b = 64 << 20
	tn, f := testTunnels(b)
	var c cancelled
	for i := range 10 {
		tm := tn.admit("u5", nil, false, c.fn(string(rune('a'+i))))
		blocked(tn, tm, true, time.Duration(10-i)*time.Hour) // a the longest
	}
	const g = 1000 << 20
	f.set(func(s *memSignals) { s.limit, s.live, s.cycles = g, g*85/100-1, 1 })
	tn.tick()
	if tn.pressure.Load() || c.count() != 0 {
		t.Fatalf("under the mark: pressure %v, %d reset", tn.pressure.Load(), c.count())
	}
	// Over by a byte: one reset, the longest blocked.
	f.set(func(s *memSignals) { s.live = g * 85 / 100 })
	f.set(func(s *memSignals) { s.live++ })
	tn.tick()
	if !tn.pressure.Load() || c.count() != 1 || !c.evicted("a") {
		t.Fatalf("over the mark: pressure %v, %v", tn.pressure.Load(), c.errs)
	}
	// No GC since: none; one cycle from the look after the round is not
	// enough either (it may have marked before the tunnels went).
	tn.tick()
	f.set(func(s *memSignals) { s.cycles++ })
	tn.tick()
	if c.count() != 1 {
		t.Fatalf("before two GCs: %v", c.errs)
	}
	// Two, and the heap still over: one more.
	f.set(func(s *memSignals) { s.cycles++ })
	tn.tick()
	if c.count() != 2 || !c.evicted("b") {
		t.Fatalf("after two GCs: %v", c.errs)
	}
	// Between the marks: pressure stays, nothing reset.
	f.set(func(s *memSignals) { s.live, s.cycles = g*80/100, s.cycles+1 })
	tn.tick()
	if !tn.pressure.Load() || c.count() != 2 {
		t.Fatalf("between the marks: pressure %v, %v", tn.pressure.Load(), c.errs)
	}
	f.set(func(s *memSignals) { s.live = g * 70 / 100 })
	tn.tick()
	if tn.pressure.Load() {
		t.Fatal("at the second mark: still on")
	}
	// The goal against the throttle: the goal within the Go limit.
	f.set(func(s *memSignals) { s.goal, s.throttle, s.stacks, s.sock = 2*g, g+g/2, g/20, g/20 })
	tn.tick() // min(goal, limit) + stacks + sock = 1.1 g, of 1.5 g: 73 %
	if tn.pressure.Load() {
		t.Fatal("the goal under its mark")
	}
	f.set(func(s *memSignals) { s.throttle, s.cycles = g*11/10*100/95, s.cycles+2 })
	tn.tick() // 95 %, over by a little
	if !tn.pressure.Load() || c.count() != 3 {
		t.Fatalf("the goal over its mark: pressure %v, %v", tn.pressure.Load(), c.errs)
	}
	f.set(func(s *memSignals) { s.throttle = g * 130 / 100 })
	tn.tick() // 84.6 %
	if tn.pressure.Load() {
		t.Fatal("the goal at its second mark: still on")
	}
	// The charge: 7 blocked uploads left, 7 × (F + 2 MiB) ≈ 14.7 MiB.
	tn.budget = 9 << 20 // on at 13.5 MiB
	tn.tick()
	if !tn.pressure.Load() || c.count() != 4 {
		t.Fatalf("the charge over its mark: pressure %v, %v", tn.pressure.Load(), c.errs)
	}
	// Its rounds do not wait for a GC: 6 left, 12.6 MiB, under; a lower
	// budget brings it over again at once.
	tn.budget = 8 << 20 // on at 12 MiB, off at 10 MiB
	tn.tick()
	if c.count() != 5 {
		t.Fatalf("the charge's next round: %v", c.errs)
	}
	tn.tick() // 5 × 2.1 MiB = 10.5 MiB: between the marks
	if !tn.pressure.Load() || c.count() != 5 {
		t.Fatalf("the charge between its marks: pressure %v, %v", tn.pressure.Load(), c.errs)
	}
	tn.budget = 9 << 20 // off at 11.25 MiB
	tn.tick()
	if tn.pressure.Load() {
		t.Fatal("the charge under its second mark: still on")
	}
}

// The order of a round: the users over their share, the largest first;
// of each, its streams blocked past the grace, the longest first, then its
// pending and those blocked less only at twice its share; once no stream
// past the grace is left with a user over its share, theirs; the users
// under their share last, only their streams past the grace. An idle
// stream never.
func TestEvictOrder(t *testing.T) {
	const b = 64 << 20 // shares of 8 MiB
	tn, _ := testTunnels(b)
	names := map[*tunnelMem]string{}
	add := func(user, name string, state func(*tunnelMem)) {
		tm := tn.admit(user, nil, false, func(error) {})
		names[tm] = name
		state(tm)
	}
	stuck := func(d time.Duration) func(*tunnelMem) {
		return func(tm *tunnelMem) { blocked(tn, tm, true, d) }
	}
	stuckDown := func(d time.Duration) func(*tunnelMem) {
		return func(tm *tunnelMem) { blocked(tn, tm, false, d) }
	}
	pending := func(*tunnelMem) {}
	idle := func(tm *tunnelMem) { settledRun(tn, tm, nil) }
	// u2: 8 streams, some 16.8 MiB, twice its share.
	add("u2", "u2-stuck", stuck(time.Minute))
	add("u2", "u2-slow", stuck(time.Millisecond))
	for range 6 {
		add("u2", "u2-pending", pending)
	}
	// u1: 5 streams, some 8.5 MiB: over its share, under twice.
	add("u1", "u1-stuck-short", stuck(time.Minute))
	add("u1", "u1-stuck-long", stuck(time.Hour))
	add("u1", "u1-slow", stuck(time.Millisecond))
	add("u1", "u1-pending", pending)
	add("u1", "u1-idle", idle)
	// u3: under its share.
	add("u3", "u3-stuck-down", stuckDown(time.Minute))
	add("u3", "u3-slow", stuck(time.Millisecond))
	add("u3", "u3-idle", idle)
	var got []string
	p, _, _ := pick(tn.snapshot(), 1<<40, 0)
	for _, tm := range p {
		got = append(got, names[tm])
	}
	want := []string{"u2-stuck", "u2-pending", "u2-pending", "u2-pending", "u2-pending", "u2-pending", "u2-pending", "u2-slow",
		"u1-stuck-long", "u1-stuck-short", "u1-pending", "u1-slow", "u3-stuck-down"}
	if len(got) != len(want) {
		t.Fatalf("picked %v\nwant %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("picked %v\nwant %v", got, want)
		}
	}
	// What is wanted bounds the round: u2's stuck one frees F and its
	// window part.
	if p, freed, _ := pick(tn.snapshot(), tunnelCost+site.StreamWindow, 0); len(p) != 1 || names[p[0]] != "u2-stuck" || freed != tunnelCost+site.StreamWindow {
		t.Fatalf("one wanted: %d picked", len(p))
	}
	// At most evictRound a round.
	tn2, _ := testTunnels(b)
	for range evictRound + 10 {
		blocked(tn2, tn2.admit("u9", nil, false, func(error) {}), true, time.Hour)
	}
	if p, _, _ := pick(tn2.snapshot(), 1<<40, 0); len(p) != evictRound {
		t.Fatalf("%d in a round", len(p))
	}
}

// memServer is a naive server for u5 (pw) and u6 (other) whose
// destinations are the test's (memDial), over the test's transport, its
// tunnels' budget b and readings the test's; connect opens a tunnel.
func memServer(t *testing.T, b int64, o ...clientOpts) (*Server, *fakeSignals, func(password, target string) (*http.Response, *io.PipeWriter)) {
	t.Helper()
	h, f, try := memServerTry(t, b, o...)
	return h, f, mustConnect(t, try)
}

// mustConnect is try for a test that takes no error.
func mustConnect(t *testing.T, try func(password, target string) (*http.Response, *io.PipeWriter, error)) func(password, target string) (*http.Response, *io.PipeWriter) {
	return func(password, target string) (*http.Response, *io.PipeWriter) {
		t.Helper()
		resp, pw, err := try(password, target)
		if err != nil {
			t.Fatalf("CONNECT %s: %v", target, err)
		}
		return resp, pw
	}
}

// memServerTry is memServer whose connect gives the request's error.
func memServerTry(t *testing.T, b int64, o ...clientOpts) (*Server, *fakeSignals, func(password, target string) (*http.Response, *io.PipeWriter, error)) {
	t.Helper()
	return memServerDial(t, b, memDial(t), o...)
}

// memServerDial is memServerTry with destinations of the test's own.
func memServerDial(t *testing.T, b int64, dial func(ctx context.Context, network, addr string) (net.Conn, error), o ...clientOpts) (*Server, *fakeSignals, func(password, target string) (*http.Response, *io.PipeWriter, error)) {
	t.Helper()
	users := filepath.Join(t.TempDir(), "users.json")
	writeUsersNamed(t, users, map[string]string{"pw": "u5-ab12", "other": "u6"})
	answer, _ := site.Responder(site.Answer404, "")
	f := &fakeSignals{}
	h := &Server{Users: &Users{Path: users}, Answer: answer, Dial: dial, Log: slog.New(slog.DiscardHandler)}
	h.mem.budget, h.mem.read = b, f.read
	url, tr := serveOver(t, h, o...)
	return h, f, func(password, target string) (*http.Response, *io.PipeWriter, error) {
		pr, pw := io.Pipe()
		t.Cleanup(func() { pw.Close() })
		req, _ := http.NewRequest(http.MethodConnect, url, pr)
		req.Host = target
		req.Header.Set("Padding", paddingHeader())
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("niko:"+password)))
		resp, err := roundTrip(t, tr, req)
		if err == nil {
			t.Cleanup(func() { resp.Body.Close() })
		}
		return resp, pw, err
	}
}

// The destinations of memServer, by port: 1 takes nothing and sends
// nothing; 2 takes 8 KiB every 10 ms; 3 sends without an end; 4 echoes;
// 5 answers its dial only once memRelease is closed; 6 takes all it gets.
var memRelease = struct {
	sync.Mutex
	ch chan struct{}
}{ch: make(chan struct{})}

func memDial(t *testing.T) func(ctx context.Context, network, addr string) (net.Conn, error) {
	var held sync.Mutex
	var ends []net.Conn
	t.Cleanup(func() {
		held.Lock()
		defer held.Unlock()
		for _, c := range ends {
			c.Close()
		}
	})
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		_, port, _ := net.SplitHostPort(addr)
		if port == "5" {
			memRelease.Lock()
			ch := memRelease.ch
			memRelease.Unlock()
			select {
			case <-ch:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		c, s := net.Pipe()
		held.Lock()
		ends = append(ends, s)
		held.Unlock()
		switch port {
		case "2":
			go func() {
				buf := make([]byte, 8<<10)
				for {
					if _, err := io.ReadFull(s, buf); err != nil {
						return
					}
					time.Sleep(10 * time.Millisecond)
				}
			}()
		case "3":
			go func() {
				buf := make([]byte, 32<<10)
				for {
					if _, err := s.Write(buf); err != nil {
						return
					}
				}
			}()
		case "4":
			go func() { _, _ = io.Copy(s, s) }()
		case "6":
			go func() { _, _ = io.Copy(io.Discard, s) }()
		}
		return c, nil
	}
}

// pump writes to the tunnel's upload until it fails.
func pump(w io.Writer) {
	go func() {
		ps := ClientStream(nil, w)
		buf := make([]byte, 16<<10)
		for {
			if _, err := ps.Write(buf); err != nil {
				return
			}
		}
	}()
}

// ended reads the tunnel's download until it ends, within d: its error,
// or errStillOpen.
func ended(body io.Reader, d time.Duration) error {
	got := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, body)
		got <- err
	}()
	select {
	case err := <-got:
		return err
	case <-time.After(d):
		return errStillOpen
	}
}

var errStillOpen = errors.New("still open")

// Over HTTP/2 and HTTP/3: tunnels waiting for their dial are charged their
// window part, a connection's within its window; once the copy runs (over
// HTTP/2 settled, at a look of the scanner), an idle tunnel is charged F
// alone.
func TestTunnelChargePendingOver(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		memRelease.Lock()
		memRelease.ch = make(chan struct{})
		release := memRelease.ch
		memRelease.Unlock()
		h, _, connect := memServer(t, 1<<30)
		var resps []*http.Response
		for range 6 {
			resp, _ := connect("pw", "192.0.2.1:5")
			resps = append(resps, resp)
		}
		w, limit := int64(site.StreamWindow), int64(site.ConnWindow)
		if protoOf(t) == "h3" {
			w, limit = h3Packets*h3ConnWindow, h3Packets*h3ConnWindow
		}
		want := 6*tunnelCost + min(6*w, limit)
		eventually(t, "pending tunnels not charged", func() bool { return h.MemoryStats().Charge == want })
		close(release)
		idle := int64(6 * tunnelCost)
		if protoOf(t) == "h3" {
			idle += h3ConnWindow // the connection's, while uploads are open
		}
		eventually(t, "running tunnels charged more than F", func() bool { h.tunnels().snapshot(); return h.MemoryStats().Charge == idle })
		for _, r := range resps {
			r.Body.Close()
		}
		eventually(t, "ended tunnels still charged", func() bool { return h.MemoryStats().Charge == 0 })
	})
}

// At the budget a user at its share gets 429 before any 200, counted as
// the limits' "memory", with naive's padding; another user under its
// share connects. A burst of 600 CONNECTs does not slip past the check:
// each is weighed after the one before is charged.
func TestTunnelBudgetOver(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		memRelease.Lock()
		memRelease.ch = make(chan struct{})
		release := memRelease.ch
		memRelease.Unlock()
		defer close(release)
		const b = 16 << 20
		h, _, connect := memServer(t, b)
		var wg sync.WaitGroup
		var admitted, refused atomic.Int32
		// At most 200 in flight, under a connection's 250 streams. With
		// 600 at once, under -race on one CPU (as on CI) a client
		// connection was lost about once in 20 runs, with every stream on
		// it ("unexpected EOF", some 100), while the budget's counts were
		// right; past 250 Go's client dials connections of its own, and
		// the loss was never seen with 200 (40 runs). Not pinned down
		// further: what this test checks is the budget, not a burst past
		// a connection's streams.
		inFlight := make(chan struct{}, 200)
		for range 600 {
			inFlight <- struct{}{}
			wg.Go(func() {
				defer func() { <-inFlight }()
				resp, _ := connect("pw", "192.0.2.1:5")
				switch resp.StatusCode {
				case http.StatusOK:
					admitted.Add(1)
				case http.StatusTooManyRequests:
					if resp.Header.Get("Padding") == "" {
						t.Error("a 429 without the Padding header")
					}
					refused.Add(1)
				default:
					t.Errorf("CONNECT: %s", resp.Status)
				}
			})
		}
		wg.Wait()
		st := h.MemoryStats()
		w := int64(site.StreamWindow)
		if protoOf(t) == "h3" {
			w = h3Packets * h3ConnWindow
		}
		// Each admitted while the charge was under B: past it by one
		// tunnel's at most.
		if admitted.Load() == 0 || refused.Load() == 0 || st.Charge >= b+tunnelCost+w || st.Refused != int64(refused.Load()) {
			t.Fatalf("%d admitted, %d refused, %+v", admitted.Load(), refused.Load(), st)
		}
		if got := h.Refused()["u5"][refusedMemory]; got != int64(refused.Load()) {
			t.Fatalf("counted %d", got)
		}
		if resp, _ := connect("other", "192.0.2.1:4"); resp.StatusCode != http.StatusOK {
			t.Fatalf("a user under its share: %s", resp.Status)
		}
	})
}

// Under pressure, an idle tunnel is charged F (and over HTTP/3 the
// connection's window). Over HTTP/2 it is never reset, however long idle
// and whatever its user's share. Over HTTP/3 it stays while its upload's
// read has waited less than the grace; past it, under the heap's pressure
// with no user over its share left to give, it is the last stage's
// (pick), and its client sees a reset.
func TestIdleTunnelsStay(t *testing.T) {
	g := evictGrace
	evictGrace = 100 * time.Millisecond
	t.Cleanup(func() { evictGrace = g })
	overProtos(t, func(t *testing.T) {
		h3 := protoOf(t) == "h3"
		h, f, connect := memServer(t, 1<<30)
		var tunnels []*paddedStream
		for range 3 {
			resp, pw := connect("pw", "192.0.2.1:4")
			tunnels = append(tunnels, &paddedStream{r: resp.Body, w: pw})
		}
		want := int64(3 * tunnelCost)
		if h3 {
			want += h3ConnWindow // the connection's, while uploads are open
		} else {
			// HTTP/2's idle tunnels stay over the user's share too, the
			// charge past 1.5 B.
			h.mem.mu.Lock()
			h.mem.budget = 64 << 10
			h.mem.mu.Unlock()
		}
		// Over HTTP/2 once settled, at a look of the scanner.
		eventually(t, "not F each", func() bool { h.tunnels().snapshot(); return h.MemoryStats().Charge == want })
		f.set(func(s *memSignals) { s.limit, s.live, s.cycles = 100<<20, 100<<20, 1 })
		echo := func(what string) {
			t.Helper()
			for _, p := range tunnels {
				if _, err := p.Write([]byte("ping")); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, 4)
				if _, err := io.ReadFull(p, buf); err != nil || string(buf) != "ping" {
					t.Fatalf("an idle tunnel %s: %q %v", what, buf, err)
				}
			}
		}
		if h3 {
			// Within the grace: none.
			h.tunnels().tick()
			if st := h.MemoryStats(); !st.Pressure || st.Evicted != 0 {
				t.Fatalf("HTTP/3, within the grace: %+v", st)
			}
			echo("within the grace")
		}
		time.Sleep(3 * evictGrace)
		for range 3 {
			h.tunnels().tick()
			f.set(func(s *memSignals) { s.cycles += 2 })
		}
		st := h.MemoryStats()
		if !h3 {
			if !st.Pressure || st.Evicted != 0 {
				t.Fatalf("idle HTTP/2 tunnels under pressure: %+v", st)
			}
			echo("after the rounds")
			return
		}
		if st.Evicted != 3 {
			t.Fatalf("HTTP/3, past the grace: %+v", st)
		}
		for _, p := range tunnels {
			if _, err := io.ReadFull(p, make([]byte, 1)); !serverReset(t, err) {
				t.Fatalf("an idle HTTP/3 tunnel reset: %v", err)
			}
		}
	})
}

// Under pressure the stream that has been blocked longest of the user over
// its share is reset (the client sees a reset, not an end); a slow stream
// of the same user that moves stays, and so does the paused download of a
// user under its share while the one over it has streams to give. A
// reader that takes a trickle is reset at the next round. Without
// pressure a stream blocked far past the grace stays.
func TestPressureEvicts(t *testing.T) {
	g := evictGrace
	evictGrace = 300 * time.Millisecond
	t.Cleanup(func() { evictGrace = g })
	overProtos(t, func(t *testing.T) {
		// The client's stream window ends halfway into the download's
		// second frame (32 KiB and its padding, paddingFrames), whatever the
		// padding: the trickle's write stays blocked with 16 KiB to go,
		// minutes at its pace. At 64 KiB it ended 6 to 516 bytes short of
		// that frame's end, as the padding fell: the trickle let the write
		// through after 0.1 to 10 s, and one done within the grace before
		// the round was a stream slow, not stuck, the slow upload reset in
		// its place.
		h, f, connect := memServer(t, 16<<20, clientOpts{window: 48 << 10, connWindow: 1 << 20})
		// u5: an upload its destination does not take, one it takes
		// slowly, a download read a byte at a time.
		stuck, stuckUp := connect("pw", "192.0.2.1:1")
		pump(stuckUp)
		slow, slowUp := connect("pw", "192.0.2.1:2")
		pump(slowUp)
		trickle, _ := connect("pw", "192.0.2.1:3")
		trickleEnd := make(chan error, 1)
		var drain atomic.Bool // what the client holds read at once: the reset comes after it
		go func() {
			b := make([]byte, 1)
			for {
				if _, err := trickle.Body.Read(b); err != nil {
					trickleEnd <- err
					return
				}
				if !drain.Load() {
					time.Sleep(20 * time.Millisecond)
				}
			}
		}()
		// u6: a download it does not read.
		paused, _ := connect("other", "192.0.2.1:3")
		time.Sleep(4 * evictGrace)
		// No pressure: all stay, however long blocked.
		h.tunnels().tick()
		if st := h.MemoryStats(); st.Pressure || st.Evicted != 0 {
			t.Fatalf("without pressure: %+v", st)
		}
		const gl = 1000 << 20
		f.set(func(s *memSignals) { s.limit, s.live, s.cycles = gl, gl*85/100+1, 1 })
		h.tunnels().tick()
		if st := h.MemoryStats(); !st.Pressure || st.Evicted != 1 {
			t.Fatalf("under pressure: %+v", st)
		}
		if err := ended(stuck.Body, 5*time.Second); !serverReset(t, err) {
			t.Fatalf("the stuck upload: %v, want a reset", err)
		}
		// No GC since: no round.
		h.tunnels().tick()
		if st := h.MemoryStats(); st.Evicted != 1 {
			t.Fatalf("before a GC: %+v", st)
		}
		f.set(func(s *memSignals) { s.cycles += 2 })
		h.tunnels().tick()
		if st := h.MemoryStats(); st.Evicted != 2 {
			t.Fatalf("after a GC: %+v", st)
		}
		drain.Store(true)
		select {
		case err := <-trickleEnd:
			if !serverReset(t, err) {
				t.Fatalf("the trickle: %v, want a reset", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the trickle reader was not reset")
		}
		if err := ended(paused.Body, 100*time.Millisecond); !errors.Is(err, errStillOpen) {
			t.Fatalf("the paused download of a user under its share: %v", err)
		}
		if err := ended(slow.Body, 100*time.Millisecond); !errors.Is(err, errStillOpen) {
			t.Fatalf("the slow upload: %v", err)
		}
		if got := h.MemoryStats().Evicted; got != 2 {
			t.Fatalf("%d reset", got)
		}
	})
}

// An HTTP/3 stream whose upload's read waits (what came out of order may
// sit in QUIC's packets) is reset under pressure only from a user over its
// share, after its pending and blocked streams and every other user's over
// its share, and before a user under its share; an idle HTTP/2 stream
// never, an idle HTTP/3 one of a user within its share never.
func TestEvictReading(t *testing.T) {
	const b = 64 << 20 // shares of 8 MiB
	tn, _ := testTunnels(b)
	names := map[*tunnelMem]string{}
	add := func(user, name string, conn any, h3 bool, state func(*tunnelMem)) {
		tm := tn.admit(user, conn, h3, func(error) {})
		names[tm] = name
		state(tm)
	}
	reading := func(d time.Duration) func(*tunnelMem) {
		return func(tm *tunnelMem) { settledRun(tn, tm, nil); tm.rd.Store(mono() - int64(d)) }
	}
	c1, c2 := new(int), new(int)
	// u1, over HTTP/3: 8.25 MiB of the connection's window and 4 F.
	add("u1", "u1-stuck", c1, true, func(tm *tunnelMem) { blocked(tn, tm, true, time.Minute) })
	add("u1", "u1-read-short", c1, true, reading(time.Minute))
	add("u1", "u1-read-long", c1, true, reading(time.Hour))
	add("u1", "u1-read-young", c1, true, reading(time.Millisecond))
	// u4, over HTTP/2: 4 stuck uploads and an idle one reading.
	for range 4 {
		add("u4", "u4-stuck", nil, false, func(tm *tunnelMem) { blocked(tn, tm, true, time.Minute) })
	}
	add("u4", "u4-idle", nil, false, reading(time.Hour))
	// u2 within its share, over HTTP/3; u3 within it, over HTTP/2.
	add("u2", "u2-read", c2, true, reading(time.Hour))
	add("u2", "u2-stuck-down", c2, true, func(tm *tunnelMem) { blocked(tn, tm, false, time.Minute) })
	add("u3", "u3-idle", nil, false, reading(time.Hour))
	for _, c := range []struct {
		heap int64 // the heap's and the sockets' part of what is wanted
		want []string
	}{
		// The charge's alone: of the users within their share only what
		// stands.
		{0, []string{"u1-stuck", "u4-stuck", "u4-stuck", "u4-stuck", "u4-stuck", "u1-read-long", "u1-read-short", "u2-stuck-down"}},
		// The heap's: their HTTP/3 streams reading too.
		{1 << 40, []string{"u1-stuck", "u4-stuck", "u4-stuck", "u4-stuck", "u4-stuck", "u1-read-long", "u1-read-short", "u2-stuck-down", "u2-read"}},
	} {
		p, _, _ := pick(tn.snapshot(), 1<<40, c.heap)
		var got []string
		for _, tm := range p {
			got = append(got, names[tm])
		}
		if !slices.Equal(got, c.want) {
			t.Fatalf("heap %d: picked %v\nwant %v", c.heap, got, c.want)
		}
	}
}

// Under the heap's pressure, with no user over its share left to give,
// the users within it give their HTTP/3 streams that wait in their
// upload's read, the largest charge first: a smaller user's stay while the
// larger one has some. The charge's pressure alone takes none of them.
func TestEvictReadingWithinShare(t *testing.T) {
	tn, f := testTunnels(1 << 30) // shares of 128 MiB
	var c cancelled
	add := func(user, name string) {
		conn := new(int) // a connection each: its window each
		tm := tn.admit(user, conn, true, c.fn(name))
		tn.run(tm, nil)
		tm.rd.Store(mono() - int64(time.Hour))
	}
	for i := range 6 {
		add("u1", "u1-"+strconv.Itoa(i))
	}
	for i := range 2 {
		add("u2", "u2-"+strconv.Itoa(i))
	}
	// u0 over its share with nothing to give: idle HTTP/2 tunnels.
	for range 700 {
		settledRun(tn, tn.admit("u0", nil, false, c.fn("u0")), nil)
	}
	// The charge's pressure: 1.5 B, u1 and u2 within their share.
	tn.budget = 44 << 20
	tn.tick()
	if !tn.pressure.Load() || c.count() != 0 {
		t.Fatalf("the charge's pressure: %v, %v", tn.pressure.Load(), c.errs)
	}
	// The heap's, three streams' worth over: u1's, the larger.
	tn.budget = 1 << 30
	per := int64(tunnelCost + h3ConnWindow)
	const g = 1000 << 20
	f.set(func(s *memSignals) { s.limit, s.live, s.cycles = g, g*85/100+3*per-1, 1 })
	tn.tick()
	if c.count() != 3 {
		t.Fatalf("the heap's pressure: %v", c.errs)
	}
	for name := range c.errs {
		if !strings.HasPrefix(name, "u1-") {
			t.Fatalf("a smaller user's reset first: %v", c.errs)
		}
	}
}

// The wait for a GC after a round of the heap's, both ways: two cycles
// from the look after the round, unless the sockets alone grew past what
// the round reckoned to free.
func TestPressureGCWait(t *testing.T) {
	tn, f := testTunnels(1 << 30)
	var c cancelled
	for i := range 10 {
		blocked(tn, tn.admit("u5", nil, false, c.fn(string(rune('a'+i)))), true, time.Duration(10-i)*time.Hour)
	}
	const g = 1000 << 20
	f.set(func(s *memSignals) { s.limit, s.live, s.cycles = g, g*85/100+1, 1 })
	tn.tick()
	if c.count() != 1 {
		t.Fatalf("the round: %v", c.errs)
	}
	tn.tick() // the look after it: no GC, the sockets as they were
	if c.count() != 1 {
		t.Fatalf("before a GC: %v", c.errs)
	}
	// The sockets grew by more than the round freed: a round now.
	f.set(func(s *memSignals) { s.sock = 4 << 20 })
	tn.tick()
	if c.count() != 2 {
		t.Fatalf("the sockets past it: %v", c.errs)
	}
	// What both rounds freed covers it: none, until two cycles from the
	// look after.
	tn.tick()
	f.set(func(s *memSignals) { s.cycles++ })
	tn.tick()
	if c.count() != 2 {
		t.Fatalf("one cycle: %v", c.errs)
	}
	f.set(func(s *memSignals) { s.cycles++ })
	tn.tick()
	if c.count() != 4 { // fresh: 4 MiB over, two of 2.1 MiB
		t.Fatalf("two cycles: %v", c.errs)
	}
}

// A pending stream reset under pressure, while it waits for its dial or
// for its attempt's token, is a reset at the client, never an answer; one
// whose wait ends as its user is revoked too. Neither counts as a refusal
// of the rate.
func TestEvictPending(t *testing.T) {
	overProtos(t, func(t *testing.T) {
		memRelease.Lock()
		memRelease.ch = make(chan struct{})
		release := memRelease.ch
		memRelease.Unlock()
		defer close(release)
		h, _, try := memServerTry(t, 1<<30)
		evictAll := func() {
			h.mem.mu.Lock()
			var list []*tunnelMem
			for tm := range h.mem.all {
				list = append(list, tm)
			}
			h.mem.mu.Unlock()
			h.mem.evict(list)
		}
		// During the dial: after the 200 (no niko-ack).
		resp, _, err := try("pw", "192.0.2.1:5")
		if err != nil {
			t.Fatal(err)
		}
		eventually(t, "not registered", func() bool { return h.MemoryStats().Charge > 0 })
		evictAll()
		if err := ended(resp.Body, 5*time.Second); !serverReset(t, err) {
			t.Fatalf("during the dial: %v, want a reset", err)
		}
		// During the token's wait: before any answer.
		// The limiter's clock stands still: on the real one the half
		// token fills in 1/60 s, and a slow stream (h3 under -race) then
		// takes a whole one without waiting, and nothing ends the wait.
		waiting := make(chan struct{}, 1)
		h.lim.mu.Lock()
		frozen := time.Now()
		h.lim.now = func() time.Time { return frozen }
		h.lim.userLocked("u5", frozen).attempts = bucket{0.5, frozen}
		h.lim.sleep = func(ctx context.Context, _ time.Duration) error {
			waiting <- struct{}{}
			<-ctx.Done()
			return ctx.Err()
		}
		h.lim.mu.Unlock()
		for _, end := range []string{"evicted", "revoked"} {
			got := make(chan error, 1)
			go func() {
				_, _, err := try("pw", "192.0.2.1:4")
				got <- err
			}()
			select {
			case <-waiting:
			case err := <-got:
				t.Fatalf("%s: the stream did not wait for its token: %v", end, err)
			case <-time.After(10 * time.Second):
				t.Fatalf("%s: the stream never waited for its token", end)
			}
			if end == "evicted" {
				evictAll()
			} else {
				writeUsersNamed(t, h.Users.Path, map[string]string{"other": "u6", "more": "u7-ab"})
				h.Users.mu.Lock()
				h.Users.reload()
				h.Users.mu.Unlock()
			}
			select {
			case err := <-got:
				if !serverReset(t, err) {
					t.Fatalf("%s while it waits for its token: %v, want a reset", end, err)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("%s while it waits for its token: no end", end)
			}
		}
		if st, rate := h.MemoryStats(), h.Refused()["u5"][refusedRate]; st.Evicted != 2 || rate != 0 {
			t.Fatalf("%+v, %d refusals of the rate", st, rate)
		}
	})
}

// The sockets' memory a round freed shows in the fresh sock already: with
// the sockets alone over the mark, a round each look, the heap reckoned as
// the round saw it. With the heap over and no GC, a round within
// memWaitLooks looks all the same.
func TestPressureWaitSockets(t *testing.T) {
	const g = 1000 << 20
	tn, f := testTunnels(1 << 30)
	var c cancelled
	for i := range 300 {
		blocked(tn, tn.admit("u5", nil, false, c.fn(strconv.Itoa(i))), false, time.Hour)
	}
	// The heap at half, the sockets over by 50 MiB: 64 a look, F each.
	f.set(func(s *memSignals) { s.limit, s.live, s.sock, s.cycles = g, g/2, g*35/100+50<<20, 1 })
	for look := 1; look <= 4; look++ {
		tn.tick()
		if c.count() != 64*look {
			t.Fatalf("look %d: %d reset, want %d", look, c.count(), 64*look)
		}
	}
	// What a round weighed is not kept: no ended tunnel, no connection.
	for _, c := range tn.cands[:cap(tn.cands)] {
		if c != (memCand{}) {
			t.Fatal("a round's candidates kept past it")
		}
	}
	// The heap's, no GC: the round, then none until the fifth look after.
	tn2, f2 := testTunnels(1 << 30)
	var c2 cancelled
	for i := range 10 {
		blocked(tn2, tn2.admit("u5", nil, false, c2.fn(strconv.Itoa(i))), true, time.Hour)
	}
	f2.set(func(s *memSignals) { s.limit, s.live, s.cycles = g, g*85/100+1, 1 })
	tn2.tick()
	for look := 1; look <= memWaitLooks; look++ {
		tn2.tick()
		if want := 1 + look/memWaitLooks; c2.count() != want {
			t.Fatalf("look %d after the round: %d reset, want %d", look, c2.count(), want)
		}
	}
}

// An HTTP/3 upload that trickles, less than readMoved a grace, waits as an
// idle one does (a client may fill one gap of what it sent out of order at
// a time): the last stage's under the heap's pressure. One that moves
// readMoved a grace or more is not.
func TestTrickleUpload(t *testing.T) {
	g := evictGrace
	evictGrace = 300 * time.Millisecond
	t.Cleanup(func() { evictGrace = g })
	t.Run("h3", func(t *testing.T) {
		h, f, connect := memServer(t, 1<<30)
		write := func(w io.Writer, n int, every time.Duration) {
			go func() {
				ps := ClientStream(nil, w)
				buf := make([]byte, n)
				for {
					if _, err := ps.Write(buf); err != nil {
						return
					}
					time.Sleep(every)
				}
			}()
		}
		trickle, tw := connect("pw", "192.0.2.1:6")
		write(tw, 16, 20*time.Millisecond) // some 800 bytes a second
		moving, mw := connect("pw", "192.0.2.1:6")
		write(mw, 16<<10, 50*time.Millisecond) // some 320 KiB a second
		time.Sleep(3 * evictGrace)
		const gl = 1000 << 20
		f.set(func(s *memSignals) { s.limit, s.live, s.cycles = gl, gl*85/100+1, 1 })
		h.tunnels().tick()
		if st := h.MemoryStats(); st.Evicted != 1 {
			t.Fatalf("under the heap's pressure: %+v", st)
		}
		if err := ended(trickle.Body, 5*time.Second); !serverReset(t, err) {
			t.Fatalf("the trickle: %v, want a reset", err)
		}
		if err := ended(moving.Body, 100*time.Millisecond); !errors.Is(err, errStillOpen) {
			t.Fatalf("the moving upload: %v", err)
		}
	})
}

// Under the heap's pressure a user is weighed at admission with its HTTP/3
// connections' worst, h3Packets windows each with an upload open: within
// its share by the charge, over it so, its new CONNECT gets 429; without
// the heap's pressure it connects.
func TestAdmitWorstUnderPressure(t *testing.T) {
	t.Run("h3", func(t *testing.T) {
		h, f, try := memServerTry(t, 32<<20) // shares of 4 MiB
		if resp, _, err := try("pw", "192.0.2.1:4"); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("the first: %v %v", resp, err)
		}
		// F and a window: within; F and 11 windows: over.
		eventually(t, "not charged", func() bool { return h.MemoryStats().Charge == tunnelCost+h3ConnWindow })
		const gl = 1000 << 20
		f.set(func(s *memSignals) { s.limit, s.live, s.cycles = gl, gl*85/100, 1 })
		h.tunnels().tick()
		if resp, _, err := try("pw", "192.0.2.1:4"); err != nil || resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("under the heap's pressure: %v %v", resp, err)
		}
		if st := h.MemoryStats(); st.Evicted != 0 || st.Refused != 1 {
			t.Fatalf("%+v", st)
		}
		f.set(func(s *memSignals) { s.live = gl / 2 })
		h.tunnels().tick()
		if resp, _, err := try("pw", "192.0.2.1:4"); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("without it: %v %v", resp, err)
		}
	})
}

// Under the heap's pressure the HTTP/3 streams with an upload open of a
// user over its share by its worst are taken whatever their read stamps
// say (one may free 32 KiB of what waits out of order now and then), after
// its pending and blocked ones, before anything of a user within its
// share; without the heap's pressure they stay.
func TestEvictActiveUnderPressure(t *testing.T) {
	g := evictGrace
	evictGrace = 50 * time.Millisecond
	t.Cleanup(func() { evictGrace = g })
	tn, _ := testTunnels(64 << 20) // shares of 8 MiB
	var c cancelled
	// u1: three HTTP/3 connections, each moving 32 KiB a grace: its read
	// stamp restarted a moment ago. By the charge 2.6 MiB, by its worst
	// some 25 MiB.
	for i := range 3 {
		tm := tn.admit("u1", new(int), true, c.fn("u1-"+strconv.Itoa(i)))
		tn.run(tm, nil)
		tm.rd.Store(mono() - int64(time.Millisecond))
	}
	// u2: within its share, a download that stands.
	tm := tn.admit("u2", nil, false, c.fn("u2"))
	blocked(tn, tm, false, time.Hour)
	// The charge's pressure alone (a small budget): u1's stay.
	tn.budget = 1 << 20
	tn.tick()
	if !tn.pressure.Load() || c.evicted("u1-0") || c.evicted("u1-1") || c.evicted("u1-2") {
		t.Fatalf("the charge's pressure: %v", c.errs)
	}
	// The heap's: u1's three, the largest charge first, before u2's.
	tn2, f2 := testTunnels(64 << 20)
	var c2 cancelled
	for i := range 3 {
		tm := tn2.admit("u1", new(int), true, c2.fn("u1-"+strconv.Itoa(i)))
		tn2.run(tm, nil)
		tm.rd.Store(mono() - int64(time.Millisecond))
	}
	blocked(tn2, tn2.admit("u2", nil, false, c2.fn("u2")), false, time.Hour)
	const gl = 1000 << 20
	per := int64(tunnelCost + h3ConnWindow)
	f2.set(func(s *memSignals) { s.limit, s.live, s.cycles = gl, gl*85/100+3*per-1, 1 })
	tn2.tick()
	if c2.count() != 3 || c2.evicted("u2") {
		t.Fatalf("the heap's pressure: %v", c2.errs)
	}
}

// A burst of HTTP/2 CONNECTs whose copies have begun before the scanner
// looked (memory-v1 §5, «Учёт»): each is weighed with its stream window
// until a look a tick after its start sees its upload's write not
// blocked, so the first mark holds the burst at B by what the tunnels
// will hold, not at B over F of them (512 MiB, TEST: 53–79 admitted, the
// charge at 2 B). Over HTTP/3 nothing changes: a running stream there is
// charged its connection's window anyway, and pending ones 11 times it.
func TestTunnelBurstH2(t *testing.T) {
	const b = 16 << 20 // shares of 2 MiB
	tn, _ := testTunnels(b)
	var list []*tunnelMem
	for {
		tm := tn.admit("u5", nil, false, func(error) {})
		if tm == nil {
			break
		}
		tn.run(tm, nil) // its copy begun, no write yet
		list = append(list, tm)
		if len(list) > 100 {
			t.Fatalf("never refused: the charge %d of B %d", tn.stats().Charge, b)
		}
	}
	if per := int64(tunnelCost + site.StreamWindow); int64(len(list)) != (b+per-1)/per {
		t.Fatalf("%d admitted, want %d", len(list), (b+per-1)/per)
	}
	// A look within the tick keeps them; one past it, their uploads not
	// blocked, takes the windows off; a blocked one keeps its.
	tn.snapshot()
	if got, want := tn.stats().Charge, int64(len(list))*(tunnelCost+site.StreamWindow); got != want {
		t.Fatalf("looked at within the tick: %d, want %d", got, want)
	}
	tn.mu.Lock()
	for _, tm := range list {
		tm.ran -= int64(memEvery)
	}
	tn.mu.Unlock()
	list[0].up.Store(mono())
	tn.snapshot()
	if got, want := tn.stats().Charge, int64(len(list))*tunnelCost+site.StreamWindow; got != want {
		t.Fatalf("looked at a tick on, one blocked: %d, want %d", got, want)
	}
	// HTTP/3: running, the connection's window, as before.
	h3, _ := testTunnels(b)
	conn := new(int)
	tm := h3.admit("u5", conn, true, func(error) {})
	h3.run(tm, nil)
	if got, want := h3.stats().Charge, int64(tunnelCost+h3ConnWindow); got != want {
		t.Fatalf("HTTP/3 running: %d, want %d", got, want)
	}
}

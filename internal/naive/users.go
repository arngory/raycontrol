package naive

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Users are the accepted passwords, as SHA-256 hashes in a JSON file that
// rayd rewrites when credentials rotate and users come and go:
// {"<hash>": "<name>"}, the name the bytes of that password count under
// (u<id>-<fingerprint>, the credential's own name for its whole life;
// u<id>, u<id>-n and u<id>-p from rayd before v0.23.0;
// docs/spec/traffic-limit-v1.md §2.3). rayd
// before v0.22.0 wrote a list of the hashes, read too: no name, nothing
// counted. The file is read again when it changes, without a restart; a
// hash it no longer has, or gives another name, loses its live streams:
// CONNECT tunnels, UDP over TCP and ICMP (§3.2), as niko-server's
// Hysteria2 does on a reload.
//
// The counters are by name, up (sent to the destinations) and down
// (received from them), since the process started; a name gone from the
// file keeps them while it has streams and staleAfter after the last one
// (prune): nothing of destinations, addresses or times. Neither they
// nor destinations go to the log.
type Users struct {
	Path string
	// MaxAge, when set, is how old the file may be (its time, which its
	// writer sets at each write): an older one is no users, and every live
	// stream ends. The relay's entry: no fresh snapshot of the exit for 24
	// hours, and it takes nobody (spec/relay-entry-v1.md §6). A new file
	// brings them back.
	MaxAge time.Duration

	every time.Duration // reloadEvery when 0 (tests make it short)
	// rmu: one reload at a time, the file looked at and read with mu
	// given up (reload). Taken before mu, never while mu is held.
	rmu     sync.Mutex
	mu      sync.Mutex
	checked time.Time
	file    os.FileInfo
	loaded  bool
	byHash  map[[32]byte]string
	live    map[[32]byte]map[*session]bool
	traffic map[string]*Traffic
	// out are the names of counters the file no longer has: what prune
	// looks at, every reload, rather than all the counters (at 10,000
	// users, a map of 30,000 names made at each look).
	out   map[string]bool
	boot  string
	stale time.Duration // staleAfter when 0 (tests make it short)
	// refused gives the refusals of the connection limits (SetRefused),
	// udp the datagram requests' counts (SetUDP).
	refused func() map[string]map[string]int64
	udp     func() UDPStats
	memory  func() MemoryStats
	attest  func() AttestStats
	// expired: the file is older than MaxAge (Expired).
	expired bool
}

// Expired reports whether the file was older than MaxAge when last looked
// at, and so nobody is taken.
func (u *Users) Expired() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.expired
}

// SetRefused sets where the stats socket's answer gets the refusals of the
// connection limits by base name and kind (Server.Refused); nil: none. It
// may be set while the socket answers.
func (u *Users) SetRefused(f func() map[string]map[string]int64) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.refused = f
}

// SetUDP sets where the stats socket's answer gets the datagram requests'
// counts (Server.UDPStats); nil: none, as on a service without udp=on.
func (u *Users) SetUDP(f func() UDPStats) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.udp = f
}

// SetMemory sets where the stats socket's answer gets the TCP tunnels'
// charge and what it did (Server.MemoryStats); nil: none.
func (u *Users) SetMemory(f func() MemoryStats) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.memory = f
}

// SetAttest sets where the stats socket's answer gets app-attest-v1's
// counters (Server.AttestStats); nil: none, as on a node without the
// feature's state (Server.Attest).
func (u *Users) SetAttest(f func() AttestStats) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.attest = f
}

// staleAfter is how long the counters of a name gone from the file stay
// readable once its last stream has ended: rayd reads them every 15 s, so
// it has their last bytes long before (traffic-limit-v1 §2.3). Without
// it every credential rotation would leave a name for good, and a process
// running for months would answer with more names than rayd reads.
const staleAfter = 5 * time.Minute

// reloadEvery is how often the file is looked at: by Watch, and by a
// request when Watch does not run.
const reloadEvery = 5 * time.Second

// errRevoked ends the streams of a password the users file no longer has.
var errRevoked = errors.New("naive: the user is no longer in the users file")

// passwordHash is a password's SHA-256 with nothing on the heap: the
// conversion of a string past 32 bytes (a credential is 36) would make a
// copy there; this one is on the stack. A password past the buffer is
// converted as before.
func passwordHash(p string) [32]byte {
	var buf [64]byte
	if len(p) > len(buf) {
		return sha256.Sum256([]byte(p))
	}
	n := copy(buf[:], p)
	return sha256.Sum256(buf[:n])
}

// HashPassword is how the users file names a password.
func HashPassword(p string) string {
	sum := sha256.Sum256([]byte(p))
	return hex.EncodeToString(sum[:])
}

// Traffic are a name's bytes at the destinations' side. Nil counts for
// nobody. streams and gone (under Users.mu) tell when the counters of a
// name the file no longer has may go: none of its streams left, and gone
// staleAfter ago.
type Traffic struct {
	upN, downN atomic.Int64
	streams    int
	gone       time.Time
}

func (t *Traffic) addUp(n int) {
	if t != nil && n > 0 {
		t.upN.Add(int64(n))
	}
}

func (t *Traffic) addDown(n int) {
	if t != nil && n > 0 {
		t.downN.Add(int64(n))
	}
}

func (t *Traffic) up() *atomic.Int64 {
	if t == nil {
		return nil
	}
	return &t.upN
}

func (t *Traffic) down() *atomic.Int64 {
	if t == nil {
		return nil
	}
	return &t.downN
}

// countWriter counts what is written through it (nil: nothing).
type countWriter struct {
	w io.Writer
	n *atomic.Int64
}

func (c countWriter) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	if c.n != nil && n > 0 {
		c.n.Add(int64(n))
	}
	return n, err
}

// countReader counts what is read through it (nil: nothing).
type countReader struct {
	r io.Reader
	n *atomic.Int64
}

func (c countReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	if c.n != nil && n > 0 {
		c.n.Add(int64(n))
	}
	return n, err
}

// session is a live stream of a password: cancel ends it.
type session struct{ cancel context.CancelCauseFunc }

// admitted is an authenticated stream: its user, the counters of the
// name, a context that ends when the password leaves the users file, and
// leave, which takes the stream out when it ends.
type admitted struct {
	// key is whose limits it takes, TCP's, UoT's and ICMP's alike
	// (spec/conn-limit-v1.md §2): the base name, u5 for u5 and its
	// credentials' names; a password without a name is its own user.
	key     string
	traffic *Traffic
	ctx     context.Context
	leave   func()
}

// Accepts reports whether the password is a current credential.
func (u *Users) Accepts(password string) bool {
	if password == "" {
		return false
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.maybeReload()
	_, ok := u.byHash[passwordHash(password)]
	return ok
}

// admit lets a stream with this password in, under the same lock as a
// reload's new table: either it is in before the table and its context
// ends there, or it comes after and finds the password gone.
func (u *Users) admit(parent context.Context, password string) (admitted, bool) {
	if password == "" {
		return admitted{}, false
	}
	hash := passwordHash(password)
	u.mu.Lock()
	defer u.mu.Unlock()
	u.maybeReload()
	name, ok := u.byHash[hash]
	if !ok {
		return admitted{}, false
	}
	ctx, cancel := context.WithCancelCause(parent)
	s := &session{cancel: cancel}
	if u.live == nil {
		u.live = map[[32]byte]map[*session]bool{}
	}
	if u.live[hash] == nil {
		u.live[hash] = map[*session]bool{}
	}
	u.live[hash][s] = true
	t := u.trafficOf(name)
	if t != nil {
		t.streams++
	}
	leave := func() {
		cancel(nil)
		u.mu.Lock()
		defer u.mu.Unlock()
		delete(u.live[hash], s)
		if len(u.live[hash]) == 0 {
			delete(u.live, hash)
		}
		if t != nil {
			t.streams--
		}
	}
	key := baseName(name)
	if name == "" {
		h := hash // a copy: the slice would move hash, which leave keeps, to the heap
		key = "#" + hex.EncodeToString(h[:8])
	}
	return admitted{key: key, traffic: t, ctx: ctx, leave: leave}, true
}

// trafficOf is a name's counters, made at first sight and kept until the
// process ends; nil for no name. Under u.mu.
func (u *Users) trafficOf(name string) *Traffic {
	if name == "" {
		return nil
	}
	if u.traffic == nil {
		u.traffic = map[string]*Traffic{}
	}
	t := u.traffic[name]
	if t == nil {
		t = new(Traffic)
		u.traffic[name] = t
	}
	return t
}

// maybeReload reads the file again when it was last looked at reloadEvery
// ago, or never (and then waits for a reload that runs). Under u.mu, given
// up meanwhile (reload).
func (u *Users) maybeReload() {
	if u.loaded && time.Since(u.checked) < u.period() {
		return
	}
	u.reload()
}

func (u *Users) period() time.Duration {
	if u.every > 0 {
		return u.every
	}
	return reloadEvery
}

// reload reads the file if it changed (another file in its place, or
// another time), takes the new table and ends the streams of the
// passwords it no longer has under the same name. A file that cannot be
// read leaves the table as it was. Under u.mu, which it gives up while it
// looks at the file and reads it, one reload at a time (rmu): a file of
// 10,000 users takes tens of milliseconds to read, and every admit waited
// for it. The new table is taken, and the streams it ends cut, under u.mu
// again.
func (u *Users) reload() {
	now := time.Now()
	u.checked = now
	u.mu.Unlock()
	u.rmu.Lock()
	u.mu.Lock()
	file, loaded, nobody := u.file, u.loaded, len(u.byHash) == 0
	u.mu.Unlock()
	var next map[[32]byte]string
	st, err := os.Stat(u.Path)
	same := err == nil && loaded && os.SameFile(st, file) && st.ModTime().Equal(file.ModTime()) && st.Size() == file.Size()
	expired := err == nil && u.MaxAge > 0 && now.Sub(st.ModTime()) > u.MaxAge
	switch {
	case expired && (!same || !nobody):
		next = map[[32]byte]string{}
	case err == nil && !same && !expired:
		next, _ = readUsers(u.Path) // nil when it cannot be read
	}
	u.mu.Lock()
	u.rmu.Unlock()
	if err == nil {
		u.expired = expired
	}
	if next != nil {
		u.take(next, st)
	}
	u.prune(now)
}

// take makes next, the file st's, the table, and ends the streams of the
// passwords it no longer has under the same name. Under u.mu.
func (u *Users) take(next map[[32]byte]string, st os.FileInfo) {
	for hash, ss := range u.live {
		// A password that stays with its user keeps its streams: a
		// credential keeps its name through a switch, and a name that
		// changes but stays the user's is the same user's (u5-<fingerprint>
		// becoming u5 when a rollback brings back a rayd before v0.23.0,
		// whose names go by the role and move at a switch: u5-n becomes u5,
		// u5 becomes u5-p). Its streams count on under the name they came in
		// with.
		if name, ok := next[hash]; ok && baseName(name) == baseName(u.byHash[hash]) {
			continue
		}
		for s := range ss {
			s.cancel(errRevoked)
		}
		delete(u.live, hash)
	}
	u.byHash, u.file, u.loaded = next, st, true
	in := make(map[string]bool, len(next))
	for _, name := range next {
		in[name] = true
		u.trafficOf(name) // listed from the start, as niko-server's
	}
	// A name back in the file is kept; one gone from it is prune's.
	for name, t := range u.traffic {
		switch {
		case in[name] && u.out[name]:
			delete(u.out, name)
			t.gone = time.Time{}
		case !in[name]:
			if u.out == nil {
				u.out = map[string]bool{}
			}
			u.out[name] = true
		}
	}
}

// prune drops the counters of the names the file no longer has (out),
// their last stream ended staleAfter ago or more. A name back in the file
// is kept (reload takes it out of out). Under u.mu.
func (u *Users) prune(now time.Time) {
	stale := u.stale
	if stale <= 0 {
		stale = staleAfter
	}
	for name := range u.out {
		t := u.traffic[name]
		switch {
		case t.streams > 0:
			t.gone = time.Time{}
		case t.gone.IsZero():
			t.gone = now
		case now.Sub(t.gone) >= stale:
			delete(u.traffic, name)
			delete(u.out, name)
		}
	}
}

// baseName is the user a name stands for: u5 for u5 and for the names of
// its credentials, u5-<fingerprint> (rayd v0.23.0), and u5-n and u5-p (by
// the role, before).
func baseName(name string) string {
	b, _, _ := strings.Cut(name, "-")
	return b
}

// Watch reads the file every reloadEvery until ctx ends, so that a user
// who leaves it loses the live streams within that, without a request.
func (u *Users) Watch(ctx context.Context) {
	t := time.NewTicker(u.period())
	defer t.Stop()
	for {
		u.mu.Lock()
		u.reload()
		u.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// maxUsersFile bounds the users file: 4096 users with three credentials
// each take ~1.2 MiB.
const maxUsersFile = 8 << 20

// readUsers reads the users file: an object of hash to name, or the list
// of hashes rayd wrote before v0.22.0 (names "").
func readUsers(path string) (map[[32]byte]string, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the unit's own file
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxUsersFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxUsersFile {
		return nil, errors.New("naive: the users file is too large")
	}
	byHash := map[string]string{}
	if err := json.Unmarshal(b, &byHash); err != nil {
		var list []string
		if json.Unmarshal(b, &list) != nil {
			return nil, err
		}
		for _, h := range list {
			byHash[h] = ""
		}
	}
	out := make(map[[32]byte]string, len(byHash))
	for h, name := range byHash {
		raw, err := hex.DecodeString(h)
		if err != nil || len(raw) != 32 {
			return nil, errors.New("naive: bad hash in the users file")
		}
		out[[32]byte(raw)] = name
	}
	return out, nil
}

// TrafficSnapshot is the stats socket's answer to "traffic": each name's
// bytes since the process started, as niko-server's Hysteria2 backends
// give them (v0.15.0) and rayd reads them. Boot is random at each start:
// a new one means the counters began again.
type TrafficSnapshot struct {
	V     int                    `json:"v"`
	Boot  string                 `json:"boot"`
	Users map[string]UserTraffic `json:"users"`
	// Limit are the connection limits' refusals by base name (u5) and kind
	// since the start (spec/conn-limit-v1.md §2), only names with some: a
	// field rayd before v0.24.0 does not read.
	Limit map[string]map[string]int64 `json:"limit,omitempty"`
	// Uptime is how long the process has run, in whole seconds: rayd tells
	// a process started since its last round by it, whose refusals are new
	// (a field rayd before v0.24.0 does not read).
	Uptime int64 `json:"uptime"`
	// UDP are the datagram requests' counts since the start
	// (spec/naive-udp-v1.md §7), on a service with udp=on: rayd reads them
	// for rayctl metrics (traffic.Reading.UDP, from v0.31.0).
	UDP *UDPStats `json:"udp,omitempty"`
	// Memory are the TCP tunnels' budget, charge and pressure, and the
	// CONNECTs refused and tunnels reset by them since the start
	// (spec/memory-v1.md §5): counts only. rayd reads them for rayctl
	// metrics from v0.37.0.
	Memory *MemoryStats `json:"memory,omitempty"`
	// Attest are app-attest-v1's counters since the start
	// (spec/app-attest-v1.md §8), on a node with its state: numbers only,
	// no user and no tag of a client's.
	Attest *AttestStats `json:"attest,omitempty"`
}

// UserTraffic are a name's bytes at the destinations' side.
type UserTraffic struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

// Snapshot returns the counters; reading resets nothing.
func (u *Users) Snapshot() TrafficSnapshot {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.boot == "" {
		var b [8]byte
		_, _ = rand.Read(b[:])
		u.boot = hex.EncodeToString(b[:])
	}
	s := TrafficSnapshot{V: 1, Boot: u.boot, Users: make(map[string]UserTraffic, len(u.traffic)), Uptime: int64(time.Since(monoStart) / time.Second)}
	for name, t := range u.traffic {
		s.Users[name] = UserTraffic{Up: t.upN.Load(), Down: t.downN.Load()}
	}
	if u.refused != nil {
		if r := u.refused(); len(r) > 0 {
			s.Limit = r
		}
	}
	if u.udp != nil {
		st := u.udp()
		s.UDP = &st
	}
	if u.memory != nil {
		m := u.memory()
		s.Memory = &m
	}
	if u.attest != nil {
		a := u.attest()
		s.Attest = &a
	}
	return s
}

// ServeStats answers on a unix socket at path until ctx ends, as
// niko-server's Hysteria2 stats socket: one line in, "traffic" gets the
// Snapshot as one JSON line, anything else nothing; then the connection
// closes. The socket is 0660 in the service's runtime directory, which
// rayd's group may pass through.
func (u *Users) ServeStats(ctx context.Context, path string, log *slog.Logger) error {
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o660); err != nil { //nolint:gosec // G302: rayd connects through the service's group
		_ = ln.Close()
		return err
	}
	u.Snapshot() // the boot is made now: the process's start
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				log.Warn("naive: stats socket", "err", err)
				time.Sleep(100 * time.Millisecond)
				continue
			}
			go u.answer(c)
		}
	}()
	return nil
}

func (u *Users) answer(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(io.LimitReader(c, 192)).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "traffic" {
		return
	}
	_ = json.NewEncoder(c).Encode(u.Snapshot())
}

package relayentry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/naive"
	"github.com/arngory/raycontrol/internal/relaydest"
)

// PolicyVersion is the version of the entry's policy file; another is not
// read.
const PolicyVersion = 1

// Modes are the exit's modes the entry knows (Policy.Mode), off aside.
var Modes = []string{"consider", "strict"}

// maxPolicy bounds the policy file: the exit's allow list and the
// country's inside-only tags, a few KiB.
const maxPolicy = 1 << 20

// maxPolicyTags bounds each list of tags in it.
const maxPolicyTags = 4096

// policyEvery is how often the entry looks at the file.
const policyEvery = time.Second

// Policy is what the relay's entry decides its streams by
// (relay-entry-v1 §7.1, item 1; app-attest-v1 §7.2), as rayd relay writes
// it: the exit's attest settings and the inside-only sets of the relay's
// country by the lists the relay took itself. No key and no chain: those
// are the helper's, never the entry's.
type Policy struct {
	V       int   `json:"v"`
	Written int64 `json:"written"` // unix seconds, rayd relay's clock
	// Mode is the exit's: consider or strict; "" while it sends none (the
	// mode off at the exit, or no entry).
	Mode           string   `json:"mode,omitempty"`
	UnattestedDeny bool     `json:"unattested_deny,omitempty"`
	Allow          []string `json:"allow,omitempty"` // the tags strict lets through
	// Country is the relay's by the lists (§7.3), "" while not known for
	// sure; InsideOnly are the tags of its inside-only sets in the lists'
	// version ListsVersion. None: no stream is of class 1.
	Country      string   `json:"country,omitempty"`
	ListsVersion uint64   `json:"lists_version,omitempty"`
	InsideOnly   []string `json:"inside_only,omitempty"`
	// AttestedFiltered: a stream of class 1 goes where one of class 2 may
	// (rayctl relay set -entry-attested filtered, on the exit).
	AttestedFiltered bool `json:"attested_filtered,omitempty"`
}

// WritePolicy writes p at path, aside and then renamed, its group able to
// read it: the entry's user is in it.
func WritePolicy(path string, p *Policy) error {
	q := *p
	q.V = PolicyVersion
	b, err := json.Marshal(&q)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".policy-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o640); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// PolicyFile is the entry's policy as it last read it (Policy), and its
// gate (Gate). It is naive's Attest at the entry: the mode, and nothing of
// keys, which the helper holds (naive's Prover there). Before any file is
// read the mode is off, and the gate lets nothing out.
type PolicyFile struct {
	Path string
	Log  *slog.Logger
	// Dest is the unattested class's destinations file (relaydest.File),
	// "" none: that class is refused.
	Dest string

	mu      sync.Mutex
	destAt  os.FileInfo // Dest as last read
	destBad string
	dest    atomic.Pointer[relaydest.Destinations]
	file    os.FileInfo
	bad     string
	cur     atomic.Pointer[policyState]
	problem atomic.Pointer[string]
}

type policyState struct {
	mode     naive.AttestMode
	modeName string
	allow    map[string]bool
	inside   map[string]bool
	version  uint64
	filtered bool // Policy.AttestedFiltered
}

var policyOff = &policyState{modeName: "off"}

func (f *PolicyFile) state() *policyState {
	if s := f.cur.Load(); s != nil {
		return s
	}
	return policyOff
}

// Mode is the exit's mode as the entry last read it.
func (f *PolicyFile) Mode() naive.AttestMode { return f.state().mode }

// ModeName is its name: off, consider or strict.
func (f *PolicyFile) ModeName() string { return f.state().modeName }

// Exempt is false: the entry trusts no user without a proof (owner,
// 2026-12-10).
func (f *PolicyFile) Exempt(int64) bool { return false }

// Allowed reports whether strict lets the tag through.
func (f *PolicyFile) Allowed(tag string) bool { return f.state().allow[tag] }

// Enforce knows the country's inside-only tags, with no rule of the
// node's: the entry has none.
func (f *PolicyFile) Enforce(tag string) (naive.SetRule, bool) { return 0, f.state().inside[tag] }

// ListsVersion is the version of the lists the inside-only tags are of.
func (f *PolicyFile) ListsVersion() uint64 { return f.state().version }

// NodeID, Bindings and Key are the node's own proofs' (naive's
// localProver): at the entry the helper checks proofs, and these are
// none.
func (f *PolicyFile) NodeID() [16]byte                             { return [16]byte{} }
func (f *PolicyFile) Bindings() [][32]byte                         { return nil }
func (f *PolicyFile) Key(int64, [32]byte) (*attest.ProofKey, bool) { return nil, false }

// Problem is why the entry does not go by the file as rayd relay last
// wrote it, "" when it does.
func (f *PolicyFile) Problem() string {
	if p := f.problem.Load(); p != nil {
		return *p
	}
	return ""
}

// Gate decides a stream of the entry's (naive.Server.Gate; relay-entry-v1
// §4.3, §7.1) by the connection's confirmation and the stream's tag.
//
// Class 1, dialed through the helper: a confirmed connection's stream
// whose tag is an inside-only set of the relay's country, and in strict in
// the exit's allow list. Class 2, narrowed to the relay's destinations and
// dialed by the entry itself: any other, but in strict; under unattested
// deny only a confirmed connection's. A tagged stream of an unconfirmed
// connection is refused attest-required (no silent downgrade,
// app-attest-v1 §5), an untagged one attest where the mode asks for a
// proof. Filtered at the exit, a stream of class 1 is narrowed as one of
// class 2; Niko's own tag goes out at the exit, never here (§7.2 there).
// With the mode off a tag changes nothing.
//
// Before the policy file was ever read nothing goes out: what the exit
// asks for is not known.
func (f *PolicyFile) Gate(r *http.Request, _ string, confirmed bool) (string, *relaydest.Destinations) {
	s := f.cur.Load()
	if s == nil || !destination(r) {
		return naive.RefusedPolicy, nil
	}
	if tag := r.Header.Get(naive.AppSetHeader); s.mode.On {
		switch {
		case !confirmed && tag != "":
			return naive.RefusedAttestRequired, nil
		case !confirmed && s.mode.Deny:
			return naive.RefusedAttest, nil
		case confirmed && s.inside[tag] && (!s.mode.Strict || s.allow[tag]):
			if !s.filtered {
				return "", nil
			}
		case s.mode.Strict, tag == naive.NikoTag:
			return naive.RefusedPolicy, nil
		}
	}
	d := f.dest.Load()
	if d == nil {
		return naive.RefusedPolicy, nil
	}
	return "", d
}

// Helper is the entry's side of the socket helper (entryhelper.Client,
// which is Linux's: this package is rayctl's too).
type Helper interface {
	naive.Prover
	DialTCP(ctx context.Context, conf naive.Confirmation, dest netip.AddrPort) (net.Conn, error)
	ListenUDP(ctx context.Context, conf naive.Confirmation) (naive.UDPSocket, error)
}

// Carry makes ns carry both classes (relay-entry-v1 §7.1) under f; class 1:
// proofs checked by the helper h, the streams it lets on dialed by it,
// connect-udp's sockets its own (ns.UDP is the caller's to turn on).
// Nothing of class 1 goes out by the entry's own UID, and all of class 2.
func (f *PolicyFile) Carry(ns *naive.Server, h Helper) {
	ns.Attest, ns.Gate, ns.Prover = f, f.Gate, h
	ns.DialConfirmed, ns.SocketConfirmed = h.DialTCP, h.ListenUDP
}

// destination reports whether r is a stream the helper carries (request
// 3): connect-udp, whose destinations are its datagrams', or a TCP CONNECT
// to a destination, and none of naive's own names (UDP over TCP, ICMP),
// which would open sockets of the entry's.
func destination(r *http.Request) bool {
	if r.Method != http.MethodConnect {
		return false
	}
	if r.Proto == naive.ConnectUDP {
		return true
	}
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		return false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host != "arpa" && !strings.HasSuffix(host, ".arpa")
}

// loadDest reads Dest when it changed. One that does not read keeps what
// was read before, as the kernel's sets do (rayspa); one that is gone, or
// names no country, is no destination. Said once a kind.
func (f *PolicyFile) loadDest() {
	if f.Dest == "" {
		return
	}
	d, st, err := relaydest.ReadChanged(f.Dest, f.destAt)
	why := ""
	switch {
	case errors.Is(err, os.ErrNotExist):
		f.destAt = nil
		f.dest.Store(nil)
	case err != nil:
		why = err.Error()
	case d != nil:
		f.destAt = st
		if d.Country == "" {
			f.dest.Store(nil)
		} else {
			f.dest.Store(d.Destinations())
		}
		f.logger().Info("relay entry: the unattested class's destinations", "country", d.Country, "lists_version", d.Version,
			"names", len(d.Suffixes), "subnets", len(d.Inside)+len(d.Nation))
	}
	if why != f.destBad {
		if f.destBad = why; why != "" {
			f.logger().Warn("relay entry: the destinations not read; those read before stay", "problem", why)
		}
	}
}

// Load reads the file when it changed. A file that does not read keeps
// what was read before (rayd relay writes it whole); before any, the mode
// is off. Said once a kind.
func (f *PolicyFile) Load() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.loadDest()
	st, err := os.Stat(f.Path)
	if err == nil && f.file != nil && os.SameFile(st, f.file) && st.ModTime().Equal(f.file.ModTime()) && st.Size() == f.file.Size() {
		return
	}
	var s *policyState
	switch {
	case errors.Is(err, os.ErrNotExist):
		err = errors.New("no policy file from rayd relay")
	case err == nil:
		s, err = readPolicy(f.Path, st)
	}
	if err != nil {
		why := err.Error()
		if f.cur.Load() == nil {
			why += "; the mode is off here"
		} else {
			why += "; the policy read before stays"
		}
		f.problem.Store(&why)
		if why != f.bad {
			f.bad = why
			f.logger().Warn("relay entry: the policy not read", "problem", why)
		}
		return
	}
	f.bad = ""
	f.problem.Store(nil)
	old := f.state()
	f.file = st
	f.cur.Store(s)
	if old.modeName != s.modeName || old.version != s.version || len(old.inside) != len(s.inside) {
		f.logger().Info("relay entry: policy", "mode", s.modeName, "lists_version", s.version, "inside_only", len(s.inside))
	}
}

// Watch reads the file again every second until ctx ends.
func (f *PolicyFile) Watch(ctx context.Context) {
	t := time.NewTicker(policyEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			f.Load()
		}
	}
}

func (f *PolicyFile) logger() *slog.Logger {
	if f.Log != nil {
		return f.Log
	}
	return slog.New(slog.DiscardHandler)
}

func readPolicy(path string, st os.FileInfo) (*policyState, error) {
	if st.Size() > maxPolicy {
		return nil, fmt.Errorf("the policy file is over %d KiB", maxPolicy>>10)
	}
	fh, err := os.Open(path) //nolint:gosec // G304: the unit's own file
	if err != nil {
		return nil, errors.New("the policy file does not open")
	}
	defer fh.Close()
	b, err := io.ReadAll(io.LimitReader(fh, maxPolicy+1))
	if err != nil || len(b) > maxPolicy {
		return nil, errors.New("the policy file does not read")
	}
	var p Policy
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, errors.New("the policy file is not JSON")
	}
	if p.V != PolicyVersion {
		return nil, fmt.Errorf("the policy file is of version %d, not %d", p.V, PolicyVersion)
	}
	if len(p.Allow) > maxPolicyTags || len(p.InsideOnly) > maxPolicyTags {
		return nil, fmt.Errorf("over %d tags in the policy file", maxPolicyTags)
	}
	s := &policyState{allow: set(p.Allow), inside: set(p.InsideOnly), version: p.ListsVersion, filtered: p.AttestedFiltered}
	switch p.Mode {
	case "":
		s.modeName = "off"
	case "consider":
		s.mode = naive.AttestMode{On: true, Deny: p.UnattestedDeny}
		s.modeName = p.Mode
	case "strict":
		s.mode = naive.AttestMode{On: true, Strict: true, Deny: true}
		s.modeName = p.Mode
	default:
		return nil, errors.New("the policy file names no mode the entry knows")
	}
	return s, nil
}

func set(tags []string) map[string]bool {
	m := make(map[string]bool, len(tags))
	for _, t := range tags {
		m[t] = true
	}
	return m
}

// HostLookup looks names up through the host's resolver
// (relay-entry-v1 §10): the one resolv.conf names, which the relay's
// kernel lets the entry reach (entry_dns), never naive's public ones,
// which it does not.
func HostLookup(ctx context.Context, name string) ([]netip.Addr, error) {
	if !strings.HasSuffix(name, ".") {
		if _, err := netip.ParseAddr(name); err != nil {
			name += "."
		}
	}
	addrs, err := hostResolver.LookupNetIP(ctx, "ip", name)
	for i, a := range addrs {
		addrs[i] = a.Unmap()
	}
	return addrs, err
}

// hostResolver is Go's own, reading resolv.conf as the kernel's entry_dns
// does (perimeter.HostResolvers).
var hostResolver = &net.Resolver{PreferGo: true}

// ValidCountry reports whether cc is a country as the lists name it
// (relay-entry-v1 §7.3): two lower-case letters.
func ValidCountry(cc string) bool {
	return len(cc) == 2 && cc[0] >= 'a' && cc[0] <= 'z' && cc[1] >= 'a' && cc[1] <= 'z'
}

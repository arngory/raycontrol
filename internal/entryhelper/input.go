package entryhelper

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/arngory/raycontrol/internal/entryattest"
	"github.com/arngory/raycontrol/internal/statuslist"
)

// InputFile is the helper's input in the directory rayd relay writes
// (rayd relay -entry-attest); the revocation list lies beside it.
const InputFile = "entry-attest.json"

// SeenFile keeps the keys' first sights in the helper's own directory, so
// that a restart does not start their weeks anew (app-attest-v1 §7.2).
const SeenFile = "seen.json"

// Input keeps the helper's keys as rayd relay's files say: it reads them
// when they change, and once a minute for the keys' times, checks only
// the chains it has no verdict for (the verdicts are kept; revocation and
// patches are applied at each pass), and ends the sessions of keys gone.
type Input struct {
	Helper *Helper
	Dir    string // rayd relay's: InputFile and the revocation list
	State  string // the helper's own: SeenFile
	Log    *slog.Logger
	// Revoked are the SHA-256 of the entry's certificates whose key leaked
	// (rotate-key -now), root's word: no proof bound to a set with one of
	// them passes, whatever rayd relay's file says, and whether the exit
	// has heard of it yet or not.
	Revoked [][32]byte

	list     statuslist.Fetcher
	stamp    [2]stamp
	at       time.Time
	failing  bool
	lastSeen []byte
}

type stamp struct {
	size int64
	mod  time.Time
	ok   bool
}

func stampOf(path string) stamp {
	fi, err := os.Lstat(path)
	if err != nil {
		return stamp{}
	}
	return stamp{size: fi.Size(), mod: fi.ModTime(), ok: true}
}

func (in *Input) log() *slog.Logger {
	if in.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return in.Log
}

// Start takes the first sights kept before a restart.
func (in *Input) Start() {
	in.list = statuslist.Fetcher{State: new(statuslist.State), Dir: in.Dir, Log: in.Log}
	b, err := os.ReadFile(filepath.Join(in.State, SeenFile)) //nolint:gosec // G304: the helper's own directory
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			in.log().Warn("relay entry helper: first sights not read", "err", err)
		}
		return
	}
	var raw map[string]int64
	if err := json.Unmarshal(b, &raw); err != nil {
		in.log().Warn("relay entry helper: first sights not read", "err", err)
		return
	}
	seen := make(map[[32]byte]time.Time, len(raw))
	for k, t := range raw {
		id, err := hex.DecodeString(k)
		if err != nil || len(id) != 32 {
			continue
		}
		seen[[32]byte(id)] = time.Unix(t, 0)
	}
	in.Helper.Verifier.LoadSeen(seen)
	in.lastSeen = b
}

// Look reads the files if they changed or a minute passed.
func (in *Input) Look(now time.Time) {
	path := filepath.Join(in.Dir, InputFile)
	st := [2]stamp{stampOf(path), stampOf(in.list.Path())}
	if st == in.stamp && now.Sub(in.at) < time.Minute {
		return
	}
	in.stamp, in.at = st, now
	h, v := in.Helper, in.Helper.Verifier
	in.list.Load()
	revs, _ := in.list.List()
	file, err := entryattest.ReadInput(path)
	if err != nil {
		// No input, or one that does not read: no key, no proof.
		if !in.failing {
			in.log().Warn("relay entry helper: no input, no proof passes", "err", err)
		}
		in.failing = true
		v.Update(nil, revs, entryattest.Narrow{})
		h.SetTarget([16]byte{}, nil)
		h.Prune()
		return
	}
	if in.failing {
		in.log().Info("relay entry helper: input read again")
	}
	in.failing = false
	keys, chains, narrow := file.KeysAndChains()
	missing := map[[32]byte]bool{}
	for _, d := range v.Missing(keys, entryattest.MaxKeys) {
		missing[d] = true
	}
	var check []entryattest.Chain
	for _, c := range chains {
		if missing[c.Digest] {
			check = append(check, c)
		}
	}
	v.Check(check, revs)
	v.Update(keys, revs, narrow)
	file.CertSets = slices.DeleteFunc(file.CertSets, func(set [][]byte) bool {
		return slices.ContainsFunc(set, func(der []byte) bool { return slices.Contains(in.Revoked, sha256.Sum256(der)) })
	})
	nodeID, bindings, _ := file.ProofTarget()
	h.SetTarget(nodeID, bindings)
	h.Prune()
	in.saveSeen()
}

// saveSeen writes the first sights when they changed: aside, 0600,
// renamed.
func (in *Input) saveSeen() {
	if in.State == "" {
		return
	}
	seen := in.Helper.Verifier.Seen()
	raw := make(map[string]int64, len(seen))
	for id, at := range seen {
		raw[hex.EncodeToString(id[:])] = at.Unix()
	}
	b, err := json.Marshal(raw) // a map's keys sorted: the same sights, the same bytes
	if err != nil || string(b) == string(in.lastSeen) {
		return
	}
	path := filepath.Join(in.State, SeenFile)
	tmp := path + ".tmp"
	_ = os.Remove(tmp)
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		in.log().Warn("relay entry helper: first sights not kept", "err", err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		in.log().Warn("relay entry helper: first sights not kept", "err", err)
		return
	}
	in.lastSeen = b
}

// Run serves the helper until ctx ends: the control socket ctl (Serve)
// and the TCP socket tcp (ServeTCP), for the entry's uid only, and the
// keys from rayd relay's files, looked at every 5 s. Either socket's end
// ends it all: a helper with a socket gone exits (its unit restarts it),
// never lingers alive and deaf.
func (in *Input) Run(ctx context.Context, ctl, tcp *net.UnixListener, uid uint32) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	in.Start()
	in.Look(in.Helper.now())
	errs := make(chan error, 3)
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				errs <- nil
				return
			case <-t.C:
				in.Look(in.Helper.now())
			}
		}
	}()
	go func() { errs <- in.Helper.Serve(ctx, ctl, uid, in.Log) }()
	go func() { errs <- in.Helper.ServeTCP(ctx, tcp, uid, in.Log) }()
	err := <-errs
	cancel()
	for range 2 {
		if e := <-errs; err == nil {
			err = e
		}
	}
	return err
}

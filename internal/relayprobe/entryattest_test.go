package relayprobe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/arngory/raycontrol/internal/entryattest"
	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1/perimeterv1connect"
	"github.com/arngory/raycontrol/internal/statuslist"
)

// chainExit answers FetchEntryChains from its chains; tamper answers one
// digest with other bytes.
type chainExit struct {
	perimeterv1connect.RelayServiceClient
	chains map[[32]byte]*perimeterv1.EntryChain
	tamper [32]byte
	calls  atomic.Int32
}

func (e *chainExit) FetchEntryChains(_ context.Context, req *connect.Request[perimeterv1.FetchEntryChainsRequest]) (*connect.Response[perimeterv1.FetchEntryChainsResponse], error) {
	e.calls.Add(1)
	if len(req.Msg.Digests) > maxChainsAsked {
		return nil, connect.NewError(connect.CodeInvalidArgument, nil)
	}
	resp := &perimeterv1.FetchEntryChainsResponse{}
	for _, d := range req.Msg.Digests {
		c, ok := e.chains[[32]byte(d)]
		if !ok {
			return nil, connect.NewError(connect.CodeNotFound, nil)
		}
		if [32]byte(d) == e.tamper {
			c = &perimeterv1.EntryChain{Digest: c.Digest, Chain: append([]byte{1}, c.Chain...), Context: c.Context}
		}
		resp.Chains = append(resp.Chains, c)
	}
	return connect.NewResponse(resp), nil
}

func entryChain(n int) *perimeterv1.EntryChain {
	ctx := make([]byte, entryattest.ContextSize)
	ctx[0] = byte(n)
	ctx[1] = byte(n >> 8)
	chain := []byte{0x30, 0x01, byte(n)}
	d := sha256.Sum256(append(append([]byte{}, ctx...), chain...))
	return &perimeterv1.EntryChain{Digest: d[:], Chain: chain, Context: ctx}
}

// rayd relay brings the helper the exit's keys with the chains it fetched
// by digest (more than one call's worth), never a chain whose bytes are
// not its digest's; it fetches Google's list only while the exit's mode
// is on; with the mode off the input has no keys.
func TestEntryAttestInput(t *testing.T) {
	var google atomic.Int32
	gs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		google.Add(1)
		_, _ = w.Write([]byte(`{"entries":{}}`))
	}))
	t.Cleanup(gs.Close)
	dir := t.TempDir()
	exit := &chainExit{chains: map[[32]byte]*perimeterv1.EntryChain{}}
	part := &perimeterv1.RelayEntryAttest{Mode: "consider", RkpOnly: true, PatchAgeMonths: 6}
	for i := range 100 {
		c := entryChain(i)
		exit.chains[[32]byte(c.Digest)] = c
		part.Keys = append(part.Keys, &perimeterv1.RelayEntryKey{KeyId: make([]byte, 32), User: int64(i + 1), Registered: 1, Until: 2,
			ChainDigest: c.Digest})
	}
	exit.tamper = [32]byte(part.Keys[7].ChainDigest)
	// The exit's word out of shape: a digest or key ID not 32 bytes, user
	// 0. Left out, and no panic.
	part.Keys = append(part.Keys,
		&perimeterv1.RelayEntryKey{KeyId: make([]byte, 32), User: 1, ChainDigest: []byte{1, 2, 3}},
		&perimeterv1.RelayEntryKey{KeyId: []byte{1}, User: 1, ChainDigest: part.Keys[0].ChainDigest},
		&perimeterv1.RelayEntryKey{KeyId: make([]byte, 32), User: 0, ChainDigest: part.Keys[0].ChainDigest})
	a := &EntryAttest{Path: filepath.Join(dir, "entry-attest.json"), Exit: exit,
		List: statuslist.Fetcher{State: new(statuslist.State), Dir: dir, URL: gs.URL, AllowHTTP: true, HTTP: gs.Client()}}

	// Before the feed says anything: nothing written, nothing asked.
	a.look(t.Context())
	if _, err := entryattest.ReadInput(a.Path); err == nil || google.Load() != 0 {
		t.Fatal("an input before the feed")
	}
	a.take(&perimeterv1.RelayEntry{Attest: part}, bytes.Repeat([]byte{0xab}, 16))
	a.look(t.Context())
	in, err := entryattest.ReadInput(a.Path)
	if err != nil {
		t.Fatal(err)
	}
	if in.Mode != "consider" || !in.RKPOnly || in.PatchAge != 6 || len(in.Keys) != 100 || len(in.Chains) != 99 {
		t.Fatalf("input: mode %q, %d keys, %d chains", in.Mode, len(in.Keys), len(in.Chains))
	}
	if !bytes.Equal(in.NodeID, bytes.Repeat([]byte{0xab}, 16)) {
		t.Fatalf("node_id %x, not the snapshot's", in.NodeID)
	}
	if slices.ContainsFunc(in.Chains, func(c entryattest.InputChain) bool { return [32]byte(c.Digest) == exit.tamper }) {
		t.Fatal("a chain not its digest's was passed on")
	}
	if exit.calls.Load() != 2 || google.Load() != 1 {
		t.Fatalf("%d calls to the exit, %d to Google", exit.calls.Load(), google.Load())
	}
	if l, _ := a.List.List(); l == nil {
		t.Fatal("no list kept")
	}
	// Again with nothing new: no call for chains it has but the one it
	// refused, no rewrite.
	written := in.Written
	exit.tamper = [32]byte{}
	time.Sleep(1100 * time.Millisecond)
	a.take(&perimeterv1.RelayEntry{Attest: part}, bytes.Repeat([]byte{0xab}, 16))
	a.look(t.Context())
	if in, _ = entryattest.ReadInput(a.Path); len(in.Chains) != 100 || exit.calls.Load() != 3 {
		t.Fatalf("%d chains, %d calls", len(in.Chains), exit.calls.Load())
	}
	a.look(t.Context())
	if in2, _ := entryattest.ReadInput(a.Path); in2.Written != in.Written || in.Written == written {
		t.Fatalf("rewritten with nothing new: %d %d %d", written, in.Written, in2.Written)
	}
	// The mode off at the exit: no keys, no chains kept, no list fetched.
	a.take(&perimeterv1.RelayEntry{}, bytes.Repeat([]byte{0xab}, 16))
	google.Store(0)
	a.List.State = new(statuslist.State)
	a.look(t.Context())
	if in, _ = entryattest.ReadInput(a.Path); in.Mode != "" || len(in.Keys) != 0 || len(in.Chains) != 0 || google.Load() != 0 {
		t.Fatalf("mode off: %+v, %d to Google", in, google.Load())
	}
	if len(in.NodeID) != 0 {
		t.Fatal("a node_id with the mode off")
	}
}

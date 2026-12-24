package relayprobe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"

	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1/perimeterv1connect"
	"github.com/arngory/raycontrol/internal/probe"
)

// rayd relay writes the entry's users file from the exit's part
// (relay-entry-v1 §5, §6): hashes and names only, readable by the group,
// rewritten at each part (its time the part's), nobody when the exit sends
// no part, and nobody when the exit no longer knows the relay.
func TestEntryUsersFile(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	sum := sha256.Sum256([]byte("pw"))
	e := &exit{drop: make(chan struct{}), snap: &perimeterv1.Snapshot{},
		entry: &perimeterv1.RelayEntry{SentAt: 1, Users: []*perimeterv1.RelayEntryUser{{Hash: sum[:], Name: "u5-0123456789abcdef"}}}}
	_, h := perimeterv1connect.NewRelayServiceHandler(e)
	hs := httptest.NewUnstartedServer(h)
	hs.EnableHTTP2 = true
	hs.StartTLS()
	defer hs.Close()
	path := filepath.Join(t.TempDir(), "entry-users.json")
	s := &Server{Name: "r1", Exit: perimeterv1connect.NewRelayServiceClient(hs.Client(), hs.URL), Log: slog.New(slog.DiscardHandler),
		EntryUsers: path}
	s.Probe = &probe.Server{Auth: s.auth, Log: s.Log}
	read := func() (map[string]string, os.FileInfo) {
		t.Helper()
		var st os.FileInfo
		for range 300 {
			if st, _ = os.Stat(path); st != nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]string
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m, st
	}
	wctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { s.Watch(wctx); close(done) }()
	m, st := read()
	if len(m) != 1 || m[hex.EncodeToString(sum[:])] != "u5-0123456789abcdef" || st.Mode().Perm() != 0o640 {
		t.Fatalf("users file %v, mode %v", m, st.Mode().Perm())
	}
	stop()
	<-done

	// The exit no longer knows the relay: nobody.
	e.mu.Lock()
	e.refuse = connect.NewError(connect.CodeNotFound, errors.New("no such relay"))
	e.mu.Unlock()
	wctx, stop = context.WithCancel(ctx)
	done = make(chan struct{})
	go func() { s.Watch(wctx); close(done) }()
	for range 300 {
		if m, _ = read(); len(m) == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	<-done
	if len(m) != 0 {
		t.Fatalf("after the exit forgot the relay: %v", m)
	}
}

// A part that does not hold together is nobody, not part of it: a hash of
// another size, a name not as the exit writes it, too many passwords.
func TestEntryUsersChecked(t *testing.T) {
	sum := sha256.Sum256([]byte("pw"))
	good := &perimeterv1.RelayEntryUser{Hash: sum[:], Name: "u5-0123456789abcdef"}
	for name, users := range map[string][]*perimeterv1.RelayEntryUser{
		"a short hash":       {good, {Hash: sum[:31], Name: "u6-0123456789abcdef"}},
		"a path for a name":  {good, {Hash: sum[:], Name: "../u6-0123456789abcdef"}},
		"a name with a line": {good, {Hash: sum[:], Name: "u6-0123456789abcdef\n"}},
		"too many":           make([]*perimeterv1.RelayEntryUser, maxEntryUsers+1),
	} {
		if m, err := entryUsers(&perimeterv1.RelayEntry{Users: users}); err == nil || len(m) != 0 {
			t.Errorf("%s: %v %v", name, m, err)
		}
	}
	if m, err := entryUsers(nil); err != nil || len(m) != 0 {
		t.Fatalf("no part: %v %v", m, err)
	}
}

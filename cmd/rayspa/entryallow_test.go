package main

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/perimeter"
	"github.com/arngory/raycontrol/internal/relaydest"
)

// entryAllow puts the file's subnets in the table and a new file's in
// their place; one that does not read changes nothing, none is no subnet.
func TestEntryAllow(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	fw := &countingFW{allowed: make(chan []relaydest.Range, 1)}
	gate := perimeter.NewGate(fw, log)
	path := filepath.Join(t.TempDir(), "destinations")
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	write := func(version uint64, inside, nation string) {
		t.Helper()
		if err := relaydest.Write(path, &relaydest.File{Version: version, Country: "zz",
			Inside: []netip.Prefix{netip.MustParsePrefix(inside)}, Nation: []netip.Prefix{netip.MustParsePrefix(nation)}}); err != nil {
			t.Fatal(err)
		}
	}
	want := func(n int, first string) {
		t.Helper()
		select {
		case got := <-fw.allowed:
			if len(got) != n || n > 0 && got[0].From != netip.MustParseAddr(first) {
				t.Fatalf("in the table: %v", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("nothing put in the table")
		}
	}
	write(1, "198.51.100.0/25", "192.0.2.0/24")
	go func() {
		defer close(done)
		entryAllow(ctx, gate, path, time.Millisecond, log)
	}()
	want(2, "192.0.2.0")
	write(2, "203.0.113.0/25", "203.0.113.0/24") // the one in the other: one run
	want(1, "203.0.113.0")
	if err := os.WriteFile(path, []byte("cut short"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	if len(fw.allowed) != 0 {
		t.Fatal("a file that does not read changed the table")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	want(0, "")
	cancel()
	<-done
}

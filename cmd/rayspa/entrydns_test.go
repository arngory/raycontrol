package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/perimeter"
)

// entryDNS reads the host's resolvers at once and again, and a file that
// goes away keeps the last ones in the table.
func TestEntryDNS(t *testing.T) {
	fw := &countingFW{}
	gate := perimeter.NewGate(fw, slog.New(slog.NewTextHandler(io.Discard, nil)))
	var mu sync.Mutex
	confs := []string{"nameserver 192.0.2.53\n", "", "nameserver 192.0.2.54\n"}
	reads := 0
	read := func() ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		reads++
		if len(confs) == 0 {
			return nil, errors.New("gone")
		}
		c := confs[0]
		confs = confs[1:]
		if c == "" {
			return nil, errors.New("gone")
		}
		return []byte(c), nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		entryDNS(ctx, gate, read, time.Millisecond, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	for end := time.Now().Add(5 * time.Second); ; {
		mu.Lock()
		n := reads
		mu.Unlock()
		if n >= 5 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("not read again")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	if got := fw.dns; len(got) != 1 || got[0] != netip.MustParseAddr("192.0.2.54") {
		t.Errorf("in the table: %v, want the last one read", got)
	}
}

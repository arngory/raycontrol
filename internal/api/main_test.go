package api

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	// No test resolves the node's -host in real DNS (spa-v3 own addresses).
	ownLookup = func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("no DNS in tests") }
	// Nor do the machine's interfaces come into a relay's snapshot.
	hostAddrs = func() map[netip.Addr]bool { return nil }
	os.Exit(m.Run())
}

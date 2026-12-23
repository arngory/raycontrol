package api

import (
	"context"
	"testing"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
)

// For the tests of package api_test, which bring in what imports api (the
// relay's side, relayprobe): the exit as the tests here start it.

// StartServerForTest starts an exit's API on a unix socket, over a store
// of its own; it gives the server and the socket.
func StartServerForTest(t *testing.T) (*Server, string) {
	t.Helper()
	srv, sock, _ := startServer(t)
	return srv, sock
}

// ServeRemoteForTest serves srv's remote API, relays' feed included, to
// connections that look as if they came from the address from; it gives
// the address to dial.
func ServeRemoteForTest(t *testing.T, srv *Server, from string) string {
	t.Helper()
	addr, _ := serveRemoteFrom(t, srv, from)
	return addr
}

// IssueRelayBundleForTest is IssueRelayBundle without the caller's check
// (root only on the socket).
func (s *Server) IssueRelayBundleForTest(ctx context.Context, req *nodev1.IssueRelayBundleRequest) (*nodev1.IssueRelayBundleResponse, error) {
	return s.issueRelayBundle(ctx, req)
}

// SetRulesPartForTest makes the parts of FetchRules' answer n bytes.
func SetRulesPartForTest(t *testing.T, n int) {
	t.Helper()
	old := rulesPart
	rulesPart = n
	t.Cleanup(func() { rulesPart = old })
}

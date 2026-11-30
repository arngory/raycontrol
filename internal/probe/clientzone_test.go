package probe

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"

	"github.com/arngory/raycontrol/internal/httpx"
)

// TestClientZonedBase: a base with a zone (rayctl probe -addr
// 'fe80::1%eth0') dials the zoned address for the TCP probes and gives the
// UDP echo the host with its zone; bases without one go as before.
func TestClientZonedBase(t *testing.T) {
	errDialled := errors.New("dialled")
	for _, c := range []struct{ hostport, host, header string }{
		{"[fe80::1%eth0]:8443", "fe80::1%eth0", "[fe80::1]:8443"},
		{"192.0.2.1:8443", "192.0.2.1", "192.0.2.1:8443"},
		{"[2001:db8::1]:8443", "2001:db8::1", "[2001:db8::1]:8443"},
		{"node.example:8443", "node.example", "node.example:8443"},
	} {
		base := httpx.HTTPS(c.hostport, "")
		if got := baseHost(base); got != c.host {
			t.Errorf("baseHost(%q) = %q, want %q", base, got, c.host)
		}
		// The concatenated form, as callers built it before; with a zone
		// it is no URL.
		if got := baseHost("https://" + c.hostport); got != c.host {
			t.Errorf("baseHost(%q) = %q, want %q", "https://"+c.hostport, got, c.host)
		}
		var dialled, host string
		cl := Client{Base: base, Authorize: func(r *http.Request) { host = r.Host }, HTTP: &http.Client{Transport: &http.Transport{
			DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
				dialled = addr
				return nil, errDialled
			},
		}}}
		if _, err := cl.do(t.Context(), http.MethodGet, PathDown, nil); !errors.Is(err, errDialled) || dialled != c.hostport {
			t.Errorf("%s: dialled %q, %v", c.hostport, dialled, err)
		}
		if host != c.header {
			t.Errorf("%s: Host %q, want %q", c.hostport, host, c.header)
		}
	}
}

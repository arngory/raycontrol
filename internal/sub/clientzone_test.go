package sub

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"
)

// TestClientZonedAddr: rayctl knock -addr 'fe80::1%eth0' gives the client a
// zoned address. The request parses (the zone as %25 in the URL), dials the
// address with its zone, and sends neither the zone in its Host header nor
// an SNI for the address; an address without a zone and a name go as
// "https://"+Addr+Path did.
func TestClientZonedAddr(t *testing.T) {
	errDialled := errors.New("dialled")
	for _, c := range []struct{ addr, url, host, serverName string }{
		{"[fe80::1%eth0]:8443", "https://[fe80::1%25eth0]:8443" + Path, "[fe80::1]:8443", ""},
		{"[fe80::1%eth0]:8443", "https://[fe80::1%25eth0]:8443" + Path, "[fe80::1]:8443", "node.example"},
		{"192.0.2.1:8443", "https://192.0.2.1:8443" + Path, "192.0.2.1:8443", ""},
		{"[2001:db8::1]:8443", "https://[2001:db8::1]:8443" + Path, "[2001:db8::1]:8443", ""},
		{"node.example:8443", "https://node.example:8443" + Path, "node.example:8443", "node.example"},
	} {
		cl := Client{Addr: c.addr, DeviceID: "d", ServerName: c.serverName}
		req, err := cl.request(t.Context(), time.Now())
		if err != nil {
			t.Fatalf("%s: %v", c.addr, err)
		}
		if req.URL.String() != c.url || req.URL.Host != c.addr || req.Host != c.host {
			t.Errorf("%s: URL %q (host %q), Host %q; want %q, %q", c.addr, req.URL, req.URL.Host, req.Host, c.url, c.host)
		}
		if u, err := url.Parse(cl.Base() + Path); err != nil || u.Host != c.addr {
			t.Errorf("%s: Base %q: host %q, %v", c.addr, cl.Base(), u.Host, err)
		}
		hc := cl.HTTP()
		tr := hc.Transport.(*http.Transport)
		if tr.TLSClientConfig.ServerName != c.serverName {
			t.Errorf("%s: ServerName %q, want %q", c.addr, tr.TLSClientConfig.ServerName, c.serverName)
		}
		var dialled string
		tr.DialContext = func(_ context.Context, _, addr string) (net.Conn, error) {
			dialled = addr
			return nil, errDialled
		}
		if _, err := hc.Do(req); !errors.Is(err, errDialled) || dialled != c.addr {
			t.Errorf("%s: dialled %q, %v", c.addr, dialled, err)
		}
	}
}

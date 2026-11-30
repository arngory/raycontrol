package api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"

	"connectrpc.com/connect"

	devicev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/device/v1"
)

// TestRemoteClientsZoned: rayctl remote -addr 'fe80::1%eth0' gives a zoned
// address. connect-go takes the URL (the zone as %25) and the call dials
// the address with its zone; addresses without one and names as before.
func TestRemoteClientsZoned(t *testing.T) {
	cert, err := NewClientCertificate()
	if err != nil {
		t.Fatal(err)
	}
	errDialled := errors.New("dialled")
	for _, addr := range []string{"[fe80::1%eth0]:8444", "192.0.2.1:8444", "[2001:db8::1]:8444", "node.example:8444"} {
		hc := remoteHTTP(CertPin(cert.Leaf), cert)
		var dialled string
		hc.Transport.(*http.Transport).DialContext = func(_ context.Context, _, a string) (net.Conn, error) {
			dialled = a
			return nil, errDialled
		}
		_, dev := remoteClients(hc, addr)
		if _, err := dev.GetSelf(t.Context(), connect.NewRequest(&devicev1.GetSelfRequest{})); !errors.Is(err, errDialled) || dialled != addr {
			t.Errorf("%s: dialled %q, %v", addr, dialled, err)
		}
	}
}

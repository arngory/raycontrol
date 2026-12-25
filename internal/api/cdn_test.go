package api

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/arngory/raycontrol/internal/cdncheck"
	"github.com/arngory/raycontrol/internal/cloudflare"
	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/xhttpb"
)

// A CDN's key is made, shown and required (docs/spec/xhttp-b-v1.md §14.4):
// required only once a check through the CDN saw it come, or by force, and
// in no audit line. The check's token lives as long as the check.
func TestCDNKeyAndCheck(t *testing.T) {
	srv, sock, _ := startServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	c := NewUnixClient(sock)
	for _, s := range []*nodev1.CreateServiceRequest{
		{Kind: "reality", Name: "reality"},
		{Kind: "xhttp-cdn", Name: "cdn", SettingsJson: `{"host":"cdn1.example.com"}`},
	} {
		if _, err := c.CreateService(ctx, connect.NewRequest(s)); err != nil {
			t.Fatal(s.Name, err)
		}
	}
	key := func(action string, force bool) (*nodev1.CDNKeyResponse, error) {
		r, err := c.CDNKey(ctx, connect.NewRequest(&nodev1.CDNKeyRequest{Service: "cdn", Action: action, Force: force}))
		if err != nil {
			return nil, err
		}
		return r.Msg, nil
	}
	addrs := []netip.Addr{cloudflare.Ranges[0].Addr().Next()}
	srv.LookupHost = func(context.Context, string) ([]netip.Addr, error) { return addrs, nil }
	svc, err := srv.Store.ServiceByName(ctx, "cdn")
	if err != nil {
		t.Fatal(err)
	}
	seen, ran := "missing", 0
	srv.CDNCheck = func(ctx context.Context, o cdncheck.Options) cdncheck.Report {
		ran++
		if o.Host != "cdn1.example.com" || o.Port != 443 || !o.Key {
			t.Errorf("checked: %s:%d, a key %v", o.Host, o.Port, o.Key)
		}
		secrets, err := srv.Store.ServiceSecrets(ctx, svc.ID)
		if err != nil || !strings.Contains(string(secrets[provision.SecretCDNCheck]), xhttpb.HashToken(o.Token)) {
			t.Errorf("the token is not let in during the check: %v", err)
		}
		if _, err := c.CheckCDN(ctx, connect.NewRequest(&nodev1.CheckCDNRequest{Service: "cdn"})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Errorf("a second check at once: %v", err)
		}
		r := cdncheck.Report{KeySeen: seen, Steps: []cdncheck.Step{{Name: "key", State: "ok"}}}
		if seen != "ok" {
			r.Steps[0].State, r.Steps[0].Detail = "failed", "it did not come"
		}
		return r
	}

	if r, err := key("", false); err != nil || len(r.Keys) != 0 || r.Required {
		t.Fatalf("none yet: %v, %v", r, err)
	}
	made, err := key("new", false)
	if err != nil || len(made.Keys) != 1 || made.Required || made.Header != "X-Edge-Key" {
		t.Fatalf("new: %v, %v", made, err)
	}
	if _, err := key("require", false); connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "it did not come") {
		t.Fatalf("required unseen: %v", err)
	}
	if r, _ := key("", false); r.GetRequired() {
		t.Fatal("required though refused")
	}
	seen = "old" // still taken, and closed to everyone once the newest is the only one
	if _, err := key("require", false); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("required while the CDN sends the previous one: %v", err)
	}
	seen = "ok"
	if r, err := key("require", false); err != nil || !r.Required || r.Keys[0] != made.Keys[0] {
		t.Fatalf("required: %v", err)
	}
	was := ran
	if _, err := key("new", false); err != nil {
		t.Fatal(err)
	}
	if r, err := key("require", true); err != nil || len(r.Keys) != 1 || r.Keys[0] == made.Keys[0] || ran != was {
		t.Fatalf("forced: %v, %d checks", err, ran-was)
	}
	if _, err := key("print it", false); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("another action: %v", err)
	}
	if secrets, _ := srv.Store.ServiceSecrets(ctx, svc.ID); secrets[provision.SecretCDNCheck] != nil {
		t.Error("a check's token stays after it")
	}
	if r, err := c.CheckCDN(ctx, connect.NewRequest(&nodev1.CheckCDNRequest{Service: "cdn"})); err != nil || !r.Msg.Ok || len(r.Msg.Steps) != 1 {
		t.Errorf("a check: %v, %v", r, err)
	}

	// A name that does not lead to the CDN is said without a check.
	was = ran
	for why, a := range map[string]string{"this node itself": "127.0.0.1", "not Cloudflare's": "198.51.100.7"} {
		addrs = []netip.Addr{netip.MustParseAddr(a)}
		if r, err := c.CheckCDN(ctx, connect.NewRequest(&nodev1.CheckCDNRequest{Service: "cdn"})); err != nil || r.Msg.Ok || !strings.Contains(r.Msg.Steps[0].Detail, why) {
			t.Errorf("%s: %v, %v", a, r, err)
		}
	}
	srv.LookupHost = func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("no such name") }
	if _, err := key("new", false); err != nil {
		t.Fatal(err)
	}
	if _, err := key("require", false); connect.CodeOf(err) != connect.CodeFailedPrecondition || ran != was {
		t.Errorf("required with no name: %v", err)
	}
	if _, err := c.CheckCDN(ctx, connect.NewRequest(&nodev1.CheckCDNRequest{Service: "reality"})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("a check of REALITY: %v", err)
	}
	all, err := key("", false)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := srv.Store.ListAudit(ctx, 100)
	if err != nil || len(entries) == 0 {
		t.Fatal(len(entries), err)
	}
	for _, e := range entries {
		for _, k := range append(all.Keys, made.Keys...) {
			if strings.Contains(e.Action+e.Target+e.Result, k) {
				t.Fatalf("a key in the audit: %s", e.Action)
			}
		}
	}
}

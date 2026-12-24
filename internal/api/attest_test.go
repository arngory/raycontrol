package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"connectrpc.com/connect"

	"github.com/arngory/raycontrol/internal/appattest"
	"github.com/arngory/raycontrol/internal/attest"
	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	"github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1/nodev1connect"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/store"
)

type attestCaller struct {
	t   *testing.T
	c   nodev1connect.NodeServiceClient
	ctx context.Context
}

func (a attestCaller) set(op func(*nodev1.SetAttestRequest), yes bool) (*nodev1.GetAttestResponse, error) {
	req := &nodev1.SetAttestRequest{Yes: yes}
	op(req)
	r, err := a.c.SetAttest(a.ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return r.Msg.Attest, nil
}

func (a attestCaller) get() *nodev1.GetAttestResponse {
	a.t.Helper()
	r, err := a.c.GetAttest(a.ctx, connect.NewRequest(&nodev1.GetAttestRequest{}))
	if err != nil {
		a.t.Fatal(err)
	}
	return r.Msg
}

func mode(m string) func(*nodev1.SetAttestRequest) {
	return func(r *nodev1.SetAttestRequest) {
		r.Op = &nodev1.SetAttestRequest_Mode{Mode: &nodev1.AttestSetMode{Mode: m}}
	}
}

func audited(t *testing.T, st *store.Store, want string) bool { return auditedN(t, st, want) > 0 }

// auditedN counts the audit lines of a change that went through.
func auditedN(t *testing.T, st *store.Store, want string) int {
	t.Helper()
	entries, err := st.ListAudit(context.Background(), 200)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if e.Action+" "+e.Target == want && e.Result == "ok" {
			n++
		}
	}
	return n
}

// rayctl attest (spec/app-attest-v1.md §11): off by default, every change
// audited by key, strict with no tags refused with a hint, a mode with no
// effect on traffic yet.
func TestAttestAPI(t *testing.T) {
	srv, sock, changes := startServer(t)
	ctx := context.Background()
	a := attestCaller{t, NewUnixClient(sock), ctx}
	g := a.get()
	if g.Mode != "off" || g.UnattestedDeny || g.RkpOnly || g.PatchAge != 12 || len(g.Allow) != 0 || len(g.BootKeys) != 0 || len(g.Exempt) != 0 || g.HaveList || len(g.Devices) != 0 {
		t.Fatalf("by default: %+v", g)
	}
	if _, err := a.set(mode("strict"), false); connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "rayctl attest allow") {
		t.Fatalf("strict with no tags: %v", err)
	}
	if _, err := a.set(mode("loud"), false); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("mode loud: %v", err)
	}
	if _, err := a.set(func(r *nodev1.SetAttestRequest) {}, false); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("nothing to change: %v", err)
	}
	if _, err := a.set(func(r *nodev1.SetAttestRequest) {
		r.Op = &nodev1.SetAttestRequest_Allow{Allow: &nodev1.AttestTags{Tags: []string{"Bad/Tag"}}}
	}, false); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("a bad tag: %v", err)
	}
	// A key of fill bytes, written out at run time: nobody's key.
	key := strings.Repeat("ab", 32)
	steps := []struct {
		op    func(*nodev1.SetAttestRequest)
		audit string
	}{
		{func(r *nodev1.SetAttestRequest) {
			r.Op = &nodev1.SetAttestRequest_Allow{Allow: &nodev1.AttestTags{Tags: []string{"inside-only", "own:office"}}}
		}, "attest.allow add inside-only,own:office"},
		{mode("consider"), "attest.mode off -> consider"},
		{func(r *nodev1.SetAttestRequest) { r.Op = &nodev1.SetAttestRequest_RkpOnly{RkpOnly: true} }, "attest.rkp-only on"},
		{func(r *nodev1.SetAttestRequest) { r.Op = &nodev1.SetAttestRequest_PatchAge{PatchAge: 6} }, "attest.patch-age 6 months"},
		{func(r *nodev1.SetAttestRequest) {
			r.Op = &nodev1.SetAttestRequest_BootKeyAdd{BootKeyAdd: &nodev1.AttestBootAdd{Sha256: key, Name: "GrapheneOS Pixel 9"}}
		}, "attest.boot-key add abababab GrapheneOS Pixel 9"},
		{mode("strict"), "attest.mode consider -> strict"},
		{func(r *nodev1.SetAttestRequest) { r.Op = &nodev1.SetAttestRequest_UnattestedDeny{UnattestedDeny: true} }, "attest.unattested deny"},
	}
	for _, s := range steps {
		if _, err := a.set(s.op, false); err != nil {
			t.Fatalf("%s: %v", s.audit, err)
		}
		if !audited(t, srv.Store, s.audit) {
			t.Errorf("no audit line %q", s.audit)
		}
	}
	g = a.get()
	if g.Mode != "strict" || !g.UnattestedDeny || !g.RkpOnly || g.PatchAge != 6 || !slices.Equal(g.Allow, []string{"inside-only", "own:office"}) ||
		len(g.BootKeys) != 1 || g.BootKeys[0].Sha256 != key || g.BootKeys[0].Name != "GrapheneOS Pixel 9" {
		t.Fatalf("after: %+v", g)
	}
	if changes.Load() == 0 {
		t.Error("no change notification")
	}
	// Taking tags and the boot key away; the last tag of strict stays.
	if _, err := a.set(func(r *nodev1.SetAttestRequest) {
		r.Op = &nodev1.SetAttestRequest_Disallow{Disallow: &nodev1.AttestTags{Tags: []string{"inside-only", "own:office"}}}
	}, false); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("every tag taken from strict: %v", err)
	}
	if _, err := a.set(func(r *nodev1.SetAttestRequest) {
		r.Op = &nodev1.SetAttestRequest_Disallow{Disallow: &nodev1.AttestTags{Tags: []string{"own:office"}}}
	}, false); err != nil || !audited(t, srv.Store, "attest.allow remove own:office") {
		t.Fatalf("one tag: %v", err)
	}
	if _, err := a.set(func(r *nodev1.SetAttestRequest) { r.Op = &nodev1.SetAttestRequest_BootKeyRemove{BootKeyRemove: key} }, false); err != nil ||
		!audited(t, srv.Store, "attest.boot-key remove abababab") {
		t.Fatalf("boot key remove: %v", err)
	}
	if _, err := a.set(func(r *nodev1.SetAttestRequest) { r.Op = &nodev1.SetAttestRequest_BootKeyRemove{BootKeyRemove: key} }, false); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("boot key remove again: %v", err)
	}
	if _, err := a.set(func(r *nodev1.SetAttestRequest) {
		r.Op = &nodev1.SetAttestRequest_BootKeyAdd{BootKeyAdd: &nodev1.AttestBootAdd{Sha256: "nothex"}}
	}, false); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("a bad boot key: %v", err)
	}
	if _, err := a.set(func(r *nodev1.SetAttestRequest) { r.Op = &nodev1.SetAttestRequest_PatchAge{PatchAge: 37} }, false); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("patch age 37: %v", err)
	}
	// Nothing the audit holds is a chain or a whole key.
	entries, _ := srv.Store.ListAudit(ctx, 100)
	for _, e := range entries {
		if strings.Contains(e.Target, key) {
			t.Errorf("the whole key in the audit: %q", e.Target)
		}
	}
}

// With the mode off the node answers as before: no line in the status, no
// metric, whatever else is set.
func TestAttestOffIsQuiet(t *testing.T) {
	srv, sock, _ := startServer(t)
	ctx := context.Background()
	srv.Attest = &appattest.Service{Store: srv.Store}
	if err := srv.Attest.Load(ctx); err != nil {
		t.Fatal(err)
	}
	c := NewUnixClient(sock)
	a := attestCaller{t, c, ctx}
	if _, err := a.set(func(r *nodev1.SetAttestRequest) {
		r.Op = &nodev1.SetAttestRequest_Allow{Allow: &nodev1.AttestTags{Tags: []string{"inside-only"}}}
	}, false); err != nil {
		t.Fatal(err)
	}
	srv.Attest.Refused(1, "patch")
	check := func(wantOn bool) {
		t.Helper()
		st, err := c.GetStatus(ctx, connect.NewRequest(&nodev1.GetStatusRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		m, err := c.GetMetrics(ctx, connect.NewRequest(&nodev1.GetMetricsRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		hasLine := slices.ContainsFunc(st.Msg.Warnings, func(w string) bool { return strings.HasPrefix(w, "attest:") })
		hasMetric := strings.Contains(m.Msg.Text, "raycontrol_attest")
		if hasLine != wantOn || hasMetric != wantOn {
			t.Fatalf("mode on %v: a line %v, a metric %v (%v)", wantOn, hasLine, hasMetric, st.Msg.Warnings)
		}
	}
	check(false)
	if _, err := a.set(mode("consider"), false); err != nil {
		t.Fatal(err)
	}
	srv.Attest.Refused(1, "patch")
	check(true)
	if _, err := a.set(mode("off"), false); err != nil {
		t.Fatal(err)
	}
	check(false)
}

// strict and "unattested deny" act on naive only (spec §2): with no yes they
// succeed, are audited, and leave the users' services as they are; so does
// taking a user off the exempt list. other_profiles lists what stays.
func TestAttestLeavesProfiles(t *testing.T) {
	srv, sock, _ := startServer(t)
	ctx := context.Background()
	a := attestCaller{t, NewUnixClient(sock), ctx}
	mk := func(kind, name string) int64 {
		s, err := srv.Store.CreateService(ctx, store.Service{Kind: kind, Name: name, Enabled: true, Settings: `{}`})
		if err != nil {
			t.Fatal(err)
		}
		return s.ID
	}
	// Its lines carry pins: with none the modes would be refused.
	addSite(t, srv.Store, "pinned", "pinned")
	nv, rl, hy := mk("naive", "nv"), mk("reality", "rl"), mk("hy2-masq", "hy")
	if err := srv.Store.UpdateService(ctx, nv, store.ServiceUpdate{Settings: `{"site":"pinned"}`}); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"alice", "bob"} {
		if _, err := srv.Store.CreateUser(ctx, store.User{Name: n, Enabled: true}); err != nil {
			t.Fatal(err)
		}
		if err := srv.Store.SetUserServices(ctx, n, []int64{nv, rl, hy}); err != nil {
			t.Fatal(err)
		}
	}
	services := func(name string) []int64 {
		t.Helper()
		us, err := srv.Store.ListUsers(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range us {
			if u.Name == name {
				return u.Services
			}
		}
		t.Fatalf("no user %s", name)
		return nil
	}
	if _, err := a.set(func(r *nodev1.SetAttestRequest) {
		r.Op = &nodev1.SetAttestRequest_Allow{Allow: &nodev1.AttestTags{Tags: []string{"inside-only"}}}
	}, false); err != nil {
		t.Fatal(err)
	}
	if g := a.get(); len(g.OtherProfiles) != 4 || g.OtherProfiles[0].User != "alice" || g.OtherProfiles[0].Kind != "hy2-masq" || len(g.Closes) != 0 {
		t.Fatalf("other profiles: %+v", g)
	}
	deny := func(r *nodev1.SetAttestRequest) { r.Op = &nodev1.SetAttestRequest_UnattestedDeny{UnattestedDeny: true} }
	if _, err := a.set(mode("consider"), false); err != nil {
		t.Fatalf("consider: %v", err)
	}
	if _, err := a.set(deny, false); err != nil {
		t.Fatalf("deny under consider, no yes: %v", err)
	}
	g, err := a.set(mode("strict"), false)
	if err != nil || g.Mode != "strict" || !audited(t, srv.Store, "attest.mode consider -> strict") {
		t.Fatalf("strict, no yes: %+v %v", g, err)
	}
	// A yes of an old client is accepted and means nothing.
	if _, err := a.set(mode("consider"), true); err != nil {
		t.Fatalf("yes: %v", err)
	}
	add := func(r *nodev1.SetAttestRequest) {
		r.Op = &nodev1.SetAttestRequest_ExemptAdd{ExemptAdd: &nodev1.AttestUsers{Users: []string{"alice"}}}
	}
	rm := func(r *nodev1.SetAttestRequest) {
		r.Op = &nodev1.SetAttestRequest_ExemptRemove{ExemptRemove: &nodev1.AttestUsers{Users: []string{"alice"}}}
	}
	if _, err := a.set(mode("strict"), false); err != nil {
		t.Fatal(err)
	}
	if g, err := a.set(add, false); err != nil || !slices.Equal(g.Exempt, []string{"alice"}) || !audited(t, srv.Store, "attest.exempt add alice") {
		t.Fatalf("exempt add: %+v %v", g, err)
	}
	if g, err := a.set(rm, false); err != nil || len(g.Exempt) != 0 || !audited(t, srv.Store, "attest.exempt remove alice") {
		t.Fatalf("exempt remove under strict, no yes: %+v %v", g, err)
	}
	if _, err := a.set(func(r *nodev1.SetAttestRequest) {
		r.Op = &nodev1.SetAttestRequest_ExemptAdd{ExemptAdd: &nodev1.AttestUsers{Users: []string{"nobody"}}}
	}, false); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("exempt of nobody: %v", err)
	}
	// Nothing changed for the users.
	for _, n := range []string{"alice", "bob"} {
		if got := services(n); !slices.Equal(got, []int64{nv, rl, hy}) {
			t.Fatalf("%s: services %v", n, got)
		}
	}
	if len(a.get().OtherProfiles) != 4 {
		t.Fatal("other profiles changed")
	}
}

// consider and strict are refused while a pin or certificate the node
// publishes is not its own leaf's (spec §4.2); off never is.
func TestAttestRefusedForPins(t *testing.T) {
	srv, sock, _ := startServer(t)
	ctx := context.Background()
	a := attestCaller{t, NewUnixClient(sock), ctx}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	next, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"site.example.com"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	nextDER, _ := x509.MarshalPKCS8PrivateKey(next)
	site, err := srv.Store.CreateService(ctx, store.Service{Kind: "site", Name: "mysite", Enabled: true, Settings: `{}`,
		Secrets: map[string][]byte{provision.SecretTLSChain: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			provision.NextSecret(provision.SecretTLSKey): nextDER}})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"consider"} {
		if _, err := a.set(mode(m), false); connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "site mysite") {
			t.Fatalf("%s: %v", m, err)
		}
	}
	if a.get().Mode != "off" {
		t.Fatal("the mode changed")
	}
	if _, err := a.set(mode("off"), false); err != nil {
		t.Fatalf("off: %v", err)
	}
	// Disabled: nothing of it is published.
	if err := srv.Store.SetServiceEnabled(ctx, site.Name, false); err != nil {
		t.Fatal(err)
	}
	if _, err := a.set(mode("consider"), false); err != nil {
		t.Fatalf("consider with the site disabled: %v", err)
	}
}

// ListAttestedDevices and the counters: a registration shows by user and
// device with its verdict, never with a key; the metrics have the devices
// by level and RKP and the registrations by result.
func TestAttestedDevicesAndMetrics(t *testing.T) {
	srv, sock, _ := startServer(t)
	ctx := context.Background()
	srv.Attest = &appattest.Service{Store: srv.Store}
	if err := srv.Attest.Load(ctx); err != nil {
		t.Fatal(err)
	}
	c := NewUnixClient(sock)
	a := attestCaller{t, c, ctx}
	r, err := c.ListAttestedDevices(ctx, connect.NewRequest(&nodev1.ListAttestedDevicesRequest{}))
	if err != nil || len(r.Msg.Devices) != 0 {
		t.Fatalf("%v %v", r, err)
	}
	if _, err := srv.Store.CreateUser(ctx, store.User{Name: "alice", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	dev, _, err := srv.Store.CreateDevice(ctx, "alice", "pixel", "user")
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	v := &attest.Verdict{Level: attest.LevelStrongBox, RKP: true, OSPatchLevel: 202612, VendorPatchLevel: 20261105, Boot: "verified", SPKI: spki, KeyID: sha256.Sum256(spki)}
	if _, err := a.set(mode("consider"), false); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Attest.Register(ctx, dev.ID, v); err != nil {
		t.Fatal(err)
	}
	srv.Attest.Refused(1, attest.ReasonPatch)
	r, err = c.ListAttestedDevices(ctx, connect.NewRequest(&nodev1.ListAttestedDevicesRequest{User: "alice"}))
	if err != nil || len(r.Msg.Devices) != 1 {
		t.Fatalf("%v %v", r, err)
	}
	d := r.Msg.Devices[0]
	if d.User != "alice" || d.Device != "pixel" || d.Level != "strongbox" || !d.Rkp || d.OsPatch != 202612 || d.VendorPatch != 20261105 || d.Boot != "verified" || d.Until <= d.Registered {
		t.Fatalf("%+v", d)
	}
	if b, _ := protoBytes(r.Msg); bytes.Contains(b, spki) || bytes.Contains(b, v.KeyID[:]) {
		t.Fatal("a key in the list")
	}
	if r, _ = c.ListAttestedDevices(ctx, connect.NewRequest(&nodev1.ListAttestedDevicesRequest{User: "bob"})); len(r.Msg.Devices) != 0 {
		t.Fatalf("bob: %v", r.Msg.Devices)
	}
	if g := a.get(); len(g.Devices) != 1 || g.Devices[0].Level != "strongbox" || !g.Devices[0].Rkp || g.Devices[0].Count != 1 {
		t.Fatalf("%+v", g.Devices)
	}
	m, err := c.GetMetrics(ctx, connect.NewRequest(&nodev1.GetMetricsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`raycontrol_attest_devices{level="strongbox",rkp="true"} 1`, `raycontrol_attest_registrations_total{result="ok"} 1`,
		`raycontrol_attest_registrations_total{result="patch"} 1`} {
		if !strings.Contains(m.Msg.Text, want) {
			t.Errorf("no %q in the metrics", want)
		}
	}

	// A key registered before rkp-only does not suit it: still listed and
	// counted, as outdated; the RKP one is not.
	old, _, err := srv.Store.CreateDevice(ctx, "alice", "old", "user")
	if err != nil {
		t.Fatal(err)
	}
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki2, _ := x509.MarshalPKIXPublicKey(&k2.PublicKey)
	v2 := *v
	v2.RKP, v2.SPKI, v2.KeyID = false, spki2, sha256.Sum256(spki2)
	if _, err := srv.Attest.Register(ctx, old.ID, &v2); err != nil {
		t.Fatal(err)
	}
	outdated := func() (devs, counts []string) {
		t.Helper()
		r, err := c.ListAttestedDevices(ctx, connect.NewRequest(&nodev1.ListAttestedDevicesRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range r.Msg.Devices {
			devs = append(devs, fmt.Sprint(d.Device, " ", d.Outdated))
		}
		for _, d := range a.get().Devices {
			counts = append(counts, fmt.Sprint(d.Rkp, " ", d.Count, " ", d.Outdated))
		}
		return devs, counts
	}
	if d, n := outdated(); !slices.Equal(d, []string{"old false", "pixel false"}) || !slices.Equal(n, []string{"false 1 0", "true 1 0"}) {
		t.Fatalf("before rkp-only: %v %v", d, n)
	}
	if _, err := a.set(func(r *nodev1.SetAttestRequest) { r.Op = &nodev1.SetAttestRequest_RkpOnly{RkpOnly: true} }, false); err != nil {
		t.Fatal(err)
	}
	if d, n := outdated(); !slices.Equal(d, []string{"old true", "pixel false"}) || !slices.Equal(n, []string{"false 1 1", "true 1 0"}) {
		t.Fatalf("with rkp-only: %v %v", d, n)
	}
}

func protoBytes(m proto.Message) ([]byte, error) { return proto.Marshal(m) }

// addSite adds an enabled site: with pins (its own leaf and a next key),
// with the operator's certificate (no pins), or with a leaf and no next key
// yet (no pins either).
func addSite(t *testing.T, st *store.Store, name, how string) store.Service {
	t.Helper()
	settings, secrets := siteSecrets(t, name, how)
	s, err := st.CreateService(context.Background(), store.Service{Kind: "site", Name: name, Enabled: true, Settings: settings, Secrets: secrets})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// siteSecrets are a site's settings and secrets for addSite.
func siteSecrets(t *testing.T, name, how string) (string, map[string][]byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	next, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{name + ".example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	nextDER, _ := x509.MarshalPKCS8PrivateKey(next)
	secrets := map[string][]byte{provision.SecretTLSChain: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
	settings := `{}`
	switch how {
	case "pinned":
		secrets[provision.NextSecret(provision.SecretTLSKey)] = nextDER
	case "imported":
		secrets[provision.NextSecret(provision.SecretTLSKey)] = nextDER
		settings = `{"tls_imported":true}`
	case "young":
	default:
		t.Fatalf("a site %s", how)
	}
	return settings, secrets
}

func addNaive(t *testing.T, st *store.Store, name, site string) {
	t.Helper()
	if _, err := st.CreateService(context.Background(), store.Service{Kind: "naive", Name: name, Enabled: true,
		Settings: fmt.Sprintf(`{"site":%q}`, site)}); err != nil {
		t.Fatal(err)
	}
}

// consider and strict are refused while no enabled naive service's lines
// carry pins a proof could bind to (spec §4.2): nobody could attest on the
// node, and strict would refuse every client of naive. With one that does,
// they go through, and rayctl attest and status name each naive service
// whose clients count as unattested; so they do when the pins go after the
// mode is on (the operator's certificate imported). A node with no naive
// at all is not refused: the modes act on naive only (§2).
func TestAttestRefusedWithoutBindings(t *testing.T) {
	line := func(nv, why string) string {
		return "naive " + nv + ": its lines carry no pins: " + why + ", so no proof can bind; its clients count as unattested (spec/app-attest-v1.md §4.2)"
	}
	for _, tc := range []struct {
		name    string
		sites   map[string]string // site: how
		naives  map[string]string // naive: site
		refused []string          // in the refusal; nil: allowed
		warn    []string          // rayctl attest and status, once allowed
	}{
		{"none with pins", map[string]string{"own": "imported", "young": "young"}, map[string]string{"a": "own", "b": "young"},
			[]string{"naive a", "site own has a certificate of your own", "naive b", "site young has no next key yet"}, nil},
		{"the operator's certificate only", map[string]string{"own": "imported"}, map[string]string{"a": "own"},
			[]string{"naive a", "site own has a certificate of your own"}, nil},
		{"one with pins, one without", map[string]string{"pinned": "pinned", "own": "imported"}, map[string]string{"a": "pinned", "b": "own"},
			nil, []string{line("b", "site own has a certificate of your own")}},
		{"all with pins", map[string]string{"pinned": "pinned"}, map[string]string{"a": "pinned", "b": "pinned"}, nil, nil},
		{"no naive", map[string]string{"own": "imported"}, nil, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, sock, _ := startServer(t)
			ctx := context.Background()
			srv.Attest = &appattest.Service{Store: srv.Store}
			if err := srv.Attest.Load(ctx); err != nil {
				t.Fatal(err)
			}
			c := NewUnixClient(sock)
			a := attestCaller{t, c, ctx}
			for name, how := range tc.sites {
				addSite(t, srv.Store, name, how)
			}
			for name, site := range tc.naives {
				addNaive(t, srv.Store, name, site)
			}
			if _, err := a.set(func(r *nodev1.SetAttestRequest) {
				r.Op = &nodev1.SetAttestRequest_Allow{Allow: &nodev1.AttestTags{Tags: []string{"inside-only"}}}
			}, false); err != nil {
				t.Fatal(err)
			}
			for _, m := range []string{"consider", "strict"} {
				_, err := a.set(mode(m), false)
				if tc.refused == nil {
					if err != nil {
						t.Fatalf("%s: %v", m, err)
					}
					continue
				}
				if connect.CodeOf(err) != connect.CodeFailedPrecondition {
					t.Fatalf("%s: %v", m, err)
				}
				for _, w := range tc.refused {
					if !strings.Contains(err.Error(), w) {
						t.Errorf("%s: no %q in %v", m, w, err)
					}
				}
			}
			if tc.refused != nil {
				if a.get().Mode != "off" {
					t.Fatal("the mode changed")
				}
				return
			}
			warned := func(want []string) {
				t.Helper()
				if got := slices.Sorted(slices.Values(a.get().NotEnforced)); !slices.Equal(got, want) {
					t.Errorf("rayctl attest: %q, want %q", got, want)
				}
				st, err := c.GetStatus(ctx, connect.NewRequest(&nodev1.GetStatusRequest{}))
				if err != nil {
					t.Fatal(err)
				}
				var got []string
				for _, w := range st.Msg.Warnings {
					if strings.Contains(w, "no proof can bind") {
						got = append(got, w)
					}
				}
				if len(got) != len(want) {
					t.Errorf("status: %q, want %q", got, want)
				}
				for _, w := range want {
					if !slices.Contains(got, "attest: "+w) {
						t.Errorf("status lacks %q: %q", w, got)
					}
				}
			}
			warned(tc.warn)
			if tc.sites["pinned"] == "" {
				return
			}
			// The operator's certificate on the site with pins, the mode on:
			// its naive services are named now, and switching back is
			// refused while none has pins.
			pinned, err := srv.Store.ServiceByName(ctx, "pinned")
			if err != nil {
				t.Fatal(err)
			}
			if err := srv.Store.UpdateService(ctx, pinned.ID, store.ServiceUpdate{Settings: `{"tls_imported":true}`}); err != nil {
				t.Fatal(err)
			}
			want := slices.Clone(tc.warn)
			for _, nv := range slices.Sorted(maps.Keys(tc.naives)) {
				if tc.naives[nv] == "pinned" {
					want = append(want, line(nv, "site pinned has a certificate of your own"))
				}
			}
			slices.Sort(want)
			warned(want)
			if _, err := a.set(mode("consider"), false); connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("strict -> consider with no pins: %v", err)
			}
			if _, err := a.set(mode("off"), false); err != nil {
				t.Fatalf("off: %v", err)
			}
			warned(nil)
		})
	}
}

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

// strict and "unattested deny" take the profiles of other kinds than naive
// from their users: without yes the call lists them and changes nothing; an
// exempt user keeps theirs and is not listed (spec §2).
func TestAttestClosesProfiles(t *testing.T) {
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
	nv, rl, hy := mk("naive", "nv"), mk("reality", "rl"), mk("hy2-masq", "hy")
	for _, n := range []string{"alice", "bob"} {
		if _, err := srv.Store.CreateUser(ctx, store.User{Name: n, Enabled: true}); err != nil {
			t.Fatal(err)
		}
		if err := srv.Store.SetUserServices(ctx, n, []int64{nv, rl, hy}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.set(func(r *nodev1.SetAttestRequest) {
		r.Op = &nodev1.SetAttestRequest_Allow{Allow: &nodev1.AttestTags{Tags: []string{"inside-only"}}}
	}, false); err != nil {
		t.Fatal(err)
	}
	if g := a.get(); len(g.Closes) != 4 || g.Closes[0].User != "alice" || g.Closes[0].Kind != "hy2-masq" {
		t.Fatalf("what strict closes: %+v", g.Closes)
	}
	// consider closes nothing.
	if _, err := a.set(mode("consider"), false); err != nil {
		t.Fatalf("consider: %v", err)
	}
	_, err := a.set(mode("strict"), false)
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "4 profiles") || !strings.Contains(err.Error(), "alice: rl (reality)") {
		t.Fatalf("strict unconfirmed: %v", err)
	}
	if a.get().Mode != "consider" || audited(t, srv.Store, "attest.mode consider -> strict") {
		t.Fatal("changed, or audited as done")
	}
	if _, err := a.set(func(r *nodev1.SetAttestRequest) { r.Op = &nodev1.SetAttestRequest_UnattestedDeny{UnattestedDeny: true} }, false); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("deny unconfirmed under consider: %v", err)
	}
	// alice is exempt: her profiles stay, and bob's alone are listed.
	if g, err := a.set(func(r *nodev1.SetAttestRequest) {
		r.Op = &nodev1.SetAttestRequest_ExemptAdd{ExemptAdd: &nodev1.AttestUsers{Users: []string{"alice"}}}
	}, false); err != nil || !slices.Equal(g.Exempt, []string{"alice"}) || !audited(t, srv.Store, "attest.exempt add alice") {
		t.Fatalf("exempt add: %+v %v", g, err)
	}
	_, err = a.set(mode("strict"), false)
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "2 profiles") || strings.Contains(err.Error(), "alice") {
		t.Fatalf("strict with alice exempt: %v", err)
	}
	if g := a.get(); g.Mode != "consider" || len(g.Closes) != 2 || g.Closes[0].User != "bob" || len(g.ExemptProfiles) != 2 || g.ExemptProfiles[0].User != "alice" {
		t.Fatalf("closes: %+v, kept: %+v", g.Closes, g.ExemptProfiles)
	}
	// Under consider the list changes nothing: taken off and put on, no yes.
	rm := func(r *nodev1.SetAttestRequest) {
		r.Op = &nodev1.SetAttestRequest_ExemptRemove{ExemptRemove: &nodev1.AttestUsers{Users: []string{"alice"}}}
	}
	add := func(r *nodev1.SetAttestRequest) {
		r.Op = &nodev1.SetAttestRequest_ExemptAdd{ExemptAdd: &nodev1.AttestUsers{Users: []string{"alice"}}}
	}
	if _, err := a.set(rm, false); err != nil {
		t.Fatalf("remove under consider: %v", err)
	}
	if _, err := a.set(add, false); err != nil {
		t.Fatal(err)
	}
	g, err := a.set(mode("strict"), true)
	if err != nil || g.Mode != "strict" || !audited(t, srv.Store, "attest.mode consider -> strict") {
		t.Fatalf("strict confirmed: %+v %v", g, err)
	}
	// Already closing: more of the same asks nothing.
	if _, err := a.set(func(r *nodev1.SetAttestRequest) { r.Op = &nodev1.SetAttestRequest_UnattestedDeny{UnattestedDeny: true} }, false); err != nil {
		t.Fatalf("deny under strict: %v", err)
	}
	// Unknown user.
	if _, err := a.set(func(r *nodev1.SetAttestRequest) {
		r.Op = &nodev1.SetAttestRequest_ExemptAdd{ExemptAdd: &nodev1.AttestUsers{Users: []string{"nobody"}}}
	}, false); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("exempt of nobody: %v", err)
	}
	// Under strict, taking alice off the list takes her profiles: yes, and
	// the list of them; a user who is not on the list loses nothing.
	removedBefore := auditedN(t, srv.Store, "attest.exempt remove alice")
	_, err = a.set(rm, false)
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "alice: rl (reality)") || strings.Contains(err.Error(), "bob") {
		t.Fatalf("exempt remove under strict: %v", err)
	}
	if g := a.get(); len(g.Exempt) != 1 || g.Exempt[0] != "alice" || auditedN(t, srv.Store, "attest.exempt remove alice") != removedBefore {
		t.Fatalf("removed unconfirmed, or audited as done: %v", g.Exempt)
	}
	if !strings.Contains(err.Error(), "2 profiles") {
		t.Fatalf("the list: %v", err)
	}
	if _, err := a.set(func(r *nodev1.SetAttestRequest) {
		r.Op = &nodev1.SetAttestRequest_ExemptRemove{ExemptRemove: &nodev1.AttestUsers{Users: []string{"bob"}}}
	}, false); err != nil {
		t.Fatalf("remove of a user who is not exempt: %v", err)
	}
	if g, err := a.set(rm, true); err != nil || len(g.Exempt) != 0 || auditedN(t, srv.Store, "attest.exempt remove alice") != removedBefore+1 {
		t.Fatalf("exempt remove: %+v %v", g, err)
	}
	if err := srv.Store.DeleteUser(ctx, "bob"); err != nil {
		t.Fatal(err)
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
}

func protoBytes(m proto.Message) ([]byte, error) { return proto.Marshal(m) }

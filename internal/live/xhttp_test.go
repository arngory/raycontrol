package live

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/store"
)

// flowInner records the tags and flows it is asked to sync.
type flowInner struct{ calls []string }

func (f *flowInner) SyncVLESS(_ context.Context, tag, flow string, _ map[string]string) (int, int, error) {
	f.calls = append(f.calls, tag+" "+flow)
	return 1, 0, nil
}

// XHTTP form A's users are synced through its Xray's API as REALITY's
// (spec/xhttp-a-v1.md §3.1), on its REALITY tag and with Vision
// (RealityFlow, §5): without the flow the server refuses their TCP.
func TestApplyXHTTPUsers(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rayd.db"))
	must(t, err)
	defer st.Close()
	provision.Init(ctx, st, provision.Options{Host: "203.0.113.7", Domain: "example.com"})
	_, err = provision.CreateService(ctx, st, store.Service{Kind: "reality", Name: "r", Enabled: true})
	must(t, err)
	x, err := provision.CreateService(ctx, st, store.Service{Kind: provision.XHTTPReality, Name: "x", Enabled: true})
	must(t, err)
	// The site's certificate: form A renders then.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"*.example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	site, _ := st.ServiceByName(ctx, "site")
	must(t, st.UpdateService(ctx, site.ID, store.ServiceUpdate{Set: map[string][]byte{
		provision.SecretTLSChain: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), provision.SecretTLSKey: keyDER}}))
	_, err = st.CreateUser(ctx, store.User{Name: "alice", Enabled: true, Services: []int64{x.ID}})
	must(t, err)

	inner := &flowInner{}
	var restarted []string
	a := &Applier{
		Store: st, Paths: render.Paths{Rendered: filepath.Join(dir, "rendered"), Run: "/run/niko"}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Restart: func(_ context.Context, verb, unit string) error {
			restarted = append(restarted, verb+" "+unit)
			return nil
		},
		Inner: func(string) InnerAPI { return inner },
	}
	must(t, a.Apply(ctx))
	if _, ok := xrayService(render.Model{Services: []render.Service{{Service: x}}}, "x"); !ok {
		t.Fatal("form A is not an Xray service of live's")
	}
	restarted, inner.calls = nil, nil
	_, err = st.CreateUser(ctx, store.User{Name: "bob", Enabled: true, Services: []int64{x.ID}})
	must(t, err)
	must(t, a.Apply(ctx))
	if slices.Contains(restarted, "try-restart "+render.UnitName("x")) || !slices.Equal(inner.calls, []string{render.RealityTag + " " + render.RealityFlow}) {
		t.Fatalf("a user added: restarted %v, synced %v", restarted, inner.calls)
	}
}

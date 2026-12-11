package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/api"
	"github.com/arngory/raycontrol/internal/appattest"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/store"
)

// rayctl attest mode against a real rayd API (app-attest-v1 §4.2): refused,
// with the site named, while no naive service's lines carry pins; with one
// that does it goes through, and rayctl attest and rayctl status name the
// naive service whose clients count as unattested, the one under the
// operator's certificate.
func TestAttestUnboundAPI(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	params, err := provision.Init(ctx, st, provision.Options{Host: "203.0.113.7", Domain: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	srv := &api.Server{Store: st, Params: params, Version: "test", Attest: &appattest.Service{Store: st}}
	if err := srv.Attest.Load(ctx); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "rayd.sock")
	served := make(chan error, 1)
	go func() { served <- srv.ServeUnix(ctx, sock, api.PeerPolicy{}) }()
	t.Cleanup(func() {
		cancel()
		<-served
		st.Close()
	})
	waitUnix(t, sock)
	c := &cli{c: api.NewUnixClient(sock)}

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	next, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"site.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	nextDER, _ := x509.MarshalPKCS8PrivateKey(next)
	secrets := map[string][]byte{provision.SecretTLSChain: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		provision.NextSecret(provision.SecretTLSKey): nextDER}
	if _, err := st.CreateService(ctx, store.Service{Kind: "site", Name: "own", Enabled: true, Settings: `{"tls_imported":true}`, Secrets: secrets}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateService(ctx, store.Service{Kind: "naive", Name: "nv-own", Enabled: true, Settings: `{"site":"own"}`}); err != nil {
		t.Fatal(err)
	}
	_, errOut, err := captureBoth(t, func() error { return c.attestCmd(ctx, "mode", []string{"consider"}) })
	if err == nil || !strings.Contains(err.Error(), "naive nv-own: its lines carry no pins: site own has a certificate of your own") {
		t.Fatalf("consider with no pins anywhere: %v %q", err, errOut)
	}

	// A site with pins (the node's own leaf and a next key), and a naive
	// service under it.
	if _, err := st.CreateService(ctx, store.Service{Kind: "site", Name: "pinned", Enabled: true, Settings: `{}`, Secrets: secrets}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateService(ctx, store.Service{Kind: "naive", Name: "nv", Enabled: true, Settings: `{"site":"pinned"}`}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := captureBoth(t, func() error { return c.attestCmd(ctx, "mode", []string{"consider"}) }); err != nil {
		t.Fatalf("consider with a naive that has pins: %v", err)
	}
	const line = "naive nv-own: its lines carry no pins: site own has a certificate of your own, so no proof can bind; " +
		"its clients count as unattested (spec/app-attest-v1.md §4.2)"
	out, err := captured(t, func() error { return c.attestCmd(ctx, "", nil) })
	shown := false
	for _, l := range strings.Split(out, "\n") {
		shown = shown || strings.HasPrefix(l, "not enforced ") && strings.HasSuffix(l, " "+line)
	}
	if err != nil || !shown || strings.Contains(out, "naive nv:") {
		t.Fatalf("rayctl attest: %v\n%s", err, out)
	}
	out, err = captured(t, func() error { return c.status(ctx) })
	if err != nil || !strings.Contains(out, "WARNING attest: "+line) || strings.Contains(out, "attest: naive nv:") {
		t.Fatalf("rayctl status: %v\n%s", err, out)
	}
}

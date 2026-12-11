package sub_test

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"net/netip"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/appattest"
	"github.com/arngory/raycontrol/internal/attest/attesttest"
	"github.com/arngory/raycontrol/internal/store"
)

// A registration keeps its chain and context for a relay's entry while
// one is on and the mode is not off (app-attest-v1 §3.7), and what is
// kept is enough to check the device again as the relay does (§7.2): the
// chain, the challenge, the exit's node_id and the port's pin it carries
// pass the check of §3.5. The mode off forgets it; with no entry on
// nothing is kept.
func TestAttestChainKeptForEntry(t *testing.T) {
	ca := attesttest.NewCA()
	n := newAttestNode(t, ca)
	ctx := context.Background()
	st := n.f.st
	if _, _, err := n.svc.SetMode(ctx, appattest.ModeConsider, nil); err != nil {
		t.Fatal(err)
	}
	kept := func() []store.AttestKey {
		t.Helper()
		keys, err := st.AttestKeys(ctx, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		var out []store.AttestKey
		for _, k := range keys {
			if k.HasChain() {
				out = append(out, k)
			}
		}
		return out
	}
	register := func(name string) *attesttest.Device {
		t.Helper()
		dev, key, err := st.CreateDevice(ctx, "alice", name, "user")
		if err != nil {
			t.Fatal(err)
		}
		d := attesttest.NewDevice()
		if reg := n.register(ca, d, dev, key); reg.Verdict != "ok" {
			t.Fatalf("registration %+v", reg)
		}
		return d
	}

	register("no-entry")
	if len(kept()) != 0 {
		t.Fatal("a chain kept with no relay's entry on")
	}
	if _, err := st.CreateRelay(ctx, "r1", netip.MustParseAddr("203.0.113.7")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetRelayEntry(ctx, "r1", true); err != nil {
		t.Fatal(err)
	}
	d := register("entry")
	ks := kept()
	if len(ks) != 1 || ks[0].KeyID != d.ID {
		t.Fatalf("kept %d chains", len(ks))
	}
	got, err := st.EntryChains(ctx, [][32]byte{ks[0].ChainDigest}, time.Now())
	if err != nil || len(got) != 1 {
		t.Fatalf("EntryChains: %d %v", len(got), err)
	}
	certs, err := x509.ParseCertificates(got[0].Chain)
	if err != nil || len(certs) < 4 {
		t.Fatalf("the kept chain: %d certificates, %v", len(certs), err)
	}
	var chain [][]byte
	for _, c := range certs {
		chain = append(chain, c.Raw)
	}
	cx := got[0].Context
	nodeID := [16]byte(cx[32:48])
	if nodeID != n.params.NodeID {
		t.Fatal("the context's node_id is not the exit's")
	}
	v, err := n.svc.Verify(chain, [32]byte(cx[:32]), nodeID, [32]byte(cx[48:]), ca.Roots())
	if err != nil || v.KeyID != d.ID || sha256.Sum256(certs[0].RawSubjectPublicKeyInfo) != d.ID {
		t.Fatalf("the kept chain checked again: %v", err)
	}

	if _, _, err := n.svc.SetMode(ctx, appattest.ModeOff, nil); err != nil {
		t.Fatal(err)
	}
	if len(kept()) != 0 {
		t.Fatal("chains kept with the mode off")
	}
	if keys, _ := st.AttestKeys(ctx, time.Now()); len(keys) != 2 {
		t.Fatalf("the keys went with the chains: %d", len(keys))
	}
}

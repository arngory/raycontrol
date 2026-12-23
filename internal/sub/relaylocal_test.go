package sub_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/appattest"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/relayentry"
	"github.com/arngory/raycontrol/internal/store"
	"github.com/arngory/raycontrol/internal/sub"
)

// relays[].local (relay-entry-v1 §13): the relay's entry, while there is
// everything — the exit's consent and the port its perimeter opens, a
// report "on" of the last 10 minutes at that port with a country, the
// certificate set the exit took, an active user, and with app-attest on
// the relay checking chains itself (then unattested "deny"); the password
// is this relay's for the user. A relay that forwards nothing of the
// user's is listed for its entry alone.
func TestRelayLocalInSubscription(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	srv := &sub.Server{Store: f.st, Keys: f.keys, Log: quiet()}
	build := func() sub.Payload {
		t.Helper()
		env, err := srv.Build(ctx, "alice", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		p, err := sub.Verify(env, f.keys.PublicJSON())
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	local := func() *sub.RelayLocal {
		t.Helper()
		p := build()
		for _, r := range p.Relays {
			if r.ID == "r1" {
				return r.Local
			}
		}
		return nil
	}
	// alice has the DNS tunnel only: r1 forwards nothing of hers.
	dns, _ := f.st.ServiceByName(ctx, "dns")
	if err := f.st.SetUserServices(ctx, "alice", []int64{dns.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.CreateRelay(ctx, "r1", netip.MustParseAddr("198.51.100.20")); err != nil {
		t.Fatal(err)
	}
	params, err := provision.RelayParams(ctx, f.st, "r1")
	if err != nil {
		t.Fatal(err)
	}
	// The relay's SPA range is drawn at random: one that holds the entry's
	// port, 20443, would close it (provision.RelayEntryPort).
	params.PortBase, params.PortRange = 40000, 1024
	b, _ := json.Marshal(node.FromParams(params))
	if err := f.st.IssueRelay(ctx, "r1", store.RelayIssue{SPA: b, SSHPort: 22, Admin: []string{"192.0.2.7/32"}, CertPin: "pin",
		ProbePort: 31000, ProbePin: "probe-pin"}); err != nil {
		t.Fatal(err)
	}
	if p := build(); len(p.Relays) != 0 {
		t.Fatalf("a relay with nothing of alice's and no entry: %+v", p.Relays)
	}
	cur, spare := []byte{0x30, 1}, []byte{0x30, 2}
	now := time.Now()
	report := store.RelayEntryReport{State: "on", Port: 20443, Country: "yy", ListsVersion: 1042, ReceivedAt: now.Unix(),
		Certs: [][]byte{cur, spare}, Sets: []store.RelayEntryCertSet{{Certs: [][]byte{cur, spare}, Since: now.Unix()},
			{Certs: [][]byte{{0x30, 9}}, Since: now.Unix() - 60, Until: now.Unix() + 3600}}}
	put := func(r store.RelayEntryReport) {
		t.Helper()
		if err := f.st.PutRelayEntryReport(ctx, "r1", r); err != nil {
			t.Fatal(err)
		}
	}
	put(report)
	if _, err := f.st.SetRelayEntryPort(ctx, "r1", 20443); err != nil {
		t.Fatal(err)
	}
	if l := local(); l != nil {
		t.Fatalf("an entry without the exit's consent: %+v", l)
	}
	if _, err := f.st.SetRelayEntry(ctx, "r1", true); err != nil {
		t.Fatal(err)
	}
	alice, _ := f.st.UserByName(ctx, "alice")
	creds, err := f.st.EntryCredentials(ctx, []int64{alice.ID}, store.NewUUID)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	l := local()
	if l == nil || l.V != 1 || l.Svc != provision.RelayEntrySvc || l.Port != 20443 || !l.UDP || l.Country != "yy" || l.Lists != 1042 ||
		len(l.Certs) != 2 || l.Certs[0] != b64(cur) || l.Certs[1] != b64(spare) || l.User != "niko" ||
		l.Password != relayentry.Password(creds[alice.ID].Current, params.NodeID, "r1") || l.Next != nil || l.Unattested != "" {
		t.Fatalf("the entry: %+v", l)
	}
	// A next secret published (R4-1): its password of this relay, and when.
	if _, err := f.st.RotateCredentials(ctx, now.Add(30*24*time.Hour), store.Rotation{Period: 30 * 24 * time.Hour, Lead: 72 * time.Hour,
		Grace: 48 * time.Hour}, store.NewUUID); err != nil {
		t.Fatal(err)
	}
	creds, err = f.st.EntryCredentials(ctx, []int64{alice.ID}, store.NewUUID)
	if err != nil || creds[alice.ID].Next == "" {
		t.Fatalf("no next secret: %+v %v", creds[alice.ID], err)
	}
	if l := local(); l == nil || l.Password != relayentry.Password(creds[alice.ID].Current, params.NodeID, "r1") || l.Next == nil ||
		l.Next.Password != relayentry.Password(creds[alice.ID].Next, params.NodeID, "r1") || l.Next.From != creds[alice.ID].NextFrom.Unix() {
		t.Fatalf("the next password: %+v", l)
	}
	// Anything missing: no entry.
	for name, mut := range map[string]func(r *store.RelayEntryReport){
		"waiting":                   func(r *store.RelayEntryReport) { r.State = "waiting" },
		"silent":                    func(r *store.RelayEntryReport) { r.ReceivedAt = now.Add(-11 * time.Minute).Unix() },
		"another port":              func(r *store.RelayEntryReport) { r.Port = 20444 },
		"no country":                func(r *store.RelayEntryReport) { r.Country = "" },
		"no set taken":              func(r *store.RelayEntryReport) { r.Sets = nil },
		"a replaced set alone":      func(r *store.RelayEntryReport) { r.Sets = r.Sets[1:] },
		"a set with no certificate": func(r *store.RelayEntryReport) { r.Sets = []store.RelayEntryCertSet{{Since: 1}} },
	} {
		r := report
		mut(&r)
		put(r)
		if l := local(); l != nil {
			t.Errorf("%s: %+v", name, l)
		}
	}
	put(report)
	// The exit expects another country (relay-entry-v1 §7.3): none, even
	// with a report on (a relay that does not check it, or one not heard
	// since the change); the country reported, given again.
	for _, cc := range []string{"xx", "yy", ""} { // "" last: what follows expects none
		if _, err := f.st.SetRelayEntryCountry(ctx, "r1", cc); err != nil {
			t.Fatal(err)
		}
		if l := local(); (l != nil) != (cc != "xx") {
			t.Fatalf("the exit expects %q: %+v", cc, l)
		}
	}
	// The port the perimeter does not open: none.
	if _, err := f.st.SetRelayEntryPort(ctx, "r1", 22); err != nil {
		t.Fatal(err)
	}
	r22 := report
	r22.Port = 22
	put(r22)
	if l := local(); l != nil {
		t.Fatalf("an entry on the relay's SSH port: %+v", l)
	}
	if _, err := f.st.SetRelayEntryPort(ctx, "r1", 20443); err != nil {
		t.Fatal(err)
	}
	put(report)

	// app-attest on: only with the relay checking chains, unattested deny.
	svc := &appattest.Service{Store: f.st, Dir: filepath.Join(t.TempDir()), Log: quiet()}
	if err := svc.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.SetMode(ctx, appattest.ModeConsider, nil); err != nil {
		t.Fatal(err)
	}
	srv.Attest = svc
	if l := local(); l != nil {
		t.Fatalf("an entry not checking chains with app-attest on: %+v", l)
	}
	report.VerifiesChains = true
	put(report)
	if l := local(); l == nil || l.Unattested != "deny" {
		t.Fatalf("the entry with app-attest on: %+v", l)
	}

	// alice over her traffic limit: the relay stays for her, the entry
	// not (the relay forwards nothing of hers, so the relay goes too).
	limit := int64(1000)
	u, err := f.st.SetUserTraffic(ctx, "alice", store.TrafficChange{Limit: &limit})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.WriteTraffic(ctx, store.TrafficWrite{Adds: []store.TrafficAdd{{UserID: u.ID, Start: u.TrafficStart, Up: 700, Down: 300}}}); err != nil {
		t.Fatal(err)
	}
	if l := local(); l != nil {
		t.Fatalf("an entry for a user over the limit: %+v", l)
	}
}

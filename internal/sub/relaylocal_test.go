package sub_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/appattest"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/relayentry"
	"github.com/arngory/raycontrol/internal/rules"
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
	// A published relay rule whose set is of another country: none, for a
	// device that saw the entry's country would drop the rule, and the
	// traffic would go by its user's own rules. The relay goes with it: it
	// forwards nothing of hers. A rule on another relay, or of the entry's
	// country, holds nothing.
	for _, c := range []struct {
		r    rules.Rule
		held bool
	}{
		{rules.Rule{Set: "zz-inside-only", Action: rules.ActionRelay, Relay: "r1", Country: "zz"}, true},
		{rules.Rule{Set: "zz-inside-only", Action: rules.ActionRelay, Relay: "r2", Country: "zz"}, false},
		{rules.Rule{Set: "yy-inside-only", Action: rules.ActionRelay, Relay: "r1", Country: "yy"}, false},
		{rules.Rule{Set: "ads", Action: rules.ActionBlock}, false},
	} {
		srv.Rules = fixedRules{c.r}
		p := build()
		if (len(p.Relays) == 0) != c.held || !c.held && p.Relays[0].Local == nil || p.Rules == nil || len(p.Rules.Enforce) != 1 {
			t.Errorf("under %s: relays %+v, rules %+v", c.r, p.Relays, p.Rules)
		}
	}
	srv.Rules = nil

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
		t.Fatalf("the entry with app-attest on, no class 2 there: %+v", l)
	}
	// Class 2 at the relay: allow, but by the exit's deny and in strict.
	report.Unattested = true
	put(report)
	if l := local(); l == nil || l.Unattested != "allow" {
		t.Fatalf("class 2 at the relay: %+v", l)
	}
	if _, err := svc.Allow(ctx, "yy-inside-only"); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []appattest.Mode{appattest.ModeStrict, appattest.ModeConsider} {
		deny := mode == appattest.ModeConsider
		if _, _, err := svc.SetMode(ctx, mode, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.SetUnattestedDeny(ctx, deny, nil); err != nil {
			t.Fatal(err)
		}
		if l := local(); l == nil || l.Unattested != "deny" {
			t.Fatalf("%s, deny %v: %+v", mode, deny, l)
		}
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

// fixedRules publishes one rule.
type fixedRules struct{ r rules.Rule }

func (f fixedRules) Field(context.Context) *rules.Field {
	return &rules.Field{V: 1, Enforce: []rules.Rule{f.r}}
}

func (fixedRules) Handler(func(*http.Request) (string, error)) http.Handler { return nil }

// EntryHeld says why, as rayctl shows it: each missing thing by its name.
func TestEntryHeld(t *testing.T) {
	now := time.Now()
	good := store.Relay{Name: "r1", Entry: true, EntryPort: 20443}
	on := store.RelayEntryReport{State: "on", Port: 20443, Country: "zz", ReceivedAt: now.Unix(), VerifiesChains: true,
		Sets: []store.RelayEntryCertSet{{Certs: [][]byte{{1}}, Since: 1}}}
	rs := []rules.Rule{{Set: "zz-inside-only", Action: rules.ActionRelay, Relay: "r1", Country: "zz"}}
	if port := provision.RelayEntryPort(good); port != 20443 {
		t.Fatalf("the port %d", port)
	}
	if why := sub.EntryHeld(good, on, true, rs, true, now); why != "" {
		t.Fatalf("held: %s", why)
	}
	for want, edit := range map[string]func(r *store.Relay, rec *store.RelayEntryReport, ok *bool){
		"not let run":      func(r *store.Relay, _ *store.RelayEntryReport, _ *bool) { r.Entry = false },
		"reported nothing": func(_ *store.Relay, _ *store.RelayEntryReport, ok *bool) { *ok = false },
		"silent":           func(_ *store.Relay, rec *store.RelayEntryReport, _ *bool) { rec.ReceivedAt -= 601 },
		"waiting (no lists)": func(_ *store.Relay, rec *store.RelayEntryReport, _ *bool) {
			rec.State, rec.Reason = "waiting", "no lists"
		},
		"is off":                func(_ *store.Relay, rec *store.RelayEntryReport, _ *bool) { rec.State = "off" },
		"port is not open":      func(_ *store.Relay, rec *store.RelayEntryReport, _ *bool) { rec.Port = 1 },
		"country is not known":  func(_ *store.Relay, rec *store.RelayEntryReport, _ *bool) { rec.Country = "" },
		`expected in "yy"`:      func(r *store.Relay, _ *store.RelayEntryReport, _ *bool) { r.EntryCountry = "yy" },
		"remove that rule":      func(_ *store.Relay, rec *store.RelayEntryReport, _ *bool) { rec.Country = "yy" },
		"no certificate":        func(_ *store.Relay, rec *store.RelayEntryReport, _ *bool) { rec.Sets[0].Until = 1 },
		"does not check the de": func(_ *store.Relay, rec *store.RelayEntryReport, _ *bool) { rec.VerifiesChains = false },
	} {
		r, rec, ok := good, on, true
		rec.Sets = []store.RelayEntryCertSet{on.Sets[0]}
		edit(&r, &rec, &ok)
		if why := sub.EntryHeld(r, rec, ok, rs, true, now); !strings.Contains(why, want) {
			t.Errorf("%q, want %q", why, want)
		}
	}
}

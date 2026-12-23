package sub_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/store"
	"github.com/arngory/raycontrol/internal/sub"
)

// A switch in the first minutes after rayd's start (the certificate
// manager's first look orders and switches): the lines still carry pins,
// those of before the start, {the key left, the key in use}. Both were in
// the database before the start, so what §8 of cert-pin-v1 holds pins
// back for still holds: a rollback to that copy serves the key left as its
// leaf, with the key in use as its next. A proof bound to them is taken
// (app-attest-v1 §4.2). A forced switch leaves no such set: no pins; a
// switch from before the start is no held change.
func TestHeldPinsAfterASwitch(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	var ids []int64
	for _, kind := range []string{"reality", "naive"} {
		svc, err := provision.CreateService(ctx, f.st, store.Service{Kind: kind, Name: kind, Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, svc.ID)
	}
	if err := f.st.SetUserServices(ctx, "alice", ids); err != nil {
		t.Fatal(err)
	}
	site, err := f.st.ServiceByName(ctx, "site")
	if err != nil {
		t.Fatal(err)
	}
	keyDER, certDER, err := provision.SelfSigned("site.example.com")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := provision.SPKIPin(certDER)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().Truncate(time.Second)
	// switched stores a switch at `at` from the key of vectorPinBefore to
	// the leaf's, with vectorPinNext as the next key; forced: no key left.
	var svc store.Service
	switched := func(at time.Time, forced bool) {
		t.Helper()
		var settings map[string]any
		json.Unmarshal([]byte(site.Settings), &settings)
		settings["tls_next_pin"], settings["tls_next_at"], settings["tls_key_at"] = vectorPinNext, at.Unix(), at.Unix()
		settings["tls_prev_pin"], settings["tls_prev_until"] = vectorPinBefore, at.Add(provision.SitePrevPinFor).Unix()
		if forced {
			delete(settings, "tls_prev_pin")
			delete(settings, "tls_prev_until")
		}
		b, _ := json.Marshal(settings)
		if err := f.st.UpdateService(ctx, site.ID, store.ServiceUpdate{Settings: string(b), Set: map[string][]byte{
			provision.SecretTLSChain: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), provision.SecretTLSKey: keyDER,
			provision.NextSecret(provision.SecretTLSKey): []byte("the next key")}}); err != nil {
			t.Fatal(err)
		}
		if svc, err = f.st.ServiceByName(ctx, "site"); err != nil {
			t.Fatal(err)
		}
	}
	srv := &sub.Server{Store: f.st, Keys: f.keys, Log: quiet(), ClockSeqAfter: start.Add(10 * time.Minute), PinsSince: start}
	pins := func(at time.Time) string {
		t.Helper()
		env, err := srv.Build(ctx, "alice", at)
		if err != nil {
			t.Fatal(err)
		}
		p, err := sub.Verify(env, f.keys.PublicJSON())
		if err != nil {
			t.Fatal(err)
		}
		for _, profile := range p.Profiles {
			if strings.HasPrefix(profile.Link, "naive+https://") {
				u, err := url.Parse(profile.Link)
				if err != nil {
					t.Fatal(err)
				}
				return u.Query().Get("niko-pin")
			}
		}
		t.Fatal("no naive profile")
		return ""
	}
	binding := func(line string) [32]byte {
		t.Helper()
		var set [][32]byte
		for _, p := range strings.Split(line, ",") {
			b, err := base64.RawURLEncoding.DecodeString(p)
			if err != nil || len(b) != 32 {
				t.Fatalf("pin %q", p)
			}
			set = append(set, [32]byte(b))
		}
		v, err := attest.Binding(attest.BindingPins, set)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	secrets := func() map[string][]byte {
		s, err := f.st.ServiceSecrets(ctx, site.ID)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	switched(start.Add(5*time.Second), false)
	for _, at := range []time.Duration{5 * time.Second, 10*time.Minute - time.Second} {
		got := pins(start.Add(at))
		if got != vectorPinBefore+","+leaf {
			t.Fatalf("a switch since the start, %v in: niko-pin %q", at, got)
		}
		if !slices.Contains(provision.SiteAttestBindings(svc, secrets(), start.Add(at)), binding(got)) {
			t.Fatalf("%v in: a proof under the line's pins is not taken", at)
		}
	}
	// After the settle time: the pins of now, the key left for its hour.
	if got := pins(start.Add(10 * time.Minute)); got != leaf+","+vectorPinNext+","+vectorPinBefore {
		t.Fatalf("at the settle time: niko-pin %q", got)
	}
	// A forced switch since the start: the set before held the key that
	// leaked; nothing until the settle time.
	switched(start.Add(5*time.Second), true)
	if got := pins(start.Add(time.Minute)); got != "" {
		t.Fatalf("a forced switch since the start: niko-pin %q", got)
	}
	// A switch before the start: nothing is held.
	switched(start.Add(-time.Minute), false)
	if got := pins(start.Add(5 * time.Second)); got != leaf+","+vectorPinNext+","+vectorPinBefore {
		t.Fatalf("a switch before the start: niko-pin %q", got)
	}
}

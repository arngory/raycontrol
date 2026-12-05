package render_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/naive"
	nodepkg "github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/spa"
	"github.com/arngory/raycontrol/internal/store"
)

// node sets up a store with a domain, two DNS tunnels (and with them an
// inner stage) and two users.
func node(t *testing.T) *store.Store {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if _, err := provision.Init(ctx, st, provision.Options{Host: "203.0.113.7", Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	for _, s := range [][2]string{{"dnstt", "dns"}, {"masterdns", "mdns"}} {
		if _, err := provision.CreateService(ctx, st, store.Service{Kind: s[0], Name: s[1], Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	dns, _ := st.ServiceByName(ctx, "dns")
	mdns, _ := st.ServiceByName(ctx, "mdns")
	for _, u := range []store.User{{Name: "alice", Enabled: true}, {Name: "bob", Enabled: true}} {
		if _, err := st.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	st.SetUserServices(ctx, "alice", []int64{dns.ID, mdns.ID})
	return st
}

func TestRender(t *testing.T) {
	ctx := context.Background()
	st := node(t)
	// The name the tunnel zones are delegated to (DNSRecords chooses it).
	st.SetSetting(ctx, "dns_ns_name", []byte("ns9.example.com"))
	m, err := render.CollectForRender(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Inner) != 1 {
		t.Fatalf("inner credentials for %d users, want only alice", len(m.Inner))
	}
	again, _ := render.CollectForRender(ctx, st)
	for id, uuid := range m.Inner {
		if again.Inner[id] != uuid {
			t.Fatal("inner credentials changed between renders")
		}
	}

	files, skipped, err := render.Render(m, render.DefaultPaths)
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) != 0 {
		t.Fatalf("skipped %v", skipped)
	}
	byPath := map[string]render.File{}
	for _, f := range files {
		byPath[f.Path] = f
	}

	var front struct {
		Schema int    `json:"schema"`
		Role   string `json:"role"`
		DNS    struct {
			Listen []string                         `json:"listen"`
			Zones  []struct{ Zone, Backend string } `json:"zones"`
		} `json:"dns"`
		Backends map[string]struct {
			Socket, Mode string
			UID          int
		} `json:"backends"`
	}
	f := byPath["/var/lib/raycontrol/rendered/front/front.json"]
	if err := json.Unmarshal(f.Content, &front); err != nil {
		t.Fatal(err)
	}
	if front.Schema != 1 || front.Role != "front" || len(front.DNS.Zones) != 2 || f.Group != "niko-front" {
		t.Fatalf("front = %+v", front)
	}
	if want := m.IPv6; slices.Contains(front.DNS.Listen, "[::]:53") != want || !slices.Contains(front.DNS.Listen, "0.0.0.0:53") {
		t.Fatalf("listen %v with IPv6 %v", front.DNS.Listen, want)
	}
	// Without IPv6 sockets (ipv6.disable=1) the front must not ask for [::].
	m.IPv6 = false
	noV6, _, err := render.Render(m, render.DefaultPaths)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range noV6 {
		if f.Service == "front" && strings.Contains(string(f.Content), "[::]") {
			t.Fatalf("front listens on [::] without IPv6:\n%s", f.Content)
		}
	}
	b := front.Backends["dns"]
	if b.Mode != "packet" || b.Socket != "/run/niko/dns-in/packet.sock" || b.UID < 9110 || b.UID > 9179 {
		t.Fatalf("dns backend ref = %+v", b)
	}
	for _, z := range front.DNS.Zones {
		if !strings.HasSuffix(z.Zone, ".example.com") || len(z.Zone) != len("abc.example.com") {
			t.Fatalf("zone %q", z.Zone)
		}
	}

	var dnstt map[string]any
	json.Unmarshal(byPath["/var/lib/raycontrol/rendered/dns/backend.json"].Content, &dnstt)
	opts := dnstt["options"].(map[string]any)
	if dnstt["front_uid"].(float64) != 9100 || dnstt["inner"] != "/run/niko/inner/vless.sock" ||
		opts["private_key_file"] != "/run/niko/dns/noise.key" {
		t.Fatalf("dnstt backend = %v", dnstt)
	}
	key := byPath["/var/lib/raycontrol/rendered/dns/noise.key"]
	if key.Mode != 0o600 || key.Group != "" || len(strings.TrimSpace(string(key.Content))) != 64 {
		t.Fatalf("noise key file %+v", key)
	}
	// dnsseal-v1: the key file whatever the mode, in the service group and
	// reread by the backend; optional on a new service.
	sealFile := byPath["/var/lib/raycontrol/rendered/dns/seal.keys"]
	if sealFile.Mode != 0o640 || sealFile.Group != "niko-dns" || !sealFile.Reload || len(sealKeyLines(sealFile.Content)) != 1 ||
		len(sealKeyLines(sealFile.Content)[0]) != 64 {
		t.Fatalf("seal key file %+v", sealFile)
	}
	// dnsauth-v2 optional with auth on (DNSAuthHint), niko-server v0.12.0.
	if opts["seal"] != "optional" || opts["seal_key_file"] != sealFile.Path || opts["auth"] != "required" || opts["auth_hint"] != "optional" {
		t.Fatalf("a new dnstt service's options: %v", opts)
	}

	var mdns map[string]any
	json.Unmarshal(byPath["/var/lib/raycontrol/rendered/mdns/backend.json"].Content, &mdns)
	mopts := mdns["options"].(map[string]any)
	if mopts["encryption_method"].(float64) != 5 {
		t.Fatalf("masterdns must use AES-256-GCM: %v", mopts)
	}
	if k := byPath["/var/lib/raycontrol/rendered/mdns/encryption.key"].Content; len(k) != 32 {
		t.Fatalf("masterdns key %q", k)
	}
	// A new masterdns service: dnsauth and mdseal-v1 optional (with
	// niko-server v0.11.0); the seal takes the service's key, no file of
	// its own.
	// The service's keys in a file the backend rereads (niko-server
	// v0.13.0, masterdns-key-rotation §3): the one key of a new service.
	mkeys := byPath["/var/lib/raycontrol/rendered/mdns/service.keys"]
	if mopts["encryption_key_file"] != mkeys.Path || mkeys.Mode != 0o640 || mkeys.Group != "niko-mdns" || !mkeys.Reload ||
		len(mkeys.Content) != 33 || mkeys.Content[32] != '\n' {
		t.Fatalf("masterdns keys file %+v, option %v", mkeys, mopts["encryption_key_file"])
	}
	// Its credential copy is not what the backend reads: a new key there
	// restarts nothing (dnstt's private key still does).
	if !byPath["/var/lib/raycontrol/rendered/mdns/encryption.key"].Reload || byPath["/var/lib/raycontrol/rendered/dns/noise.key"].Reload {
		t.Fatal("masterdns's key copy restarts its backend, or dnstt's does not")
	}
	if mopts["auth"] != "optional" || mopts["auth_keys_file"] != "/var/lib/raycontrol/rendered/mdns/auth.keys" ||
		mopts["seal"] != "optional" || mopts["seal_key_file"] != nil || mopts["auth_hint"] != "optional" {
		t.Fatalf("a new masterdns service's options: %v", mopts)
	}

	// dnsprobe-v1: the front's key file, root's, read where root copies it.
	// Probes are answered in the dnstt zone only: masterdns answers look
	// otherwise.
	var probeCfg struct {
		DNS struct {
			ProbeKeyFile string `json:"probe_key_file"`
			Zones        []struct {
				Backend string   `json:"backend"`
				Probe   bool     `json:"probe"`
				NS      []string `json:"ns"`
			} `json:"zones"`
		} `json:"dns"`
	}
	json.Unmarshal(f.Content, &probeCfg)
	for _, z := range probeCfg.DNS.Zones {
		if z.Probe != (z.Backend == "dns") {
			t.Errorf("zone of %s: probe %v", z.Backend, z.Probe)
		}
		// The apex: every zone, masterdns's too (its backend answers
		// the apex without AA: SERVFAIL at resolvers).
		if !slices.Equal(z.NS, []string{"ns9.example.com"}) {
			t.Errorf("zone of %s: ns %v", z.Backend, z.NS)
		}
	}
	probeKey := byPath["/var/lib/raycontrol/rendered/front/dnsprobe.key"]
	stored, _ := st.DNSProbeKey(ctx)
	if probeCfg.DNS.ProbeKeyFile != "/run/niko/front/dnsprobe.key" || probeKey.Mode != 0o600 || probeKey.Group != "" ||
		string(probeKey.Content) != hex.EncodeToString(stored)+"\n" || len(stored) != 32 {
		t.Fatalf("probe key: %q, file %+v", probeCfg.DNS.ProbeKeyFile, probeKey)
	}

	inner := string(byPath["/var/lib/raycontrol/rendered/inner/xray.json"].Content)
	for _, want := range []string{`"mlkem768x25519plus.native.600s.`, `"/run/niko/inner/vless.sock,0660"`, `"/run/niko/inner-api/api.sock"`, `"10.0.0.0/8"`,
		`"` + store.CredentialName(1, m.Inner[1]) + `"`} {
		if !strings.Contains(inner, want) {
			t.Errorf("inner config lacks %s", want)
		}
	}
	if strings.Contains(inner, `"u2`) {
		t.Error("bob has no tunnel but got an inner user")
	}
}

func TestDisabledInner(t *testing.T) {
	ctx := context.Background()
	st := node(t)
	// A service that does not go through inner.
	if _, err := provision.CreateService(ctx, st, store.Service{Kind: "reality", Name: "r", Enabled: true,
		Settings: `{"target":"www.example.org:443","sni":"www.example.org"}`}); err != nil {
		t.Fatal(err)
	}
	st.SetServiceEnabled(ctx, "inner", false)
	m, err := render.CollectForRender(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	// The tunnels cannot be rendered; everything else still is (Q-1).
	files, _, err := render.Render(m, render.DefaultPaths)
	var broken render.ServiceErrors
	if !errors.As(err, &broken) || len(broken) != 2 || !render.Partial(err) {
		t.Fatalf("tunnels without the inner stage: %v", err)
	}
	keys := map[string]bool{}
	for _, f := range files {
		// The devices' keys of a broken DNS tunnel still go (Q-1: a
		// revoked device loses it there too); nothing else of the tunnels.
		if (f.Service == "dns" || f.Service == "mdns") && !f.Refresh {
			t.Errorf("%s rendered without the inner stage", f.Path)
		}
		if f.Refresh && strings.HasSuffix(f.Path, "/"+render.DNSAuthKeys) {
			keys[f.Service] = true
		}
		if f.Service == "front" && strings.Contains(string(f.Content), `"zones"`) {
			t.Errorf("the front routes the broken tunnels: %s", f.Content)
		}
	}
	if !keys["dns"] || !keys["mdns"] {
		t.Errorf("the devices' keys of the broken tunnels: %v", keys)
	}
	all, _, err := render.Render(withInner(t, st), render.DefaultPaths)
	if err != nil {
		t.Fatal(err)
	}
	// What does not depend on inner is the same either way.
	want := map[string]string{}
	for _, f := range all {
		if f.Service != "dns" && f.Service != "mdns" && f.Service != "front" && f.Service != "inner" {
			want[f.Path] = string(f.Content)
		}
	}
	got := 0
	for _, f := range files {
		if c, ok := want[f.Path]; ok {
			got++
			if c != string(f.Content) {
				t.Errorf("%s differs", f.Path)
			}
		}
	}
	if got != len(want) || len(want) == 0 {
		t.Fatalf("%d of %d other files rendered", got, len(want))
	}
}

func withInner(t *testing.T, st *store.Store) render.Model {
	t.Helper()
	ctx := context.Background()
	st.SetServiceEnabled(ctx, "inner", true)
	defer st.SetServiceEnabled(ctx, "inner", false)
	m, err := render.CollectForRender(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestVLESSEncryption(t *testing.T) {
	dec, enc, err := render.VLESSEncryption(make([]byte, 64))
	if err != nil {
		t.Fatal(err)
	}
	// Fixed seed: values Xray would print for the same seed.
	if !strings.HasPrefix(dec, "mlkem768x25519plus.native.600s.AAAA") || !strings.HasPrefix(enc, "mlkem768x25519plus.native.0rtt.") || len(enc) < 1500 {
		t.Fatalf("dec %s enc %d chars", dec, len(enc))
	}
	if _, _, err := render.VLESSEncryption(make([]byte, 10)); err == nil {
		t.Fatal("short seed accepted")
	}
}

func TestReality(t *testing.T) {
	ctx := context.Background()
	st := node(t)
	svc, err := provision.CreateService(ctx, st, store.Service{Kind: "reality", Name: "r", Enabled: true, Settings: `{"target":"www.example.org:443"}`})
	if err != nil {
		t.Fatal(err)
	}
	alice, _ := st.UserByName(ctx, "alice")
	bob, _ := st.UserByName(ctx, "bob")
	st.SetUserServices(ctx, "bob", []int64{svc.ID})
	m, err := render.CollectForRender(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Creds[svc.ID]) != 1 || m.Creds[svc.ID][bob.ID] == "" || m.Creds[svc.ID][alice.ID] != "" {
		t.Fatalf("REALITY credentials %v: bob only", m.Creds)
	}
	tag, users := render.XrayUsers(m, m.Services[slices.IndexFunc(m.Services, func(s render.Service) bool { return s.ID == svc.ID })])
	if tag != render.RealityTag || len(users) != 1 {
		t.Fatalf("xray users %s %v", tag, users)
	}

	type limit struct{ AfterBytes, BytesPerSec, BurstBytesPerSec uint64 }
	type cfg struct {
		Inbounds []struct {
			Listen   string `json:"listen"`
			Port     int    `json:"port"`
			Settings struct {
				Clients    []struct{ ID, Email, Flow string } `json:"clients"`
				Decryption string                             `json:"decryption"`
			} `json:"settings"`
			Stream struct {
				Security string `json:"security"`
				Sockopt  struct {
					AcceptProxyProtocol bool `json:"acceptProxyProtocol"`
				} `json:"sockopt"`
				Reality struct {
					Target      string   `json:"target"`
					Xver        int      `json:"xver"`
					ServerNames []string `json:"serverNames"`
					PrivateKey  string   `json:"privateKey"`
					Mldsa65Seed string   `json:"mldsa65Seed"`
					ShortIDs    []string `json:"shortIds"`
					Down        *limit   `json:"limitFallbackDownload"`
					Up          *limit   `json:"limitFallbackUpload"`
				} `json:"realitySettings"`
			} `json:"streamSettings"`
		} `json:"inbounds"`
	}
	read := func(m render.Model) (cfg, map[string]any) {
		files, _, err := render.Render(m, render.DefaultPaths)
		if err != nil {
			t.Fatal(err)
		}
		var c cfg
		var front map[string]any
		for _, f := range files {
			switch f.Path {
			case "/var/lib/raycontrol/rendered/r/xray.json":
				if err := json.Unmarshal(f.Content, &c); err != nil {
					t.Fatal(err)
				}
				if f.Group != "niko-r" || f.Mode != 0o640 {
					t.Errorf("xray.json group %s mode %o", f.Group, f.Mode)
				}
			case "/var/lib/raycontrol/rendered/front/front.json":
				json.Unmarshal(f.Content, &front)
			}
		}
		return c, front
	}

	// Direct (R2-7): Xray binds the service port itself (without the front).
	m.IPv6 = false
	m.FrontTCP = false
	c, front := read(m)
	in := c.Inbounds[0]
	r := in.Stream.Reality
	if in.Listen != "0.0.0.0" || in.Port != 443 || in.Stream.Security != "reality" || in.Stream.Sockopt.AcceptProxyProtocol ||
		r.Target != "www.example.org:443" || !slices.Equal(r.ServerNames, []string{"www.example.org"}) ||
		len(r.PrivateKey) != 43 || len(r.Mldsa65Seed) != 43 || len(r.ShortIDs) != provision.RealityShortIDs ||
		!strings.HasPrefix(in.Settings.Decryption, "mlkem768x25519plus.") ||
		len(in.Settings.Clients) != 1 || in.Settings.Clients[0].Flow != render.RealityFlow {
		t.Fatalf("direct inbound %+v", in)
	}
	// The fallback limits, on the inbound that hands the target.
	down := limit{render.RealityFallbackDownAfter, render.RealityFallbackDownRate, render.RealityFallbackDownBurst}
	up := limit{render.RealityFallbackUpAfter, render.RealityFallbackUpRate, render.RealityFallbackUpBurst}
	if r.Down == nil || *r.Down != down || r.Up == nil || *r.Up != up ||
		down != (limit{8 << 20, 512 << 10, 1 << 20}) || up != (limit{2 << 20, 128 << 10, 256 << 10}) {
		t.Fatalf("fallback limits down %+v up %+v", r.Down, r.Up)
	}
	for _, id := range r.ShortIDs {
		if len(id) < 4 || len(id) > 16 || len(id)%2 != 0 {
			t.Errorf("shortId %q", id)
		}
	}
	if front["tcp"] != nil {
		t.Fatal("front has a TCP section though niko-server has no tcpmux yet")
	}

	// Behind the front: unix socket with PROXY v2 and an SNI route.
	m.FrontTCP = true
	c, front = read(m)
	in = c.Inbounds[0]
	if in.Listen != "/run/niko/r-in/reality.sock,0660" || in.Port != 0 || !in.Stream.Sockopt.AcceptProxyProtocol {
		t.Fatalf("inbound behind the front %+v", in)
	}
	tcp, _ := json.Marshal(front["tcp"])
	backends, _ := json.Marshal(front["backends"])
	if !strings.Contains(string(tcp), `{"backend":"r","sni":["www.example.org"]}`) || !strings.Contains(string(tcp), `"default":"r"`) ||
		!strings.Contains(string(backends), `"r":{"mode":"proxy-v2","socket":"/run/niko/r-in/reality.sock"`) {
		t.Fatalf("front tcp %s backends %s", tcp, backends)
	}

	// After a switch with a grace period (R4-19): the previous keys on an
	// inbound of their own, which the current one hands what it does not
	// recognise, with PROXY v2 (the client's address there too); it hands
	// the target what it does not recognise in turn, without.
	before := in
	e := provision.RealityEpoch{Period: 90 * 24 * time.Hour, Lead: 3 * 24 * time.Hour, Prepare: 24 * time.Hour, Grace: 48 * time.Hour}
	for _, at := range []time.Duration{87, 90} {
		if n, err := provision.RotateReality(ctx, st, svc.CreatedAt.Add(at*24*time.Hour), e, nil, nil); err != nil || n != 1 {
			t.Fatalf("rotate: %d %v", n, err)
		}
	}
	if m, err = render.CollectForRender(ctx, st); err != nil {
		t.Fatal(err)
	}
	c, _ = read(m)
	if len(c.Inbounds) != 2 {
		t.Fatalf("inbounds during the grace period: %d", len(c.Inbounds))
	}
	cur, prev := c.Inbounds[0], c.Inbounds[1]
	if cur.Stream.Reality.Target != "/run/niko/r/reality-prev.sock" || cur.Stream.Reality.PrivateKey == before.Stream.Reality.PrivateKey ||
		cur.Stream.Reality.Xver != 2 || prev.Stream.Reality.Xver != 0 ||
		prev.Listen != "/run/niko/r/reality-prev.sock,0600" || !prev.Stream.Sockopt.AcceptProxyProtocol ||
		prev.Stream.Reality.Target != "www.example.org:443" || prev.Stream.Reality.PrivateKey != before.Stream.Reality.PrivateKey ||
		!slices.Equal(prev.Stream.Reality.ShortIDs, before.Stream.Reality.ShortIDs) || prev.Settings.Decryption != before.Settings.Decryption ||
		!slices.Equal(prev.Stream.Reality.ServerNames, before.Stream.Reality.ServerNames) || len(prev.Settings.Clients) != 1 {
		t.Fatalf("grace period:\ncurrent %+v\nprevious %+v", cur, prev)
	}
	// The fallback limits move to the previous keys' inbound: a client
	// still on them goes through the current inbound's fallback for its
	// whole session.
	if cur.Stream.Reality.Down != nil || cur.Stream.Reality.Up != nil ||
		prev.Stream.Reality.Down == nil || *prev.Stream.Reality.Down != down || prev.Stream.Reality.Up == nil || *prev.Stream.Reality.Up != up {
		t.Fatalf("fallback limits during the grace period: current %+v %+v, previous %+v %+v",
			cur.Stream.Reality.Down, cur.Stream.Reality.Up, prev.Stream.Reality.Down, prev.Stream.Reality.Up)
	}
	r2 := m.Services[slices.IndexFunc(m.Services, func(s render.Service) bool { return s.ID == svc.ID })]
	if tags := render.XrayTags(r2); !slices.Equal(tags, []string{render.RealityTag, render.RealityPrevTag}) {
		t.Fatalf("tags %v", tags)
	}
}

// REALITY's fallback limits with self-steal (the owner's decision of
// 2026-11-29, R2-8): the same as with a foreign target, on the inbound
// that hands the site, the previous keys' one during the grace period.
func TestRealityFallbackSelfSteal(t *testing.T) {
	ctx := context.Background()
	st := node(t)
	if _, err := provision.CreateService(ctx, st, store.Service{Kind: "reality", Name: "r", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	siteCert(t, ctx, st, "*.example.com")
	type limit struct{ AfterBytes, BytesPerSec, BurstBytesPerSec uint64 }
	type reality struct {
		Target string `json:"target"`
		Down   *limit `json:"limitFallbackDownload"`
		Up     *limit `json:"limitFallbackUpload"`
	}
	inbounds := func() []reality {
		t.Helper()
		m, err := render.CollectForRender(ctx, st)
		if err != nil {
			t.Fatal(err)
		}
		files, _, err := render.Render(m, render.DefaultPaths)
		if err != nil {
			t.Fatal(err)
		}
		var c struct {
			Inbounds []struct {
				Stream struct {
					Reality reality `json:"realitySettings"`
				} `json:"streamSettings"`
			} `json:"inbounds"`
		}
		for _, f := range files {
			if f.Path == "/var/lib/raycontrol/rendered/r/xray.json" {
				if err := json.Unmarshal(f.Content, &c); err != nil {
					t.Fatal(err)
				}
			}
		}
		var out []reality
		for _, in := range c.Inbounds {
			out = append(out, in.Stream.Reality)
		}
		return out
	}
	down := limit{render.RealityFallbackDownAfter, render.RealityFallbackDownRate, render.RealityFallbackDownBurst}
	up := limit{render.RealityFallbackUpAfter, render.RealityFallbackUpRate, render.RealityFallbackUpBurst}
	site := render.DefaultPaths.SiteSocket("site")
	if got := inbounds(); len(got) != 1 || got[0].Target != site || got[0].Down == nil || *got[0].Down != down || got[0].Up == nil || *got[0].Up != up {
		t.Fatalf("self-steal: %+v", got)
	}
	r, _ := st.ServiceByName(ctx, "r")
	e := provision.RealityEpoch{Period: 90 * 24 * time.Hour, Lead: 3 * 24 * time.Hour, Prepare: 24 * time.Hour, Grace: 48 * time.Hour}
	for _, at := range []time.Duration{87, 90} {
		if n, err := provision.RotateReality(ctx, st, r.CreatedAt.Add(at*24*time.Hour), e, nil, nil); err != nil || n == 0 {
			t.Fatalf("rotate: %d %v", n, err)
		}
	}
	got := inbounds()
	if len(got) != 2 || got[0].Down != nil || got[0].Up != nil ||
		got[1].Target != site || got[1].Down == nil || *got[1].Down != down || got[1].Up == nil || *got[1].Up != up {
		t.Fatalf("self-steal in the grace period: %+v", got)
	}
}

// dnsauth-v1: with auth on, a DNS tunnel's backend gets the mode and a
// keys file of the devices allowed on the service, derived per service;
// the file is reread by the backend, not a reason to restart it. dnstt and
// masterdns alike, but for the node's own line: dnstt only.
func TestDNSAuth(t *testing.T) {
	ctx := context.Background()
	st := node(t)
	// A new dnstt service takes signed queries only (review 7); a new
	// masterdns one the others too (spec/dnsauth-masterdns.md §4).
	for name, want := range map[string]string{"dns": "required", "mdns": "optional"} {
		if svc, _ := st.ServiceByName(ctx, name); render.DNSAuthMode(svc) != want {
			t.Fatalf("a new %s service: auth %q", svc.Kind, render.DNSAuthMode(svc))
		}
	}
	for _, name := range []string{"dns", "mdns"} {
		if _, err := provision.SetServiceOption(ctx, st, name, "auth", "off"); err != nil {
			t.Fatal(err)
		}
	}
	m, _ := render.CollectForRender(ctx, st)
	files, _, _ := render.Render(m, render.DefaultPaths)
	for _, f := range files {
		if strings.HasSuffix(f.Path, "/"+render.DNSAuthKeys) || ((f.Service == "dns" || f.Service == "mdns") && strings.Contains(string(f.Content), `"auth"`)) {
			t.Fatalf("auth without the option: %s", f.Path)
		}
	}
	for _, name := range []string{"dns", "mdns"} {
		if _, err := provision.SetServiceOption(ctx, st, name, "auth", "strict"); err == nil {
			t.Fatalf("auth=strict accepted on %s", name)
		}
		if _, err := provision.SetServiceOption(ctx, st, name, "auth", "required"); err != nil {
			t.Fatal(err)
		}
	}
	dev, key, err := st.CreateDevice(ctx, "alice", "phone", "user")
	if err != nil {
		t.Fatal(err)
	}
	st.CreateDevice(ctx, "bob", "laptop", "user") // bob has no tunnel
	// Without the keys (Collect alone), neither tunnel is rendered: an
	// empty keys file would lock every device out.
	m, _ = render.Collect(ctx, st)
	if _, _, err := render.Render(m, render.DefaultPaths); !render.Partial(err) ||
		!strings.Contains(err.Error(), "service dns: dnsauth keys not collected") || !strings.Contains(err.Error(), "service mdns: dnsauth keys not collected") {
		t.Fatalf("render without the dnsauth keys: %v", err)
	}
	m, err = render.CollectForRender(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	files, _, err = render.Render(m, render.DefaultPaths)
	if err != nil {
		t.Fatal(err)
	}
	keys, backend := map[string]string{}, map[string]string{}
	for _, f := range files {
		switch {
		case strings.HasSuffix(f.Path, "/"+render.DNSAuthKeys):
			keys[f.Service] = string(f.Content)
			if f.Path != "/var/lib/raycontrol/rendered/"+f.Service+"/"+render.DNSAuthKeys || f.Mode != 0o640 ||
				f.Group != render.GroupName(f.Service) || !f.Reload {
				t.Errorf("keys file %+v", f)
			}
		case strings.HasSuffix(f.Path, "/backend.json"):
			backend[f.Service] = string(f.Content)
		}
	}
	dns, _ := st.ServiceByName(ctx, "dns")
	mdns, _ := st.ServiceByName(ctx, "mdns")
	params, _ := nodepkg.LoadParams(ctx, st)
	// The device's line, and on dnstt the node's own for its check (review
	// 8); the masterdns check asks untagged, so no line of the node there.
	want := spa.DNSAuthKey(key, params.NodeID, uint16(dns.ID))
	checkKey, _ := st.DNSCheckKey(ctx)
	node, _ := provision.DNSCheckAuthKey(checkKey, params.NodeID, dns.ID)
	if !strings.Contains(keys["dns"], dev.ID+" "+hex.EncodeToString(want[:])+"\n") || strings.Count(keys["dns"], "\n") != 3 ||
		!strings.Contains(keys["dns"], provision.DNSCheckDevice+" "+hex.EncodeToString(node[:])+"\n") {
		t.Fatalf("dnstt keys file:\n%s", keys["dns"])
	}
	want = spa.DNSAuthKey(key, params.NodeID, uint16(mdns.ID))
	if !strings.Contains(keys["mdns"], dev.ID+" "+hex.EncodeToString(want[:])+"\n") || strings.Count(keys["mdns"], "\n") != 2 ||
		strings.Contains(keys["mdns"], provision.DNSCheckDevice) {
		t.Fatalf("masterdns keys file:\n%s", keys["mdns"])
	}
	for _, name := range []string{"dns", "mdns"} {
		if !strings.Contains(backend[name], `"auth": "required"`) ||
			!strings.Contains(backend[name], `"auth_keys_file": "/var/lib/raycontrol/rendered/`+name+`/auth.keys"`) {
			t.Fatalf("%s backend:\n%s", name, backend[name])
		}
	}
	// Nor is an unknown mode taken at creation, and one in the database
	// (written by hand) keeps the service from rendering.
	for _, svc := range []store.Service{
		{Kind: "dnstt", Name: "dns2", Settings: `{"auth":"strict"}`},
		{Kind: "masterdns", Name: "mdns2", Settings: `{"auth":"on"}`},
	} {
		if _, err := provision.CreateService(ctx, st, svc); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("%s %s: %v", svc.Kind, svc.Settings, err)
		}
	}
	for _, name := range []string{"dns", "mdns"} {
		i := slices.IndexFunc(m.Services, func(s render.Service) bool { return s.Name == name })
		m.Services[i].Settings = strings.Replace(m.Services[i].Settings, `"auth":"required"`, `"auth":"strict"`, 1)
		if _, _, err := render.Render(m, render.DefaultPaths); !render.Partial(err) || !strings.Contains(err.Error(), "service "+name+`: auth "strict"`) {
			t.Fatalf("render with auth=strict on %s: %v", name, err)
		}
	}
}

// The debug window (rayctl debug) raises the data plane's levels; Xray's
// access log stays off. Without it the usual warn levels.
func TestDebugLevels(t *testing.T) {
	ctx := context.Background()
	st := node(t)
	levels := func() map[string]string {
		m, err := render.CollectForRender(ctx, st)
		if err != nil {
			t.Fatal(err)
		}
		files, _, err := render.Render(m, render.DefaultPaths)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, f := range files {
			var c struct {
				Log map[string]string `json:"log"`
			}
			if json.Unmarshal(f.Content, &c) == nil && c.Log != nil {
				out[f.Service] = c.Log["level"] + c.Log["loglevel"] + "/" + c.Log["access"]
			}
		}
		return out
	}
	want := map[string]string{"front": "warn/", "dns": "warn/", "mdns": "warn/", "inner": "warning/none"}
	if got := levels(); !maps.Equal(got, want) {
		t.Fatalf("usual levels %v", got)
	}
	st.SetDebugUntil(ctx, time.Now().Add(time.Hour))
	// Xray at warning still: at info it logs the users' destinations.
	want = map[string]string{"front": "debug/", "dns": "debug/", "mdns": "debug/", "inner": "warning/none"}
	if got := levels(); !maps.Equal(got, want) {
		t.Fatalf("debug levels %v", got)
	}
	st.SetDebugUntil(ctx, time.Now().Add(-time.Second))
	if got := levels(); got["front"] != "warn/" || got["inner"] != "warning/none" {
		t.Fatalf("after the window %v", got)
	}
}

// dnsseal-v1 turned on: the backend reads the key the unit copies in; in
// required mode the front pads its probe answers as the zone's (§6), not
// in optional. The key is the service's, made once even for a dnstt
// service from before (render.Collect). masterdns (mdseal-v1) takes the
// mode alone: it seals with the key it has.
func TestRenderSeal(t *testing.T) {
	ctx := context.Background()
	st := node(t)
	services, _ := st.ListServices(ctx)
	var dns store.Service
	for _, s := range services {
		if s.Kind == "dnstt" {
			dns = s
		}
	}
	// A service from before dnsseal-v1: no key yet.
	st.UpdateService(ctx, dns.ID, store.ServiceUpdate{Delete: []string{provision.SecretSealKey}})
	for _, mode := range []string{"off", "optional", "required"} {
		for _, name := range []string{dns.Name, "mdns"} {
			if _, err := provision.SetServiceOption(ctx, st, name, "seal", mode); err != nil {
				t.Fatal(err)
			}
		}
		m, err := render.CollectForRender(ctx, st)
		if err != nil {
			t.Fatal(err)
		}
		files, _, err := render.Render(m, render.DefaultPaths)
		if err != nil {
			t.Fatal(err)
		}
		byPath := map[string]render.File{}
		for _, f := range files {
			byPath[f.Path] = f
		}
		var backend struct {
			Options map[string]any `json:"options"`
		}
		json.Unmarshal(byPath["/var/lib/raycontrol/rendered/dns/backend.json"].Content, &backend)
		if on := mode != "off"; on != (backend.Options["seal"] == mode) || on != (backend.Options["seal_key_file"] == "/var/lib/raycontrol/rendered/dns/seal.keys") {
			t.Fatalf("%s: options %v", mode, backend.Options)
		}
		secrets, _ := st.ServiceSecrets(ctx, dns.ID)
		if got := sealKeyLines(byPath["/var/lib/raycontrol/rendered/dns/seal.keys"].Content); len(got) != 1 || got[0] != hex.EncodeToString(secrets[provision.SecretSealKey]) {
			t.Fatalf("%s: seal key file %q", mode, got)
		}
		var front struct {
			DNS struct {
				Zones []struct {
					Backend string `json:"backend"`
					SealPad bool   `json:"seal_pad"`
				} `json:"zones"`
			} `json:"dns"`
		}
		json.Unmarshal(byPath["/var/lib/raycontrol/rendered/front/front.json"].Content, &front)
		for _, z := range front.DNS.Zones {
			if z.SealPad != (z.Backend == "dns" && mode == "required") {
				t.Errorf("%s: zone of %s: seal_pad %v", mode, z.Backend, z.SealPad)
			}
		}
		var mdns struct {
			Options map[string]any `json:"options"`
		}
		json.Unmarshal(byPath["/var/lib/raycontrol/rendered/mdns/backend.json"].Content, &mdns)
		if (mode != "off") != (mdns.Options["seal"] == mode) || mdns.Options["seal_key_file"] != nil {
			t.Fatalf("%s: masterdns options %v", mode, mdns.Options)
		}
		if _, ok := byPath["/var/lib/raycontrol/rendered/mdns/seal.keys"]; ok {
			t.Fatalf("%s: a seal key file for masterdns", mode)
		}
	}
	// The key stays the same from collect to collect.
	before, _ := st.ServiceSecrets(ctx, dns.ID)
	if _, err := render.CollectForRender(ctx, st); err != nil {
		t.Fatal(err)
	}
	after, _ := st.ServiceSecrets(ctx, dns.ID)
	if !bytes.Equal(before[provision.SecretSealKey], after[provision.SecretSealKey]) {
		t.Fatal("the seal key changed")
	}
	// A switch of the key (spec/dnsseal-v1.md §8): the new key first, the
	// previous one after it until its grace is over.
	keyFile := func() string {
		t.Helper()
		m, err := render.CollectForRender(ctx, st)
		if err != nil {
			t.Fatal(err)
		}
		files, _, err := render.Render(m, render.DefaultPaths)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if f.Path == "/var/lib/raycontrol/rendered/dns/seal.keys" {
				return strings.Join(sealKeyLines(f.Content), "\n") + "\n"
			}
		}
		t.Fatal("no seal key file")
		return ""
	}
	now := time.Now()
	if _, err := provision.RotateSealKey(ctx, st, dns.Name, now, time.Hour, false, false); err != nil {
		t.Fatal(err)
	}
	rotated, _ := st.ServiceSecrets(ctx, dns.ID)
	if got, want := keyFile(), hex.EncodeToString(rotated[provision.SecretSealKey])+"\n"+hex.EncodeToString(after[provision.SecretSealKey])+"\n"; got != want {
		t.Fatalf("key file after a switch:\n%s\nwant\n%s", got, want)
	}
	if _, err := provision.ExpireSealKeys(ctx, st, now.Add(time.Hour), slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
	if got, want := keyFile(), hex.EncodeToString(rotated[provision.SecretSealKey])+"\n"; got != want {
		t.Fatalf("key file after the grace: %q, want %q", got, want)
	}
	for _, name := range []string{dns.Name, "mdns"} {
		if _, err := provision.SetServiceOption(ctx, st, name, "seal", "on"); err == nil {
			t.Fatalf("seal=on taken on %s", name)
		}
	}
	// A mode written by hand keeps the service from rendering: the backend
	// would refuse it.
	m, err := render.CollectForRender(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(m.Services, func(s render.Service) bool { return s.Name == "mdns" })
	m.Services[i].Settings = strings.Replace(m.Services[i].Settings, `"seal":"required"`, `"seal":"on"`, 1)
	if _, _, err := render.Render(m, render.DefaultPaths); !render.Partial(err) || !strings.Contains(err.Error(), `service mdns: seal "on"`) {
		t.Fatalf("render with seal=on: %v", err)
	}
}

// sealKeyLines are the keys of a seal key file, without its comments.
func sealKeyLines(b []byte) []string {
	var out []string
	for l := range strings.SplitSeq(string(b), "\n") {
		if l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

// Spare zones (spec/dnszones-v1.md §4): a front entry each, with the main
// zone's backend, probe, apex and padding; dnstt takes them as options.zones
// (niko-server v0.11.0), masterdns in its list.
func TestRenderSpareZones(t *testing.T) {
	ctx := context.Background()
	st := node(t)
	st.SetSetting(ctx, "dns_ns_name", []byte("ns9.example.com"))
	if _, err := provision.SetServiceOption(ctx, st, "dns", "spare_zones", "s.example.net,u.example.org"); err != nil {
		t.Fatal(err)
	}
	if _, err := provision.SetServiceOption(ctx, st, "dns", "seal", "required"); err != nil {
		t.Fatal(err)
	}
	if _, err := provision.SetServiceOption(ctx, st, "mdns", "spare_zones", "v.example.net"); err != nil {
		t.Fatal(err)
	}
	dns, _ := st.ServiceByName(ctx, "dns")
	mdns, _ := st.ServiceByName(ctx, "mdns")
	m, err := render.CollectForRender(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	files, skipped, err := render.Render(m, render.DefaultPaths)
	if err != nil || len(skipped) != 0 {
		t.Fatalf("%v %v", skipped, err)
	}
	byPath := map[string]render.File{}
	for _, f := range files {
		byPath[f.Path] = f
	}
	var front struct {
		DNS struct {
			Zones []struct {
				Zone, Backend string
				Probe         bool     `json:"probe"`
				SealPad       bool     `json:"seal_pad"`
				NS            []string `json:"ns"`
			} `json:"zones"`
		} `json:"dns"`
	}
	if err := json.Unmarshal(byPath["/var/lib/raycontrol/rendered/front/front.json"].Content, &front); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, z := range front.DNS.Zones {
		got[z.Zone] = z.Backend
		if dnstt := z.Backend == "dns"; z.Probe != dnstt || z.SealPad != dnstt || !slices.Equal(z.NS, []string{"ns9.example.com"}) {
			t.Errorf("zone %+v", z)
		}
	}
	want := map[string]string{provision.Zone(dns): "dns", "s.example.net": "dns", "u.example.org": "dns", provision.Zone(mdns): "mdns", "v.example.net": "mdns"}
	if !maps.Equal(got, want) {
		t.Fatalf("front zones %v, want %v", got, want)
	}
	var dnstt, md struct {
		Options struct {
			Zone  string   `json:"zone"`
			Zones []string `json:"zones"`
		} `json:"options"`
	}
	json.Unmarshal(byPath["/var/lib/raycontrol/rendered/dns/backend.json"].Content, &dnstt)
	json.Unmarshal(byPath["/var/lib/raycontrol/rendered/mdns/backend.json"].Content, &md)
	if dnstt.Options.Zone != provision.Zone(dns) || !slices.Equal(dnstt.Options.Zones, []string{"s.example.net", "u.example.org"}) {
		t.Fatalf("dnstt options %+v", dnstt.Options)
	}
	if md.Options.Zone != "" || !slices.Equal(md.Options.Zones, []string{provision.Zone(mdns), "v.example.net"}) {
		t.Fatalf("masterdns options %+v", md.Options)
	}
}

// Zones stored before they were checked (v0.13 took nested ones): the
// later service is left out with an error naming both, not the front's
// whole config, which niko-server v0.11.0 refuses with nested zones; and
// it cannot be enabled again while the other is.
func TestRenderNestedZonesKept(t *testing.T) {
	ctx := context.Background()
	st := node(t)
	dns, _ := st.ServiceByName(ctx, "dns")
	// Created as provision took it, then given a zone nested in dns's,
	// as an older raycontrol stored it.
	old, err := provision.CreateService(ctx, st, store.Service{Kind: "masterdns", Name: "older", Enabled: true, Settings: `{"zone":"q.example.net"}`})
	if err != nil {
		t.Fatal(err)
	}
	nested := strings.Replace(old.Settings, `"q.example.net"`, `"x.`+provision.Zone(dns)+`"`, 1)
	if err := st.UpdateService(ctx, old.ID, store.ServiceUpdate{Settings: nested}); err != nil {
		t.Fatal(err)
	}
	m, err := render.CollectForRender(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	files, _, err := render.Render(m, render.DefaultPaths)
	if !render.Partial(err) || !strings.Contains(fmt.Sprint(err), "service older: zone x.") ||
		!strings.Contains(fmt.Sprint(err), "nests with, zone "+provision.Zone(dns)+" of dns") {
		t.Fatalf("render: %v", err)
	}
	front := false
	for _, f := range files {
		front = front || f.Service == "front"
	}
	if !front {
		t.Fatal("no front config for the others")
	}
	for _, f := range files {
		if f.Service == "front" && strings.Contains(string(f.Content), `"x.`+provision.Zone(dns)+`"`) {
			t.Fatalf("the front routes the nested zone: %s", f.Content)
		}
	}
	if err := st.SetServiceEnabled(ctx, "older", false); err != nil {
		t.Fatal(err)
	}
	if err := provision.CheckRequirements(ctx, st, "older"); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("enabling a service whose zone nests with an enabled one's: %v", err)
	}
	// dns broken further on (a seal mode no release wrote): its zone is not
	// the front's, so the later service whose zone nests with it is served
	// (review 15: the zone stayed taken, and neither was).
	if err := st.SetServiceEnabled(ctx, "older", true); err != nil {
		t.Fatal(err)
	}
	var settings map[string]any
	if err := json.Unmarshal([]byte(dns.Settings), &settings); err != nil {
		t.Fatal(err)
	}
	settings["seal"] = "bogus"
	broken, _ := json.Marshal(settings)
	if err := st.UpdateService(ctx, dns.ID, store.ServiceUpdate{Settings: string(broken)}); err != nil {
		t.Fatal(err)
	}
	if m, err = render.CollectForRender(ctx, st); err != nil {
		t.Fatal(err)
	}
	files, _, err = render.Render(m, render.DefaultPaths)
	if !render.Partial(err) || !strings.Contains(fmt.Sprint(err), "service dns: ") || strings.Contains(fmt.Sprint(err), "service older:") {
		t.Fatalf("render with dns broken: %v", err)
	}
	served := false
	for _, f := range files {
		served = served || f.Service == "front" && strings.Contains(string(f.Content), `"x.`+provision.Zone(dns)+`"`)
	}
	if !served {
		t.Fatal("the front leaves out older's zone for a broken service's")
	}
}

// A zone that holds the name the zones are delegated to (stored before
// raycontrol refused it), dnstt's or masterdns's: the service is left out
// of the front with an error, not the front (niko-server v0.11.0 refuses
// such a config).
func TestRenderZoneHoldsNSName(t *testing.T) {
	for _, c := range []struct{ name, ns string }{
		{"dns", "ns9.%s"}, {"mdns", "ns9.%s"},
		// As written by a node whose domain was given with a final dot
		// (review 15): niko-server compares the canonical name.
		{"dns", "NS9.%s."},
	} {
		t.Run(c.name+" "+c.ns, func(t *testing.T) { renderZoneHoldsNSName(t, c.name, c.ns) })
	}
}

func renderZoneHoldsNSName(t *testing.T, name, nsFormat string) {
	ctx := context.Background()
	st := node(t)
	dns, _ := st.ServiceByName(ctx, name)
	st.SetSetting(ctx, "dns_ns_name", []byte(fmt.Sprintf(nsFormat, provision.Zone(dns))))
	m, err := render.CollectForRender(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	if m.NSName != fmt.Sprintf(nsFormat, provision.Zone(dns)) {
		t.Fatalf("NS name %q", m.NSName)
	}
	files, _, err := render.Render(m, render.DefaultPaths)
	if !render.Partial(err) || !strings.Contains(strings.ToLower(fmt.Sprint(err)), "service "+name+": zone "+provision.Zone(dns)+" holds ns9.") {
		t.Fatalf("render: %v", err)
	}
	front := false
	for _, f := range files {
		if f.Service == "front" {
			front = true
			if strings.Contains(string(f.Content), `"`+provision.Zone(dns)+`"`) {
				t.Fatalf("the front routes the zone: %s", f.Content)
			}
		}
	}
	if !front {
		t.Fatal("no front config for the others")
	}
}

// Xray's routing goes by the destination the client names: no sniffing,
// and no BitTorrent rule, which is the egress policy's in the kernel for
// every profile (spec/egress-policy-v1.md §1). The private networks stay
// out, the probe name goes to the subscription endpoint, and the configs
// are the same whatever the policy: changing it restarts no Xray.
func TestXrayNoSniffing(t *testing.T) {
	ctx := context.Background()
	st := node(t)
	if _, err := provision.CreateService(ctx, st, store.Service{Kind: "reality", Name: "r", Enabled: true,
		Settings: `{"target":"www.example.org:443"}`}); err != nil {
		t.Fatal(err)
	}
	xray := func() map[string][]byte {
		t.Helper()
		m, err := render.CollectForRender(ctx, st)
		if err != nil {
			t.Fatal(err)
		}
		files, _, err := render.Render(m, render.DefaultPaths)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string][]byte{}
		for _, f := range files {
			if strings.HasSuffix(f.Path, "/xray.json") {
				out[f.Path] = f.Content
			}
		}
		return out
	}
	before := xray()
	if len(before) != 2 {
		t.Fatalf("xray configs: %v", slices.Collect(maps.Keys(before)))
	}
	for path, b := range before {
		var cfg struct {
			Inbounds []map[string]any `json:"inbounds"`
			Routing  struct {
				Rules []map[string]any `json:"rules"`
			} `json:"routing"`
		}
		if err := json.Unmarshal(b, &cfg); err != nil {
			t.Fatal(err)
		}
		for _, in := range cfg.Inbounds {
			if _, ok := in["sniffing"]; ok {
				t.Errorf("%s: inbound %v sniffs", path, in["tag"])
			}
		}
		var private, probe bool
		for _, r := range cfg.Routing.Rules {
			if _, ok := r["protocol"]; ok {
				t.Errorf("%s: a rule by sniffed protocol: %v", path, r)
			}
			ips, _ := r["ip"].([]any)
			domains, _ := r["domain"].([]any)
			private = private || r["outboundTag"] == "block" && slices.Contains(ips, any("10.0.0.0/8"))
			probe = probe || r["outboundTag"] == "probe" && slices.Equal(domains, []any{"full:" + render.ProbeName})
		}
		if !private || !probe || len(cfg.Routing.Rules) != 2 {
			t.Errorf("%s: rules %v", path, cfg.Routing.Rules)
		}
		if bytes.Contains(b, []byte("bittorrent")) || bytes.Contains(b, []byte("sniff")) {
			t.Errorf("%s:\n%s", path, b)
		}
	}
	on := true
	if _, err := st.SetEgress(ctx, &on, &on, &on); err != nil {
		t.Fatal(err)
	}
	if after := xray(); !maps.EqualFunc(before, after, bytes.Equal) {
		t.Error("the Xray configs follow the egress policy")
	}
}

// While a user has a traffic limit the Xray processes count users' bytes
// and give them on the API (traffic-limit-v1 §2.1, §5); without one their
// configs have no stats at all. A user over the limit is in no config.
func TestTrafficStats(t *testing.T) {
	ctx := context.Background()
	st := node(t)
	inner := func() (cfg map[string]any, clients []string) {
		t.Helper()
		m, err := render.CollectForRender(ctx, st)
		if err != nil {
			t.Fatal(err)
		}
		files, _, err := render.Render(m, render.DefaultPaths)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if strings.HasSuffix(f.Path, "/inner/xray.json") {
				if err := json.Unmarshal(f.Content, &cfg); err != nil {
					t.Fatal(err)
				}
			}
		}
		for _, c := range cfg["inbounds"].([]any)[0].(map[string]any)["settings"].(map[string]any)["clients"].([]any) {
			clients = append(clients, c.(map[string]any)["email"].(string))
		}
		return cfg, clients
	}
	// The connection limits off: their stats go too (TestXrayConnLimits).
	if _, err := st.SetConnLimitOff(ctx, true); err != nil {
		t.Fatal(err)
	}
	cfg, _ := inner()
	if _, ok := cfg["stats"]; ok || cfg["policy"] != nil || fmt.Sprint(cfg["api"].(map[string]any)["services"]) != "[HandlerService]" {
		t.Fatalf("stats without a limit: %v %v %v", cfg["stats"], cfg["policy"], cfg["api"])
	}
	// A limit on a user of no service: counting on, on every Xray.
	limit := int64(1000)
	if _, err := st.SetUserTraffic(ctx, "bob", store.TrafficChange{Limit: &limit}); err != nil {
		t.Fatal(err)
	}
	cfg, clients := inner()
	policy, _ := json.Marshal(cfg["policy"])
	m, err := render.Collect(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg["stats"]; !ok || string(policy) != `{"levels":{"0":{"statsUserDownlink":true,"statsUserUplink":true}}}` ||
		fmt.Sprint(cfg["api"].(map[string]any)["services"]) != "[HandlerService StatsService]" ||
		!slices.Equal(clients, []string{store.CredentialName(1, m.Inner[1])}) {
		t.Fatalf("stats %v policy %s api %v clients %v", cfg["stats"], policy, cfg["api"], clients)
	}
	// Alice over her limit: off the inner stage, counting stays.
	if _, err := st.SetUserTraffic(ctx, "alice", store.TrafficChange{Limit: &limit}); err != nil {
		t.Fatal(err)
	}
	alice, _ := st.UserByName(ctx, "alice")
	if err := st.WriteTraffic(ctx, store.TrafficWrite{Adds: []store.TrafficAdd{{UserID: alice.ID, Start: alice.TrafficStart, Up: 999, Down: 1}}}); err != nil {
		t.Fatal(err)
	}
	if cfg, clients = inner(); cfg["stats"] == nil || len(clients) != 0 {
		t.Fatalf("over the limit: clients %v", clients)
	}
	m, err = render.Collect(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	if !m.Traffic || slices.ContainsFunc(m.Users, func(u render.User) bool { return u.Name == "alice" }) {
		t.Fatalf("model %+v", m.Users)
	}
}

// The per-user connection limits in every Xray config (spec/conn-limit-v1.md
// §3.3, §5): the fork's policy.levels.0.limits with the numbers of naive and
// niko-server, the stats and StatsService for their refusals; switched off,
// no limits, and no stats unless a traffic limit wants the bytes.
func TestXrayConnLimits(t *testing.T) {
	ctx := context.Background()
	st := node(t)
	if _, err := provision.CreateService(ctx, st, store.Service{Kind: "reality", Name: "r", Enabled: true,
		Settings: `{"target":"www.example.org:443"}`}); err != nil {
		t.Fatal(err)
	}
	type config struct {
		Stats  *struct{} `json:"stats"`
		Policy *struct {
			Levels map[string]json.RawMessage `json:"levels"`
		} `json:"policy"`
		API struct {
			Services []string `json:"services"`
		} `json:"api"`
	}
	xray := func() map[string]config {
		t.Helper()
		m, err := render.CollectForRender(ctx, st)
		if err != nil {
			t.Fatal(err)
		}
		files, _, err := render.Render(m, render.DefaultPaths)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]config{}
		for _, f := range files {
			if strings.HasSuffix(f.Path, "/xray.json") {
				var c config
				if err := json.Unmarshal(f.Content, &c); err != nil {
					t.Fatal(err)
				}
				out[filepath.Base(filepath.Dir(f.Path))] = c
			}
		}
		if len(out) != 2 {
			t.Fatalf("xray configs: %v", slices.Collect(maps.Keys(out)))
		}
		return out
	}
	compact := func(raw json.RawMessage) string {
		var b bytes.Buffer
		_ = json.Compact(&b, raw)
		return b.String()
	}
	const limits = `{"limits":{"connections":1024,"rate":30,"burst":600,"failedRate":5,"failedBurst":100,` +
		`"udpSessions":256,"udpRate":100,"udpBurst":200,"udpLive":1024,"lookupRate":20,"lookupBurst":100,"foldAt":"-"}}`
	for name, c := range xray() {
		if c.Stats == nil || c.Policy == nil || compact(c.Policy.Levels["0"]) != limits || len(c.Policy.Levels) != 1 ||
			!slices.Equal(c.API.Services, []string{"HandlerService", "StatsService"}) {
			t.Errorf("%s on: stats %v policy %+v api %v", name, c.Stats, c.Policy, c.API.Services)
		}
	}
	// With a traffic limit: the bytes beside the limits.
	limit := int64(1000)
	if _, err := st.SetUserTraffic(ctx, "bob", store.TrafficChange{Limit: &limit}); err != nil {
		t.Fatal(err)
	}
	for name, c := range xray() {
		var level map[string]json.RawMessage
		if c.Policy != nil {
			_ = json.Unmarshal(c.Policy.Levels["0"], &level)
		}
		if c.Stats == nil || string(level["statsUserUplink"]) != "true" || string(level["statsUserDownlink"]) != "true" ||
			level["limits"] == nil {
			t.Errorf("%s with traffic: %v", name, level)
		}
	}
	// Off: the bytes only, no limits.
	if _, err := st.SetConnLimitOff(ctx, true); err != nil {
		t.Fatal(err)
	}
	for name, c := range xray() {
		if c.Stats == nil || c.Policy == nil || compact(c.Policy.Levels["0"]) != `{"statsUserDownlink":true,"statsUserUplink":true}` {
			t.Errorf("%s off with traffic: %+v", name, c.Policy)
		}
	}
	// Off and no traffic limit: no stats at all.
	var none int64
	if _, err := st.SetUserTraffic(ctx, "bob", store.TrafficChange{Limit: &none}); err != nil {
		t.Fatal(err)
	}
	for name, c := range xray() {
		if c.Stats != nil || c.Policy != nil || !slices.Equal(c.API.Services, []string{"HandlerService"}) {
			t.Errorf("%s off: stats %v policy %+v api %v", name, c.Stats, c.Policy, c.API.Services)
		}
	}
}

// naive's users file names each password's hash with the name its bytes
// count under, the rotating credentials too (traffic-limit-v1 §2.3).
func TestNaiveUsersFile(t *testing.T) {
	m := render.Model{FrontTCP: true, FrontUDP: true, Now: time.Unix(1767225600, 0),
		Services: []render.Service{
			{Service: store.Service{ID: 1, Kind: "site", Name: "www", Enabled: true, Settings: `{}`},
				Secrets: map[string][]byte{provision.SecretTLSChain: []byte("chain"), provision.SecretTLSKey: []byte("key")}},
			{Service: store.Service{ID: 2, Kind: "naive", Name: "nv", Enabled: true, Settings: `{"site":"www","sni":"n.example.com"}`}},
		},
		Creds: map[int64]map[int64]string{2: {5: "pw-5", 6: "pw-6"}},
		Sets: map[int64]map[int64]store.Credential{2: {
			5: {Current: "pw-5", Next: "pw-5-next"},
			6: {Current: "pw-6", Prev: "pw-6-prev", PrevUntil: time.Unix(1767225600, 0).Add(time.Hour)},
		}},
	}
	files, _, err := render.Render(m, render.DefaultPaths)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	for _, f := range files {
		if f.Path == "/var/lib/raycontrol/rendered/nv/"+render.NaiveUsers {
			if err := json.Unmarshal(f.Content, &got); err != nil || !f.Reload {
				t.Fatalf("%s: %v reload %v", f.Content, err, f.Reload)
			}
		}
	}
	want := map[string]string{}
	for pw, user := range map[string]int64{"pw-5": 5, "pw-5-next": 5, "pw-6": 6, "pw-6-prev": 6} {
		want[naive.HashPassword(pw)] = store.CredentialName(user, pw)
	}
	if !maps.Equal(got, want) {
		t.Fatalf("users file %v, want %v", got, want)
	}
	// The connection limits' switch (spec/conn-limit-v1.md §8): read again
	// by naive, never a restart.
	for off, want := range map[bool]string{false: "on\n", true: "off\n"} {
		m.ConnLimitOff = off
		files, _, err := render.Render(m, render.DefaultPaths)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, f := range files {
			if f.Path == "/var/lib/raycontrol/rendered/nv/"+render.NaiveConnLimit {
				found = true
				if string(f.Content) != want || !f.Reload || f.Group != "niko-nv" || f.Mode != 0o640 {
					t.Errorf("off %v: %q reload %v group %s mode %o", off, f.Content, f.Reload, f.Group, f.Mode)
				}
			}
		}
		if !found {
			t.Errorf("off %v: no switch file", off)
		}
	}
}

// userSets are the users of each process as rendered, name -> secret (for
// naive, the password's hash): Xray's inner and REALITY clients (every
// inbound alike), the users files of Hysteria2 and naive; and the rendered
// files they come from.
func userSets(t *testing.T, ctx context.Context, st *store.Store) (map[string]map[string]string, map[string][]byte) {
	t.Helper()
	m, err := render.CollectForRender(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	files, _, err := render.Render(m, render.DefaultPaths)
	if err != nil {
		t.Fatal(err)
	}
	sets, raw := map[string]map[string]string{}, map[string][]byte{}
	for _, f := range files {
		name := strings.TrimPrefix(f.Path, render.DefaultPaths.Rendered+"/")
		set := map[string]string{}
		switch name {
		case "inner/xray.json", "r/xray.json":
			var cfg struct {
				Inbounds []struct {
					Settings struct {
						Clients []struct{ ID, Email string }
					}
				}
			}
			if err := json.Unmarshal(f.Content, &cfg); err != nil {
				t.Fatal(err)
			}
			for i, in := range cfg.Inbounds {
				each := map[string]string{}
				for _, c := range in.Settings.Clients {
					each[c.Email] = c.ID
				}
				if i > 0 && !maps.Equal(each, set) {
					t.Fatalf("%s: inbounds with other users: %v, %v", name, each, set)
				}
				set = each
			}
		case "hy/" + render.HysteriaUsers:
			var file struct {
				Users []struct {
					Name string
					Hy2  struct{ Password string }
				}
			}
			if err := json.Unmarshal(f.Content, &file); err != nil {
				t.Fatal(err)
			}
			for _, u := range file.Users {
				set[u.Name] = u.Hy2.Password
			}
		case "nv/" + render.NaiveUsers:
			var byHash map[string]string
			if err := json.Unmarshal(f.Content, &byHash); err != nil {
				t.Fatal(err)
			}
			for hash, n := range byHash {
				set[n] = hash
			}
		default:
			continue
		}
		sets[name], raw[name] = set, f.Content
	}
	if len(sets) != 4 {
		t.Fatalf("rendered %v", slices.Sorted(maps.Keys(sets)))
	}
	return sets, raw
}

// A credential keeps its name through its rotation (R4-1): the next one
// published adds a name, the switch changes nothing in any process's users
// (the files come out byte for byte the same, and live has nothing to
// sync), and the grace's end takes only the previous one's name away. A
// name never stands for two secrets, and the next round's names are new.
func TestCredentialNamesAcrossRotation(t *testing.T) {
	ctx := context.Background()
	st := node(t)
	for _, s := range []store.Service{
		{Kind: "reality", Name: "r"}, // self-steal: naive shares the site
		{Kind: "hy2-obfs", Name: "hy"},
		{Kind: "naive", Name: "nv"},
	} {
		s.Enabled = true
		if _, err := provision.CreateService(ctx, st, s); err != nil {
			t.Fatal(err)
		}
	}
	site, err := st.ServiceByName(ctx, "site")
	if err != nil {
		t.Fatal(err)
	}
	st.UpdateService(ctx, site.ID, store.ServiceUpdate{Set: map[string][]byte{provision.SecretTLSChain: []byte("chain"), provision.SecretTLSKey: []byte("key")}})
	var ids []int64
	for _, name := range []string{"r", "hy", "nv", "dns"} {
		s, _ := st.ServiceByName(ctx, name)
		ids = append(ids, s.ID)
	}
	st.SetUserServices(ctx, "alice", ids)
	st.SetUserServices(ctx, "bob", ids[:3])

	ever := map[string]string{} // every name seen, and its secret
	seen := func(sets map[string]map[string]string) {
		t.Helper()
		for proc, set := range sets {
			for name, secret := range set {
				id, ok := store.TrafficUser(name)
				if !ok || !strings.HasPrefix(name, fmt.Sprintf("u%d-", id)) {
					t.Fatalf("%s: name %q", proc, name)
				}
				if s, ok := ever[name]; ok && s != secret {
					t.Fatalf("%s: %s names %s and %s", proc, name, s, secret)
				}
				ever[name] = secret
			}
		}
	}
	// diff is what b has that a has not (as name -> secret), and the
	// names a has that b has not; a name in both keeps its secret.
	diff := func(a, b map[string]string) (added map[string]string, gone []string) {
		t.Helper()
		added = map[string]string{}
		for name, secret := range b {
			if s, ok := a[name]; !ok {
				added[name] = secret
			} else if s != secret {
				t.Fatalf("%s: %s, then %s", name, s, secret)
			}
		}
		for name := range a {
			if _, ok := b[name]; !ok {
				gone = append(gone, name)
			}
		}
		return added, gone
	}
	users := map[string]int{"inner/xray.json": 1, "r/xray.json": 2, "hy/users.json": 2, "nv/users.json": 2}

	t0 := time.Now()
	r := store.Rotation{Period: 30 * 24 * time.Hour, Lead: 3 * 24 * time.Hour, Grace: 2 * 24 * time.Hour}
	day := 24 * time.Hour
	s0, _ := userSets(t, ctx, st)
	seen(s0)
	for proc, set := range s0 {
		if len(set) != users[proc] {
			t.Fatalf("%s: %v", proc, set)
		}
	}
	for round := range 2 {
		at := t0.Add(time.Duration(round) * 30 * day)
		// Published: one name more a user, the others as they were.
		if _, err := st.RotateCredentials(ctx, at.Add(28*day), r, render.NewUUID); err != nil {
			t.Fatal(err)
		}
		s1, s1raw := userSets(t, ctx, st)
		for proc := range s0 {
			added, gone := diff(s0[proc], s1[proc])
			if len(added) != users[proc] || len(gone) != 0 {
				t.Fatalf("round %d, published, %s: added %v, gone %v", round, proc, added, gone)
			}
			for name := range added {
				if _, ok := ever[name]; ok {
					t.Fatalf("round %d, %s: %s again", round, proc, name)
				}
			}
		}
		seen(s1)
		// The switch: the next one current, the current one previous; the
		// users of every process as they were, the files the same.
		if n, err := st.RotateCredentials(ctx, at.Add(31*day), r, render.NewUUID); err != nil || n == 0 {
			t.Fatalf("switch: %d %v", n, err)
		}
		s2, s2raw := userSets(t, ctx, st)
		for proc := range s1 {
			if !maps.Equal(s1[proc], s2[proc]) || !bytes.Equal(s1raw[proc], s2raw[proc]) {
				t.Fatalf("round %d, the switch changed %s: %v, then %v", round, proc, s1[proc], s2[proc])
			}
		}
		// The grace's end: the previous one's name goes, nothing else.
		if n, err := st.RotateCredentials(ctx, at.Add(34*day), r, render.NewUUID); err != nil || n == 0 {
			t.Fatalf("grace: %d %v", n, err)
		}
		s3, _ := userSets(t, ctx, st)
		for proc := range s2 {
			added, gone := diff(s2[proc], s3[proc])
			if len(added) != 0 || len(gone) != users[proc] {
				t.Fatalf("round %d, grace's end, %s: added %v, gone %v", round, proc, added, gone)
			}
			for _, name := range gone {
				if _, ok := s0[proc][name]; !ok {
					t.Fatalf("round %d, %s: %s went, not the previous one", round, proc, name)
				}
			}
		}
		s0 = s3
	}
}

// Each Xray connection's buffer by a data unit's memory (docs/spec/memory-v1.md
// §6): 1024 connections both ways fit, 64 to 256 KiB; none set, Xray's own.
// The stats and the API stay as the traffic and the limits want them.
func TestXrayBuffer(t *testing.T) {
	ctx := context.Background()
	st := node(t)
	if _, err := provision.CreateService(ctx, st, store.Service{Kind: "reality", Name: "r", Enabled: true,
		Settings: `{"target":"www.example.org:443"}`}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { render.SetXrayBuffer(0) })
	level := func() (map[string]any, bool) {
		t.Helper()
		m, err := render.CollectForRender(ctx, st)
		if err != nil {
			t.Fatal(err)
		}
		files, _, err := render.Render(m, render.DefaultPaths)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if f.Path == "/var/lib/raycontrol/rendered/r/xray.json" {
				var cfg struct {
					Policy struct {
						Levels map[string]map[string]any `json:"levels"`
					} `json:"policy"`
					API map[string]any `json:"api"`
				}
				if err := json.Unmarshal(f.Content, &cfg); err != nil {
					t.Fatal(err)
				}
				return cfg.Policy.Levels["0"], cfg.API != nil
			}
		}
		t.Fatal("no xray.json for r")
		return nil, false
	}
	for _, c := range []struct {
		unit int64
		want any // KiB, or nil for none
	}{
		{0, nil},
		{128 << 20, 64.0},  // 64
		{313 << 20, 156.0}, // 313 MiB / 2 MiB
		{2 << 30, 256.0},   // 1024: 256 at most
		{16 << 20, 64.0},   // 8: 64 at least
	} {
		render.SetXrayBuffer(c.unit)
		l, api := level()
		if got := l["bufferSize"]; got != c.want {
			t.Errorf("unit %d MiB: bufferSize %v, want %v", c.unit>>20, got, c.want)
		}
		if _, limits := l["limits"]; !limits || !api {
			t.Errorf("unit %d MiB: limits %v, API %v", c.unit>>20, limits, api)
		}
	}
}

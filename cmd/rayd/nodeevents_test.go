package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/api"
	"github.com/arngory/raycontrol/internal/health"
	"github.com/arngory/raycontrol/internal/nodeupdate"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/store"
)

// watched is a nodeWatch on a store, with an admin feed that keeps what it
// said.
type watched struct {
	t      *testing.T
	n      *nodeWatch
	st     *store.Store
	now    time.Time
	hook   store.Webhook
	silent map[string]time.Time
	relay  time.Time
	upd    nodeupdate.Status
	latest string
	patch  string
}

func newWatched(t *testing.T) *watched {
	t.Helper()
	ctx := t.Context()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	w := &watched{t: t, st: st, now: time.Now().Truncate(time.Second), silent: map[string]time.Time{}}
	st.SetClock(func() time.Time { return w.now })
	w.fresh()
	if _, err := st.CreateUser(ctx, store.User{Name: "boss", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	d, _, err := st.CreateDevice(ctx, "boss", "phone", "admin")
	if err != nil {
		t.Fatal(err)
	}
	w.hook, err = st.AddWebhook(ctx, store.Webhook{Poll: true, Audience: "admin", DeviceID: d.ID, Names: true,
		Events: []string{"service.*", "relay.*", "perimeter.*", "update.*", "cert.expiring", "user.conn_limit_hit"}}, store.WebhookKey{})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// fresh is rayd started again: its board is empty.
func (w *watched) fresh() {
	w.n = &nodeWatch{st: w.st, hb: &health.Board{}, log: slog.New(slog.DiscardHandler), now: func() time.Time { return w.now }, running: "v0.38.0",
		latest: func() string { return w.latest }, patch: func() string { return w.patch }, updated: func() nodeupdate.Status { return w.upd },
		silent: func() map[string]time.Time { return w.silent }, owed: func() []string { return nil },
		relays: func(context.Context, time.Time) ([]api.RelaySeen, error) {
			return []api.RelaySeen{{Name: "msk", At: w.relay}}, nil
		}}
}

// step looks every 30 s for d.
func (w *watched) step(d time.Duration) {
	w.t.Helper()
	for end := w.now.Add(d); ; w.now = w.now.Add(nodeEventsEvery) {
		if err := w.n.step(w.t.Context()); err != nil {
			w.t.Fatal(err)
		}
		if !w.now.Before(end) {
			return
		}
	}
}

// said takes the events since the last call: their types and bodies.
func (w *watched) said() (types []string, bodies []string) {
	w.t.Helper()
	h, err := w.st.WebhookByID(w.t.Context(), w.hook.ID)
	if err != nil {
		w.t.Fatal(err)
	}
	ms, next, err := w.st.ReadEvents(w.t.Context(), w.hook.ID, h.DeviceID, h.Seq-h.Queued, 500)
	if err != nil {
		w.t.Fatal(err)
	}
	if _, _, err := w.st.ReadEvents(w.t.Context(), w.hook.ID, h.DeviceID, next, 500); err != nil {
		w.t.Fatal(err)
	}
	for _, m := range ms {
		types, bodies = append(types, m.Type), append(bodies, m.Body)
	}
	return types, bodies
}

func (w *watched) want(want ...string) []string {
	w.t.Helper()
	got, bodies := w.said()
	if !slices.Equal(got, want) {
		w.t.Fatalf("said %v\nwant %v\n%s", got, want, strings.Join(bodies, "\n"))
	}
	return bodies
}

func TestServiceEvents(t *testing.T) {
	w := newWatched(t)
	svc, err := w.st.CreateService(t.Context(), store.Service{Kind: "naive", Name: "nv", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	w.step(5 * time.Minute)
	w.want() // all well: nothing to say
	w.silent["nv"] = w.now
	w.step(time.Minute)
	delete(w.silent, "nv")
	w.step(5 * time.Minute)
	w.want() // a restart
	w.silent["nv"] = w.now
	w.step(3 * time.Minute)
	b := w.want("service.down")
	var e struct {
		Data struct {
			Service struct {
				ID         int64
				Kind, Name string
			}
			Check string
			Since int64
			By    map[string]string
		}
	}
	if err := json.Unmarshal([]byte(b[0]), &e); err != nil || e.Data.Service.ID != svc.ID || e.Data.Service.Name != "nv" || e.Data.Check != "process" || e.Data.Since == 0 || e.Data.By["role"] != "node" {
		t.Errorf("%s %v", b[0], err)
	}
	w.fresh() // rayd starts again: told already
	w.step(5 * time.Minute)
	w.want()
	delete(w.silent, "nv")
	w.step(3 * time.Minute)
	w.want("service.up")
	// A check's error is not in the event.
	bad := errors.New("dial 192.0.2.1: refused")
	w.n.hb.Done("reality-target nv", bad)
	w.step(5 * time.Minute)
	w.want() // one failure is none
	w.n.hb.Done("reality-target nv", bad)
	w.step(3 * time.Minute)
	if b := w.want("service.down"); strings.Contains(b[0], "192.0.2.1") || !strings.Contains(b[0], `"check":"target"`) {
		t.Error(b[0])
	}
	w.n.hb.Done("reality-target nv", nil)
	w.step(3 * time.Minute)
	w.want("service.up")

	// A zone that is down stays so over a restart until it is looked at.
	zone, err := w.st.CreateService(t.Context(), store.Service{Kind: "dnstt", Name: "dt", Enabled: true, Settings: "{}"})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		w.n.hb.Done("dns-zone dt", bad)
	}
	w.n.hb.Done("dnstt dt", nil)
	w.step(3 * time.Minute)
	w.want("service.down")
	w.fresh()
	w.n.hb.Done("dnstt dt", nil)
	w.step(9 * time.Minute)
	w.n.hb.Done("dns-zone dt", bad)
	w.step(3 * time.Minute)
	w.n.hb.Done("dns-zone dt", bad)
	w.step(3 * time.Minute)
	w.want()
	w.n.hb.Done("dns-zone dt", nil)
	w.step(3 * time.Minute)
	w.want("service.up")
	// Disabled before its two minutes were over: they start again.
	w.silent["dt"] = w.now
	w.step(time.Minute)
	if err := w.st.SetServiceEnabled(t.Context(), "dt", false); err != nil {
		t.Fatal(err)
	}
	w.step(time.Hour)
	if err := w.st.SetServiceEnabled(t.Context(), "dt", true); err != nil {
		t.Fatal(err)
	}
	w.step(time.Minute)
	w.want()
	delete(w.silent, "dt")
	w.step(time.Minute)
	if err := w.st.DeleteService(t.Context(), zone.Name); err != nil {
		t.Fatal(err)
	}
	if err := w.st.DeleteService(t.Context(), "nv"); err != nil {
		t.Fatal(err)
	}
	w.step(time.Minute)
	w.want()
	if m, _ := w.st.EventMarks(t.Context()); len(m) != 0 {
		t.Errorf("marks of a service deleted: %v", m)
	}
}

func TestRelayPerimeterEvents(t *testing.T) {
	w := newWatched(t)
	w.step(time.Hour) // a relay never seen is not down
	w.want()
	w.relay = w.now
	w.step(5 * time.Minute)
	w.want()
	w.step(6 * time.Minute)
	if b := w.want("relay.down"); !strings.Contains(b[0], `"name":"msk"`) {
		t.Error(b[0])
	}
	w.fresh()
	w.step(5 * time.Minute) // rayd just started: not looked at yet
	w.relay = w.now
	w.step(6 * time.Minute)
	w.want("relay.up")
	w.n.hb.Done(api.RayspaLoop, errors.New("away"))
	w.relay = w.now
	w.step(time.Minute)
	w.n.hb.Report(api.RayspaLoop, api.RayspaUnknown+"not reported", nil)
	w.step(time.Minute)
	w.want("perimeter.down")
	w.n.hb.Done(api.RayspaLoop, nil)
	w.step(time.Minute)
	w.want("perimeter.up")
}

func TestUpdateEvents(t *testing.T) {
	w := newWatched(t)
	w.upd = nodeupdate.Status{ID: "a", State: nodeupdate.Done, From: "v0.37.7", To: "v0.38.0", Kind: "remote", Ended: w.now.Add(-24 * time.Hour)}
	w.latest = "v0.38.0"
	w.step(10 * time.Minute)
	w.want() // up to date, and an update of yesterday
	w.latest = "v0.39.0"
	w.step(time.Minute)
	w.patch = "v0.38.1"
	w.step(10 * time.Minute)
	if b := w.want("update.available"); !strings.Contains(b[0], `"latest":"v0.39.0"`) || !strings.Contains(b[0], `"latest_patch":"v0.38.1"`) {
		t.Error(b[0])
	}
	w.fresh()
	w.patch = "" // not looked up yet
	w.step(10 * time.Minute)
	w.want()
	w.latest = "v0.39.1"
	w.step(10 * time.Minute)
	w.want("update.available")
	w.patch = "v0.38.1" // told before
	w.step(10 * time.Minute)
	w.want()
	w.upd = nodeupdate.Status{ID: "b", State: nodeupdate.RolledBack, From: "v0.38.0", To: "v0.39.0", Kind: "auto", Ended: w.now}
	w.step(10 * time.Minute)
	if b := w.want("update.applied"); !strings.Contains(b[0], `"state":"rolled_back"`) {
		t.Error(b[0])
	}
}

func TestCertificateEvents(t *testing.T) {
	w := newWatched(t)
	ctx := t.Context()
	svc, err := w.st.CreateService(ctx, store.Service{Kind: "site", Name: "site", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	_, der, err := provision.SelfSigned("*.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := w.st.SetServiceSecret(ctx, svc.ID, provision.SecretTLSChain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		t.Fatal(err)
	}
	secrets, err := w.st.ServiceSecrets(ctx, svc.ID)
	if err != nil {
		t.Fatal(err)
	}
	c, ok := api.SiteCertificate(secrets)
	if !ok {
		t.Fatal("no certificate")
	}
	n := 0
	for _, left := range []float64{20, 13, 12, 6.5, 2.5, 0.5, -1} {
		w.now = c.NotAfter.Add(-time.Duration(left * 24 * float64(time.Hour)))
		w.step(0)
		got, _ := w.said()
		n += len(got)
		t.Logf("%.1f days left: %v", left, got)
	}
	if n != 4 {
		t.Errorf("told %d times", n)
	}
}

func TestWebhookLines(t *testing.T) {
	now := time.Now()
	ok := store.Webhook{ID: 1, Audience: "billing", URL: "https://a.example/in?token=T", Enabled: true, Verified: now, LastOK: now.Add(-time.Minute)}
	with := func(f func(*store.Webhook)) store.Webhook { w := ok; f(&w); return w }
	for name, c := range map[string]struct {
		w      store.Webhook
		failed bool
		want   string
	}{
		"ok":         {ok, false, "ok, the last 1m0s ago"},
		"one failed": {with(func(w *store.Webhook) { w.Fails = 1 }), false, "ok"},
		"failing":    {with(func(w *store.Webhook) { w.Fails, w.FailSince, w.LastResult = 14, now.Add(-3*time.Hour), "503" }), true, "not taken for 3h0m0s (503, 14 tries)"},
		"unverified": {with(func(w *store.Webhook) { w.Verified = time.Time{} }), true, "not verified"},
		"gone":       {with(func(w *store.Webhook) { w.Gone = true }), true, "410"},
		"overflow":   {with(func(w *store.Webhook) { w.Dropped, w.DropSince = 12, now.Add(-time.Hour) }), true, "12 events dropped"},
		"revoked":    {with(func(w *store.Webhook) { w.Revoked = true }), false, "revoked"},
	} {
		line, err := webhookLine(c.w, now)
		if err != nil {
			line = err.Error()
		}
		if (err != nil) != c.failed || !strings.Contains(line, c.want) || strings.Contains(line, "token") {
			t.Errorf("%s: %q, failed %v", name, line, err != nil)
		}
	}
}

func TestConnLimitHitEvent(t *testing.T) {
	w := newWatched(t)
	u, err := w.st.CreateUser(t.Context(), store.User{Name: "alice", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	w.n.connLimitHit(t.Context(), map[int64][]string{u.ID: {"nv", "r"}, 9999: {"nv"}}, w.now.Add(-15*time.Minute), w.now)
	if b := w.want("user.conn_limit_hit"); !strings.Contains(b[0], `"services":["nv","r"]`) || !strings.Contains(b[0], `"name":"alice"`) {
		t.Error(b[0])
	}
}

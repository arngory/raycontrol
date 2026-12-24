package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

type hookBody struct {
	Type      string
	Timestamp string
	V         int
	Seq       int64
	Node      string
	Data      map[string]any
}

// hook adds a verified webhook.
func hook(t *testing.T, s *Store, w Webhook) Webhook {
	t.Helper()
	ctx := t.Context()
	if w.URL == "" && !w.Poll {
		w.URL = "https://hooks.example.com/in?token=tok"
	}
	if w.Audience == "" {
		w.Audience = "admin"
	}
	w, err := s.AddWebhook(ctx, w, WebhookKey{Scheme: "v2a", Secret: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	if !w.Poll {
		if w.Live() {
			t.Fatal("live before the check")
		}
		if same, err := s.WebhookVerified(ctx, w.ID, w.URL, true, "204", 0); err != nil || !same {
			t.Fatal(same, err)
		}
	}
	if w, err = s.WebhookByID(ctx, w.ID); err != nil || !w.Live() {
		t.Fatalf("not live: %+v, %v", w, err)
	}
	return w
}

// queued are the bodies that wait for a webhook, by seq.
func queued(t *testing.T, s *Store, id int64) []hookBody {
	t.Helper()
	rows, err := s.db.QueryContext(t.Context(), `SELECT body FROM webhook_outbox WHERE webhook_id = ? AND undelivered_at IS NULL ORDER BY seq`, id)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []hookBody
	for rows.Next() {
		var b string
		if err := rows.Scan(&b); err != nil {
			t.Fatal(err)
		}
		if strings.ContainsAny(b, "\r\n") {
			t.Errorf("not one line: %q", b)
		}
		var h hookBody
		if err := json.Unmarshal([]byte(b), &h); err != nil {
			t.Fatal(err)
		}
		out = append(out, h)
	}
	return out
}

// botDevice is a billing device of a user.
func botDevice(t *testing.T, s *Store, user string) Device {
	t.Helper()
	inv, _, err := s.CreateInvite(t.Context(), user, "bot", "billing", time.Hour)
	noErr(t, err)
	d, _, err := s.UseInvite(t.Context(), inv.ID, strings.Repeat("ab", 32))
	noErr(t, err)
	return d
}

func tried(t *testing.T, s *Store, id int64, m Message, o Outcome) {
	t.Helper()
	_, err := s.MessageTried(t.Context(), id, m, o)
	noErr(t, err)
}

func types(hs []hookBody) []string {
	out := []string{}
	for _, h := range hs {
		out = append(out, h.Type)
	}
	return out
}

func noErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestEventsOfChanges(t *testing.T) {
	s := openTest(t)
	ctx := t.Context()
	now := time.Now().Truncate(time.Second)
	s.now = func() time.Time { return now }
	all := []string{"user.*", "device.*", "invite.*"}
	names := hook(t, s, Webhook{Audience: "billing", Events: all, Names: true, Label: "ams"})
	ids := hook(t, s, Webhook{Audience: "billing", Events: all})
	defaults := hook(t, s, Webhook{Audience: "admin"})
	kicked := 0
	s.OnEvents(func() { kicked++ })

	exp := now.Add(48 * time.Hour)
	_, err := s.CreateUser(ctx, User{Name: "alice", Enabled: true, ExpiresAt: &exp})
	noErr(t, err)
	if kicked != 1 {
		t.Errorf("the sender was woken %d times", kicked)
	}
	noErr(t, s.SetUserEnabled(ctx, "alice", true)) // as it is: no event
	noErr(t, s.SetUserEnabled(ctx, "alice", false))
	noErr(t, s.SetUserEnabled(ctx, "alice", true))
	later := now.Add(30 * 24 * time.Hour)
	_, err = s.SetUserExpiry(WithCaller(ctx, Caller{Role: "billing", DeviceID: "d1"}), "alice", &later)
	noErr(t, err)
	d, _, err := s.CreateDevice(ctx, "alice", "phone", "user")
	noErr(t, err)
	inv, _, err := s.CreateInvite(ctx, "alice", "tablet", "user", time.Hour)
	noErr(t, err)
	_, _, err = s.CreateInvite(ctx, "alice", "tablet", "user", time.Hour) // replaces it
	noErr(t, err)
	_, err = s.RevokeDevice(ctx, d.ID)
	noErr(t, err)
	noErr(t, s.DeleteUser(ctx, "alice"))

	want := []string{"user.created", "user.disabled", "user.enabled", "user.renewed", "device.added", "invite.withdrawn", "device.revoked", "user.deleted"}
	got := queued(t, s, names.ID)
	if !slices.Equal(types(got), want) {
		t.Fatalf("events %v\nwant %v", types(got), want)
	}
	for i, h := range got {
		u, _ := h.Data["user"].(map[string]any)
		if h.V != 1 || h.Seq != int64(i+1) || h.Node != "ams" || u["name"] != "alice" || h.Timestamp != now.UTC().Format(time.RFC3339) {
			t.Errorf("%+v", h)
		}
	}
	if by := got[3].Data["by"].(map[string]any); by["role"] != "billing" || by["device"] != nil {
		t.Errorf("by %v: another's device is not named", by)
	}
	if got[5].Data["invite_id"] != inv.ID || got[5].Data["reason"] != "replaced" {
		t.Errorf("%+v", got[5])
	}
	if dv := got[6].Data["device"].(map[string]any); dv["id"] != d.ID || dv["name"] != "phone" {
		t.Errorf("device %v", dv)
	}
	for _, h := range queued(t, s, ids.ID) {
		b, _ := json.Marshal(h)
		if strings.Contains(string(b), "alice") || strings.Contains(string(b), "phone") {
			t.Errorf("a name without names: %s", b)
		}
	}
	if got := types(queued(t, s, defaults.ID)); !slices.Equal(got, []string{"device.revoked"}) {
		t.Errorf("the default events: %v", got)
	}
}

// Billing hears nothing of administrators, and nothing of the node.
func TestEventsAudience(t *testing.T) {
	s := openTest(t)
	ctx := t.Context()
	_, err := s.CreateUser(ctx, User{Name: "boss", Enabled: true})
	noErr(t, err)
	adm, _, err := s.CreateDevice(ctx, "boss", "laptop", "admin")
	noErr(t, err)
	bill := hook(t, s, Webhook{Audience: "billing", Events: []string{"user.*", "device.*", "invite.*"}, Names: true})
	admin := hook(t, s, Webhook{Events: []string{"user.*", "device.*", "service.*"}, Names: true})
	noErr(t, s.SetUserEnabled(ctx, "boss", false))
	noErr(t, s.SetUserEnabled(ctx, "boss", true))
	botDevice(t, s, "boss")
	noErr(t, s.Say(ctx, Event{Type: "service.down", Data: map[string]any{"check": "dns"}}))
	_, err = s.RevokeDevice(ctx, adm.ID) // the user's last admin device
	noErr(t, err)
	if got := queued(t, s, bill.ID); len(got) != 0 {
		t.Errorf("billing heard %v", types(got))
	}
	got := queued(t, s, admin.ID)
	if !slices.Contains(types(got), "service.down") || !slices.Contains(types(got), "device.revoked") {
		t.Fatalf("admin heard %v", types(got))
	}
	for _, h := range got {
		if b, _ := json.Marshal(h); strings.Contains(string(b), "laptop") {
			t.Errorf("an administrator's device is named: %s", b)
		}
	}
	for _, w := range []Webhook{
		{Audience: "billing", URL: "https://a.example/", Events: []string{"service.down"}},
		{Audience: "admin", URL: "https://a.example/", Events: []string{"user.creatd"}},
		{Audience: "admin", URL: "https://a.example/", Events: []string{"*"}},
		{Audience: "root", URL: "https://a.example/"},
		{Audience: "admin", URL: "http://a.example/"},
		{Audience: "admin", URL: "http://127.0.0.1:9/"},
		{Audience: "admin", URL: "https://u:p@a.example/"},
		{Audience: "admin", URL: "https://a.example/", Label: "a b"},
		{Audience: "admin", Poll: true},
	} {
		if _, err := s.AddWebhook(ctx, w, WebhookKey{Scheme: "v2a", Secret: make([]byte, 32)}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: %v", w, err)
		} else if strings.Contains(err.Error(), "a.example") {
			t.Errorf("the address is in the error: %v", err)
		}
	}
}

func TestEventsOfTraffic(t *testing.T) {
	s := openTest(t)
	ctx := t.Context()
	now := time.Now().Truncate(time.Second)
	s.now = func() time.Time { return now }
	limit := int64(1000)
	u, err := s.CreateUser(ctx, User{Name: "alice", Enabled: true, TrafficLimit: &limit})
	noErr(t, err)
	w := hook(t, s, Webhook{Audience: "billing"})
	_, err = s.ChangeWebhook(ctx, w.ID, func(w *Webhook) error {
		w.Events = []string{"user.traffic_exhausted", "user.traffic_restored", "user.traffic_reset", "user.traffic_threshold"}
		return nil
	})
	noErr(t, err)
	add := func(n int64) {
		t.Helper()
		var start int64
		noErr(t, s.db.QueryRow(`SELECT period_start FROM user_traffic WHERE user_id = ?`, u.ID).Scan(&start))
		noErr(t, s.WriteTraffic(ctx, TrafficWrite{Adds: []TrafficAdd{{UserID: u.ID, Start: time.Unix(start, 0), Up: n}}}))
	}
	add(700)
	add(150) // 85 %
	add(20)
	add(60)   // 93 %
	add(1000) // over
	add(5)
	more := int64(5000)
	_, err = s.SetUserTraffic(ctx, "alice", TrafficChange{Limit: &more})
	noErr(t, err)
	add(4000)
	_, err = s.SetUserTraffic(ctx, "alice", TrafficChange{ResetUsage: true})
	noErr(t, err)
	got := queued(t, s, w.ID)
	want := []string{"user.traffic_threshold", "user.traffic_threshold", "user.traffic_exhausted", "user.traffic_restored",
		"user.traffic_exhausted", "user.traffic_reset", "user.traffic_restored"}
	if !slices.Equal(types(got), want) {
		t.Fatalf("events %v\nwant %v", types(got), want)
	}
	if got[0].Data["percent"] != 80.0 || got[1].Data["percent"] != 90.0 {
		t.Errorf("percent %v, %v", got[0].Data["percent"], got[1].Data["percent"])
	}
	if tr := got[2].Data["traffic"].(map[string]any); tr["used"] != 1930.0 || tr["limit"] != 1000.0 {
		t.Errorf("traffic %v", tr)
	}
}

func TestExpiryEvents(t *testing.T) {
	s := openTest(t)
	ctx := t.Context()
	now := time.Now().Truncate(time.Second)
	s.now = func() time.Time { return now }
	exp := now.Add(80 * time.Hour)
	_, err := s.CreateUser(ctx, User{Name: "alice", Enabled: true, ExpiresAt: &exp})
	noErr(t, err)
	w := hook(t, s, Webhook{Audience: "billing", Events: []string{"user.expired", "user.expiring", "user.renewed"}})
	round := func(d time.Duration) {
		t.Helper()
		now = now.Add(d)
		for range 2 { // told once
			noErr(t, s.ExpiryEvents(ctx))
		}
	}
	round(0)
	round(10 * time.Hour) // 70 left
	round(50 * time.Hour) // 20
	round(21 * time.Hour) // past
	exp = now.Add(time.Hour)
	_, err = s.SetUserExpiry(ctx, "alice", &exp)
	noErr(t, err)
	round(2 * time.Hour)
	want := []string{"user.expiring", "user.expiring", "user.expired", "user.renewed", "user.expired"}
	if got := types(queued(t, s, w.ID)); !slices.Equal(got, want) {
		t.Errorf("events %v\nwant %v", got, want)
	}
	audit, err := s.ListAudit(ctx, 10)
	noErr(t, err)
	audit = slices.DeleteFunc(audit, func(a AuditEntry) bool { return a.Action != "user.expired" })
	if len(audit) != 2 || audit[0].Actor != "rayd" || audit[0].Target != "alice" {
		t.Errorf("audit: %+v", audit)
	}
}

func TestWebhookQueue(t *testing.T) {
	s := openTest(t)
	ctx := t.Context()
	now := time.Now().Truncate(time.Second)
	s.now = func() time.Time { return now }
	w := hook(t, s, Webhook{Events: []string{"service.down"}})
	say := func() { t.Helper(); noErr(t, s.Say(ctx, Event{Type: "service.down"})) }
	next := func() (Message, bool, time.Time) {
		t.Helper()
		m, ok, at, err := s.NextMessage(ctx, w.ID)
		noErr(t, err)
		return m, ok, at
	}
	say()
	say()
	say()
	m, ok, _ := next()
	if !ok || m.Seq != 1 || !strings.HasPrefix(m.ID, "msg_") || len(m.ID) != 30 {
		t.Fatalf("%+v %v", m, ok)
	}
	// Not reached: the same one again, later.
	tried(t, s, w.ID, m, Outcome{Result: "timeout", Wait: time.Minute})
	if _, ok, at := next(); ok || !at.Equal(now.Add(time.Minute)) {
		t.Fatalf("a try before its time: %v", at)
	}
	now = now.Add(time.Minute)
	again, ok, _ := next()
	if !ok || again.ID != m.ID {
		t.Fatalf("another message: %+v", again)
	}
	// Refused: the next goes beside it.
	tried(t, s, w.ID, again, Outcome{Result: "422", Refused: true, Wait: time.Minute})
	m2, ok, _ := next()
	if !ok || m2.Seq != 2 {
		t.Fatalf("%+v %v", m2, ok)
	}
	tried(t, s, w.ID, m2, Outcome{Result: "204", OK: true})
	tried(t, s, w.ID, m2, Outcome{Result: "204", OK: true}) // twice: counted once
	m3, _, _ := next()
	tried(t, s, w.ID, m3, Outcome{Result: "204", OK: true})
	if _, ok, at := next(); ok || !at.Equal(now.Add(time.Minute)) {
		t.Fatalf("the refused one: %v %v", ok, at)
	}
	got, err := s.WebhookByID(ctx, w.ID)
	noErr(t, err)
	if got.Queued != 1 || got.LastResult != "204" || got.Fails != 0 {
		t.Fatalf("%+v", got)
	}
	// Given up after its life, back by hand.
	now = now.Add(WebhookLife + time.Hour)
	noErr(t, s.PruneWebhooks(ctx))
	if got, _ = s.WebhookByID(ctx, w.ID); got.Queued != 0 || got.QueuedBytes != 0 || got.Undelivered != 1 {
		t.Fatalf("%+v", got)
	}
	if n, err := s.RetryWebhook(ctx, w.ID, now.Add(-time.Hour)); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if m, ok, _ = next(); !ok || m.Seq != 1 {
		t.Fatalf("%+v %v", m, ok)
	}
	// Gone: no more, and the other administrators' webhooks hear of it.
	other := hook(t, s, Webhook{Events: []string{"service.up"}})
	tried(t, s, w.ID, m, Outcome{Result: "410", Gone: true})
	say()
	if got, _ = s.WebhookByID(ctx, w.ID); !got.Gone || got.Live() || got.Seq != 3 {
		t.Fatalf("%+v", got)
	}
	if ts := types(queued(t, s, other.ID)); !slices.Equal(ts, []string{"webhook.gone"}) {
		t.Fatalf("%v", ts)
	}
}

func TestWebhookOverflow(t *testing.T) {
	s := openTest(t)
	ctx := t.Context()
	w := hook(t, s, Webhook{Events: []string{"service.down"}})
	// The counts are what the queue goes by.
	_, err := s.db.Exec(`UPDATE webhooks SET queued = ? WHERE id = ?`, maxQueued-1, w.ID)
	noErr(t, err)
	for range 4 {
		noErr(t, s.Say(ctx, Event{Type: "service.down"}))
	}
	got, err := s.WebhookByID(ctx, w.ID)
	noErr(t, err)
	if got.Dropped != 3 || got.Seq != 4 || got.Queued != maxQueued {
		t.Fatalf("%+v", got)
	}
	_, err = s.db.Exec(`UPDATE webhooks SET queued = ? WHERE id = ?`, maxQueued/2, w.ID)
	noErr(t, err)
	m, _, _, err := s.NextMessage(ctx, w.ID)
	noErr(t, err)
	tried(t, s, w.ID, m, Outcome{OK: true, Result: "204"})
	noErr(t, s.Say(ctx, Event{Type: "service.down"}))
	hs := queued(t, s, w.ID)
	if !slices.Equal(types(hs), []string{"webhook.gap", "service.down"}) || hs[0].Seq != 5 || hs[1].Seq != 6 {
		t.Fatalf("%+v", hs)
	}
	if d := hs[0].Data; d["dropped"] != 3.0 || d["first_seq"] != 2.0 || d["last_seq"] != 4.0 {
		t.Fatalf("%v", d)
	}
}

func TestWebhookDeviceAndFeed(t *testing.T) {
	s := openTest(t)
	ctx := t.Context()
	_, err := s.CreateUser(ctx, User{Name: "bots", Enabled: true})
	noErr(t, err)
	d := botDevice(t, s, "bots")
	if _, err := s.AddWebhook(ctx, Webhook{Poll: true, Audience: "admin", DeviceID: d.ID}, WebhookKey{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a wider audience than the device's role: %v", err)
	}
	f := hook(t, s, Webhook{Poll: true, Audience: "billing", DeviceID: d.ID, Events: []string{"user.*"}})
	for _, n := range []string{"a", "b", "c"} {
		_, err := s.CreateUser(WithCaller(ctx, Caller{Role: "billing", DeviceID: d.ID}), User{Name: n, Enabled: true})
		noErr(t, err)
	}
	ms, next, err := s.ReadEvents(ctx, f.ID, f.DeviceID, 0, 2)
	noErr(t, err)
	if len(ms) != 2 || next != 2 || !strings.Contains(ms[0].Body, `"device":"`+d.ID+`"`) {
		t.Fatalf("%+v %d", ms, next)
	}
	if ms, next, err = s.ReadEvents(ctx, f.ID, f.DeviceID, next, 10); err != nil || len(ms) != 1 || next != 3 {
		t.Fatalf("%+v %d %v", ms, next, err)
	}
	if ms, next, err = s.ReadEvents(ctx, f.ID, f.DeviceID, next, 10); err != nil || len(ms) != 0 || next != 3 {
		t.Fatalf("%+v %d %v", ms, next, err)
	}
	if _, _, err := s.ReadEvents(ctx, f.ID, f.DeviceID, 9, 10); !errors.Is(err, ErrInvalid) {
		t.Fatalf("beyond the feed: %v", err)
	}
	if _, _, err := s.ReadEvents(ctx, f.ID, "another", 3, 10); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another device's feed: %v", err)
	}
	if _, err := s.RetryWebhook(ctx, f.ID, time.Time{}); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("a retry of a feed: %v", err)
	}
	if _, err := s.AddWebhook(ctx, Webhook{Poll: true, Audience: "billing", DeviceID: d.ID}, WebhookKey{}); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("a second feed of a device: %v", err)
	}
	if got, err := s.WebhookOfDevice(ctx, d.ID); err != nil || got.ID != f.ID || got.Queued != 0 || got.QueuedBytes != 0 {
		t.Fatalf("%+v %v", got, err)
	}
	_, err = s.RevokeDevice(ctx, d.ID)
	noErr(t, err)
	got, err := s.WebhookByID(ctx, f.ID)
	noErr(t, err)
	if !got.Revoked || got.Live() {
		t.Fatalf("live with its device revoked: %+v", got)
	}
}

func TestWebhookKeysAndAddress(t *testing.T) {
	s := openTest(t)
	ctx := t.Context()
	now := time.Now().Truncate(time.Second)
	s.now = func() time.Time { return now }
	w := hook(t, s, Webhook{Events: []string{"service.down"}})
	if w.Host() != "hooks.example.com/in" {
		t.Errorf("shown as %q", w.Host())
	}
	schemes := func() string {
		t.Helper()
		ks, err := s.WebhookKeys(ctx, w.ID)
		noErr(t, err)
		var out []string
		for _, k := range ks {
			out = append(out, k.Scheme)
		}
		return strings.Join(out, " ")
	}
	noErr(t, s.RotateWebhookKey(ctx, w.ID, WebhookKey{Scheme: "v1", Secret: make([]byte, 32)}, 72*time.Hour, ""))
	if got := schemes(); got != "v1 v2a" {
		t.Errorf("in the overlap: %q", got)
	}
	now = now.Add(73 * time.Hour)
	if got := schemes(); got != "v1" {
		t.Errorf("after it: %q", got)
	}
	noErr(t, s.RotateWebhookKey(ctx, w.ID, WebhookKey{Scheme: "v2a", Secret: make([]byte, 32)}, 0, "whpk_x"))
	if got := schemes(); got != "v2a" {
		t.Errorf("at once: %q", got)
	}
	hs := queued(t, s, w.ID)
	if !slices.Equal(types(hs), []string{"webhook.key_rotated", "webhook.key_rotated"}) || hs[0].Data["public_key"] != nil || hs[1].Data["public_key"] != "whpk_x" {
		t.Errorf("%+v", hs)
	}
	// Another address: checked anew, the old one's queue not sent to it.
	w, err := s.ChangeWebhook(ctx, w.ID, func(w *Webhook) error { w.URL = "https://new.example.com/"; return nil })
	noErr(t, err)
	if w.Live() || w.Queued != 0 || len(queued(t, s, w.ID)) != 0 || w.VerifyNext.IsZero() || w.Seq != 2 {
		t.Errorf("%+v", w)
	}
	if same, err := s.WebhookVerified(ctx, w.ID, "https://hooks.example.com/in?token=tok", true, "204", 0); err != nil || same { // of the old one
		t.Error(same, err)
	}
	if w, _ = s.WebhookByID(ctx, w.ID); w.Live() {
		t.Error("verified by the old address's answer")
	}
	noErr(t, s.DeleteWebhook(ctx, w.ID))
	if err := s.DeleteWebhook(ctx, w.ID); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	if got := schemes(); got != "" {
		t.Errorf("its keys are there: %q", got)
	}
}

// What rolled back leaves no event, and what is told once stays told.
func TestEventsInTheTransaction(t *testing.T) {
	s := openTest(t)
	ctx := t.Context()
	w := hook(t, s, Webhook{Events: []string{"user.*", "update.available"}})
	_, err := s.CreateUser(ctx, User{Name: "alice", Enabled: true})
	noErr(t, err)
	if _, err := s.CreateUser(ctx, User{Name: "alice", Enabled: true}); err == nil {
		t.Fatal("the same user twice")
	}
	e := &Event{Type: "update.available", Data: map[string]any{"version": "v9.9.9"}}
	for range 3 {
		noErr(t, s.SayOnce(ctx, "update", "v9.9.9", e))
	}
	if got := types(queued(t, s, w.ID)); !slices.Equal(got, []string{"user.created", "update.available"}) {
		t.Errorf("%v", got)
	}
	if v, err := s.EventMarks(ctx); err != nil || v["update"] != "v9.9.9" {
		t.Error(v, err)
	}
}

// A bound of the node's that others reached does not cost a healthy
// webhook more than while it lasts.
func TestWebhookNodeBound(t *testing.T) {
	s := openTest(t)
	ctx := t.Context()
	dead := hook(t, s, Webhook{Events: []string{"service.up"}})
	w := hook(t, s, Webhook{Events: []string{"service.down"}})
	_, err := s.db.Exec(`UPDATE webhooks SET queued = ? WHERE id = ?`, maxNodeQueued, dead.ID)
	noErr(t, err)
	noErr(t, s.Say(ctx, Event{Type: "service.down"}))
	if hs := queued(t, s, w.ID); len(hs) != 0 {
		t.Fatalf("%+v", hs)
	}
	noErr(t, s.DeleteWebhook(ctx, dead.ID))
	noErr(t, s.Say(ctx, Event{Type: "service.down"}))
	if hs := queued(t, s, w.ID); !slices.Equal(types(hs), []string{"webhook.gap", "service.down"}) || hs[1].Seq != 3 {
		t.Fatalf("%+v", hs)
	}
}

// The counts a webhook has are those of its queue, whatever happened to it.
func TestWebhookCounts(t *testing.T) {
	s := openTest(t)
	ctx := t.Context()
	now := time.Now().Truncate(time.Second)
	s.now = func() time.Time { return now }
	w := hook(t, s, Webhook{Events: []string{"user.*"}, Names: true})
	check := func(after string) {
		t.Helper()
		var n, b int64
		noErr(t, s.db.QueryRow(`SELECT count(*), coalesce(sum(length(CAST(body AS BLOB))), 0) FROM webhook_outbox WHERE undelivered_at IS NULL`).Scan(&n, &b))
		got, err := s.WebhookByID(ctx, w.ID)
		noErr(t, err)
		if got.Queued != n || got.QueuedBytes != b {
			t.Fatalf("after %s: %d of %d bytes, counted %d of %d", after, n, b, got.Queued, got.QueuedBytes)
		}
	}
	for _, n := range []string{"a", "b", "c", "d"} {
		_, err := s.CreateUser(ctx, User{Name: n, Enabled: true})
		noErr(t, err)
	}
	check("events")
	m, _, _, err := s.NextMessage(ctx, w.ID)
	noErr(t, err)
	tried(t, s, w.ID, m, Outcome{OK: true})
	tried(t, s, w.ID, m, Outcome{OK: true})
	check("a message taken twice")
	m, _, _, err = s.NextMessage(ctx, w.ID)
	noErr(t, err)
	now = now.Add(WebhookLife + time.Minute)
	tried(t, s, w.ID, m, Outcome{Refused: true, Wait: time.Hour})
	check("giving up")
	noErr(t, s.SetUserEnabled(ctx, "a", false))
	_, err = s.RetryWebhook(ctx, w.ID, now.Add(-time.Hour))
	noErr(t, err)
	check("a retry")
	noErr(t, s.PruneWebhooks(ctx))
	check("a prune")
}

// Many users told of in one transaction: the webhooks are read once.
func TestEventsOfMany(t *testing.T) {
	s := openTest(t)
	ctx := t.Context()
	now := time.Now().Truncate(time.Second)
	s.now = func() time.Time { return now }
	limit := int64(1000)
	w := TrafficWrite{}
	for i := range 500 {
		u, err := s.CreateUser(ctx, User{Name: fmt.Sprintf("u%d", i), Enabled: true, TrafficLimit: &limit})
		noErr(t, err)
		w.Adds = append(w.Adds, TrafficAdd{UserID: u.ID, Start: u.TrafficStart, Up: 2000})
	}
	for range 8 {
		hook(t, s, Webhook{Events: []string{"user.*"}})
	}
	begin := time.Now()
	noErr(t, s.WriteTraffic(ctx, w))
	took := time.Since(begin)
	ws, err := s.Webhooks(ctx)
	noErr(t, err)
	for _, h := range ws {
		if h.Queued != 500 {
			t.Fatalf("%s: %d queued", h.Name(), h.Queued)
		}
	}
	t.Logf("500 users, 8 webhooks: %v", took)
}

// The clock ran ahead and was set right: an expiry still to come is told
// when it comes, and what was said a day before it is not said again.
func TestExpiryClock(t *testing.T) {
	s := openTest(t)
	ctx := t.Context()
	now := time.Now().Truncate(time.Second)
	s.now = func() time.Time { return now }
	w := hook(t, s, Webhook{Events: []string{"user.expired", "user.expiring"}})
	end := now.Add(20 * time.Hour)
	_, err := s.CreateUser(ctx, User{Name: "alice", Enabled: true, ExpiresAt: &end})
	noErr(t, err)
	at := func(when time.Time, want ...string) {
		t.Helper()
		now = when
		noErr(t, s.ExpiryEvents(ctx))
		if got := types(queued(t, s, w.ID)); !slices.Equal(got, want) {
			t.Fatalf("at %v: %v", when.Sub(end), got)
		}
	}
	at(end.Add(-20*time.Hour), "user.expiring")
	at(end.Add(-30*time.Hour), "user.expiring") // set back over the day's line
	at(end.Add(48*time.Hour), "user.expiring", "user.expired")
	at(end.Add(-19*time.Hour), "user.expiring", "user.expired")
	at(end.Add(time.Minute), "user.expiring", "user.expired", "user.expired")
}

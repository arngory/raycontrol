package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"golang.org/x/sys/unix"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	"github.com/arngory/raycontrol/internal/store"
	"github.com/arngory/raycontrol/internal/webhook"
)

// The administrator's way with a webhook: added, verified once the
// receiver has its key, told of a change with who made it, another
// address, another key, deleted; networks of the node are root's to open,
// and no token of the URL is shown or audited.
func TestWebhookAPI(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	as := func(uid uint32) context.Context {
		role := "root"
		if uid != 0 {
			role = "admin"
		}
		c := store.WithCaller(ctx, store.Caller{Role: role})
		return context.WithValue(context.WithValue(c, peerKey{}, &unix.Ucred{Uid: uid}), actorKey{}, "test")
	}
	root, group := as(0), as(4_000_000_000)

	var key atomic.Pointer[[]byte]
	bodies := make(chan string, 10)
	rcv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if c := r.Header.Get("webhook-challenge"); c != "" {
			if k := key.Load(); k != nil {
				w.Header().Set("webhook-challenge-response", webhook.ChallengeResponse("v2a", "wh1", *k, c))
			}
			return
		}
		bodies <- string(b)
	}))
	defer rcv.Close()

	s := &Server{Store: st, Webhooks: &webhook.Sender{Store: st, Log: slog.New(slog.DiscardHandler)}}
	st.OnEvents(s.Webhooks.Wake)
	run, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { s.Webhooks.Run(run); close(done) }()
	defer func() { stop(); <-done }()

	req := &nodev1.AddWebhookRequest{Url: rcv.URL + "/in?token=SECRET", Audience: "admin", Label: "ams", Events: []string{"user.created"}, AllowNets: []string{"127.0.0.0/8"}}
	if _, err := s.AddWebhook(group, connect.NewRequest(req)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("a local network opened by the group: %v", err)
	}
	add, err := s.AddWebhook(root, connect.NewRequest(req))
	if err != nil {
		t.Fatal(err)
	}
	h := add.Msg.Webhook
	if h.State != "unverified" || add.Msg.Check.Result != "mismatch" || add.Msg.Secret != "" || len(h.Keys) != 1 || !strings.HasPrefix(h.Keys[0].PublicKey, "whpk_") {
		t.Fatalf("%+v", add.Msg)
	}
	setKey := func(public string) {
		t.Helper()
		k, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(public, "whpk_"))
		if err != nil || len(k) != 32 {
			t.Fatal(public, err)
		}
		key.Store(&k)
	}
	if _, err := s.TestWebhook(root, connect.NewRequest(&nodev1.TestWebhookRequest{Id: h.Id})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("a test before the check: %v", err)
	}
	setKey(h.Keys[0].PublicKey)
	v, err := s.VerifyWebhook(root, connect.NewRequest(&nodev1.VerifyWebhookRequest{Id: h.Id}))
	if err != nil || !v.Msg.Verified {
		t.Fatalf("%+v, %v", v, err)
	}
	if _, err := s.CreateUser(group, connect.NewRequest(&nodev1.CreateUserRequest{Name: "alice"})); err != nil {
		t.Fatal(err)
	}
	var e struct {
		Type, Node string
		Data       struct {
			User struct{ Name string }
			By   map[string]string
		}
	}
	select {
	case b := <-bodies:
		if err := json.Unmarshal([]byte(b), &e); err != nil || e.Type != "user.created" || e.Node != "ams" || e.Data.User.Name != "alice" || e.Data.By["role"] != "admin" {
			t.Fatalf("%s, %v", b, err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no event")
	}

	url := rcv.URL + "/other"
	if _, err := s.SetWebhook(group, connect.NewRequest(&nodev1.SetWebhookRequest{Id: h.Id, Url: &url})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("another address in root's network, by the group: %v", err)
	}
	set, err := s.SetWebhook(root, connect.NewRequest(&nodev1.SetWebhookRequest{Id: h.Id, Url: &url, Events: &nodev1.WebhookEvents{}}))
	if err != nil || len(set.Msg.Webhook.Events) != 0 || !strings.HasSuffix(set.Msg.Webhook.Address, "/other") || set.Msg.Webhook.VerifiedAt != 0 {
		t.Fatalf("%+v, %v", set, err)
	}
	rot, err := s.RotateWebhookKey(root, connect.NewRequest(&nodev1.RotateWebhookKeyRequest{Id: h.Id, Signature: "v1", OverlapSeconds: 60}))
	if err != nil || rot.Msg.Key.PublicKey != "" || !strings.HasPrefix(rot.Msg.Secret, "whsec_") {
		t.Fatalf("%+v, %v", rot, err)
	}
	list, err := s.ListWebhooks(group, connect.NewRequest(&nodev1.ListWebhooksRequest{}))
	if err != nil || len(list.Msg.Webhooks) != 1 || len(list.Msg.Webhooks[0].Keys) != 2 || list.Msg.Webhooks[0].Keys[1].Until == 0 {
		t.Fatalf("%+v, %v", list, err)
	}
	if out := list.Msg.String(); strings.Contains(out, "SECRET") || strings.Contains(out, rot.Msg.Secret) {
		t.Errorf("a secret is shown: %s", out)
	}
	if _, err := s.RetryWebhook(root, connect.NewRequest(&nodev1.RetryWebhookRequest{Id: h.Id})); err != nil {
		t.Error(err)
	}
	if _, err := s.DeleteWebhook(root, connect.NewRequest(&nodev1.DeleteWebhookRequest{Id: h.Id})); err != nil {
		t.Error(err)
	}
	if _, err := s.DeleteWebhook(root, connect.NewRequest(&nodev1.DeleteWebhookRequest{Id: h.Id})); connect.CodeOf(err) != connect.CodeNotFound {
		t.Error(err)
	}
	audit, err := st.ListAudit(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, a := range audit {
		seen[a.Action] = true
		if strings.Contains(a.Target+a.Result, "SECRET") {
			t.Errorf("a token in the audit: %+v", a)
		}
	}
	for _, a := range []string{"webhook.add", "webhook.verify", "webhook.verified", "webhook.set", "webhook.rotate v1", "webhook.retry", "webhook.del"} {
		if !seen[a] {
			t.Errorf("%s is not in the audit", a)
		}
	}
}

// A feed: read by its own device only, waited on, one long read at a time;
// a mass action over the limit is told once; the metrics name it by its ID.
func TestListEvents(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := &Server{Store: st, Webhooks: &webhook.Sender{Store: st, Log: slog.New(slog.DiscardHandler)}}
	st.OnEvents(s.Webhooks.Wake)
	if _, err := st.CreateUser(ctx, store.User{Name: "bots", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	inv, _, err := st.CreateInvite(ctx, "bots", "bot", "billing", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := st.UseInvite(ctx, inv.ID, strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	as := func(d store.Device) context.Context {
		return context.WithValue(store.WithCaller(ctx, store.Caller{Role: d.Role, DeviceID: d.ID}), callerKey{}, d)
	}
	bot := as(d)
	read := func(ctx context.Context, after int64, wait uint32) (*nodev1.ListEventsResponse, error) {
		r, err := s.ListEvents(ctx, connect.NewRequest(&nodev1.ListEventsRequest{AfterSeq: after, WaitSeconds: wait}))
		if err != nil {
			return nil, err
		}
		return r.Msg, nil
	}
	if _, err := read(bot, 0, 0); connect.CodeOf(err) != connect.CodeNotFound {
		t.Errorf("no feed: %v", err)
	}
	if _, err := s.AddWebhook(ctx, connect.NewRequest(&nodev1.AddWebhookRequest{Poll: true, Audience: "billing", DeviceId: d.ID, Events: []string{"user.*"}})); err != nil {
		t.Fatal(err)
	}
	if _, err := read(as(store.Device{ID: "other", Role: "billing"}), 0, 0); connect.CodeOf(err) != connect.CodeNotFound {
		t.Errorf("another device's feed: %v", err)
	}
	if _, err := read(ctx, 0, 0); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("no device: %v", err)
	}
	if _, err := read(bot, 0, 26); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("a longer wait: %v", err)
	}
	type answer struct {
		r   *nodev1.ListEventsResponse
		err error
	}
	start := func() chan answer {
		c := make(chan answer, 1)
		go func() { r, err := read(bot, 0, 20); c <- answer{r, err} }()
		time.Sleep(100 * time.Millisecond)
		return c
	}
	first, second := start(), start()
	if a := <-first; connect.CodeOf(a.err) != connect.CodeAborted {
		t.Errorf("the read before: %+v", a)
	}
	begin := time.Now()
	if _, err := st.CreateUser(ctx, store.User{Name: "alice", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	a := <-second
	if a.err != nil || len(a.r.Events) != 1 || a.r.Events[0].Type != "user.created" || a.r.NextSeq != 1 || time.Since(begin) > 5*time.Second {
		t.Fatalf("%+v after %v", a, time.Since(begin))
	}
	if r, err := read(bot, 1, 0); err != nil || len(r.Events) != 0 || r.NextSeq != 1 {
		t.Errorf("%+v, %v", r, err)
	}

	admin, _, err := st.CreateDevice(ctx, "bots", "phone", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddWebhook(ctx, connect.NewRequest(&nodev1.AddWebhookRequest{Poll: true, Audience: "admin", DeviceId: admin.ID})); err != nil {
		t.Fatal(err)
	}
	zero := uint32(0)
	if err := s.changeIntegrationSettings(ctx, func(set *integrationSettings) error { set.MassLimit = &zero; return nil }); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, _, err := s.massGuard(bot, "DeleteUser", false); err == nil {
			t.Fatal("over the limit")
		}
	}
	r, err := read(as(admin), 0, 0)
	if err != nil || len(r.Events) != 1 || r.Events[0].Type != "integration.mass_action" || !strings.Contains(r.Events[0].Body, `"refused":1`) || !strings.Contains(r.Events[0].Body, `"id":"`+d.ID) {
		t.Fatalf("%+v, %v", r, err)
	}
	if done, _, err := s.massGuard(bot, "DeleteUser", true); err != nil {
		t.Fatal(err)
	} else {
		done(true)
	}
	if r, err := read(as(admin), 0, 0); err != nil || len(r.Events) != 2 || !strings.Contains(r.Events[1].Body, `"confirmed":1`) {
		t.Fatalf("a confirmed action after refusals: %+v, %v", r, err)
	}
	var m Metrics
	if err := s.webhookMetrics(ctx, &m); err != nil {
		t.Fatal(err)
	}
	if out := m.String(); !strings.Contains(out, `raycontrol_webhook_queue_messages{endpoint="wh2"} 2`) {
		t.Errorf("metrics:\n%s", out)
	}
}

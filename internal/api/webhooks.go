package api

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"connectrpc.com/connect"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/store"
	"github.com/arngory/raycontrol/internal/webhook"
)

// maxKeyOverlap bounds how long a replaced key signs beside the new one.
const maxKeyOverlap = 30 * 24 * time.Hour

// webhookState is a webhook's state in a word (Webhook.state).
func webhookState(w store.Webhook) string {
	switch {
	case w.Revoked:
		return "device_revoked"
	case !w.Enabled:
		return "off"
	case w.Gone:
		return "gone"
	case w.Verified.IsZero():
		return "unverified"
	case w.Dropped > 0:
		return "overflow"
	case w.Fails > 0:
		return "failing"
	}
	return "ok"
}

func (s *Server) webhookMessage(ctx context.Context, w store.Webhook) (*nodev1.Webhook, error) {
	m := &nodev1.Webhook{Id: w.Name(), Poll: w.Poll, Audience: w.Audience, Address: w.Host(), Label: w.Label, Events: w.Events, Names: w.Names,
		Pin: w.Pin, PqOnly: w.PQOnly, DeviceId: w.DeviceID, Enabled: w.Enabled, State: webhookState(w),
		CreatedAt: unixOf(w.CreatedAt), VerifiedAt: unixOf(w.Verified), VerifyNext: unixOf(w.VerifyNext), Seq: w.Seq,
		Queued: w.Queued, QueuedBytes: w.QueuedBytes, OldestAt: unixOf(w.Oldest), Dropped: w.Dropped, Undelivered: w.Undelivered,
		Fails: int64(w.Fails), FailingSince: unixOf(w.FailSince), NextTry: unixOf(w.HoldUntil), LastOk: unixOf(w.LastOK), LastResult: w.LastResult}
	if w.Dropped > 0 {
		m.DroppedSince = unixOf(w.DropSince)
	}
	for _, p := range w.AllowNet {
		m.AllowNets = append(m.AllowNets, p.String())
	}
	keys, err := s.Store.WebhookKeys(ctx, w.ID)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		m.Keys = append(m.Keys, keyMessage(k))
	}
	if s.Webhooks != nil {
		for _, t := range s.Webhooks.Recent(w.ID) {
			m.Tries = append(m.Tries, tryMessage(t))
		}
	}
	return m, nil
}

func keyMessage(k store.WebhookKey) *nodev1.WebhookKey {
	return &nodev1.WebhookKey{Scheme: k.Scheme, PublicKey: webhook.PublicKey(k), Until: unixOf(k.Until)}
}

func tryMessage(t webhook.Try) *nodev1.WebhookTry {
	return &nodev1.WebhookTry{At: unixOf(t.At), Seq: t.Seq, Type: t.Type, Result: t.Result, TookMs: int32(min(t.Took.Milliseconds(), 1<<30)), TlsGroup: t.Group} //nolint:gosec // G115: bounded
}

// errNoSender: rayd without a sender (a test's server).
var errNoSender = connect.NewError(connect.CodeUnavailable, errors.New("this rayd sends no webhooks"))

func (s *Server) ListWebhooks(ctx context.Context, _ *connect.Request[nodev1.ListWebhooksRequest]) (*connect.Response[nodev1.ListWebhooksResponse], error) {
	ws, err := s.Store.Webhooks(ctx)
	if err != nil {
		return nil, toConnect(err)
	}
	resp := &nodev1.ListWebhooksResponse{}
	for _, w := range ws {
		m, err := s.webhookMessage(ctx, w)
		if err != nil {
			return nil, toConnect(err)
		}
		resp.Webhooks = append(resp.Webhooks, m)
	}
	return connect.NewResponse(resp), nil
}

func (s *Server) AddWebhook(ctx context.Context, req *connect.Request[nodev1.AddWebhookRequest]) (*connect.Response[nodev1.AddWebhookResponse], error) {
	m := req.Msg
	if s.Webhooks == nil {
		return nil, errNoSender
	}
	if len(m.AllowNets) > 0 && !isRoot(ctx) {
		return nil, toConnect(errRootOnly)
	}
	w := store.Webhook{Poll: m.Poll, Audience: m.Audience, URL: m.Url, Label: m.Label, Events: m.Events, Names: !m.NoNames, Pin: m.Pin,
		PQOnly: m.PqOnly, DeviceID: m.DeviceId}
	for _, n := range m.AllowNets {
		p, err := netip.ParsePrefix(n)
		if err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("network %.50q: an address with a prefix, 10.0.0.0/24", n))
		}
		w.AllowNet = append(w.AllowNet, p.Masked())
	}
	var key store.WebhookKey
	var err error
	if !w.Poll {
		scheme := m.Signature
		if scheme == "" {
			scheme = webhook.Ed25519
		}
		if key, err = webhook.NewKey(scheme); err != nil {
			return nil, toConnect(err)
		}
	} else if m.Signature != "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("a feed is not signed: its device reads it over mTLS"))
	}
	w, err = s.Store.AddWebhook(ctx, w, key)
	target := ""
	if err == nil {
		target = webhookTarget(w)
	}
	if err := s.recorded(ctx, "webhook.add", target, "ok", err); err != nil {
		return nil, err
	}
	resp := &nodev1.AddWebhookResponse{Secret: webhook.SharedSecret(key)}
	if !w.Poll {
		// The check's trouble is in the answer, not in place of it: the
		// webhook is there, and its secret is shown here only.
		if t, err := s.Webhooks.Verify(ctx, w.ID); err == nil {
			resp.Check = tryMessage(t)
		} else {
			resp.Check = &nodev1.WebhookTry{Type: "webhook.verify", Result: "error"}
		}
		if now, err := s.Store.WebhookByID(ctx, w.ID); err == nil {
			w = now
		}
	}
	if resp.Webhook, err = s.webhookMessage(ctx, w); err != nil {
		return nil, toConnect(err)
	}
	return connect.NewResponse(resp), nil
}

// webhookTarget names a webhook in the audit: no query of its URL.
func webhookTarget(w store.Webhook) string {
	if w.Poll {
		return w.Name() + " (feed)"
	}
	return w.Name() + " " + w.Host()
}

// webhookByName is the webhook of an ID a caller gave.
func (s *Server) webhookByName(ctx context.Context, name string) (store.Webhook, error) {
	id, err := store.ParseWebhookID(name)
	if err != nil {
		return store.Webhook{}, err
	}
	return s.Store.WebhookByID(ctx, id)
}

func (s *Server) SetWebhook(ctx context.Context, req *connect.Request[nodev1.SetWebhookRequest]) (*connect.Response[nodev1.SetWebhookResponse], error) {
	m := req.Msg
	w, err := s.webhookByName(ctx, m.Id)
	if err != nil {
		return nil, toConnect(err)
	}
	if m.Url == nil && m.Label == nil && m.Names == nil && m.Enabled == nil && m.DeviceId == nil && m.Events == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("nothing to change"))
	}
	w, err = s.Store.ChangeWebhook(ctx, w.ID, func(w *store.Webhook) error {
		if m.Url != nil {
			if w.Poll {
				return fmt.Errorf("%w: a feed has no address", store.ErrInvalid)
			}
			// Root's networks were for the address root gave: another one in
			// them is root's to give too.
			if len(w.AllowNet) > 0 && *m.Url != w.URL && !isRoot(ctx) {
				return errRootOnly
			}
			w.URL = *m.Url
		}
		if m.Label != nil {
			w.Label = *m.Label
		}
		if m.Names != nil {
			w.Names = *m.Names
		}
		if m.Enabled != nil {
			w.Enabled = *m.Enabled
		}
		if m.DeviceId != nil {
			w.DeviceID = *m.DeviceId
		}
		if m.Events != nil {
			w.Events = m.Events.Events
		}
		return nil
	})
	target := m.Id
	if err == nil {
		target = webhookTarget(w)
	}
	if err := s.recorded(ctx, "webhook.set", target, "ok", err); err != nil {
		return nil, err
	}
	out, err := s.webhookMessage(ctx, w)
	if err != nil {
		return nil, toConnect(err)
	}
	return connect.NewResponse(&nodev1.SetWebhookResponse{Webhook: out}), nil
}

func (s *Server) DeleteWebhook(ctx context.Context, req *connect.Request[nodev1.DeleteWebhookRequest]) (*connect.Response[nodev1.DeleteWebhookResponse], error) {
	w, err := s.webhookByName(ctx, req.Msg.Id)
	if err != nil {
		return nil, toConnect(err)
	}
	if err := s.recorded(ctx, "webhook.del", webhookTarget(w), "ok", s.Store.DeleteWebhook(ctx, w.ID)); err != nil {
		return nil, err
	}
	if s.Webhooks != nil {
		s.Webhooks.Forget(w.ID)
	}
	return connect.NewResponse(&nodev1.DeleteWebhookResponse{}), nil
}

func (s *Server) VerifyWebhook(ctx context.Context, req *connect.Request[nodev1.VerifyWebhookRequest]) (*connect.Response[nodev1.VerifyWebhookResponse], error) {
	w, err := s.webhookByName(ctx, req.Msg.Id)
	if err != nil {
		return nil, toConnect(err)
	}
	if s.Webhooks == nil {
		return nil, errNoSender
	}
	t, err := s.Webhooks.Verify(ctx, w.ID)
	if err := s.recorded(ctx, "webhook.verify", webhookTarget(w), t.Result, err); err != nil {
		return nil, err
	}
	return connect.NewResponse(&nodev1.VerifyWebhookResponse{Check: tryMessage(t), Verified: t.OK()}), nil
}

func (s *Server) TestWebhook(ctx context.Context, req *connect.Request[nodev1.TestWebhookRequest]) (*connect.Response[nodev1.TestWebhookResponse], error) {
	w, err := s.webhookByName(ctx, req.Msg.Id)
	if err != nil {
		return nil, toConnect(err)
	}
	if s.Webhooks == nil {
		return nil, errNoSender
	}
	t, err := s.Webhooks.Test(ctx, w.ID)
	if err := s.recorded(ctx, "webhook.test", webhookTarget(w), t.Result, err); err != nil {
		return nil, err
	}
	return connect.NewResponse(&nodev1.TestWebhookResponse{Result: tryMessage(t)}), nil
}

// recorded audits a call about a webhook. Not done: the data plane has
// nothing of webhooks, and done would wake its apply.
func (s *Server) recorded(ctx context.Context, action, target, result string, err error) error {
	if err != nil {
		result = "error: " + err.Error()
	}
	if aerr := s.Store.Audit(ctx, actorFrom(ctx), action, target, result); err == nil {
		err = aerr
	}
	return toConnect(err)
}

func (s *Server) RotateWebhookKey(ctx context.Context, req *connect.Request[nodev1.RotateWebhookKeyRequest]) (*connect.Response[nodev1.RotateWebhookKeyResponse], error) {
	m := req.Msg
	w, err := s.webhookByName(ctx, m.Id)
	if err != nil {
		return nil, toConnect(err)
	}
	if m.OverlapSeconds < 0 || m.OverlapSeconds > int64(maxKeyOverlap/time.Second) {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("overlap: 0 to %v", maxKeyOverlap))
	}
	scheme := m.Signature
	if scheme == "" {
		keys, err := s.Store.WebhookKeys(ctx, w.ID)
		if err != nil {
			return nil, toConnect(err)
		}
		scheme = webhook.Ed25519
		if len(keys) > 0 {
			scheme = keys[0].Scheme
		}
	}
	key, err := webhook.NewKey(scheme)
	if err != nil {
		return nil, toConnect(err) // not to the audit: a secret may be in scheme's place
	}
	err = s.Store.RotateWebhookKey(ctx, w.ID, key, time.Duration(m.OverlapSeconds)*time.Second, webhook.PublicKey(key))
	if err := s.recorded(ctx, "webhook.rotate "+scheme, webhookTarget(w), "ok", err); err != nil {
		return nil, err
	}
	return connect.NewResponse(&nodev1.RotateWebhookKeyResponse{Key: keyMessage(key), Secret: webhook.SharedSecret(key)}), nil
}

func (s *Server) RetryWebhook(ctx context.Context, req *connect.Request[nodev1.RetryWebhookRequest]) (*connect.Response[nodev1.RetryWebhookResponse], error) {
	w, err := s.webhookByName(ctx, req.Msg.Id)
	if err != nil {
		return nil, toConnect(err)
	}
	n, err := s.Store.RetryWebhook(ctx, w.ID, time.Unix(req.Msg.Since, 0))
	if err := s.recorded(ctx, "webhook.retry", webhookTarget(w), "ok", err); err != nil {
		return nil, err
	}
	return connect.NewResponse(&nodev1.RetryWebhookResponse{Queued: n}), nil
}

// RelaySeen is when a relay was last heard of: zero, never.
type RelaySeen struct {
	Name string
	At   time.Time
}

// RelaysSeen are the relays with when each was last heard of.
func (s *Server) RelaysSeen(ctx context.Context, now time.Time) ([]RelaySeen, error) {
	relays, err := s.Store.ListRelays(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]RelaySeen, 0, len(relays))
	for _, r := range relays {
		rec, err := readRelayRecord(ctx, s.Store, r.Name)
		if err != nil {
			return nil, err
		}
		out = append(out, RelaySeen{r.Name, unixTime(rec.SeenAt)})
	}
	ru := &s.relayUpd
	ru.mu.Lock()
	defer ru.mu.Unlock()
	for i := range out {
		if l := ru.relays[out[i].Name]; l != nil {
			if l.listening > 0 {
				out[i].At = now
			} else if l.seen.After(out[i].At) {
				out[i].At = l.seen
			}
		}
	}
	return out, nil
}

// unixTime is the time of a field where 0 is none.
func unixTime(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(n, 0)
}

// SiteCertificate is a site's certificate in force.
func SiteCertificate(secrets map[string][]byte) (*x509.Certificate, bool) {
	b, _ := pem.Decode(secrets[provision.SecretTLSChain])
	if b == nil {
		return nil, false
	}
	c, err := x509.ParseCertificate(b.Bytes)
	return c, err == nil
}

// maxEventsWait and maxEvents bound a ListEvents call (integrations-v1
// §4.9).
const (
	maxEventsWait = 25 * time.Second
	maxEvents     = 500
)

// ListEvents reads the feed of the device that calls: after_seq says what
// it has taken.
func (s *Server) ListEvents(ctx context.Context, req *connect.Request[nodev1.ListEventsRequest]) (*connect.Response[nodev1.ListEventsResponse], error) {
	m := req.Msg
	d, ok := caller(ctx)
	if !ok {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("a feed is read by its device, through the remote API"))
	}
	limit := int(m.Limit)
	if limit == 0 {
		limit = 100
	}
	wait := time.Duration(m.WaitSeconds) * time.Second
	if limit > maxEvents || wait > maxEventsWait {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("limit: 1 to %d; wait_seconds: 0 to %d", maxEvents, int(maxEventsWait.Seconds())))
	}
	w, err := s.Store.WebhookOfDevice(ctx, d.ID)
	if err != nil {
		return nil, toConnect(err)
	}
	if s.Webhooks == nil {
		return nil, errNoSender
	}
	// One long read of a feed at a time: another ends the one before, whose
	// caller may be gone.
	if wait > 0 {
		var end context.CancelFunc
		ctx, end = s.Webhooks.Reading(ctx, w.ID)
		defer end()
	}
	until := time.NewTimer(wait)
	defer until.Stop()
	for {
		queued := s.Webhooks.Queued() // before the read: an event after it ends the wait
		events, next, err := s.Store.ReadEvents(ctx, w.ID, d.ID, m.AfterSeq, limit)
		if err != nil {
			return nil, toConnect(err)
		}
		resp := &nodev1.ListEventsResponse{NextSeq: next}
		for _, e := range events {
			resp.Events = append(resp.Events, &nodev1.Event{Id: e.ID, Seq: e.Seq, Type: e.Type, Body: e.Body})
		}
		if len(events) > 0 || wait == 0 {
			return connect.NewResponse(resp), nil
		}
		select {
		case <-queued:
		case <-until.C:
			return connect.NewResponse(resp), nil
		case <-ctx.Done():
			return nil, connect.NewError(connect.CodeAborted, errors.New("another call reads this feed"))
		}
	}
}

// webhookMetrics are of the webhooks: numbers, and their IDs (§11).
func (s *Server) webhookMetrics(ctx context.Context, m *Metrics) error {
	ws, err := s.Store.Webhooks(ctx)
	if err != nil {
		return err
	}
	now := time.Now()
	for _, w := range ws {
		l := []string{"endpoint", w.Name()}
		m.Add("raycontrol_webhook_events_total", "Events given a number for the webhook, dropped ones too.", float64(w.Seq), l...)
		m.Add("raycontrol_webhook_queue_messages", "Events that wait for the webhook.", float64(w.Queued), l...)
		m.Add("raycontrol_webhook_queue_bytes", "Bytes of the events that wait.", float64(w.QueuedBytes), l...)
		age := 0.0
		if !w.Oldest.IsZero() {
			age = max(0, now.Sub(w.Oldest).Seconds())
		}
		m.Add("raycontrol_webhook_oldest_age_seconds", "Age of the oldest event that waits.", age, l...)
		m.Add("raycontrol_webhook_dropped", "Events dropped since the queue was full; 0 once it takes events again.", float64(w.Dropped), l...)
		m.Add("raycontrol_webhook_undelivered", "Events given up and kept for a retry.", float64(w.Undelivered), l...)
		m.Add("raycontrol_webhook_last_success_timestamp_seconds", "When the webhook last took an event (Unix time), 0: never.", float64(unixOf(w.LastOK)), l...)
	}
	if s.Webhooks == nil {
		return nil
	}
	sent, checked := s.Webhooks.Counts()
	for _, c := range sent {
		m.Add("raycontrol_webhook_deliveries_total", "Tries to deliver by their result, since rayd started.", float64(c.N), "endpoint", fmt.Sprintf("wh%d", c.Webhook), "result", c.Result)
	}
	for _, c := range checked {
		m.Add("raycontrol_webhook_verify_total", "Checks of the address by their result, since rayd started.", float64(c.N), "endpoint", fmt.Sprintf("wh%d", c.Webhook), "result", c.Result)
	}
	return nil
}

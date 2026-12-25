package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base32"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Webhook is where events go (docs/spec/integrations-v1.md §4): an address
// the node posts to, or a feed a device reads (ListEvents).
type Webhook struct {
	ID       int64
	Poll     bool   // a feed: no URL, no signature, no check
	Audience string // admin, billing, support
	URL      string // may hold a token of the receiver's: Host shows it
	Label    string
	Events   []string // patterns; none: the default ones
	Names    bool
	Pin      string // hex SHA-256 of the receiver's SPKI; "" the node's roots
	PQOnly   bool
	AllowNet []netip.Prefix
	DeviceID string // "" none
	Enabled  bool
	Gone     bool
	// Revoked: its device is revoked or deleted; it gets nothing.
	Revoked   bool
	CreatedAt time.Time
	// Verified is when the address was; zero: it gets no events yet. The
	// next check by itself is at VerifyNext, zero: none.
	Verified, VerifyNext time.Time
	VerifyTries          int

	Seq                 int64
	Queued, QueuedBytes int64
	Dropped             int64
	DropSince           time.Time
	Undelivered         int64
	Oldest              time.Time // of what waits
	Fails               int
	FailSince           time.Time
	HoldUntil           time.Time
	LastOK              time.Time
	LastResult          string

	dropFirst, dropLast int64 // the numbers Dropped is of
}

// Live reports whether events are queued for the webhook.
func (w Webhook) Live() bool { return w.Enabled && !w.Gone && !w.Revoked && !w.Verified.IsZero() }

// Name is the webhook as people name it.
func (w Webhook) Name() string { return "wh" + strconv.FormatInt(w.ID, 10) }

// Host is the URL as it may be shown: without the query, where receivers
// keep a token, and without a user.
func (w Webhook) Host() string {
	u, err := url.Parse(w.URL)
	if err != nil {
		return ""
	}
	return u.Host + u.EscapedPath()
}

// ParseWebhookID reads wh<id>.
func ParseWebhookID(s string) (int64, error) {
	id, err := strconv.ParseInt(strings.TrimPrefix(s, "wh"), 10, 64)
	if err != nil || id <= 0 || !strings.HasPrefix(s, "wh") {
		return 0, fmt.Errorf("%w webhook %.40q: wh1, as rayctl webhook list shows it", ErrInvalid, s)
	}
	return id, nil
}

// The bounds of integrations-v1 §4.5.
const (
	MaxWebhooks      = 8
	maxQueued        = 10_000
	maxQueuedBytes   = 16 << 20
	maxNodeQueued    = 50_000
	maxNodeBytes     = 64 << 20
	maxWebhookURL    = 2048
	maxEventPatterns = 64
	// WebhookLife is how long a message is tried: the retry schedule's sum
	// (about 75.6 hours), and a little.
	WebhookLife = 76 * time.Hour
	// webhookKept is how long one not delivered stays for a retry.
	webhookKept = 7 * 24 * time.Hour
)

var labelRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)

// CheckWebhook checks what an administrator set, whoever asks.
func CheckWebhook(w Webhook) error {
	if w.Audience != "admin" && w.Audience != "billing" && w.Audience != "support" {
		return fmt.Errorf("%w audience: admin, billing or support", ErrInvalid)
	}
	if w.Label != "" && !labelRE.MatchString(w.Label) {
		return fmt.Errorf("%w label: 1-32 of A-Z a-z 0-9 . _ -", ErrInvalid)
	}
	if err := checkEvents(w.Events, w.Audience); err != nil {
		return err
	}
	if w.Poll {
		if w.URL != "" || w.Pin != "" || w.PQOnly || len(w.AllowNet) > 0 {
			return fmt.Errorf("%w: a feed has no address", ErrInvalid)
		}
		if w.DeviceID == "" {
			return fmt.Errorf("%w: a feed needs the device that reads it", ErrInvalid)
		}
		return nil
	}
	// No URL in the errors: they go to the audit, and it may hold a token.
	u, err := url.Parse(w.URL)
	if err != nil || len(w.URL) > maxWebhookURL || u.Hostname() == "" || u.Opaque != "" {
		return fmt.Errorf("%w webhook address: https://host/path", ErrInvalid)
	}
	if u.User != nil || u.Fragment != "" {
		return fmt.Errorf("%w webhook address: no user and no fragment in it", ErrInvalid)
	}
	switch u.Scheme {
	case "https":
	case "http":
		// Only to the node itself, where the traffic leaves no host (§4.7).
		if ip, err := netip.ParseAddr(u.Hostname()); err != nil || !ip.IsLoopback() || !inPrefixes(ip, w.AllowNet) {
			return fmt.Errorf("%w webhook address: https; http only to a loopback address of -allow-net", ErrInvalid)
		}
		if w.Pin != "" || w.PQOnly {
			return fmt.Errorf("%w webhook: http has no certificate and no key exchange", ErrInvalid)
		}
	default:
		return fmt.Errorf("%w webhook address: https", ErrInvalid)
	}
	if w.Pin != "" && !reHex32.MatchString(w.Pin) {
		return fmt.Errorf("%w pin: the SHA-256 of the certificate's public key, 64 hex digits", ErrInvalid)
	}
	return nil
}

var reHex32 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func inPrefixes(a netip.Addr, ps []netip.Prefix) bool {
	return slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Contains(a.Unmap()) })
}

// WebhookKey is a key that signs a webhook's messages.
type WebhookKey struct {
	Scheme string // v2a, v1
	Secret []byte
	Until  time.Time // zero: the current one
}

// webhookSelect reads webhooks for a change. webhookShow reads what is
// shown of them too, from the queue: Undelivered and Oldest.
const (
	webhookColumns = `SELECT w.id, w.kind, w.audience, w.url, w.label, w.events, w.names, w.pin, w.pq_only, w.allow_nets, w.device_id, w.enabled, w.gone,
	w.device_id != '' AND NOT EXISTS (SELECT 1 FROM devices d WHERE d.id = w.device_id AND d.revoked_at IS NULL),
	w.created_at, w.verified_at, w.verify_next, w.verify_tries, w.seq, w.queued, w.queued_bytes, w.dropped, w.drop_first, w.drop_last, w.drop_since,
	w.fails, w.fail_since, w.hold_until, w.last_ok, w.last_result, `
	webhookSelect = webhookColumns + `0, NULL FROM webhooks w`
	webhookShow   = webhookColumns + `(SELECT count(*) FROM webhook_outbox o WHERE o.webhook_id = w.id AND o.undelivered_at IS NOT NULL),
	(SELECT min(o.created_at) FROM webhook_outbox o WHERE o.webhook_id = w.id AND o.undelivered_at IS NULL) FROM webhooks w`
)

func scanWebhook(row interface{ Scan(...any) error }) (Webhook, error) {
	var w Webhook
	var kind, events, nets string
	var created, dropSince, failSince, hold, lastOK int64
	var verified, next, oldest sql.NullInt64
	err := row.Scan(&w.ID, &kind, &w.Audience, &w.URL, &w.Label, &events, &w.Names, &w.Pin, &w.PQOnly, &nets, &w.DeviceID, &w.Enabled, &w.Gone, &w.Revoked,
		&created, &verified, &next, &w.VerifyTries, &w.Seq, &w.Queued, &w.QueuedBytes, &w.Dropped, &w.dropFirst, &w.dropLast, &dropSince,
		&w.Fails, &failSince, &hold, &lastOK, &w.LastResult, &w.Undelivered, &oldest)
	if err != nil {
		return w, err
	}
	w.Poll = kind == "poll"
	if events != "" {
		w.Events = strings.Split(events, ",")
	}
	for _, f := range strings.Fields(nets) {
		if p, err := netip.ParsePrefix(f); err == nil {
			w.AllowNet = append(w.AllowNet, p)
		}
	}
	w.CreatedAt = time.Unix(created, 0)
	w.Verified, w.VerifyNext, w.Oldest = unixTime(verified.Int64), unixTime(next.Int64), unixTime(oldest.Int64)
	w.DropSince, w.FailSince, w.HoldUntil, w.LastOK = unixTime(dropSince), unixTime(failSince), unixTime(hold), unixTime(lastOK)
	return w, nil
}

// unixTime is the time of a column where 0 is none.
func unixTime(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(n, 0)
}

func (w Webhook) kind() string {
	if w.Poll {
		return "poll"
	}
	return "url"
}

func (w Webhook) netsText() string {
	out := make([]string, len(w.AllowNet))
	for i, p := range w.AllowNet {
		out[i] = p.Masked().String()
	}
	return strings.Join(out, " ")
}

// checkWebhookDevice: the device is there, and the audience no wider than
// its role (§4.9).
func checkWebhookDevice(ctx context.Context, tx *sql.Tx, w Webhook) error {
	if w.DeviceID == "" {
		return nil
	}
	var role string
	err := tx.QueryRowContext(ctx, `SELECT role FROM devices WHERE id = ? AND revoked_at IS NULL`, w.DeviceID).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("device %.40q: %w", w.DeviceID, ErrNotFound)
	}
	if err != nil {
		return err
	}
	if role != "admin" && role != w.Audience {
		return fmt.Errorf("%w: a device of role %s gets the events of its role only", ErrInvalid, role)
	}
	if w.Poll {
		var other int64
		err := tx.QueryRowContext(ctx, `SELECT id FROM webhooks WHERE kind = 'poll' AND device_id = ? AND id != ?`, w.DeviceID, w.ID).Scan(&other)
		if err == nil {
			return fmt.Errorf("%w: the device reads wh%d, a second feed it could not name", ErrPrecondition, other)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	return nil
}

// firstCheck is when the node checks a new address by itself.
const firstCheck = 20 * time.Second

// AddWebhook stores w with its first key (none for a feed) and returns it.
// An address is not verified yet; a feed takes events from now.
func (s *Store) AddWebhook(ctx context.Context, w Webhook, key WebhookKey) (Webhook, error) {
	if err := CheckWebhook(w); err != nil {
		return Webhook{}, err
	}
	now := s.now().Unix()
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM webhooks`).Scan(&n); err != nil {
			return err
		}
		if n >= MaxWebhooks {
			return fmt.Errorf("%w: %d webhooks, no more on a node", ErrPrecondition, n)
		}
		if err := checkWebhookDevice(ctx, tx, w); err != nil {
			return err
		}
		// Whoever adds an address checks it at once (api.AddWebhook); the
		// node by itself a little later, if that check did not come to an
		// end.
		var verified, from, next any
		if w.Poll {
			verified = now
		} else {
			from, next = now, s.now().Add(firstCheck).Unix()
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO webhooks (kind, audience, url, label, events, names, pin, pq_only, allow_nets, device_id, enabled, created_at, verified_at, verify_from, verify_next)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)`,
			w.kind(), w.Audience, w.URL, w.Label, strings.Join(w.Events, ","), w.Names, w.Pin, w.PQOnly, w.netsText(), w.DeviceID, now, verified, from, next)
		if err != nil {
			return err
		}
		id, err := res.LastInsertId()
		if err != nil {
			return err
		}
		if !w.Poll {
			if _, err := tx.ExecContext(ctx, `INSERT INTO webhook_keys (webhook_id, scheme, secret, created_at) VALUES (?, ?, ?, ?)`, id, key.Scheme, key.Secret, now); err != nil {
				return err
			}
		}
		s.inTx(tx).wake = true
		w, err = webhookByID(ctx, tx, id)
		return err
	})
	if err != nil {
		return Webhook{}, err
	}
	return w, nil
}

// Webhooks are all of them, by ID.
func (s *Store) Webhooks(ctx context.Context) ([]Webhook, error) {
	return webhooks(ctx, s.db, webhookShow, "")
}

// DueWebhooks are all of them without Undelivered and Oldest: the
// sender's.
func (s *Store) DueWebhooks(ctx context.Context) ([]Webhook, error) {
	return webhooks(ctx, s.db, webhookSelect, "")
}

func webhooks(ctx context.Context, q querier, sel, where string, args ...any) ([]Webhook, error) {
	rows, err := q.QueryContext(ctx, sel+" "+where+" ORDER BY w.id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Webhook
	for rows.Next() {
		w, err := scanWebhook(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// WebhookByID is one of them.
func (s *Store) WebhookByID(ctx context.Context, id int64) (Webhook, error) {
	w, err := scanWebhook(s.db.QueryRowContext(ctx, webhookShow+` WHERE w.id = ?`, id))
	return w, noWebhook(id, err)
}

func webhookByID(ctx context.Context, q queryRower, id int64) (Webhook, error) {
	w, err := scanWebhook(q.QueryRowContext(ctx, webhookSelect+` WHERE w.id = ?`, id))
	return w, noWebhook(id, err)
}

func noWebhook(id int64, err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("webhook wh%d: %w", id, ErrNotFound)
	}
	return err
}

// WebhookOfDevice is the feed of a device; ErrNotFound without one.
func (s *Store) WebhookOfDevice(ctx context.Context, device string) (Webhook, error) {
	ws, err := webhooks(ctx, s.db, webhookSelect, `WHERE w.kind = 'poll' AND w.device_id = ?`, device)
	if err != nil {
		return Webhook{}, err
	}
	if len(ws) == 0 {
		return Webhook{}, fmt.Errorf("a feed of this device (rayctl webhook add -poll): %w", ErrNotFound)
	}
	return ws[0], nil
}

// ChangeWebhook changes a webhook by f, as an administrator asks. A new
// address is not verified: it gets events after a check, as at first
// (§4.6), and what waited for the old one is dropped: that receiver's.
func (s *Store) ChangeWebhook(ctx context.Context, id int64, f func(*Webhook) error) (Webhook, error) {
	var w Webhook
	now := s.now().Unix()
	err := s.tx(ctx, func(tx *sql.Tx) error {
		old, err := webhookByID(ctx, tx, id)
		if err != nil {
			return err
		}
		w = old
		if err := f(&w); err != nil {
			return err
		}
		if err := CheckWebhook(w); err != nil {
			return err
		}
		if w.DeviceID != old.DeviceID {
			if err := checkWebhookDevice(ctx, tx, w); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE webhooks SET url = ?, label = ?, events = ?, names = ?, device_id = ?, enabled = ? WHERE id = ?`,
			w.URL, w.Label, strings.Join(w.Events, ","), w.Names, w.DeviceID, w.Enabled, id); err != nil {
			return err
		}
		if w.URL != old.URL {
			if _, err := tx.ExecContext(ctx, `DELETE FROM webhook_outbox WHERE webhook_id = ?`, id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE webhooks SET gone = 0, verified_at = NULL, verify_from = ?, verify_next = ?, verify_tries = 0, queued = 0, queued_bytes = 0,
				dropped = 0, fails = 0, fail_since = 0, hold_until = 0, last_ok = 0, last_result = '' WHERE id = ?`, now, now, id); err != nil {
				return err
			}
		}
		w, err = webhookByID(ctx, tx, id)
		s.inTx(tx).wake = true
		return err
	})
	return w, err
}

// DeleteWebhook removes a webhook with its keys and its queue.
func (s *Store) DeleteWebhook(ctx context.Context, id int64) error {
	return s.affectOne(ctx, "webhook", "wh"+strconv.FormatInt(id, 10), `DELETE FROM webhooks WHERE id = ?`, id)
}

// WebhookKeys are the keys that sign now, the newest first.
func (s *Store) WebhookKeys(ctx context.Context, id int64) ([]WebhookKey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT scheme, secret, until FROM webhook_keys WHERE webhook_id = ? AND (until IS NULL OR until > ?) ORDER BY id DESC`, id, s.now().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WebhookKey
	for rows.Next() {
		var k WebhookKey
		var until sql.NullInt64
		if err := rows.Scan(&k.Scheme, &k.Secret, &until); err != nil {
			return nil, err
		}
		k.Until = unixTime(until.Int64)
		out = append(out, k)
	}
	return out, rows.Err()
}

// RotateWebhookKey gives a webhook a new key; the ones before sign beside
// it until the overlap ends, none with an overlap of zero (§4.6). public is
// what the event says of the key: nothing for a secret one.
func (s *Store) RotateWebhookKey(ctx context.Context, id int64, key WebhookKey, overlap time.Duration, public string) error {
	now := s.now()
	return s.tx(ctx, func(tx *sql.Tx) error {
		w, err := webhookByID(ctx, tx, id)
		if err != nil {
			return err
		}
		if w.Poll {
			return fmt.Errorf("%w: a feed has no key", ErrInvalid)
		}
		until := now.Add(overlap).Unix()
		if overlap <= 0 {
			_, err = tx.ExecContext(ctx, `DELETE FROM webhook_keys WHERE webhook_id = ?`, id)
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE webhook_keys SET until = min(coalesce(until, ?1), ?1) WHERE webhook_id = ?2`, until, id)
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO webhook_keys (webhook_id, scheme, secret, created_at) VALUES (?, ?, ?, ?)`, id, key.Scheme, key.Secret, now.Unix()); err != nil {
			return err
		}
		if !w.Live() {
			return nil
		}
		data := map[string]any{"scheme": key.Scheme}
		if public != "" {
			data["public_key"] = public
		}
		if overlap > 0 {
			data["old_until"] = until
		}
		return s.emitTo(ctx, tx, id, Event{Type: "webhook.key_rotated", Data: data})
	})
}

// Message is a queued event.
type Message struct {
	Seq       int64
	URL       string // where the webhook points now
	ID        string // msg_…, the same at every try
	Type      string
	Body      string
	CreatedAt time.Time
	Aside     bool
	Tries     int
}

// newMessageID is msg_ and 26 characters of base32, 128 random bits.
func newMessageID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails (crypto/rand)
	return "msg_" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:]))
}

// NewMessageID is an ID for a message that is not of the queue (§4.6).
func NewMessageID() string { return newMessageID() }

// NextMessage is what to post to a webhook now: the oldest that waits, once
// the receiver's pause is over, else one it refused whose turn it is. ok
// is false when there is none; at is when to look again, zero: at the next
// event.
func (s *Store) NextMessage(ctx context.Context, id int64) (m Message, ok bool, at time.Time, err error) {
	now := s.now().Unix()
	err = s.tx(ctx, func(tx *sql.Tx) error {
		w, err := webhookByID(ctx, tx, id)
		if err != nil || !w.Live() || w.Poll || w.Queued == 0 {
			return err
		}
		if hold := w.HoldUntil; !hold.IsZero() && hold.Unix() > now {
			at = hold
			return nil
		}
		var created, next int64
		// Two looks, each by its index: the oldest, then of those refused
		// the one due first.
		for _, q := range []string{`aside = 0 ORDER BY seq`, `aside = 1 ORDER BY next_at`} {
			err = tx.QueryRowContext(ctx, `SELECT seq, msg_id, type, body, created_at, aside, tries, next_at FROM webhook_outbox
				WHERE webhook_id = ? AND undelivered_at IS NULL AND `+q+` LIMIT 1`, id). //nolint:gosec // G202: constants
				Scan(&m.Seq, &m.ID, &m.Type, &m.Body, &created, &m.Aside, &m.Tries, &next)
			if !errors.Is(err, sql.ErrNoRows) {
				break
			}
		}
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		m.CreatedAt, m.URL = time.Unix(created, 0), w.URL
		if m.Aside && next > now {
			at = time.Unix(next, 0)
			return nil
		}
		ok = true
		return nil
	})
	return m, ok, at, err
}

// Outcome is how a try of a message ended.
type Outcome struct {
	Result string // 204, timeout, tls, …: what may be shown
	OK     bool
	// Gone: the receiver wants no more (410).
	Gone bool
	// Refused: it answered, and does not take this message: the others go
	// on beside it.
	Refused bool
	// Wait is how long until the next try: of the receiver, or of a
	// message it refused.
	Wait time.Duration
}

// MessageTried stores the outcome of a try: a message taken leaves the
// queue, one refused stands aside, and a receiver that does not take any
// waits, with the oldest message for its next try. Messages older than
// WebhookLife are given up, kept for a retry by hand. It reports whether
// the message was there still: one taken back meanwhile says nothing of the
// webhook. A receiver gone goes to the audit.
func (s *Store) MessageTried(ctx context.Context, id int64, m Message, o Outcome) (bool, error) {
	now := s.now()
	there := false
	err := s.tx(ctx, func(tx *sql.Tx) error {
		w, err := webhookByID(ctx, tx, id)
		if err != nil {
			return err
		}
		// The queue may have changed under the try (a new address, a retry
		// by hand): only this very message counts.
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM webhook_outbox WHERE webhook_id = ? AND seq = ? AND msg_id = ? AND undelivered_at IS NULL)`,
			id, m.Seq, m.ID).Scan(&there); err != nil || !there {
			return err
		}
		switch {
		case o.OK:
			if _, err := tx.ExecContext(ctx, `DELETE FROM webhook_outbox WHERE webhook_id = ? AND seq = ?`, id, m.Seq); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE webhooks SET queued = queued - 1, queued_bytes = queued_bytes - ?, fails = 0, fail_since = 0, hold_until = 0,
				last_ok = ?, last_result = ? WHERE id = ?`, len(m.Body), now.Unix(), o.Result, id); err != nil {
				return err
			}
			s.changed(tx)
			return s.closeGap(ctx, tx, id, now)
		case o.Refused:
			if _, err := tx.ExecContext(ctx, `UPDATE webhook_outbox SET aside = 1, tries = tries + 1, next_at = ? WHERE webhook_id = ? AND seq = ?`,
				now.Add(o.Wait).Unix(), id, m.Seq); err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `UPDATE webhooks SET fails = 0, fail_since = 0, hold_until = 0, last_result = ? WHERE id = ?`, o.Result, id)
		default:
			_, err = tx.ExecContext(ctx, `UPDATE webhooks SET fails = fails + 1, fail_since = CASE fail_since WHEN 0 THEN ?1 ELSE fail_since END,
				hold_until = ?2, last_result = ?3, gone = ?4 WHERE id = ?5`, now.Unix(), now.Add(o.Wait).Unix(), o.Result, o.Gone, id)
		}
		if err != nil {
			return err
		}
		if o.Gone {
			if err := s.audit(ctx, tx, "rayd", "webhook.gone", w.Name(), "410"); err != nil {
				return err
			}
			if err := s.emit(ctx, tx, Event{Type: "webhook.gone", Data: map[string]any{"webhook": w.Name()}}); err != nil {
				return err
			}
		}
		return s.giveUp(ctx, tx, id, now)
	})
	return there && err == nil, err
}

// giveUp marks the messages of a webhook older than WebhookLife as not
// delivered.
func (s *Store) giveUp(ctx context.Context, tx *sql.Tx, id int64, now time.Time) error {
	var n, bytes int64
	old := now.Add(-WebhookLife).Unix()
	if err := tx.QueryRowContext(ctx, `SELECT count(*), coalesce(sum(length(CAST(body AS BLOB))), 0) FROM webhook_outbox
		WHERE webhook_id = ? AND undelivered_at IS NULL AND created_at < ?`, id, old).Scan(&n, &bytes); err != nil {
		return err
	}
	if n > 0 {
		if _, err := tx.ExecContext(ctx, `UPDATE webhook_outbox SET undelivered_at = ? WHERE webhook_id = ? AND undelivered_at IS NULL AND created_at < ?`, now.Unix(), id, old); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE webhooks SET queued = queued - ?, queued_bytes = queued_bytes - ? WHERE id = ?`, n, bytes, id); err != nil {
			return err
		}
	}
	s.changed(tx)
	return s.closeGap(ctx, tx, id, now)
}

// PruneWebhooks gives up what is too old, for the webhooks nothing is
// tried of (a feed no one reads), and drops the keys whose overlap ended.
func (s *Store) PruneWebhooks(ctx context.Context) error {
	now := s.now()
	if _, err := s.db.ExecContext(ctx, `DELETE FROM webhook_keys WHERE until <= ?`, now.Unix()); err != nil {
		return err
	}
	ws, err := s.DueWebhooks(ctx)
	if err != nil {
		return err
	}
	for _, w := range ws {
		if err := s.tx(ctx, func(tx *sql.Tx) error {
			if err := s.giveUp(ctx, tx, w.ID, now); err != nil {
				return err
			}
			// Kept a week, and no more than a queue holds.
			_, err := tx.ExecContext(ctx, `DELETE FROM webhook_outbox WHERE webhook_id = ?1 AND undelivered_at IS NOT NULL AND (undelivered_at < ?2 OR seq <= (
				SELECT seq FROM webhook_outbox WHERE webhook_id = ?1 AND undelivered_at IS NOT NULL ORDER BY seq DESC LIMIT 1 OFFSET ?3))`,
				w.ID, now.Add(-webhookKept).Unix(), maxQueued)
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}

// RetryWebhook queues again what was not delivered since a time, and lets
// a receiver that is waited for be tried now. It returns how many.
func (s *Store) RetryWebhook(ctx context.Context, id int64, since time.Time) (int64, error) {
	now := s.now().Unix()
	var n int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		w, err := webhookByID(ctx, tx, id)
		if err != nil {
			return err
		}
		if w.Poll {
			// Its reader is past them: the next read would take them as read.
			return fmt.Errorf("%w: a feed has no retry, its reader sees the gap in seq", ErrPrecondition)
		}
		var bytes int64
		if err := tx.QueryRowContext(ctx, `SELECT count(*), coalesce(sum(length(CAST(body AS BLOB))), 0) FROM webhook_outbox
			WHERE webhook_id = ? AND undelivered_at >= ?`, id, since.Unix()).Scan(&n, &bytes); err != nil {
			return err
		}
		// Its life starts again: it is as old as this call.
		if _, err := tx.ExecContext(ctx, `UPDATE webhook_outbox SET undelivered_at = NULL, created_at = ?, aside = 0, tries = 0, next_at = 0
			WHERE webhook_id = ? AND undelivered_at >= ?`, now, id, since.Unix()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE webhook_outbox SET next_at = 0 WHERE webhook_id = ? AND undelivered_at IS NULL`, id); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE webhooks SET queued = queued + ?, queued_bytes = queued_bytes + ?, hold_until = 0 WHERE id = ?`, n, bytes, id)
		s.inTx(tx).wake = true
		return err
	})
	return n, err
}

// WebhookVerified stores how a check of an address ended (§4.6): it gets
// events from now, or is checked again after wait, by itself up to
// WebhookLife from the first try. It reports whether the address is that of
// the webhook still. To the audit goes what changes: verified, or the
// first refusal.
func (s *Store) WebhookVerified(ctx context.Context, id int64, url string, ok bool, result string, wait time.Duration) (bool, error) {
	now := s.now()
	same := false
	err := s.tx(ctx, func(tx *sql.Tx) error {
		w, err := webhookByID(ctx, tx, id)
		if err != nil || w.URL != url {
			return err
		}
		same = true
		said := ""
		if ok {
			_, err = tx.ExecContext(ctx, `UPDATE webhooks SET verified_at = coalesce(verified_at, ?), gone = 0, verify_from = NULL, verify_next = NULL, verify_tries = 0,
				fails = 0, fail_since = 0, hold_until = 0, last_result = ? WHERE id = ?`, now.Unix(), result, id)
			if w.Verified.IsZero() || w.Gone {
				said = "ok"
			}
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE webhooks SET last_result = ?1, verify_tries = verify_tries + 1,
				verify_next = CASE WHEN verified_at IS NULL AND verify_from > ?2 THEN ?3 END WHERE id = ?4`,
				result, now.Add(-WebhookLife).Unix(), now.Add(wait).Unix(), id)
			if w.VerifyTries == 0 {
				said = "error: " + result
			}
		}
		if err == nil && said != "" {
			err = s.audit(ctx, tx, "rayd", "webhook.verified", w.Name(), said)
		}
		s.inTx(tx).wake = true
		return err
	})
	return same && err == nil, err
}

// ReadEvents is a read of a feed by its device (§4.9): the messages up to after are taken
// and go, and up to limit of the next ones are given. next is the after
// of the next read.
func (s *Store) ReadEvents(ctx context.Context, id int64, device string, after int64, limit int) (out []Message, next int64, err error) {
	now := s.now()
	err = s.tx(ctx, func(tx *sql.Tx) error {
		w, err := webhookByID(ctx, tx, id)
		if err != nil {
			return err
		}
		if w.DeviceID != device {
			return fmt.Errorf("a feed of this device: %w", ErrNotFound) // given to another meanwhile
		}
		if !w.Live() || !w.Poll {
			return fmt.Errorf("%w: the feed is off", ErrPrecondition)
		}
		if after < 0 || after > w.Seq {
			return fmt.Errorf("%w after_seq %d: the feed is at %d", ErrInvalid, after, w.Seq)
		}
		var n, bytes int64
		if err := tx.QueryRowContext(ctx, `SELECT count(*), coalesce(sum(length(CAST(body AS BLOB))), 0) FROM webhook_outbox
			WHERE webhook_id = ? AND seq <= ? AND undelivered_at IS NULL`, id, after).Scan(&n, &bytes); err != nil {
			return err
		}
		if n > 0 {
			if _, err := tx.ExecContext(ctx, `DELETE FROM webhook_outbox WHERE webhook_id = ? AND seq <= ? AND undelivered_at IS NULL`, id, after); err != nil {
				return err
			}
		}
		// A read that takes nothing is written down once a minute.
		if n > 0 || now.Sub(w.LastOK).Abs() >= time.Minute {
			if _, err := tx.ExecContext(ctx, `UPDATE webhooks SET queued = queued - ?, queued_bytes = queued_bytes - ?, last_ok = ? WHERE id = ?`, n, bytes, now.Unix(), id); err != nil {
				return err
			}
			s.changed(tx)
		}
		if err := s.closeGap(ctx, tx, id, now); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT seq, msg_id, type, body, created_at FROM webhook_outbox
			WHERE webhook_id = ? AND undelivered_at IS NULL AND seq > ? ORDER BY seq LIMIT ?`, id, after, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		next = after
		for rows.Next() {
			var m Message
			var created int64
			if err := rows.Scan(&m.Seq, &m.ID, &m.Type, &m.Body, &created); err != nil {
				return err
			}
			m.CreatedAt = time.Unix(created, 0)
			out, next = append(out, m), m.Seq
		}
		return rows.Err()
	})
	return out, next, err
}

package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// EventType is a kind of event a webhook may ask for (integrations-v1
// §4.3).
type EventType struct {
	Name string
	// Admin: for the audience admin only, the node's own state.
	Admin bool
	// Default: in a webhook that names no events.
	Default bool
}

// EventTypes are all of them but webhook.*, which is the delivery's own
// and always sent.
var EventTypes = []EventType{
	{Name: "user.created"}, {Name: "user.deleted"}, {Name: "user.enabled"}, {Name: "user.disabled"},
	{Name: "user.expired", Default: true}, {Name: "user.expiring"}, {Name: "user.renewed"},
	{Name: "user.traffic_exhausted", Default: true}, {Name: "user.traffic_restored"}, {Name: "user.traffic_reset"},
	{Name: "user.traffic_threshold"}, {Name: "user.conn_limit_hit"}, {Name: "user.credentials_rotated"},
	{Name: "device.added"}, {Name: "device.registered"}, {Name: "device.revoked", Default: true},
	{Name: "invite.withdrawn"},
	{Name: "service.down", Admin: true, Default: true}, {Name: "service.up", Admin: true, Default: true},
	{Name: "cert.expiring", Admin: true, Default: true},
	{Name: "update.available", Admin: true, Default: true}, {Name: "update.applied", Admin: true},
	{Name: "relay.down", Admin: true}, {Name: "relay.up", Admin: true},
	{Name: "perimeter.down", Admin: true}, {Name: "perimeter.up", Admin: true},
	{Name: "integration.mass_action", Admin: true, Default: true},
}

// matchEvent: a type by its name, or user.* for all of a group.
func matchEvent(pattern, typ string) bool {
	if group, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(typ, group)
	}
	return pattern == typ
}

// checkEvents: every pattern means a type the audience gets.
func checkEvents(patterns []string, audience string) error {
	if len(patterns) > maxEventPatterns {
		return fmt.Errorf("%w events: at most %d", ErrInvalid, maxEventPatterns)
	}
	for _, p := range patterns {
		group, star := strings.CutSuffix(p, "*")
		if star && !strings.HasSuffix(group, ".") || !slices.ContainsFunc(EventTypes, func(t EventType) bool {
			return matchEvent(p, t.Name) && (!t.Admin || audience == "admin")
		}) {
			return fmt.Errorf("%w event %.40q for the audience %s: a type of integrations-v1 §4.3, or user.*", ErrInvalid, p, audience)
		}
	}
	return nil
}

// wants reports whether the webhook asked for a type.
func (w Webhook) wants(typ string) bool {
	if len(w.Events) == 0 {
		return slices.ContainsFunc(EventTypes, func(t EventType) bool { return t.Name == typ && t.Default })
	}
	return slices.ContainsFunc(w.Events, func(p string) bool { return matchEvent(p, typ) })
}

// Event is what happened, before it is made a message of each webhook that
// asked for it.
type Event struct {
	Type string
	// User the event is of; nil: the node's.
	User *EventUser
	// Device the event is of; of an administrator's or an integration's
	// the event goes to the audience admin only, and without its name.
	Device *Device
	// Data is the rest. A key in Names is left out for a webhook without
	// names.
	Data, Names map[string]any
}

// EventUser is a user as an event names it: by three fields, for SQLite
// gives a deleted user's ID again (R4-30). Regular: not a service user
// (integrations-v1 §2.2), whom only the audience admin hears of.
type EventUser struct {
	ID        int64
	Name      string
	CreatedAt int64
	Regular   bool
}

// Caller is who makes a change, for the event's "by" (§4.1).
type Caller struct {
	Role     string // admin, billing, support, root; node when none
	DeviceID string // through the remote API
}

type callerKey struct{}

// WithCaller is ctx for the calls c makes.
func WithCaller(ctx context.Context, c Caller) context.Context {
	return context.WithValue(ctx, callerKey{}, c)
}

// OnEvents sets f to run after a call that queued events has committed
// them, or made a webhook due: rayd's sender. f must not block.
func (s *Store) OnEvents(f func()) { s.onEvents.Store(&f) }

// eventUser reads a user for an event; nil when no webhook would hear of
// it, so that a node without any does no work for them.
func eventUser(ctx context.Context, tx *sql.Tx, id int64) (*EventUser, error) {
	var any bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM webhooks)`).Scan(&any); err != nil || !any {
		return nil, err
	}
	u := &EventUser{ID: id}
	err := tx.QueryRowContext(ctx, `SELECT u.name, u.created_at, u.id NOT IN (`+serviceUserIDs+`) FROM users u WHERE u.id = ?`, id).Scan(&u.Name, &u.CreatedAt, &u.Regular)
	return u, err
}

// emitUser is emit of an event of u, read by eventUser before the change;
// none for nil.
func (s *Store) emitUser(ctx context.Context, tx *sql.Tx, u *EventUser, typ string, data map[string]any) error {
	if u == nil {
		return nil
	}
	return s.emit(ctx, tx, Event{Type: typ, User: u, Data: data})
}

// eventTx is what a transaction knows of the webhooks: read once, for one
// may tell of thousands of users (a month's traffic reset).
type eventTx struct {
	hooks []Webhook // all of them, with their counts as the transaction has them
	read  bool
	wake  bool // events were queued, or a webhook is due: OnEvents runs
}

// inTx is the state of a transaction of s.tx.
func (s *Store) inTx(tx *sql.Tx) *eventTx {
	if e, ok := s.txs.Load(tx); ok {
		return e.(*eventTx)
	}
	return &eventTx{}
}

// hooksOf are the webhooks as the transaction has them.
func (s *Store) hooksOf(ctx context.Context, tx *sql.Tx) (*eventTx, error) {
	e := s.inTx(tx)
	if e.read {
		return e, nil
	}
	ws, err := webhooks(ctx, tx, webhookSelect, "")
	if err != nil {
		return nil, err
	}
	e.hooks, e.read = ws, true
	return e, nil
}

// changed makes the transaction read the webhooks again: something else
// than queue has written them.
func (s *Store) changed(tx *sql.Tx) { s.inTx(tx).read = false }

// emit queues e, in the transaction of the change it tells of, for every
// webhook that asked for it and may hear it: after a crash there is
// neither an event without its change nor a change without its event.
func (s *Store) emit(ctx context.Context, tx *sql.Tx, e Event) error {
	t, err := s.hooksOf(ctx, tx)
	if err != nil {
		return err
	}
	now := s.now()
	for i := range t.hooks {
		w := &t.hooks[i]
		if !w.Live() || !w.wants(e.Type) && !strings.HasPrefix(e.Type, "webhook.") {
			continue
		}
		if w.Audience != "admin" && (e.User == nil || !e.User.Regular || e.Device != nil && e.Device.Role != "user") {
			continue
		}
		if err := s.queue(ctx, tx, t, w, e, now); err != nil {
			return err
		}
	}
	return nil
}

// emitTo queues an event for one webhook, whatever it asked for: the
// delivery's own (webhook.key_rotated).
func (s *Store) emitTo(ctx context.Context, tx *sql.Tx, id int64, e Event) error {
	t, err := s.hooksOf(ctx, tx)
	if err != nil {
		return err
	}
	for i := range t.hooks {
		if t.hooks[i].ID == id {
			return s.queue(ctx, tx, t, &t.hooks[i], e, s.now())
		}
	}
	return nil
}

// maxBody bounds a message (§4.1).
const maxBody = 8 << 10

// queue puts e into the queue of w, which is one of t's, under its next
// number. A full queue takes none, but the number is given: the receiver
// sees the gap (§4.5). It takes events again once half of it is free, the
// gap told of first: one gap, whole.
func (s *Store) queue(ctx context.Context, tx *sql.Tx, t *eventTx, w *Webhook, e Event, now time.Time) error {
	if w.Dropped > 0 && t.room(w, 0, 2) {
		gap := Event{Type: "webhook.gap", Data: map[string]any{"dropped": w.Dropped, "first_seq": w.dropFirst, "last_seq": w.dropLast,
			"since": w.DropSince.Unix(), "until": now.Unix()}}
		w.Dropped = 0
		if _, err := tx.ExecContext(ctx, `UPDATE webhooks SET dropped = 0 WHERE id = ?`, w.ID); err != nil {
			return err
		}
		if err := s.queue(WithCaller(ctx, Caller{}), tx, t, w, gap, now); err != nil {
			return err
		}
		if e.Type == "" {
			return nil // closeGap: the gap alone
		}
	}
	w.Seq++
	body, err := eventBody(*w, e, callerOf(ctx, *w), w.Seq, now)
	if err != nil {
		return err
	}
	b := int64(len(body))
	if w.Dropped > 0 || !t.room(w, b, 1) {
		if w.Dropped++; w.Dropped == 1 {
			w.dropFirst, w.DropSince = w.Seq, now
		}
		w.dropLast = w.Seq
		_, err := tx.ExecContext(ctx, `UPDATE webhooks SET seq = ?, dropped = ?, drop_first = ?, drop_last = ?, drop_since = ? WHERE id = ?`,
			w.Seq, w.Dropped, w.dropFirst, w.dropLast, w.DropSince.Unix(), w.ID)
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO webhook_outbox (webhook_id, seq, msg_id, type, body, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		w.ID, w.Seq, newMessageID(), e.Type, string(body), now.Unix()); err != nil {
		return err
	}
	w.Queued, w.QueuedBytes, t.wake = w.Queued+1, w.QueuedBytes+b, true
	_, err = tx.ExecContext(ctx, `UPDATE webhooks SET seq = ?, queued = ?, queued_bytes = ? WHERE id = ?`, w.Seq, w.Queued, w.QueuedBytes, w.ID)
	return err
}

// room reports whether one more message of so many bytes stays within
// 1/part of the bounds, the webhook's and the node's.
func (t *eventTx) room(w *Webhook, bytes, part int64) bool {
	var n, size int64
	for _, h := range t.hooks {
		n, size = n+h.Queued, size+h.QueuedBytes
	}
	return w.Queued < maxQueued/part && w.QueuedBytes+bytes <= maxQueuedBytes/part && n < maxNodeQueued/part && size+bytes <= maxNodeBytes/part
}

// closeGap tells a receiver what a full queue dropped, if half of it is
// free, without waiting for the next event.
func (s *Store) closeGap(ctx context.Context, tx *sql.Tx, id int64, now time.Time) error {
	t, err := s.hooksOf(ctx, tx)
	if err != nil {
		return err
	}
	for i := range t.hooks {
		if w := &t.hooks[i]; w.ID == id && w.Dropped > 0 && t.room(w, 0, 2) {
			return s.queue(ctx, tx, t, w, Event{}, now)
		}
	}
	return nil
}

// callerOf is an event's "by": the role, and the device only when it is
// the webhook's own, so that an integration knows the echo of its calls.
func callerOf(ctx context.Context, w Webhook) map[string]any {
	c, _ := ctx.Value(callerKey{}).(Caller)
	if c.Role == "" {
		return map[string]any{"role": "node"}
	}
	by := map[string]any{"role": c.Role}
	if c.DeviceID != "" && c.DeviceID == w.DeviceID {
		by["device"] = c.DeviceID
	}
	return by
}

// envelope is a message's body (§4.1): seq is absent in one that is not of
// the queue.
type envelope struct {
	Type      string         `json:"type"`
	Timestamp string         `json:"timestamp"`
	V         int            `json:"v"`
	Seq       int64          `json:"seq,omitempty"`
	Node      string         `json:"node"`
	Data      map[string]any `json:"data"`
}

// EventBody is the body of a message out of the queue (webhook.verify,
// webhook.test).
func EventBody(w Webhook, typ string, data map[string]any, now time.Time) ([]byte, error) {
	return marshalEvent(envelope{Type: typ, Timestamp: now.UTC().Format(time.RFC3339), V: 1, Node: w.Label, Data: data})
}

func marshalEvent(e envelope) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(e); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

func eventBody(w Webhook, e Event, by map[string]any, seq int64, now time.Time) ([]byte, error) {
	data := map[string]any{}
	for k, v := range e.Data {
		data[k] = v
	}
	if w.Names {
		for k, v := range e.Names {
			data[k] = v
		}
	}
	if !strings.HasPrefix(e.Type, "webhook.") {
		data["by"] = by
	}
	if u := e.User; u != nil {
		m := map[string]any{"id": u.ID, "created_at": u.CreatedAt}
		if w.Names {
			m["name"] = u.Name
		}
		data["user"] = m
	}
	if d := e.Device; d != nil {
		m := map[string]any{"id": d.ID, "role": d.Role}
		// No name of an administrator's device (§4.4).
		if w.Names && d.Role != "admin" {
			m["name"] = d.Name
		}
		data["device"] = m
	}
	body, err := marshalEvent(envelope{Type: e.Type, Timestamp: now.UTC().Format(time.RFC3339), V: 1, Seq: seq, Node: w.Label, Data: data})
	if err == nil && len(body) > maxBody {
		return nil, fmt.Errorf("event %s: %d bytes, at most %d", e.Type, len(body), maxBody)
	}
	return body, err
}

// maxEventServices bounds the service names in an event.
const maxEventServices = 64

// serviceNames are the names of services for an event, by ID.
func serviceNames(ctx context.Context, tx *sql.Tx, user int64) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT s.name FROM user_services us JOIN services s ON s.id = us.service_id WHERE us.user_id = ? ORDER BY s.id LIMIT ?`, user, maxEventServices)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// trafficData is a user's traffic as the subscription has it.
func trafficData(u User, now time.Time) map[string]any {
	m := map[string]any{"used": u.Used(now)}
	if since := u.PeriodStart(now); !since.IsZero() {
		m["since"] = since.Unix() // none without a count: the limit removed
	}
	if u.TrafficLimit != nil {
		m["limit"] = *u.TrafficLimit
	}
	if at := u.NextResetAt(now); !at.IsZero() {
		m["reset"] = at.Unix()
	}
	return m
}

// rawUsed is the period's count as stored, a reset due or not.
func (u User) rawUsed() int64 { return clampCount(u.TrafficUp) + clampCount(u.TrafficDown) }

// exhausted: the data plane has taken the user off for the limit.
func (u User) exhausted() bool { return u.Limited() && u.rawUsed() >= *u.TrafficLimit }

// trafficEvents tells what a change of a user's limit or count means: the
// limit reached or not any more, a new period, and the first crossing of
// 80 and 90 percent in it.
func (s *Store) trafficEvents(ctx context.Context, tx *sql.Tx, eu *EventUser, before, after User, reset bool) error {
	now := s.now()
	data := map[string]any{"traffic": trafficData(after, now)}
	if reset && after.Limited() {
		if err := s.emitUser(ctx, tx, eu, "user.traffic_reset", data); err != nil {
			return err
		}
	}
	switch was, is := before.exhausted(), after.exhausted(); {
	case is && !was:
		return s.emitUser(ctx, tx, eu, "user.traffic_exhausted", data)
	case was && !is:
		return s.emitUser(ctx, tx, eu, "user.traffic_restored", data)
	case is || !after.Limited():
		return nil
	}
	// The highest crossed only: a poll may pass both.
	for _, p := range []int64{90, 80} {
		from := int64(0) // the count before, in this period and under this limit
		if !reset && before.Limited() && *before.TrafficLimit == *after.TrafficLimit {
			from = before.rawUsed()
		}
		if at := percentOf(*after.TrafficLimit, p); from < at && after.rawUsed() >= at {
			return s.emitUser(ctx, tx, eu, "user.traffic_threshold", map[string]any{"traffic": data["traffic"], "percent": p})
		}
	}
	return nil
}

// percentOf is p percent of a limit, up, with no overflow.
func percentOf(limit, p int64) int64 { return limit/100*p + (limit%100*p+99)/100 }

// userByID is a user as stored, without its services.
func userByID(ctx context.Context, tx *sql.Tx, id int64) (User, error) {
	return scanUser(tx.QueryRowContext(ctx, userSelect+` WHERE u.id = ?`, id))
}

// expiryBatch is how many users one transaction of ExpiryEvents tells of:
// many expire on the same day, and the database has one connection.
const expiryBatch = 100

// ExpiryEvents tells, once for each expiry, of the users who have expired
// since the last call, to the audit too, and of those who expire within
// three days and one (§4.3). rayd calls it every minute.
func (s *Store) ExpiryEvents(ctx context.Context) error {
	now := s.now()
	type due struct {
		id, at int64
		said   string
	}
	var list []due
	// Said while the clock was ahead: the expiry is still to come.
	if _, err := s.db.ExecContext(ctx, `UPDATE users SET expired_said = NULL WHERE expired_said = expires_at AND expires_at > ?`, now.Add(5*time.Minute).Unix()); err != nil {
		return err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, expires_at, coalesce(expiring_said, '') FROM users
		WHERE expires_at <= ? AND coalesce(expired_said, 0) != expires_at`, now.Add(72*time.Hour).Unix())
	if err != nil {
		return err
	}
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.id, &d.at, &d.said); err != nil {
			rows.Close()
			return err
		}
		// What is said of a time before it: at 72 hours and at 24.
		if left := time.Unix(d.at, 0).Sub(now); left > 0 {
			hours := 72
			if left <= 24*time.Hour {
				hours = 24
			}
			said := fmt.Sprintf("%d/%d", d.at, hours)
			if said == d.said || d.said == fmt.Sprintf("%d/24", d.at) { // nor back to 72
				continue
			}
			d.said = said
		} else {
			d.said = ""
		}
		list = append(list, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for batch := range slices.Chunk(list, expiryBatch) {
		if err := s.tx(ctx, func(tx *sql.Tx) error {
			for _, d := range batch {
				typ := "user.expiring"
				// Only while the expiry is the one read: it may have been
				// changed, or the user deleted, since.
				var name string
				var err error
				if d.said == "" {
					typ = "user.expired"
					err = tx.QueryRowContext(ctx, `UPDATE users SET expired_said = expires_at WHERE id = ? AND expires_at = ? RETURNING name`, d.id, d.at).Scan(&name)
				} else {
					err = tx.QueryRowContext(ctx, `UPDATE users SET expiring_said = ? WHERE id = ? AND expires_at = ? RETURNING name`, d.said, d.id, d.at).Scan(&name)
				}
				if errors.Is(err, sql.ErrNoRows) {
					continue
				}
				if err == nil && d.said == "" {
					err = s.audit(ctx, tx, "rayd", "user.expired", name, "ok")
				}
				if err != nil {
					return err
				}
				eu, err := eventUser(ctx, tx, d.id)
				if err != nil {
					return err
				}
				if err := s.emitUser(ctx, tx, eu, typ, map[string]any{"expires_at": d.at}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// SayOnce queues an event of the node's own unless the mark name has this
// value already: what a loop finds again at every round, or after a
// restart, is told once. e nil sets the mark alone.
func (s *Store) SayOnce(ctx context.Context, name, value string, e *Event) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var old string
		err := tx.QueryRowContext(ctx, `SELECT value FROM event_marks WHERE name = ?`, name).Scan(&old)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil && old == value {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO event_marks (name, value, at) VALUES (?, ?, ?)
			ON CONFLICT(name) DO UPDATE SET value = excluded.value, at = excluded.at`, name, value, s.now().Unix()); err != nil {
			return err
		}
		if e == nil {
			return nil
		}
		return s.emit(ctx, tx, *e)
	})
}

// Say queues an event of the node's own.
func (s *Store) Say(ctx context.Context, e Event) error {
	return s.tx(ctx, func(tx *sql.Tx) error { return s.emit(ctx, tx, e) })
}

// EventMarks are the values SayOnce set, by name.
func (s *Store) EventMarks(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, value FROM event_marks`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var n, v string
		if err := rows.Scan(&n, &v); err != nil {
			return nil, err
		}
		out[n] = v
	}
	return out, rows.Err()
}

// ForgetEvent drops a mark: what it was of is gone.
func (s *Store) ForgetEvent(ctx context.Context, name string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM event_marks WHERE name = ?`, name)
	return err
}

// SayOfUser queues an event of a user that a loop of rayd found, if the
// user is there still.
func (s *Store) SayOfUser(ctx context.Context, id int64, typ string, data, names map[string]any) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		u, err := eventUser(ctx, tx, id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if u == nil {
			return nil
		}
		return s.emit(ctx, tx, Event{Type: typ, User: u, Data: data, Names: names})
	})
}

// userCreated tells of a new user.
func (s *Store) userCreated(ctx context.Context, tx *sql.Tx, u User) error {
	eu, err := eventUser(ctx, tx, u.ID)
	if err != nil || eu == nil {
		return err
	}
	names, err := serviceNames(ctx, tx, u.ID)
	if err != nil {
		return err
	}
	data := map[string]any{"expires_at": unixOrNull(u.ExpiresAt)}
	if u.TrafficLimit != nil {
		data["traffic"] = map[string]any{"limit": *u.TrafficLimit}
	}
	return s.emit(ctx, tx, Event{Type: "user.created", User: eu, Data: data, Names: map[string]any{"services": names}})
}

// unixOrNull is a time as an event has it: null for none.
func unixOrNull(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.Unix()
}

// deviceRevoked tells of a device revoked, and of its user's credentials
// when they are new at once (with an overlap the others move over by their
// subscription, as at a scheduled rotation).
func (s *Store) deviceRevoked(ctx context.Context, tx *sql.Tx, eu *EventUser, d Device, r Revocation) error {
	if eu == nil {
		return nil
	}
	if err := s.emit(ctx, tx, Event{Type: "device.revoked", User: eu, Device: &d, Data: map[string]any{"credentials": r.Credentials}}); err != nil {
		return err
	}
	if r.Overlap || r.Credentials == 0 {
		return nil
	}
	return s.emitUser(ctx, tx, eu, "user.credentials_rotated", map[string]any{"reason": "revoke", "credentials": r.Credentials})
}

// inviteWithdrawn tells of an invite that can no longer be used: role is
// the device's it was for.
func (s *Store) inviteWithdrawn(ctx context.Context, tx *sql.Tx, user int64, id, role, reason string) error {
	eu, err := eventUser(ctx, tx, user)
	if err != nil || eu == nil {
		return err
	}
	// Not of an administrator's or an integration's, whose user an invite
	// withdrawn may leave a regular one.
	eu.Regular = eu.Regular && role == "user"
	return s.emitUser(ctx, tx, eu, "invite.withdrawn", map[string]any{"invite_id": id, "reason": reason})
}

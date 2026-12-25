package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/arngory/raycontrol/internal/api"
	"github.com/arngory/raycontrol/internal/health"
	"github.com/arngory/raycontrol/internal/nodeupdate"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/store"
)

// The times of the node's own events (integrations-v1 §4.3).
const (
	nodeEventsEvery = 30 * time.Second
	// eventHold is how long a service is down, or up again, before it is
	// told: a process that restarts makes no pair of events.
	eventHold = 2 * time.Minute
	// relayAway is how long a relay is not heard of before it is down.
	relayAway = 10 * time.Minute
	certEvery = time.Hour
	// staleUpdate: an update that ended this long before anyone asked for
	// its event is no news.
	staleUpdate = time.Hour
	// boardFills is how long after rayd's start a check may still not have
	// run: the DNS zones wait for their delegation (dnsParentFor) first.
	boardFills = 20 * time.Minute
)

// certDays are the days before a site's certificate ends at which it is
// told of.
var certDays = []int{1, 3, 7, 14}

// nodeWatch tells the webhooks of the node's own state: what the loops of
// rayd found, looked at every nodeEventsEvery. It does nothing while there
// is no webhook. What it told is in the database (store.SayOnce), so that a
// restart of rayd repeats nothing and misses no change.
type nodeWatch struct {
	st  *store.Store
	hb  *health.Board
	log *slog.Logger
	now func() time.Time

	running       string        // this build's version
	latest, patch func() string // the releases rayd's checks saw
	updated       func() nodeupdate.Status
	silent        func() map[string]time.Time // services whose process does not answer
	owed          func() []string             // and those with a restart that failed
	deployed      func(service string) bool   // nil: all are
	relays        func(ctx context.Context, now time.Time) ([]api.RelaySeen, error)

	started time.Time
	marks   map[string]string
	since   map[string]time.Time // when a thing was first seen in its other state
	certs   time.Time            // the last look at the certificates
}

func (n *nodeWatch) run(ctx context.Context) {
	t := time.NewTicker(nodeEventsEvery)
	defer t.Stop()
	for {
		if err := n.step(ctx); err != nil && ctx.Err() == nil {
			n.log.Warn("the node's events were not looked at", "err", err)
			n.hb.Done("events", err)
		} else {
			n.hb.Retain("events", nil)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// step is one look.
func (n *nodeWatch) step(ctx context.Context) error {
	now := n.now()
	if n.started.IsZero() {
		n.started = now
	}
	hooks, err := n.st.Webhooks(ctx)
	if err != nil {
		return err
	}
	n.report(hooks, now)
	if !slices.ContainsFunc(hooks, func(w store.Webhook) bool { return w.Live() && w.Audience == "admin" }) {
		n.marks, n.since = nil, nil // nobody to tell
		return nil
	}
	if n.marks == nil {
		if n.marks, err = n.st.EventMarks(ctx); err != nil {
			return err
		}
		n.since, n.certs = map[string]time.Time{}, time.Time{}
	}
	return errors.Join(n.services(ctx, now), n.relaysSeen(ctx, now), n.perimeter(ctx, now), n.updates(ctx, now), n.certificates(ctx, now))
}

// say tells e once for a value of the mark.
func (n *nodeWatch) say(ctx context.Context, mark, value string, e *store.Event) error {
	if n.marks[mark] == value {
		return nil
	}
	if err := n.st.SayOnce(ctx, mark, value, e); err != nil {
		return err
	}
	n.marks[mark] = value
	return nil
}

// forget drops the marks of a kind whose thing is gone.
func (n *nodeWatch) forget(ctx context.Context, prefix string, keep map[string]bool) error {
	for _, m := range slices.Collect(maps.Keys(n.marks)) {
		if strings.HasPrefix(m, prefix) && !keep[m] {
			if err := n.st.ForgetEvent(ctx, m); err != nil {
				return err
			}
			delete(n.marks, m)
		}
	}
	// One not told yet has no mark.
	maps.DeleteFunc(n.since, func(m string, _ time.Time) bool { return strings.HasPrefix(m, prefix) && !keep[m] })
	return nil
}

// level follows a thing that is down or up: a change that lasts hold is
// told, down first. A thing never seen down makes no event and no mark.
func (n *nodeWatch) level(ctx context.Context, mark string, isDown bool, hold time.Duration, now time.Time, down, up store.Event) error {
	wasDown := strings.HasPrefix(n.marks[mark], "down")
	if isDown == wasDown {
		delete(n.since, mark)
		return nil
	}
	at, ok := n.since[mark]
	if !ok {
		at = now
		n.since[mark] = now
	}
	if now.Sub(at) < hold {
		return nil
	}
	e, value := up, "up "
	if isDown {
		e, value = down, "down "
	}
	e.Data = maps.Clone(e.Data)
	if _, given := e.Data["since"]; !given {
		e.Data["since"] = at.Unix()
	}
	if err := n.say(ctx, mark, value+fmt.Sprint(at.Unix()), &e); err != nil {
		return err
	}
	delete(n.since, mark)
	return nil
}

// services tells of services down: the process, its DNS zone, its REALITY
// target. No error's text: it may hold names and addresses.
func (n *nodeWatch) services(ctx context.Context, now time.Time) error {
	services, err := n.st.ListServices(ctx)
	if err != nil {
		return err
	}
	loops := map[string]health.Loop{}
	for _, l := range n.hb.Loops() {
		loops[l.Name] = l
	}
	// The zone and the target are looked at rarely: one failure is not told,
	// the next look is soon (recheckSoon).
	const rounds = 2
	silent, owed := n.silent(), n.owed()
	keep := map[string]bool{}
	for _, svc := range services {
		if !svc.Enabled || n.deployed != nil && !n.deployed(svc.Name) {
			continue // off, or not installed yet
		}
		check := ""
		_, dead := silent[svc.Name]
		switch {
		case dead || slices.Contains(owed, svc.Name) || loops["dnstt "+svc.Name].Failing():
			check = "process"
		case loops["dns-zone "+svc.Name].Bad >= rounds:
			check = "zone"
		case loops["reality-target "+svc.Name].Bad >= rounds:
			check = "target"
		}
		mark := fmt.Sprintf("service %d", svc.ID)
		keep[mark] = true
		if check == "" && now.Sub(n.started) < boardFills && strings.HasPrefix(n.marks[mark], "down") && !judged(loops, svc) {
			delete(n.since, mark)
			continue // down when rayd stopped, and not looked at since
		}
		id := map[string]any{"id": svc.ID, "kind": svc.Kind}
		names := map[string]any{"service": map[string]any{"id": svc.ID, "kind": svc.Kind, "name": svc.Name}}
		down := store.Event{Type: "service.down", Data: map[string]any{"service": id, "check": check}, Names: names}
		up := store.Event{Type: "service.up", Data: map[string]any{"service": id}, Names: names}
		if err := n.level(ctx, mark, check != "", eventHold, now, down, up); err != nil {
			return err
		}
	}
	return n.forget(ctx, "service ", keep)
}

// judged reports whether every check that a service of its kind has has a
// result of this process: one that failed once is none yet.
func judged(loops map[string]health.Loop, svc store.Service) bool {
	var checks []string
	switch svc.Kind {
	case "dnstt":
		checks = []string{"dnstt ", "dns-zone "}
	case "masterdns":
		checks = []string{"dns-zone "}
	case "reality":
		if target, _, err := provision.RealityTargetFromJSON(svc.Settings); err == nil && target != "" && !strings.HasPrefix(target, "/") && !strings.HasPrefix(target, "site:") {
			checks = []string{"reality-target "}
		}
	}
	for _, c := range checks {
		if l, ok := loops[c+svc.Name]; !ok || l.Failing() {
			return false
		}
	}
	return true
}

// relaysSeen tells of relays not heard of, once they were.
func (n *nodeWatch) relaysSeen(ctx context.Context, now time.Time) error {
	// A relay asks again within minutes of rayd's start.
	if now.Sub(n.started) < relayAway {
		return nil
	}
	relays, err := n.relays(ctx, now)
	if err != nil {
		return err
	}
	keep := map[string]bool{}
	for _, r := range relays {
		mark := "relay " + r.Name
		keep[mark] = true
		if r.At.IsZero() {
			continue // never here: not set up yet
		}
		names := map[string]any{"relay": map[string]any{"name": r.Name}}
		down := store.Event{Type: "relay.down", Data: map[string]any{"since": r.At.Unix()}, Names: names}
		up := store.Event{Type: "relay.up", Data: map[string]any{}, Names: names}
		if err := n.level(ctx, mark, now.Sub(r.At) >= relayAway, 0, now, down, up); err != nil {
			return err
		}
	}
	return n.forget(ctx, "relay ", keep)
}

// perimeter tells of rayspa away or its table not in, which its loop says
// after a grace of its own.
func (n *nodeWatch) perimeter(ctx context.Context, now time.Time) error {
	for _, l := range n.hb.Loops() {
		if l.Name == api.RayspaLoop {
			if strings.HasPrefix(l.Detail, api.RayspaUnknown) {
				return nil // neither: what was told stands
			}
			return n.level(ctx, "perimeter", l.Failing(), 0, now,
				store.Event{Type: "perimeter.down", Data: map[string]any{"state": "down"}},
				store.Event{Type: "perimeter.up", Data: map[string]any{"state": "up"}})
		}
	}
	return nil
}

// updates tells of a release that is out, once, and of an update's end.
func (n *nodeWatch) updates(ctx context.Context, now time.Time) error {
	latest, patch := n.latest(), n.patch()
	if nodeupdate.Step(latest, n.running) == "" && !nodeupdate.Patch(latest, n.running) {
		latest = ""
	}
	if out := strings.TrimSpace(latest + " " + patch); out != "" {
		said := strings.Fields(n.marks["update"])
		news := func(v string) bool { return v != "" && !slices.Contains(said, v) }
		// The two are looked up one after the other: both, or a while.
		if !news(latest) && !news(patch) {
			delete(n.since, "update")
		} else if at, ok := n.since["update"]; !ok {
			n.since["update"] = now
		} else if now.Sub(at) >= eventHold {
			data := map[string]any{"installed": n.running}
			if latest != "" {
				data["latest"] = latest
			}
			if patch != "" {
				data["latest_patch"] = patch
			}
			// What was told before stays in the mark: a lookup that failed
			// leaves one of the two out for a while.
			told := strings.Fields(out)
			for _, v := range said {
				if !slices.Contains(told, v) && len(told) < 6 {
					told = append(told, v)
				}
			}
			if err := n.say(ctx, "update", strings.Join(told, " "), &store.Event{Type: "update.available", Data: data}); err != nil {
				return err
			}
		}
	}
	s := nodeupdate.Settled(n.updated(), now)
	if s.ID == "" || s.State != nodeupdate.Done && s.State != nodeupdate.RolledBack && s.State != nodeupdate.Failed {
		return nil
	}
	e := &store.Event{Type: "update.applied", Data: map[string]any{"from": s.From, "to": s.To, "state": s.State, "kind": s.Kind}}
	if _, known := n.marks["update-ended"]; !known && now.Sub(s.Ended) > staleUpdate {
		e = nil
	}
	return n.say(ctx, "update-ended", s.ID+" "+s.State, e)
}

// certificates tells of a site's certificate that ends soon: at each of
// certDays that is no more than a third of its life, for a short-lived one
// is renewed late.
func (n *nodeWatch) certificates(ctx context.Context, now time.Time) error {
	if now.Sub(n.certs) < certEvery {
		return nil
	}
	services, err := n.st.ListServices(ctx)
	if err != nil {
		return err
	}
	keep := map[string]bool{}
	for _, svc := range services {
		if svc.Kind != "site" || !svc.Enabled {
			continue
		}
		secrets, err := n.st.ServiceSecrets(ctx, svc.ID)
		if err != nil {
			return err
		}
		mark := fmt.Sprintf("cert %d", svc.ID)
		keep[mark] = true
		c, ok := api.SiteCertificate(secrets)
		if !ok {
			continue
		}
		for _, d := range certDays {
			at := time.Duration(d) * 24 * time.Hour
			if c.NotAfter.Sub(now) > at {
				continue
			}
			if 3*at > c.NotAfter.Sub(c.NotBefore) {
				break
			}
			id := map[string]any{"id": svc.ID, "kind": svc.Kind}
			if err := n.say(ctx, mark, fmt.Sprintf("%d %d", c.NotAfter.Unix(), d), &store.Event{Type: "cert.expiring",
				Data:  map[string]any{"service": id, "not_after": c.NotAfter.Unix()},
				Names: map[string]any{"service": map[string]any{"id": svc.ID, "kind": svc.Kind, "name": svc.Name}}}); err != nil {
				return err
			}
			break
		}
	}
	n.certs = now
	return n.forget(ctx, "cert ", keep)
}

// connLimitHit tells of the users who were at a connection limit in the
// quarter hour that ended.
func (n *nodeWatch) connLimitHit(ctx context.Context, users map[int64][]string, from, to time.Time) {
	for _, id := range slices.Sorted(maps.Keys(users)) {
		err := n.st.SayOfUser(ctx, id, "user.conn_limit_hit", map[string]any{"window": map[string]any{"from": from.Unix(), "to": to.Unix()}},
			map[string]any{"services": users[id]})
		if err != nil {
			if ctx.Err() == nil {
				n.log.Warn("user.conn_limit_hit not queued", "err", err)
			}
			return
		}
	}
}

// report puts a line of each webhook on the board: rayctl status.
func (n *nodeWatch) report(hooks []store.Webhook, now time.Time) {
	names := make([]string, 0, len(hooks))
	for _, w := range hooks {
		names = append(names, w.Name())
		line, err := webhookLine(w, now)
		n.hb.Report("webhook "+w.Name(), line, err)
	}
	n.hb.Retain("webhook ", names)
}

// failsShown is how many tries in a row fail before status calls the
// webhook failing: a receiver that restarts is none.
const failsShown = 3

// webhookLine is a webhook's state for rayctl status; err: it needs a look.
func webhookLine(w store.Webhook, now time.Time) (string, error) {
	where := w.Host()
	if w.Poll {
		where = "feed"
	}
	head := fmt.Sprintf("%s, %s: ", w.Audience, where)
	ago := func(t time.Time) string { return now.Sub(t).Round(time.Second).String() }
	tail := fmt.Sprintf("; %d wait", w.Queued)
	if !w.Oldest.IsZero() {
		tail += ", the oldest " + ago(w.Oldest)
	}
	switch {
	case w.Revoked:
		return head + "off, its device is revoked", nil
	case !w.Enabled:
		return head + "off", nil
	case w.Gone:
		return "", errors.New(head + "the receiver wants no more events (410): rayctl webhook verify or del " + w.Name())
	case w.Verified.IsZero():
		return "", fmt.Errorf("%snot verified, it gets no events (%s): rayctl webhook verify %s", head, w.LastResult, w.Name())
	case w.Dropped > 0:
		return "", fmt.Errorf("%sits queue was full: %d events dropped since %s ago%s", head, w.Dropped, ago(w.DropSince), tail)
	case w.Fails >= failsShown:
		return "", fmt.Errorf("%snot taken for %s (%s, %d tries)%s", head, ago(w.FailSince), w.LastResult, w.Fails, tail)
	case w.LastOK.IsZero():
		return head + "ok, no event yet" + tail, nil
	}
	return head + "ok, the last " + ago(w.LastOK) + " ago" + tail, nil
}

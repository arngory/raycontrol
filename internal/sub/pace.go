package sub

import (
	"cmp"
	"context"
	"sync"
	"time"
)

// The pace of one device's subscriptions (review 2026-12, finding 2): each
// is built and signed afresh, ~2.4 ms mostly on the store's one connection,
// and a device's Authorization is good for minutes. buildBurst go out at
// once; then one every buildEvery, a request beyond that waiting its turn
// for up to buildWait, and past that told when to come again (429). Niko asks after a change (remote apply, LAN, speed)
// and when the answer expires, far below this.
const (
	buildBurst = 10
	buildEvery = 3 * time.Second
	buildWait  = 5 * time.Second
)

// pacer keeps each device's subscriptions to the pace: per device the
// time its next one is due at the steady rate (GCRA), for the devices
// that authenticated only, so that nobody without the key spends a
// device's turns. One entry a device that asked lately: what is due
// already is the same as no entry, and goes at the next sweep.
type pacer struct {
	mu    sync.Mutex
	due   map[string]time.Time
	swept time.Time
	// burst, every, wait: buildBurst, buildEvery, buildWait when zero (a
	// test seam).
	burst       int
	every, wait time.Duration
}

// turn holds a device's request until its turn and reports whether it
// came. When it is further off than the wait the request takes no turn,
// and retry says how long until one would come at once; false with no
// retry when ctx ended first.
func (p *pacer) turn(ctx context.Context, device string) (ok bool, retry time.Duration) {
	now := time.Now()
	p.mu.Lock()
	every, wait := cmp.Or(p.every, buildEvery), cmp.Or(p.wait, buildWait)
	tolerance := time.Duration(cmp.Or(p.burst, buildBurst)-1) * every
	if p.due == nil {
		p.due = map[string]time.Time{}
	}
	if now.Sub(p.swept) > time.Minute {
		for id, t := range p.due {
			if !t.After(now) {
				delete(p.due, id)
			}
		}
		p.swept = now
	}
	due := p.due[device]
	if due.Before(now) {
		due = now
	}
	at := due.Add(-tolerance)
	if at.Sub(now) > wait {
		p.mu.Unlock()
		return false, at.Sub(now)
	}
	p.due[device] = due.Add(every)
	p.mu.Unlock()
	if !at.After(now) {
		return true, 0
	}
	t := time.NewTimer(at.Sub(now))
	defer t.Stop()
	select {
	case <-t.C:
		return true, 0
	case <-ctx.Done():
		return false, 0
	}
}

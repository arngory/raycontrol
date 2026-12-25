// Package cdncheck is how a node checks a CDN in front of its XHTTP form B
// service (docs/spec/xhttp-b-v1.md §14.5): it goes to itself through the
// CDN, as a client does, with a token for the check alone, whose streams
// give back what they are sent. What it finds is said step by step, with
// why, so that the operator knows what to change at the CDN.
package cdncheck

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"
)

// Options are a service's, and how far to go.
type Options struct {
	Host  string // the name clients go to, at the CDN
	Port  uint16 // and the port
	Token string // the check's
	Key   bool   // the service has a key
	// Timeout is the service's setting, how long the CDN waits for a byte;
	// 0: none.
	Timeout time.Duration
	// Measure how long the CDN really waits, up to 180 s.
	Measure bool
	// KeyOnly stops after the key: before the newest one is made the only
	// one, so that anything but it is a failure.
	KeyOnly bool
	// Ready is how long the service may take to let the token in; 0: 30 s.
	Ready time.Duration
	TLS   *tls.Config // nil: the system's roots
	Dial  func(ctx context.Context, network, addr string) (net.Conn, error)

	pace pace
}

// pace is the check's time, which tests make shorter.
type pace struct {
	second   time.Duration // what the steps count in
	patience time.Duration // for an answer that should come at once
	most     time.Duration // of silence waited for the CDN's cut
}

// The steps, in their order.
const (
	StepReach   = "reach"   // the name, TLS, a request that gets to the service
	StepKey     = "key"     // the CDN's header with the service's key
	StepPost    = "post"    // a POST of 1 MiB
	StepPosts   = "posts"   // 16 POSTs at once
	StepStream  = "stream"  // a download that is not held back
	StepSilence = "silence" // a silent stream that lives on the node's empty frames
	StepTimeout = "timeout" // how long the CDN waits without them
)

// A step's state.
const (
	OK      = "ok"
	Failed  = "failed"
	Skipped = "skipped" // not checked
)

// Step is what was found of one thing. Detail has no token and no key.
type Step struct {
	Name, State, Detail string
}

// Report is what a check found.
type Report struct {
	Steps []Step
	// KeySeen is how the key came to the service: none (it has none),
	// missing, wrong, old (the previous one, still taken) or ok (the
	// newest); "" when that is not known.
	KeySeen string
}

// OK says that no step failed.
func (r Report) OK() bool {
	for _, s := range r.Steps {
		if s.State == Failed {
			return false
		}
	}
	return true
}

// String is the report for the operator, a line for each step.
func (r Report) String() string {
	var b strings.Builder
	for _, s := range r.Steps {
		state := s.State
		if state == Skipped {
			state = "not checked"
		}
		b.WriteString(strings.TrimRight(fmt.Sprintf("%-8s %-11s  %s", s.Name, state, s.Detail), " ") + "\n")
	}
	return b.String()
}

// Run checks the CDN. It takes some two minutes, and up to seven with a long
// Timeout; ctx ends it sooner, the step it was at failed.
func Run(ctx context.Context, o Options) Report {
	if o.Ready <= 0 {
		o.Ready = 30 * time.Second
	}
	if o.pace.second <= 0 {
		o.pace.second = time.Second
	}
	if o.pace.patience <= 0 {
		o.pace.patience = 15 * time.Second
	}
	if o.pace.most <= 0 {
		o.pace.most = 180 * time.Second
	}
	c := &check{o: o, report: &Report{}}
	c.run(ctx)
	for i := range c.report.Steps {
		// Whatever an error or an answer had in it.
		c.report.Steps[i].Detail = c.clean(c.report.Steps[i].Detail)
	}
	return *c.report
}

type check struct {
	o      Options
	report *Report
}

// result is a step's state and detail.
type result struct{ state, detail string }

func passed(format string, a ...any) result { return result{OK, fmt.Sprintf(format, a...)} }
func failed(format string, a ...any) result { return result{Failed, fmt.Sprintf(format, a...)} }

func (c *check) add(name string, r result) bool {
	c.report.Steps = append(c.report.Steps, Step{name, r.state, r.detail})
	return r.state != Failed
}

func (c *check) skip(why string, names ...string) {
	for _, n := range names {
		c.add(n, result{Skipped, why})
	}
}

func (c *check) run(ctx context.Context) {
	cl := c.client()
	defer cl.close()
	reach, key := cl.reach(ctx)
	c.report.KeySeen = key
	reached := c.add(StepReach, reach)
	rest := []string{StepPost, StepPosts, StepStream, StepSilence, StepTimeout}
	if key == "" {
		if c.o.KeyOnly {
			c.skip("requests do not reach the service", StepKey)
			return
		}
		c.skip("requests do not reach the service", append([]string{StepKey}, rest...)...)
		return
	}
	c.add(StepKey, c.key(key))
	if c.o.KeyOnly {
		return
	}
	if !reached {
		c.skip("not over HTTP/2", rest...)
		return
	}
	// ctx over: the step it was at says so, and those after it are not
	// begun.
	step := func(name string, f func(context.Context) result) bool {
		if ctx.Err() != nil {
			c.skip("interrupted", name)
			return false
		}
		r := f(ctx)
		if ctx.Err() != nil && r.state == Failed {
			r.detail = "interrupted"
		}
		return c.add(name, r)
	}
	step(StepPost, func(ctx context.Context) result { return cl.pieces(ctx, 1, 1<<20) })
	step(StepPosts, func(ctx context.Context) result { return cl.pieces(ctx, 16, 32<<10) })
	if !step(StepStream, cl.stream) {
		c.skip("streams do not pass as they come", StepSilence, StepTimeout)
		return
	}
	// Both are waiting: at once, each on a connection of its own, so that
	// one cut does not take the other.
	timeout := make(chan result, 1)
	if c.o.Measure {
		go func() {
			own := c.client()
			defer own.close()
			timeout <- own.measure(ctx)
		}()
	} else {
		timeout <- result{Skipped, "not asked for"}
	}
	step(StepSilence, func(ctx context.Context) result {
		own := c.client()
		defer own.close()
		return own.silence(ctx)
	})
	step(StepTimeout, func(context.Context) result { return <-timeout })
}

// key judges how the key came.
func (c *check) key(seen string) result {
	switch {
	case !c.o.Key && c.o.KeyOnly:
		return failed("the service has no key")
	case !c.o.Key:
		return result{Skipped, "the service has no key"}
	}
	const header = "the header X-Edge-Key"
	switch seen {
	case "ok":
		return passed("the CDN adds %s with the newest key", header)
	case "old":
		if c.o.KeyOnly {
			return failed("the CDN still sends the previous key in %s: put the newest one there first", header)
		}
		return passed("the CDN still sends the previous key in %s: put the newest one there before it is required", header)
	case "missing":
		return failed("%s does not come: the CDN is not told to add it, for this name and every path, or drops it", header)
	case "wrong":
		return failed("%s comes with another value than the service's key, or twice: check it at the CDN for a missing or extra character", header)
	}
	return failed("the running service knows of no key yet")
}

// clean takes the token out of a text, and what is no plain text.
func (c *check) clean(s string) string {
	if c.o.Token != "" {
		s = strings.ReplaceAll(s, c.o.Token, "<token>")
	}
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r >= 0x80 && r < 0xa0 {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 400 {
		s = string(r[:400]) + "…"
	}
	return s
}

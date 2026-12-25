package cdncheck

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net/http"
	"os"
	"time"
)

// The node's own times without a timeout (§4.1), in seconds, and the
// check's.
const (
	quietMost   = 90 // of silence, before an empty frame
	streamSize  = 64 // bytes of a piece of the stream step
	streamCount = 8
)

// pieces sends n pieces at once, in any order, and wants them back.
func (c *client) pieces(ctx context.Context, n, size int) result {
	s := c.open(ctx, true)
	defer s.close()
	open, held, why := s.opened(ctx)
	if !open && !held {
		return failed("the GET beside it: %s", why)
	}
	data := make([]byte, n*size)
	_, _ = rand.Read(data)
	begun := time.Now()
	answers := make(chan answer, n)
	for _, i := range mrand.Perm(n) { //nolint:gosec // G404: an order, not a secret
		go func() { answers <- c.post(ctx, s.id, i, data[i*size:(i+1)*size]) }()
	}
	bad, first := 0, answer{}
	for range n {
		if a := <-answers; a.err != nil || a.code != http.StatusOK {
			if bad++; bad == 1 {
				first = a
			}
		}
	}
	took := time.Since(begun).Round(time.Millisecond)
	what := fmt.Sprintf("%d MiB", size>>20)
	if n > 1 {
		what = fmt.Sprintf("%d pieces of %d KiB at once", n, size>>10)
	}
	switch {
	case bad > 0 && n > 1:
		return failed("%d of %s refused: %s", bad, what, first.why())
	case bad > 0:
		return failed("%s refused: %s", what, first.why())
	case held:
		return passed("%s taken in %v; not seen back, as the CDN holds answers (%s)", what, took, StepStream)
	}
	back, err := s.take(ctx, len(data), time.Now().Add(2*c.o.pace.patience))
	switch {
	case err != nil && !errors.Is(err, os.ErrDeadlineExceeded):
		return failed("%s answered 200, and then the CDN ended the GET %s, after %d of %d bytes", what, how(err), len(back), len(data))
	case err != nil:
		return failed("%s answered 200, but %d of %d bytes came to the node and back: the CDN answers a POST itself, or holds the GET", what, len(back), len(data))
	case !bytes.Equal(back, data):
		return failed("%s came back changed: the CDN alters what it passes", what)
	}
	return passed("%s in %v", what, took)
}

// stream sends a small piece a second and wants each back before the next.
func (c *client) stream(ctx context.Context) result {
	s := c.open(ctx, true)
	defer s.close()
	if open, _, why := s.opened(ctx); !open {
		return failed("%s", why)
	}
	var (
		got, late int
		slowest   time.Duration
		sent      [streamCount]time.Time
		refused   = make(chan answer, streamCount)
	)
	// take counts a piece that came: late when the next was sent already.
	take := func(e event) {
		before := got / streamSize
		got += len(e.data)
		for i := before; i < min(got/streamSize, streamCount); i++ {
			d := e.at.Sub(sent[i])
			slowest = max(slowest, d)
			if d > c.o.pace.second {
				late++
			}
		}
	}
	cut := func(err error) result {
		return failed("the CDN ended the GET %s after %v, %d of %d bytes in", how(err), time.Since(sent[0]).Round(100*time.Millisecond), got, streamCount*streamSize)
	}
	b := make([]byte, streamSize)
	for i := range streamCount {
		_, _ = rand.Read(b)
		sent[i] = time.Now()
		go func(b []byte) {
			if a := c.post(ctx, s.id, i, b); a.err != nil || a.code != http.StatusOK {
				refused <- a
			}
		}(bytes.Clone(b))
		for end := sent[i].Add(c.o.pace.second); ; {
			e, ok := s.next(ctx, end)
			if !ok {
				break
			}
			if e.err != nil {
				return cut(e.err)
			}
			take(e)
		}
		if ctx.Err() != nil {
			return failed("interrupted")
		}
	}
	for end := time.Now().Add(c.o.pace.patience / 3); got < streamCount*streamSize; {
		e, ok := s.next(ctx, end)
		if !ok {
			break
		}
		if e.err != nil {
			return cut(e.err)
		}
		take(e)
	}
	select {
	case a := <-refused:
		return failed("a POST of %d bytes: %s", streamSize, a.why())
	default:
	}
	const hint = "turn buffering off for this name, or for the type text/event-stream"
	switch {
	case got == 0:
		return failed("the GET is open, but nothing of %d bytes came: the CDN gathers small pieces into larger ones; %s", streamCount*streamSize, hint)
	case got < streamCount*streamSize:
		return failed("%d of %d bytes came: the CDN gathers small pieces into larger ones; %s", got, streamCount*streamSize, hint)
	case late > 1: // one may be the network's
		return failed("%d of %d pieces came later than the next was sent, up to %v: the CDN holds the stream back; %s", late, streamCount, slowest.Round(10*time.Millisecond), hint)
	}
	return passed("%d pieces, one a second, each at once: the slowest in %v", streamCount, slowest.Round(time.Millisecond))
}

// echo sends a piece and wants it back: the stream lives.
func (s *stream) echo(ctx context.Context) (why string) {
	b := make([]byte, streamSize)
	_, _ = rand.Read(b)
	end := time.Now().Add(s.c.o.pace.patience)
	if a := s.send(ctx, b); a.err != nil || a.code != http.StatusOK {
		return "a POST: " + a.why()
	}
	back, err := s.take(ctx, len(b), end)
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded):
		return "nothing passes, though nobody closed it"
	case err != nil:
		return "the CDN ended the GET " + how(err)
	case !bytes.Equal(back, b):
		return "what came is not what was sent"
	}
	return ""
}

func (c *client) begin(ctx context.Context, framed bool) (*stream, string) {
	s := c.open(ctx, framed)
	open, _, why := s.opened(ctx)
	if open {
		why = s.echo(ctx)
	}
	if why != "" {
		s.close()
		return nil, why
	}
	return s, ""
}

// silence leaves a framed stream alone: the node's empty frames are to keep
// it past the CDN's timeout. A long one is not waited for whole, but until a
// frame has come through.
func (c *client) silence(ctx context.Context) result {
	s, why := c.begin(ctx, true)
	if s == nil {
		return failed("before the silence: %s", why)
	}
	defer s.close()
	sec := c.o.pace.second
	hold, whole := c.o.Timeout*6/5, true
	switch {
	case c.o.Timeout == 0:
		hold, whole = (quietMost+10)*sec, false
	case c.o.Timeout > c.o.pace.most:
		whole = false
	}
	begun := time.Now()
	last, frames := begun, 0
	for whole || frames == 0 {
		e, ok := s.next(ctx, begun.Add(hold))
		if !ok {
			break
		}
		quiet := e.at.Sub(last)
		switch {
		case e.err != nil && frames > 0:
			return failed("the CDN ended the stream %s after %v, though the node's empty frames came through: it limits how long a request lasts", how(e.err), round(e.at.Sub(begun)))
		case e.err != nil:
			return failed("the CDN ended the stream %s after %v of silence, before the node's first empty frame: %s", how(e.err), round(quiet), advice(quiet, sec))
		case e.empty:
			frames++
			last = e.at
		}
	}
	switch {
	case ctx.Err() != nil:
		return failed("interrupted")
	case frames == 0:
		return failed("the stream is open after %v, but none of the node's empty frames came: the CDN holds small pieces back", round(time.Since(begun)))
	}
	held := round(time.Since(begun))
	if why := s.echo(ctx); why != "" {
		return failed("after %v of silence: %s", held, why)
	}
	return passed("a silent stream lives after %v, on the node's empty frames", held)
}

// measure leaves a stream without frames alone, until the CDN cuts it.
func (c *client) measure(ctx context.Context) result {
	s, why := c.begin(ctx, false)
	if s == nil {
		return failed("before the silence: %s", why)
	}
	defer s.close()
	sec := c.o.pace.second
	begun := time.Now()
	e, ok := s.next(ctx, begun.Add(c.o.pace.most))
	switch {
	case ctx.Err() != nil:
		return failed("interrupted")
	case !ok:
		if why := s.echo(ctx); why != "" {
			return failed("after %v of silence: %s", round(time.Since(begun)), why)
		}
		return passed("the CDN waits %v and longer", round(c.o.pace.most))
	case e.err == nil:
		return failed("the stream was not silent: something adds to it")
	}
	quiet := e.at.Sub(begun)
	need := c.o.Timeout
	if need == 0 {
		need = quietMost * sec
	}
	said := fmt.Sprintf("the CDN waits %v, then ends the stream %s", round(quiet), how(e.err))
	if quiet < need*95/100 { // a clock's difference is not worth a word
		return failed("%s: less than the node counts on (%v); %s", said, round(need), advice(quiet, sec))
	}
	return passed("%s", said)
}

// advice is the timeout to set for a CDN that waited so long.
func advice(quiet, sec time.Duration) string {
	n := int(quiet / sec)
	if n < 5 {
		return "shorter than any timeout the node takes (5 s): raise the CDN's own"
	}
	return fmt.Sprintf("raise the CDN's own timeout, or set timeout=%d", min(n, 600))
}

func round(d time.Duration) time.Duration {
	if d < 10*time.Second {
		return d.Round(10 * time.Millisecond)
	}
	return d.Round(time.Second)
}

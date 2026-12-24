package xhttpb

import (
	"context"
	"sync"
)

// budget is a number of bytes shared by those who wait for them, first come
// first served: a large piece is not passed over by small ones for ever.
type budget struct {
	mu   sync.Mutex
	free int
	all  int
	wait []*claim
}

type claim struct {
	n     int
	ready chan struct{}
}

func newBudget(n int) *budget { return &budget{free: n, all: n} }

// take takes n bytes, waiting for them; false when ctx ended first, or
// there are never as many.
func (b *budget) take(ctx context.Context, n int) bool {
	b.mu.Lock()
	if n > b.all {
		b.mu.Unlock()
		return false
	}
	if len(b.wait) == 0 && b.free >= n {
		b.free -= n
		b.mu.Unlock()
		return true
	}
	c := &claim{n, make(chan struct{})}
	b.wait = append(b.wait, c)
	b.mu.Unlock()
	select {
	case <-c.ready:
		return true
	case <-ctx.Done():
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for i, w := range b.wait {
		if w == c {
			b.wait = append(b.wait[:i], b.wait[i+1:]...)
			b.serve() // it may have been in the way of the next
			return false
		}
	}
	b.free += n // given meanwhile
	b.serve()
	return false
}

func (b *budget) put(n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.free += n
	b.serve()
}

// serve gives the first ones waiting theirs. b.mu is held.
func (b *budget) serve() {
	for len(b.wait) > 0 && b.free >= b.wait[0].n {
		b.free -= b.wait[0].n
		close(b.wait[0].ready)
		b.wait = b.wait[1:]
	}
}

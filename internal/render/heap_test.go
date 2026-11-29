package render_test

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/store"
)

// TestRenderHeap measures, best effort, what a node's state and a full
// render of it take of the heap (docs/spec/memory-v1.md §5, DoH, next to
// rayd's budget): a store of 1000 users with three devices each on two DNS
// tunnels (and the inner stage), its heap at rest after the store is
// opened and filled, and the most heap and stacks in use while the model
// is collected and rendered, sampled every millisecond. In one test
// process, not rayd: no API, no subscriptions, no DoH; what a node holds
// beside them is a lower bound of what rayd holds. Not with -short or
// -race.
func TestRenderHeap(t *testing.T) {
	if testing.Short() || raceOn {
		t.Skip("a measurement: not with -short or -race")
	}
	const users, devices = 1000, 3
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := provision.Init(ctx, st, provision.Options{Host: "203.0.113.7", Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for _, s := range [][2]string{{"dnstt", "dns"}, {"masterdns", "mdns"}} {
		svc, err := provision.CreateService(ctx, st, store.Service{Kind: s[0], Name: s[1], Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, svc.ID)
	}
	start := time.Now()
	for i := range users {
		name := fmt.Sprintf("u%04d", i)
		if _, err := st.CreateUser(ctx, store.User{Name: name, Enabled: true}); err != nil {
			t.Fatal(err)
		}
		if err := st.SetUserServices(ctx, name, ids); err != nil {
			t.Fatal(err)
		}
		for d := range devices {
			if _, _, err := st.CreateDevice(ctx, name, fmt.Sprintf("d%d", d), "user"); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Logf("%d users and %d devices in %v", users, users*devices, time.Since(start).Round(time.Millisecond))
	inUse := func() int64 {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapInuse + m.StackInuse) //nolint:gosec // G115: a test's heap
	}
	runtime.GC()
	runtime.GC()
	rest := inUse()
	var peak atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		tk := time.NewTicker(time.Millisecond)
		defer tk.Stop()
		for {
			if n := inUse(); n > peak.Load() {
				peak.Store(n)
			}
			select {
			case <-stop:
				return
			case <-tk.C:
			}
		}
	})
	start = time.Now()
	m, err := render.CollectForRender(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	files, _, err := render.Render(m, render.DefaultPaths)
	if err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	close(stop)
	wg.Wait()
	t.Logf("at rest %.1f MiB; a full render (%d files, %v) %.1f MiB at most, %.1f MiB over rest",
		float64(rest)/(1<<20), len(files), took.Round(time.Millisecond), float64(peak.Load())/(1<<20), float64(peak.Load()-rest)/(1<<20))
}

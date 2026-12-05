package sub_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/sub"
)

// The cost of one answer, by what the request carries (review 2026-12,
// findings 1 and 2): what a device that opened the port, or a stranger
// behind its address, makes the node do. "valid" is one build, without
// the pace.
func BenchmarkSubscriptionRequest(b *testing.B) {
	f := setup(b)
	paced := &sub.Server{Store: f.st, Keys: f.keys, Log: quiet()}
	unpaced := &sub.Server{Store: f.st, Keys: f.keys, Log: quiet()}
	sub.SetPace(unpaced, 1<<20, time.Microsecond, time.Second)
	auth := func() string { return sub.AuthToken(f.key, time.Now().Unix()/60) }
	cases := []struct {
		name, id string
		auth     func() string
		srv      *sub.Server
		ok       bool // a 200 expected
	}{
		{"garbage", "../../etc/passwd?x=1", func() string { return "Bearer x" }, paced, false},
		{"no-auth", f.device.ID, func() string { return "" }, paced, false},
		{"unknown-device", "0123456789abcdef", auth, paced, false},
		{"bad-mac", f.device.ID, func() string { return sub.AuthToken([32]byte{1}, time.Now().Unix()/60) }, paced, false},
		{"valid", f.device.ID, auth, unpaced, true},
	}
	for _, c := range cases {
		b.Run(c.name, func(b *testing.B) {
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					req := httptest.NewRequest(http.MethodGet, sub.Path, nil)
					req.Header.Set(sub.DeviceHeader, c.id)
					if a := c.auth(); a != "" {
						req.Header.Set("Authorization", a)
					}
					if code := serve(c.srv, req); code != map[bool]int{true: 200, false: 404}[c.ok] {
						b.Errorf("%s: %d", c.name, code)
						return
					}
				}
			})
		})
	}
}

// What a flood of requests does to the rest of rayd, which waits for the
// same store connection: ns/op is one ListServices during the flood of
// garbage, of a well-formed unknown device (finding 1), of one device's
// valid requests without the pace and at it (finding 2).
func BenchmarkStoreUnderFlood(b *testing.B) {
	f := setup(b)
	paced := &sub.Server{Store: f.st, Keys: f.keys, Log: quiet()}
	unpaced := &sub.Server{Store: f.st, Keys: f.keys, Log: quiet()}
	sub.SetPace(unpaced, 1<<20, time.Microsecond, time.Second)
	for _, c := range []struct {
		name, id string
		srv      *sub.Server
	}{
		{"idle", "", nil},
		{"garbage", "x", paced},
		{"unknown-device", "0123456789abcdef", paced},
		{"device-unpaced", f.device.ID, unpaced},
		{"device-paced", f.device.ID, paced},
	} {
		b.Run(c.name, func(b *testing.B) {
			ctx, stop := context.WithCancel(context.Background())
			var wg sync.WaitGroup
			for range 64 {
				if c.srv == nil {
					break
				}
				wg.Go(func() {
					for ctx.Err() == nil {
						req := httptest.NewRequestWithContext(ctx, http.MethodGet, sub.Path, nil)
						req.Header.Set(sub.DeviceHeader, c.id)
						req.Header.Set("Authorization", sub.AuthToken(f.key, time.Now().Unix()/60))
						serve(c.srv, req)
					}
				})
			}
			time.Sleep(100 * time.Millisecond)
			b.ResetTimer()
			for range b.N {
				if _, err := f.st.ListServices(context.Background()); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			stop()
			wg.Wait()
		})
	}
}

// serve is srv's answer to req, -1 for none (http.ErrAbortHandler).
func serve(srv http.Handler, req *http.Request) (code int) {
	defer func() {
		if r := recover(); r != nil {
			if r != http.ErrAbortHandler { //nolint:errorlint // the value panicked with
				panic(r)
			}
			code = -1
		}
	}()
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	return w.Code
}

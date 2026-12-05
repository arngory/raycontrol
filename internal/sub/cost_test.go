package sub_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/sub"
)

// The cost of one answer, by what the request carries (review 2026-12,
// findings 1 and 2): what a device that opened the port, or a stranger
// behind its address, makes the node do.
func BenchmarkSubscriptionRequest(b *testing.B) {
	f := setup(b)
	srv := &sub.Server{Store: f.st, Keys: f.keys, Log: quiet()}
	cases := []struct {
		name, id string
		auth     func() string
	}{
		{"garbage", "../../etc/passwd?x=1", func() string { return "Bearer x" }},
		{"no-auth", f.device.ID, func() string { return "" }},
		{"unknown-device", "0123456789abcdef", func() string { return sub.AuthToken(f.key, time.Now().Unix()/60) }},
		{"bad-mac", f.device.ID, func() string { return sub.AuthToken([32]byte{1}, time.Now().Unix()/60) }},
		{"valid", f.device.ID, func() string { return sub.AuthToken(f.key, time.Now().Unix()/60) }},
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
					w := httptest.NewRecorder()
					srv.ServeHTTP(w, req)
					if want := map[bool]int{true: 200, false: 404}[c.name == "valid"]; w.Code != want {
						b.Errorf("%s: %d", c.name, w.Code)
						return
					}
				}
			})
		})
	}
}

package naive

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// benchPassword is a credential of the node's shape (a UUID's, 36
// characters), numbered.
func benchPassword(i int) string { return fmt.Sprintf("%08x-0000-4000-8000-000000000000", i) }

// benchUsers is Users of a file with n users, three credentials each, as
// rayd writes it, loaded.
func benchUsers(b *testing.B, n int) *Users {
	b.Helper()
	m := make(map[string]string, 3*n)
	for i := range 3 * n {
		m[HashPassword(benchPassword(i))] = fmt.Sprintf("u%d-%08x", i/3, i)
	}
	body, err := json.Marshal(m)
	if err != nil {
		b.Fatal(err)
	}
	path := filepath.Join(b.TempDir(), "users.json")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		b.Fatal(err)
	}
	u := &Users{Path: path}
	if !u.Accepts(benchPassword(0)) {
		b.Fatal("not loaded")
	}
	return u
}

// What a reload of an unchanged file holds Users.mu for (each admit and
// Accepts waits on it), every reloadEvery: n users, three credentials
// each.
func BenchmarkUsersReload(b *testing.B) {
	for _, n := range []int{1000, 10000} {
		b.Run(fmt.Sprintf("users=%d", n), func(b *testing.B) {
			u := benchUsers(b, n)
			b.ReportAllocs()
			for b.Loop() {
				u.mu.Lock()
				u.reload()
				u.mu.Unlock()
			}
		})
	}
}

// A stream's way in and out with a good password (admit, leave), at 1000
// users: serial, and from GOMAXPROCS goroutines at once.
func BenchmarkAdmit(b *testing.B) {
	u := benchUsers(b, 1000)
	ctx := context.Background()
	b.Run("serial", func(b *testing.B) {
		pw := benchPassword(7)
		b.ReportAllocs()
		for b.Loop() {
			a, ok := u.admit(ctx, pw)
			if !ok {
				b.Fatal("refused")
			}
			a.leave()
		}
	})
	b.Run("parallel", func(b *testing.B) {
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			pw := benchPassword(7)
			for pb.Next() {
				a, ok := u.admit(ctx, pw)
				if !ok {
					b.Fatal("refused")
				}
				a.leave()
			}
		})
	})
}

// A stream's way in and out (admit, leave) while the users file changes
// all the time and is read again (as rayd rewrites it at every rotation),
// at 10,000 users: max-ns is the longest one waited.
func BenchmarkAdmitDuringReload(b *testing.B) {
	u := benchUsers(b, 10000)
	body, err := os.ReadFile(u.Path)
	if err != nil {
		b.Fatal(err)
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			// Another file in its place, as rayd writes it: the same table.
			tmp := u.Path + ".tmp"
			if err := os.WriteFile(tmp, body, 0o600); err != nil {
				b.Error(err)
				return
			}
			if err := os.Rename(tmp, u.Path); err != nil {
				b.Error(err)
				return
			}
			u.mu.Lock()
			u.reload()
			u.mu.Unlock()
		}
	}()
	ctx := context.Background()
	pw := benchPassword(7)
	var worst time.Duration
	b.ReportAllocs()
	for b.Loop() {
		t := time.Now()
		a, ok := u.admit(ctx, pw)
		if !ok {
			b.Fatal("refused")
		}
		a.leave()
		worst = max(worst, time.Since(t))
	}
	close(stop)
	<-done
	b.ReportMetric(float64(worst.Nanoseconds()), "max-ns")
}

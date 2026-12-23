package appattest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/store"
)

// clock is a test's time, shared by the service and the store.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type env struct {
	t   *testing.T
	st  *store.Store
	svc *Service
	clk *clock
	log *bytes.Buffer
	n   int
}

// newEnv is a store and a loaded service, mode off, a clock of ours.
func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	clk := &clock{t: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)}
	st.SetClock(clk.now)
	logs := &bytes.Buffer{}
	svc := &Service{Store: st, Dir: filepath.Join(t.TempDir(), "attest"), Now: clk.now,
		Log: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	if err := svc.Load(ctx); err != nil {
		t.Fatal(err)
	}
	return &env{t: t, st: st, svc: svc, clk: clk, log: logs}
}

// device makes a user and a device of it; the user's ID and the device's.
func (e *env) device(user string) (int64, string) {
	e.t.Helper()
	ctx := context.Background()
	u, err := e.st.UserByName(ctx, user)
	if err != nil {
		if u, err = e.st.CreateUser(ctx, store.User{Name: user, Enabled: true}); err != nil {
			e.t.Fatal(err)
		}
	}
	e.n++
	d, _, err := e.st.CreateDevice(ctx, user, fmt.Sprintf("phone%d", e.n), "user")
	if err != nil {
		e.t.Fatal(err)
	}
	return u.ID, d.ID
}

func (e *env) mode(m Mode) {
	e.t.Helper()
	if m == ModeStrict {
		if _, err := e.svc.Allow(context.Background(), "inside-only"); err != nil {
			e.t.Fatal(err)
		}
	}
	if _, _, err := e.svc.SetMode(context.Background(), m, nil); err != nil {
		e.t.Fatal(err)
	}
}

// verdict is a verdict of a fresh key, as Verify would give it.
func verdict(t *testing.T, level attest.Level, rkp bool) *attest.Verdict {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return &attest.Verdict{Level: level, RKP: rkp, OSPatchLevel: 202612, VendorPatchLevel: 20261105, Boot: "verified",
		SPKI: spki, KeyID: sha256.Sum256(spki)}
}

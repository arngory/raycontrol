package live

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/roots"
	"github.com/arngory/raycontrol/internal/roots/rootstest"
	"github.com/arngory/raycontrol/internal/store"
	"github.com/arngory/raycontrol/internal/testca"
)

// TestApplyTLSRoots: the apply writes each Xray process's roots, rayd's
// pool, 0640 in a directory of its own; the same roots restart nothing,
// new ones (rayctl roots file) restart the process, which reads them
// once, even when its users changed too.
func TestApplyTLSRoots(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := provision.Init(ctx, st, provision.Options{Host: "203.0.113.7", Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	dns, err := provision.CreateService(ctx, st, store.Service{Kind: "dnstt", Name: "dns", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	rootstest.Use(t, roots.Settings{})
	var restarted []string
	inner := &fakeInner{}
	paths := render.Paths{Rendered: filepath.Join(dir, "rendered"), Run: "/run/niko"}
	a := &Applier{
		Store: st, Paths: paths, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Restart: func(_ context.Context, verb, unit string) error {
			restarted = append(restarted, verb+" "+unit)
			return nil
		},
		Inner: func(string) InnerAPI { return inner },
	}
	if err := a.Apply(ctx); err != nil {
		t.Fatal(err)
	}
	file := paths.TLSRoots("inner")
	b, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(b, roots.Build(roots.Settings{}, nil).Bundle()) {
		t.Fatalf("inner's roots: %v\n%.200s", err, b)
	}
	if fi, err := os.Stat(file); err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("roots file: %v %v", fi, err)
	}
	if fi, err := os.Stat(filepath.Dir(file)); err != nil || fi.Mode().Perm() != 0o750 {
		t.Fatalf("roots directory: %v %v", fi, err)
	}
	if es, _ := os.ReadDir(filepath.Dir(file)); len(es) != 1 {
		t.Fatalf("the roots directory holds %v", es)
	}

	restarted = nil
	if err := a.Apply(ctx); err != nil || len(restarted) != 0 {
		t.Fatalf("idle apply: restarted %v, %v", restarted, err)
	}

	// An update brings the roots to a node whose config is there: the
	// unit waits for the config, not for them, so only a running process
	// restarts and one stopped on purpose stays stopped.
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(ctx); err != nil || !slices.Equal(restarted, []string{"try-restart niko-inner.service"}) {
		t.Fatalf("roots new beside the config: restarted %v, %v", restarted, err)
	}
	restarted = nil

	// Root adds a file (rayctl roots file), and a user comes at once: the
	// roots restart inner, no sync of its users instead.
	ca, err := testca.NewCA(time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	extra, _ := roots.ParsePEM(ca.RootPEM)
	rootstest.Use(t, roots.Settings{File: rootstest.File(t, extra...)})
	if _, err := st.CreateUser(ctx, store.User{Name: "alice", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	st.SetUserServices(ctx, "alice", []int64{dns.ID})
	if err := a.Apply(ctx); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(restarted, []string{"try-restart niko-inner.service"}) || len(inner.calls) != 0 {
		t.Fatalf("new roots: restarted %v, synced %v", restarted, inner.calls)
	}
	if b, _ := os.ReadFile(file); !bytes.Equal(b, roots.Node.Pool().Bundle()) || bytes.Equal(b, roots.Build(roots.Settings{}, nil).Bundle()) {
		t.Fatalf("the roots were not rewritten:\n%.300s", b)
	}
}

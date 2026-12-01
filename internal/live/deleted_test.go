package live

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/render"
	"github.com/arngory/raycontrol/internal/store"
)

// A deleted service's rendered files go at the next apply: their group is
// its UID, which the next service the store adds gets (deploy,
// accounts.go). The front's stay, and a disabled service's; so do what
// is not a directory and what is hidden.
func TestApplyDropsDeleted(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rayd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	provision.Init(ctx, st, provision.Options{Host: "203.0.113.7", Domain: "example.com"})
	for _, name := range []string{"gone", "off", "kept"} {
		if _, err := provision.CreateService(ctx, st, store.Service{Kind: "hy2-obfs", Name: name, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	paths := render.Paths{Rendered: filepath.Join(dir, "rendered"), Run: "/run/niko"}
	a := &Applier{Store: st, Paths: paths, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Restart: func(context.Context, string, string) error { return nil },
		Inner:   func(string) InnerAPI { return &fakeInner{} }}
	if err := a.Apply(ctx); err != nil {
		t.Fatal(err)
	}
	at := func(p string) string { return filepath.Join(paths.Rendered, p) }
	for _, d := range []string{"gone", "off", "kept", "front"} {
		if _, err := os.Stat(at(d)); err != nil {
			t.Fatalf("%s not rendered: %v", d, err)
		}
	}
	// Files of their own in the directories that stay, which no render
	// writes again: they show the directories were not removed.
	for _, d := range []string{"off", "kept", "front"} {
		os.WriteFile(at(d+"/mark"), []byte("x"), 0o600)
	}
	os.WriteFile(at("note"), []byte("x"), 0o600)
	os.Mkdir(at(".hidden"), 0o700)
	if err := st.DeleteService(ctx, "gone"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetServiceEnabled(ctx, "off", false); err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(at("gone")); !os.IsNotExist(err) {
		t.Errorf("the deleted service's files stayed: %v", err)
	}
	for _, p := range []string{"off/mark", "kept/mark", "front/mark", "note", ".hidden"} {
		if _, err := os.Stat(at(p)); err != nil {
			t.Errorf("%s removed: %v", p, err)
		}
	}
}

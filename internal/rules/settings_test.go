package rules

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/arngory/raycontrol/internal/store"
)

// FileSettings: a missing key is ErrNotFound, a value is read back as
// written, replaced whole, deleted; a key with a path in it is refused.
func TestFileSettings(t *testing.T) {
	ctx := t.Context()
	f := FileSettings{Dir: filepath.Join(t.TempDir(), "lists")}
	if _, err := f.GetSetting(ctx, settingAccepted); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	for _, v := range []string{`{"epoch":1,"version":7}`, `{"epoch":1,"version":8}`} {
		if err := f.SetSetting(ctx, settingAccepted, []byte(v)); err != nil {
			t.Fatal(err)
		}
		if b, err := f.GetSetting(ctx, settingAccepted); err != nil || string(b) != v {
			t.Fatalf("read back %q %v, want %q", b, err, v)
		}
	}
	if st, err := os.Stat(filepath.Join(f.Dir, settingAccepted)); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", st, err)
	}
	if err := f.DeleteSetting(ctx, settingAccepted); err != nil {
		t.Fatal(err)
	}
	if _, err := f.GetSetting(ctx, settingAccepted); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
	if err := f.DeleteSetting(ctx, settingAccepted); err != nil {
		t.Fatalf("deleting a missing key: %v", err)
	}
	for _, k := range []string{"../x", "a/b", "", "Upper", ".hidden"} {
		if err := f.SetSetting(ctx, k, nil); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("key %q: %v", k, err)
		}
	}
}

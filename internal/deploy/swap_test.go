package deploy_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/arngory/raycontrol/internal/deploy"
)

// No file is the only "on"; off is the one content rayctl writes; any other
// file is an error that names the file and the fix, never the default.
func TestReadDataSwap(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "memory.json")
	if on, err := deploy.ReadDataSwap(path); !on || err != nil {
		t.Fatalf("no file: %v, %v", on, err)
	}
	for content, want := range map[string]bool{
		"{\"data_swap\": false}\n":     true,
		` {"data_swap":false} `:        true,
		`{"data_swap": true}`:          false,
		`{}`:                           false,
		``:                             false,
		`{"data_swap": null}`:          false,
		`{"data_swap": "false"}`:       false,
		`{"data_swap": false, "x": 1}`: false,
		`{"dataswap": false}`:          false,
		`{"data_swap": false}{}`:       false,
		`{"data_swap": false`:          false,
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		on, err := deploy.ReadDataSwap(path)
		switch {
		case want && (on || err != nil):
			t.Errorf("%q: %v, %v", content, on, err)
		case !want && (err == nil || on || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "rayctl memory swap on|off")):
			t.Errorf("%q: %v, %v", content, on, err)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skip(err)
	}
	if _, err := deploy.ReadDataSwap(path); err == nil {
		t.Error("a FIFO read")
	}
}

// Off is written 0644 by rename whatever the umask, the directory made
// when missing; on removes the file, twice too.
func TestWriteMemorySettings(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	path := filepath.Join(t.TempDir(), "etc", "memory.json")
	if err := deploy.WriteMemorySettings(path, deploy.DataSwapContent(false)); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("%v, %v", fi, err)
	}
	if di, _ := os.Stat(filepath.Dir(path)); di.Mode().Perm() != 0o755 {
		t.Errorf("directory %v", di.Mode())
	}
	if on, err := deploy.ReadDataSwap(path); on || err != nil {
		t.Errorf("written: %v, %v", on, err)
	}
	if left, _ := filepath.Glob(path + ".*"); len(left) != 0 {
		t.Errorf("left %v", left)
	}
	for range 2 {
		if err := deploy.WriteMemorySettings(path, deploy.DataSwapContent(true)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := deploy.ReadMemorySettings(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("on: %v", err)
	}
}

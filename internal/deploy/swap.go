package deploy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// MemorySettingsFile is root's setting of the data plane's swap
// (docs/spec/memory-v1.md §4): {"data_swap": false} turns the host's swap
// off for the data plane, MemorySwapMax=0 on the data slice. Without the
// file, the default, the data plane may swap: rayctl memory swap on
// removes it, so no file is the only "on". rayctl install, update and
// apply read it as root, as they read the host's memory; rayd does not,
// and a relay has no data plane.
const MemorySettingsFile = "/etc/raycontrol/memory.json"

// dataSwapOff is the file's one content.
const dataSwapOff = "{\"data_swap\": false}\n"

// DataSwapContent is the settings file's content for on (nil: no file)
// or off.
func DataSwapContent(on bool) []byte {
	if on {
		return nil
	}
	return []byte(dataSwapOff)
}

// ReadDataSwap reads whether the data plane may use the host's swap: true
// without the file. A file that is not {"data_swap": false} (a typo, a
// field unknown, true, nothing) is an error that names the file and the
// fix: it must not turn the swap on unseen.
func ReadDataSwap(path string) (bool, error) {
	b, err := ReadMemorySettings(path)
	if errors.Is(err, fs.ErrNotExist) {
		return true, nil
	}
	if err == nil {
		err = parseDataSwap(b)
	}
	if err != nil {
		return false, fmt.Errorf("%s: %w; rayctl memory swap on|off rewrites it", path, err)
	}
	return false, nil
}

// parseDataSwap checks a settings file's content: {"data_swap": false}
// and nothing else.
func parseDataSwap(b []byte) error {
	var s struct {
		DataSwap *bool `json:"data_swap"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return fmt.Errorf("not the settings rayctl writes: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("not the settings rayctl writes: more after the object")
	}
	if s.DataSwap == nil || *s.DataSwap {
		return errors.New(`not the settings rayctl writes: {"data_swap": false}, or no file for the default`)
	}
	return nil
}

// ReadMemorySettings reads the settings file as it is (fs.ErrNotExist
// without one): a regular file of 4 KiB at most, opened without waiting
// for a FIFO's writer.
func ReadMemorySettings(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: root's file
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("no regular file (%v)", fi.Mode().Type())
	}
	const limit = 4 << 10
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && len(b) > limit {
		err = fmt.Errorf("larger than %d bytes", limit)
	}
	return b, err
}

// WriteMemorySettings puts content in the settings file, root's, 0644
// whatever the umask, by rename; nil removes the file. The directory is
// synced after either: the setting survives a crash as written.
func WriteMemorySettings(path string, content []byte) error {
	if content == nil {
		err := os.Remove(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return nil
		case err != nil:
			return err
		}
		return syncDirOf(path)
	}
	dir := filepath.Dir(path)
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: /etc/raycontrol, as rayctl roots makes it
			return err
		}
		if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // G302: as above
			return err
		}
	}
	f, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(content)
	if cerr := f.Chmod(0o644); err == nil { //nolint:gosec // G302: a setting, nothing secret
		err = cerr
	}
	if serr := f.Sync(); err == nil {
		err = serr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDirOf(path)
}

// syncDirOf syncs the directory of path: a rename or a remove in it is on
// disk once this returns.
func syncDirOf(path string) error {
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// holdSliceSwap puts the data slice's swap, as its unit file has it, on the
// slice's running cgroup. systemd applies a changed limit to a running
// unit only when it realizes its cgroup again (its start, set-property),
// not at daemon-reload: the realized state survives the reload as it was
// (v257, cgroup.c), so memory.swap.max would stay until the next boot.
// systemd writes the same value at the slice's next realization. No file
// (no swap accounting, no memory controller for systemd) is left alone.
func (h *Host) holdSliceSwap(content []byte) {
	out, err := h.Run("systemctl", "show", "-p", "ControlGroup", "--value", DataSlice)
	cg := strings.TrimSpace(string(out))
	if err != nil || !strings.HasPrefix(cg, "/") || strings.Contains(cg, "..") {
		return
	}
	file := h.path(filepath.Join("/sys/fs/cgroup", cg, "memory.swap.max"))
	if _, err := os.Stat(file); err != nil {
		return
	}
	v := "max\n"
	if bytes.HasSuffix(content, []byte("\nMemorySwapMax=0\n")) {
		v = "0\n"
	}
	if err := os.WriteFile(file, []byte(v), 0); err != nil { //nolint:gosec // G306: a cgroup file, the mode unused
		fmt.Fprintf(h.Out, "warning: %s: %v: the data plane's swap is as it was until the slice starts again\n", file, err)
	}
}

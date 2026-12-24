package rules

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"github.com/arngory/raycontrol/internal/store"
)

// Settings is where the lists keep their state between runs: the node's
// store (*store.Store), or, on a relay host without one, a directory
// (FileSettings). A missing key is store.ErrNotFound.
type Settings interface {
	GetSetting(ctx context.Context, key string) ([]byte, error)
	SetSetting(ctx context.Context, key string, value []byte) error
	DeleteSetting(ctx context.Context, key string) error
}

var _ Settings = (*store.Store)(nil)

// settingKey is a key FileSettings takes as a file name: the lists' own
// keys (rules.mirror, rules.accepted, ...), nothing with a path in it.
var settingKey = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)

// maxSetting bounds a value FileSettings reads.
const maxSetting = 1 << 20

// FileSettings keeps each setting in a file of Dir of its own, written
// aside and renamed: the state of the lists on a relay host, which has no
// store (relay-entry-v1 §8).
type FileSettings struct{ Dir string }

func (f FileSettings) path(key string) (string, error) {
	if !settingKey.MatchString(key) {
		return "", fmt.Errorf("%w: setting %q", store.ErrInvalid, key)
	}
	return filepath.Join(f.Dir, key), nil
}

func (f FileSettings) GetSetting(_ context.Context, key string) ([]byte, error) {
	p, err := f.path(key)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(p) //nolint:gosec // G703: a key of the lists' own, checked by path()
	if errors.Is(err, os.ErrNotExist) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if st.Size() > maxSetting {
		return nil, fmt.Errorf("setting %s: %d bytes, at most %d", key, st.Size(), maxSetting)
	}
	return os.ReadFile(p) //nolint:gosec // G304: a key of the lists' own, checked by path()
}

func (f FileSettings) SetSetting(_ context.Context, key string, value []byte) error {
	p, err := f.path(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(f.Dir, 0o700); err != nil {
		return err
	}
	// Aside, flushed, renamed, the directory flushed: a crash leaves the
	// old value or the new one, never half of one.
	tmp := p + ".tmp"
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := writeSynced(tmp, value); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		return err
	}
	return syncDir(f.Dir)
}

func (f FileSettings) DeleteSetting(_ context.Context, key string) error {
	p, err := f.path(key)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"slices"
	"time"

	"github.com/arngory/raycontrol/internal/perimeter"
	"github.com/arngory/raycontrol/internal/relaydest"
)

// entryAllow keeps a relay's table holding the subnets its entry itself
// may reach, the unattested class's (relay-entry-v1 §9.1), as rayd relay
// writes them: read when the file changes. No file is no entry: none. A
// file that does not read, or that the kernel refuses, keeps the last
// ones, said once.
func entryAllow(ctx context.Context, gate *perimeter.Gate, path string, every time.Duration, log *slog.Logger) {
	var seen os.FileInfo // the file as last put in the table
	said := ""
	look := func() error {
		f, st, err := relaydest.ReadChanged(path, seen)
		if errors.Is(err, fs.ErrNotExist) {
			seen = nil
			return gate.SetEntryAllow(nil)
		}
		if err != nil || f == nil {
			return err
		}
		allow := relaydest.Ranges(slices.Concat(f.Nation, f.Inside))
		if len(allow) > relaydest.MaxRanges {
			// nft would be killed at rayspa's memory limit, and rayspa with it.
			return fmt.Errorf("%d runs of addresses, over %d", len(allow), relaydest.MaxRanges)
		}
		if err := gate.SetEntryAllow(allow); err != nil {
			return err
		}
		seen = st
		log.Info("entry: the unattested class's subnets", "lists_version", f.Version, "runs", len(allow))
		return nil
	}
	for {
		why := ""
		if err := look(); err != nil {
			why = err.Error()
			if why != said {
				log.Warn("entry: the unattested class's subnets not changed, trying again", "err", err)
			}
		}
		said = why
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

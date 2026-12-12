package main

import (
	"context"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"time"

	"github.com/arngory/raycontrol/internal/perimeter"
)

// resolvConf is the host's resolver configuration: the entry resolves with
// it (relay-entry-v1 §10).
const resolvConf = "/etc/resolv.conf"

// entryDNS keeps a relay's table holding the host's resolvers, those the
// entry reaches on port 53 (relay-entry-v1 §9.1): read at once, then every
// minute, as DHCP or the administrator may change them. A file that cannot
// be read keeps the last ones: the entry resolves with what the host had.
func entryDNS(ctx context.Context, gate *perimeter.Gate, read func() ([]byte, error), every time.Duration, log *slog.Logger) {
	var last []netip.Addr
	// One warning a streak of failures, not one a minute.
	readFailing, setFailing := false, false
	for {
		if b, err := read(); err != nil {
			if !readFailing {
				log.Warn("entry: the host's resolvers not read, the last ones stay", "file", resolvConf, "err", err)
			}
			readFailing = true
		} else {
			readFailing = false
			addrs := perimeter.HostResolvers(b)
			if err := gate.SetEntryDNS(addrs); err != nil {
				if !setFailing {
					log.Warn("entry: the host's resolvers not in the table, trying again each minute", "err", err)
				}
				setFailing = true
			} else {
				setFailing = false
				if !slices.Equal(addrs, last) {
					last = addrs
					log.Info("entry: the host's resolvers", "count", len(addrs))
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

func readResolvConf() ([]byte, error) { return os.ReadFile(resolvConf) }

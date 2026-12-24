package main

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/arngory/raycontrol/internal/health"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/store"
)

// watchExpiry tells of users who expire or have (integrations-v1 §4.3),
// each time once: to the audit and to the webhooks that ask for it.
func watchExpiry(ctx context.Context, st *store.Store, hb *health.Board, log *slog.Logger) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		names, err := st.ExpiryEvents(ctx)
		for _, n := range names {
			if aerr := st.Audit(ctx, "rayd", "user.expired", n, "ok"); aerr != nil {
				err = aerr
			}
		}
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			log.Warn("users' expiry not looked at", "err", err)
		}
		hb.Done("expiry", err)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// nodeAddrs are the addresses clients reach the node at, which may be on
// no interface of its own (a NAT): no webhook goes there.
func nodeAddrs(ctx context.Context, st *store.Store) ([]netip.Addr, error) {
	host, err := node.Host(ctx, st)
	if err != nil || host == "" {
		return nil, err
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a.Unmap()}, nil
	}
	as, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		// The name leads no client here now, and no webhook.
		return nil, nil //nolint:nilerr // see above
	}
	for i := range as {
		as[i] = as[i].Unmap()
	}
	return as, nil
}

package sub

import (
	"slices"

	"github.com/arngory/raycontrol/internal/render"
)

// SpeedHint is the node's ceilings for a client that adapts to its channel
// (spec/speed-v1.md §3.1), while the administrator has it on (rayctl speed
// adapt). A value the node does not know is left out, never 0.
type SpeedHint struct {
	V int `json:"v"`
	// LinkMbps: the speed of the node's link (render.HostLink), only from
	// render.LinkTrusted on. Not a promise to one client.
	LinkMbps int `json:"link_mbps,omitempty"`
	// Probe: the endpoint serves the channel probes (probe-v1 §1), so the
	// client can measure before it adapts.
	Probe bool `json:"probe,omitempty"`
	// Hy2: by Hysteria2 service of the user's profiles, the ones with a
	// ceiling known; a service with none has no entry.
	Hy2 []Hy2Speed `json:"hy2,omitempty"`
}

// Hy2Speed is one Hysteria2 service's ceilings, Mbit/s, as the client
// sees them: ClientDownMax the most the node sends it (Brutal's ceiling,
// render.BrutalCeiling), ClientUpMax the most the node takes from it
// (down_mbps, else the node's link).
type Hy2Speed struct {
	Svc           uint16 `json:"svc"`
	ClientDownMax int    `json:"client_down_max,omitempty"`
	ClientUpMax   int    `json:"client_up_max,omitempty"`
}

// speedHint is the speed field for these profiles; linkMbps the node's
// link as the kernel tells it (0: unknown), probe whether the subscription
// has its probe field.
func speedHint(m render.Model, profiles []Profile, linkMbps int, probe bool) *SpeedHint {
	if linkMbps < render.LinkTrusted {
		linkMbps = 0
	}
	h := &SpeedHint{V: 1, LinkMbps: linkMbps, Probe: probe}
	for _, pr := range profiles {
		if slices.ContainsFunc(h.Hy2, func(e Hy2Speed) bool { return e.Svc == pr.Svc }) {
			continue
		}
		i := slices.IndexFunc(m.Services, func(s render.Service) bool { return uint16(s.ID) == pr.Svc })
		if i < 0 || m.Services[i].Kind != "hy2-masq" && m.Services[i].Kind != "hy2-obfs" {
			continue
		}
		settings := m.Services[i].Settings
		e := Hy2Speed{Svc: pr.Svc}
		e.ClientDownMax, _ = render.BrutalCeiling(settings, linkMbps)
		e.ClientUpMax = render.HysteriaDown(settings)
		if e.ClientUpMax == 0 {
			e.ClientUpMax = linkMbps
		}
		if e.ClientDownMax > 0 || e.ClientUpMax > 0 {
			h.Hy2 = append(h.Hy2, e)
		}
	}
	return h
}

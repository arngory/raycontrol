package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"

	"github.com/arngory/raycontrol/internal/appattest"
	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	"github.com/arngory/raycontrol/internal/naive"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/store"
)

// attest is the service; one over the store only when rayd has none (a
// test), loaded for this call.
func (s *Server) attest(ctx context.Context) *appattest.Service {
	if s.Attest != nil {
		return s.Attest
	}
	a := &appattest.Service{Store: s.Store}
	_ = a.Load(ctx)
	return a
}

// GetAttest reports app-attest-v1 (spec/app-attest-v1.md §11).
func (s *Server) GetAttest(ctx context.Context, _ *connect.Request[nodev1.GetAttestRequest]) (*connect.Response[nodev1.GetAttestResponse], error) {
	resp, err := s.attestPB(ctx, s.attest(ctx))
	if err != nil {
		return nil, toConnect(err)
	}
	return connect.NewResponse(resp), nil
}

func (s *Server) attestPB(ctx context.Context, a *appattest.Service) (*nodev1.GetAttestResponse, error) {
	st := a.Status()
	cfg := st.Config
	resp := &nodev1.GetAttestResponse{Mode: string(cfg.Mode), UnattestedDeny: cfg.UnattestedDeny, RkpOnly: cfg.RKPOnly,
		PatchAge: uint32(cfg.PatchAge), Allow: cfg.Allow, //nolint:gosec // G115: 1-36
		HaveList: st.HaveList, ListFetched: unixOf(st.Fetched), ListChecked: unixOf(st.Checked), Error: st.FetchErr}
	for _, k := range cfg.BootKeys {
		resp.BootKeys = append(resp.BootKeys, &nodev1.AttestBootKey{Sha256: fmt.Sprintf("%x", k.SHA256), Name: k.Name})
	}
	for _, d := range st.Devices {
		resp.Devices = append(resp.Devices, &nodev1.AttestDeviceCount{Level: string(d.Level), Rkp: d.RKP, Count: uint32(d.N), Outdated: uint32(d.Outdated)}) //nolint:gosec // G115: counts of devices
	}
	for _, u := range cfg.Exempt {
		resp.Exempt = append(resp.Exempt, u.Name)
	}
	others, err := s.otherProfiles(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range others {
		resp.OtherProfiles = append(resp.OtherProfiles, &nodev1.AttestProfile{User: p.User, Service: p.Service, Kind: p.Kind})
	}
	if cfg.Enabled() {
		services, err := s.Store.ListServices(ctx)
		if err != nil {
			return nil, err
		}
		resp.NotEnforced = s.attestNotEnforced(ctx, a, services)
		unbound, err := s.attestUnbound(ctx)
		if err != nil {
			return nil, err
		}
		resp.NotEnforced = append(resp.NotEnforced, unbound...)
	}
	return resp, nil
}

// attestUnbound is a line for each enabled naive service whose lines carry
// no pins a proof could bind to (provision.AttestUnbound): there app-attest
// is not on (spec §4.2) and its clients count as unattested, which strict
// or unattested deny refuses. The mode may have been turned on before the
// pins went (the operator's certificate imported), so rayctl attest and
// status say it while the mode is on.
func (s *Server) attestUnbound(ctx context.Context) ([]string, error) {
	services, secrets, err := s.Store.ServicesWithSecrets(ctx)
	if err != nil {
		return nil, err
	}
	unbound, _ := provision.AttestUnbound(services, secrets, time.Now())
	for i, l := range unbound {
		unbound[i] = l + ", so no proof can bind; its clients count as unattested (spec/app-attest-v1.md §4.2)"
	}
	return unbound, nil
}

// attestNotEnforced is what of the mode the naive processes do not enforce
// now, a line each (spec §7.1): a process that runs without the node's
// settings, its unit from before the release (rayctl apply gives it the
// one that has them), or with other settings than the node's, a change
// rayd's apply has not written yet or the process has not read (seconds).
// A process that does not answer carries nothing, and is not named. att
// is the service the caller reads: rayd's, or the one attest made for the
// call when rayd has none.
func (s *Server) attestNotEnforced(ctx context.Context, att *appattest.Service, services []store.Service) []string {
	cfg := att.Config()
	if !cfg.Enabled() || s.NaiveStats == nil {
		return nil
	}
	var out []string
	if n := att.SnapshotTooLarge(); n > 0 {
		out = append(out, fmt.Sprintf("the naive processes' state is %d MiB, over %d MiB: not written, each keeps the one it read before (revocations and registrations do not reach it)",
			(n+1<<20-1)>>20, naive.MaxAttestFile>>20))
	}
	for _, svc := range services {
		if !svc.Enabled || svc.Kind != "naive" {
			continue
		}
		_, _, a, err := s.NaiveStats(ctx, svc.Name)
		switch {
		case err != nil:
		case a == nil || a.Mode == "":
			out = append(out, fmt.Sprintf("naive %s runs without the node's settings: its unit is older than this release (rayctl apply)", svc.Name))
		case a.Problem != "":
			out = append(out, fmt.Sprintf("naive %s enforces %s: %s", svc.Name, a.Mode, a.Problem))
		case a.Mode != string(cfg.Mode):
			out = append(out, fmt.Sprintf("naive %s enforces %s, not %s: the change has not reached it yet", svc.Name, a.Mode, cfg.Mode))
		}
	}
	return out
}

// otherProfiles are the profiles of other kinds than naive that the modes
// leave as they are (spec §2); rayctl reminds of them.
func (s *Server) otherProfiles(ctx context.Context) ([]appattest.Profile, error) {
	ctx = store.AllUsers(ctx)
	users, err := s.Store.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	services, err := s.Store.ListServices(ctx)
	if err != nil {
		return nil, err
	}
	return appattest.OtherProfiles(users, services), nil
}

// pinGuard refuses consider and strict while a pin or certificate the node
// publishes is not the key of its own leaf (spec §4.2), and while no
// enabled naive service's lines carry pins a proof could bind to: nobody
// could attest on the node, and strict would refuse every client of naive.
// A node with no naive at all is not refused: the modes act on naive only
// (spec §2).
func (s *Server) pinGuard(ctx context.Context) func(before, after *appattest.Config) error {
	return func(before, after *appattest.Config) error {
		if !after.Enabled() || before.Mode == after.Mode {
			return nil
		}
		services, secrets, err := s.Store.ServicesWithSecrets(ctx)
		if err != nil {
			return err
		}
		now := time.Now()
		if problems := provision.AttestLeafProblems(services, secrets, now); len(problems) > 0 {
			return fmt.Errorf("%w: a proof is bound to the pins and certificates the node publishes, and these are not the key of its own leaf: %s",
				store.ErrPrecondition, strings.Join(problems, "; "))
		}
		if unbound, bound := provision.AttestUnbound(services, secrets, now); bound == 0 && len(unbound) > 0 {
			return fmt.Errorf("%w: no naive service of this node can take a proof: a proof is bound to the pins its lines carry (spec/app-attest-v1.md §4.2), "+
				"and %s. Every client of naive would count as unattested, and strict or unattested deny would refuse them",
				store.ErrPrecondition, strings.Join(unbound, "; "))
		}
		return nil
	}
}

// SetAttest changes one setting of app-attest-v1; each is one line of the
// audit.
func (s *Server) SetAttest(ctx context.Context, req *connect.Request[nodev1.SetAttestRequest]) (*connect.Response[nodev1.SetAttestResponse], error) {
	a := s.attest(ctx)
	var action, target string
	var err error
	switch op := req.Msg.Op.(type) {
	case *nodev1.SetAttestRequest_Mode:
		mode := appattest.Mode(op.Mode.GetMode())
		action, target = "attest.mode", appattest.Short(op.Mode.GetMode())
		var before *appattest.Config
		before, _, err = a.SetMode(ctx, mode, s.pinGuard(ctx))
		if err == nil {
			target = string(before.Mode) + " -> " + string(mode)
		}
	case *nodev1.SetAttestRequest_Allow:
		action, target = "attest.allow", "add "+joinTags(op.Allow.GetTags())
		_, err = a.Allow(ctx, op.Allow.GetTags()...)
	case *nodev1.SetAttestRequest_Disallow:
		action, target = "attest.allow", "remove "+joinTags(op.Disallow.GetTags())
		_, err = a.Disallow(ctx, op.Disallow.GetTags()...)
	case *nodev1.SetAttestRequest_UnattestedDeny:
		action, target = "attest.unattested", "allow"
		if op.UnattestedDeny {
			target = "deny"
		}
		_, err = a.SetUnattestedDeny(ctx, op.UnattestedDeny, nil)
	case *nodev1.SetAttestRequest_RkpOnly:
		action, target = "attest.rkp-only", "off"
		if op.RkpOnly {
			target = "on"
		}
		_, err = a.SetRKPOnly(ctx, op.RkpOnly)
	case *nodev1.SetAttestRequest_PatchAge:
		action, target = "attest.patch-age", fmt.Sprintf("%d months", op.PatchAge)
		_, err = a.SetPatchAge(ctx, int(op.PatchAge))
	case *nodev1.SetAttestRequest_BootKeyAdd:
		action = "attest.boot-key"
		var key [32]byte
		if key, err = appattest.ParseBootKey(op.BootKeyAdd.GetSha256()); err == nil {
			target = "add " + appattest.BootKeyID(key)
			if n := op.BootKeyAdd.GetName(); n != "" {
				target += " " + appattest.Short(n)
			}
			_, err = a.AddBootKey(ctx, key, op.BootKeyAdd.GetName())
		} else {
			target = "add (not a key)"
		}
	case *nodev1.SetAttestRequest_ExemptAdd:
		action, target = "attest.exempt", "add "+joinTags(op.ExemptAdd.GetUsers())
		_, err = a.Exempt(ctx, op.ExemptAdd.GetUsers(), true)
	case *nodev1.SetAttestRequest_ExemptRemove:
		action, target = "attest.exempt", "remove "+joinTags(op.ExemptRemove.GetUsers())
		_, err = a.Exempt(ctx, op.ExemptRemove.GetUsers(), false)
	case *nodev1.SetAttestRequest_BootKeyRemove:
		action = "attest.boot-key"
		var key [32]byte
		if key, err = appattest.ParseBootKey(op.BootKeyRemove); err == nil {
			target = "remove " + appattest.BootKeyID(key)
			_, err = a.RemoveBootKey(ctx, key)
		} else {
			target = "remove (not a key)"
		}
	default:
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("one setting to change"))
	}
	if err := s.done(ctx, action, target, err); err != nil {
		return nil, err
	}
	resp, err := s.attestPB(ctx, a)
	if err != nil {
		return nil, toConnect(err)
	}
	return connect.NewResponse(&nodev1.SetAttestResponse{Attest: resp}), nil
}

// ListAttestedDevices lists the registrations that have not ended: the
// device, the verdict and its end; no key and no chain.
func (s *Server) ListAttestedDevices(ctx context.Context, req *connect.Request[nodev1.ListAttestedDevicesRequest]) (*connect.Response[nodev1.ListAttestedDevicesResponse], error) {
	ds, err := s.attest(ctx).Devices(ctx, req.Msg.User)
	if err != nil {
		return nil, toConnect(err)
	}
	resp := &nodev1.ListAttestedDevicesResponse{}
	for _, d := range ds {
		resp.Devices = append(resp.Devices, &nodev1.AttestedDevice{User: d.User, Device: d.DeviceName, Level: string(d.Level), Rkp: d.RKP,
			Registered: d.Registered.Unix(), Until: d.Until.Unix(), OsPatch: d.OSPatch, VendorPatch: d.Vendor, Boot: d.Boot,
			Outdated: d.Outdated})
	}
	return connect.NewResponse(resp), nil
}

// attestMetrics adds the counters of app-attest-v1 (spec §8): rayd's own
// and the naive processes', summed; none while the mode is off.
func (s *Server) attestMetrics(m *Metrics, naives []*naive.AttestStats) {
	if s.Attest == nil || !s.Attest.Config().Enabled() {
		return
	}
	for _, c := range s.Attest.RegistrationCounts() {
		m.Add("raycontrol_attest_registrations_total", "Registrations of app-attest-v1 since rayd started, by result: ok or the reason of the refusal.",
			float64(c.N), "result", c.Result)
	}
	for _, d := range s.Attest.DeviceCounts() {
		m.Add("raycontrol_attest_devices", "Devices with a registration that has not ended, by level and RKP chain.",
			float64(d.N), "level", string(d.Level), "rkp", fmt.Sprint(d.RKP))
	}
	conns := map[string]int64{}
	if len(naives) > 0 {
		// Each state a series from the start, as naive gives them.
		conns = map[string]int64{"attested": 0, "unattested": 0, "failed": 0}
	}
	tagged := map[[2]string]int64{}
	var mismatch int64
	for _, a := range naives {
		for state, n := range a.Connections {
			conns[state] += n
		}
		for set, actions := range a.Tagged {
			for action, n := range actions {
				tagged[[2]string{set, action}] += n
			}
		}
		mismatch += a.ListsMismatch
	}
	for _, state := range slices.Sorted(maps.Keys(conns)) {
		m.Add("raycontrol_attest_connections_total", "naive connections since their processes started, by app-attest-v1 state: "+
			"attested at the first proof that held, failed at the first that did not, unattested at the first stream that wanted a proof and had none.",
			float64(conns[state]), "state", state)
	}
	keys := slices.SortedFunc(maps.Keys(tagged), func(a, b [2]string) int { return cmp.Or(strings.Compare(a[0], b[0]), strings.Compare(a[1], b[1])) })
	for _, k := range keys {
		m.Add("raycontrol_attest_tagged_total", "Tagged naive streams of app-attest-v1 since their processes started, by the node's set and action; "+
			"(unknown) is a tag of no set of the node's.", float64(tagged[k]), "set", k[0], "action", k[1])
	}
	if len(naives) > 0 {
		m.Add("raycontrol_attest_lists_mismatch_total", "Tagged streams of attested naive connections whose Niko-Lists-Version is not the node's.",
			float64(mismatch))
	}
}

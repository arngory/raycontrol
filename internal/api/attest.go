package api

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"

	"github.com/arngory/raycontrol/internal/appattest"
	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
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
		resp.Devices = append(resp.Devices, &nodev1.AttestDeviceCount{Level: string(d.Level), Rkp: d.RKP, Count: uint32(d.N)}) //nolint:gosec // G115: a count of devices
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
	return resp, nil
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
// publishes is not the key of its own leaf (spec §4.2).
func (s *Server) pinGuard(ctx context.Context) func(before, after *appattest.Config) error {
	return func(before, after *appattest.Config) error {
		if !after.Enabled() || before.Mode == after.Mode {
			return nil
		}
		services, secrets, err := s.Store.ServicesWithSecrets(ctx)
		if err != nil {
			return err
		}
		problems := provision.AttestLeafProblems(services, secrets, time.Now())
		if len(problems) == 0 {
			return nil
		}
		return fmt.Errorf("%w: a proof is bound to the pins and certificates the node publishes, and these are not the key of its own leaf: %s",
			store.ErrPrecondition, strings.Join(problems, "; "))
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
			Registered: d.Registered.Unix(), Until: d.Until.Unix(), OsPatch: d.OSPatch, VendorPatch: d.Vendor, Boot: d.Boot})
	}
	return connect.NewResponse(resp), nil
}

// attestMetrics adds the counters of app-attest-v1; none while the mode is
// off.
func (s *Server) attestMetrics(m *Metrics) {
	if s.Attest == nil {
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
}

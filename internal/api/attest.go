package api

import (
	"context"
	"errors"
	"fmt"
	"slices"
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
	ps, err := s.closedProfiles(ctx, cfg)
	if err != nil {
		return nil, err
	}
	for _, u := range cfg.Exempt {
		resp.Exempt = append(resp.Exempt, u.Name)
	}
	kept, err := s.exemptProfiles(ctx, cfg)
	if err != nil {
		return nil, err
	}
	for _, p := range kept {
		resp.ExemptProfiles = append(resp.ExemptProfiles, &nodev1.AttestProfile{User: p.User, Service: p.Service, Kind: p.Kind})
	}
	for _, p := range ps {
		resp.Closes = append(resp.Closes, &nodev1.AttestProfile{User: p.User, Service: p.Service, Kind: p.Kind})
	}
	return resp, nil
}

func (s *Server) closedProfiles(ctx context.Context, cfg *appattest.Config) ([]appattest.Profile, error) {
	ctx = store.AllUsers(ctx)
	users, err := s.Store.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	services, err := s.Store.ListServices(ctx)
	if err != nil {
		return nil, err
	}
	return appattest.ClosedProfiles(users, services, cfg), nil
}

// exemptProfiles are the profiles the exempt users keep: those of the
// kinds that closing takes, of the users on the list.
func (s *Server) exemptProfiles(ctx context.Context, cfg *appattest.Config) ([]appattest.Profile, error) {
	if len(cfg.Exempt) == 0 {
		return nil, nil
	}
	all, err := s.closedProfiles(ctx, nil)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(p appattest.Profile) bool {
		return !slices.ContainsFunc(cfg.Exempt, func(u store.AttestExemptUser) bool { return u.Name == p.User })
	}), nil
}

// maxListed bounds the profiles an error names.
const maxListed = 20

// closeGuard is the check of a change that makes the settings close the
// profiles of other kinds than naive (spec §2): without yes it is
// FailedPrecondition, with the list of what goes.
func (s *Server) closeGuard(ctx context.Context, yes bool) func(before, after *appattest.Config) error {
	return func(before, after *appattest.Config) error {
		if before.Closes() || !after.Closes() || yes {
			return nil
		}
		ps, err := s.closedProfiles(ctx, after)
		if err != nil || len(ps) == 0 {
			return err
		}
		return fmt.Errorf("%w: this removes %d profiles of other kinds than naive from their users, which have no place for the proof (%s); confirm with yes",
			store.ErrPrecondition, len(ps), listProfiles(ps))
	}
}

func listProfiles(ps []appattest.Profile) string {
	var list []string
	for i, p := range ps {
		if i == maxListed {
			list = append(list, fmt.Sprintf("and %d more", len(ps)-maxListed))
			break
		}
		list = append(list, fmt.Sprintf("%s: %s (%s)", p.User, p.Service, p.Kind))
	}
	return strings.Join(list, ", ")
}

// exemptRemoveGuard: while strict or "unattested deny" is in force, taking
// a user off the exempt list takes their profiles of other kinds than
// naive, as the modes do (spec §2.1): without yes, FailedPrecondition with
// the list.
func (s *Server) exemptRemoveGuard(ctx context.Context, cfg *appattest.Config, users []string, yes bool) error {
	if yes || !cfg.Closes() {
		return nil
	}
	all, err := s.closedProfiles(ctx, nil)
	if err != nil {
		return err
	}
	// Only those on the list lose anything.
	ps := slices.DeleteFunc(all, func(p appattest.Profile) bool {
		return !slices.Contains(users, p.User) || !slices.ContainsFunc(cfg.Exempt, func(u store.AttestExemptUser) bool { return u.Name == p.User })
	})
	if len(ps) == 0 {
		return nil
	}
	return fmt.Errorf("%w: this removes %d profiles of other kinds than naive from their users, which have no place for the proof (%s); confirm with yes",
		store.ErrPrecondition, len(ps), listProfiles(ps))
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
		guards := []func(before, after *appattest.Config) error{s.pinGuard(ctx), s.closeGuard(ctx, req.Msg.Yes)}
		var before *appattest.Config
		before, _, err = a.SetMode(ctx, mode, func(b, c *appattest.Config) error {
			for _, g := range guards {
				if err := g(b, c); err != nil {
					return err
				}
			}
			return nil
		})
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
		_, err = a.SetUnattestedDeny(ctx, op.UnattestedDeny, s.closeGuard(ctx, req.Msg.Yes))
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
		if err = s.exemptRemoveGuard(ctx, a.Config(), op.ExemptRemove.GetUsers(), req.Msg.Yes); err == nil {
			_, err = a.Exempt(ctx, op.ExemptRemove.GetUsers(), false)
		}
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

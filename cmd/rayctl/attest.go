package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"connectrpc.com/connect"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
)

// attestCmd is rayctl attest: the node's side of app-attest-v1
// (spec/app-attest-v1.md §11).
func (c *cli) attestCmd(ctx context.Context, sub string, rest []string) error {
	pos, yes, name, err := attestArgs(rest)
	if err != nil {
		return err
	}
	if yes && sub != "mode" && sub != "unattested" && sub != "exempt" {
		return errUsage
	}
	if name != "" && sub != "boot-key" {
		return errUsage
	}
	switch sub {
	case "", "show":
		if len(pos) != 0 || yes {
			return errUsage
		}
		r, err := c.c.GetAttest(ctx, connect.NewRequest(&nodev1.GetAttestRequest{}))
		if err != nil {
			return err
		}
		return c.print(r.Msg, func(w *tabwriter.Writer) { printAttest(w, r.Msg) })
	case "mode":
		if len(pos) != 1 || pos[0] != "off" && pos[0] != "consider" && pos[0] != "strict" {
			return errUsage
		}
		return c.attestSet(ctx, &nodev1.SetAttestRequest{Op: &nodev1.SetAttestRequest_Mode{Mode: &nodev1.AttestSetMode{Mode: pos[0]}}},
			pos[0], false, yes)
	case "allow", "disallow":
		if len(pos) == 0 {
			return errUsage
		}
		tags := &nodev1.AttestTags{Tags: pos}
		req := &nodev1.SetAttestRequest{Op: &nodev1.SetAttestRequest_Allow{Allow: tags}}
		if sub == "disallow" {
			req.Op = &nodev1.SetAttestRequest_Disallow{Disallow: tags}
		}
		return c.attestSet(ctx, req, "", false, false)
	case "exempt":
		if len(pos) < 2 || pos[0] != "add" && pos[0] != "remove" {
			return errUsage
		}
		return c.attestExempt(ctx, pos[0] == "add", pos[1:], yes)
	case "unattested":
		if len(pos) != 1 || pos[0] != "allow" && pos[0] != "deny" {
			return errUsage
		}
		return c.attestSet(ctx, &nodev1.SetAttestRequest{Op: &nodev1.SetAttestRequest_UnattestedDeny{UnattestedDeny: pos[0] == "deny"}},
			"", pos[0] == "deny", yes)
	case "rkp-only":
		if len(pos) != 1 || pos[0] != "on" && pos[0] != "off" {
			return errUsage
		}
		return c.attestSet(ctx, &nodev1.SetAttestRequest{Op: &nodev1.SetAttestRequest_RkpOnly{RkpOnly: pos[0] == "on"}}, "", false, false)
	case "patch-age":
		if len(pos) != 1 {
			return errUsage
		}
		n, err := strconv.ParseUint(pos[0], 10, 32)
		if err != nil {
			return errUsage
		}
		return c.attestSet(ctx, &nodev1.SetAttestRequest{Op: &nodev1.SetAttestRequest_PatchAge{PatchAge: uint32(n)}}, "", false, false)
	case "boot-key":
		if len(pos) != 2 {
			return errUsage
		}
		switch pos[0] {
		case "add":
			return c.attestSet(ctx, &nodev1.SetAttestRequest{Op: &nodev1.SetAttestRequest_BootKeyAdd{
				BootKeyAdd: &nodev1.AttestBootAdd{Sha256: pos[1], Name: name}}}, "", false, false)
		case "remove":
			if name != "" {
				return errUsage
			}
			return c.attestSet(ctx, &nodev1.SetAttestRequest{Op: &nodev1.SetAttestRequest_BootKeyRemove{BootKeyRemove: pos[1]}}, "", false, false)
		}
		return errUsage
	case "devices":
		if len(pos) > 1 {
			return errUsage
		}
		req := &nodev1.ListAttestedDevicesRequest{}
		if len(pos) == 1 {
			req.User = pos[0]
		}
		r, err := c.c.ListAttestedDevices(ctx, connect.NewRequest(req))
		if err != nil {
			return err
		}
		return c.print(r.Msg, func(w *tabwriter.Writer) { printAttested(w, r.Msg.Devices) })
	}
	return errUsage
}

// attestArgs splits the arguments of rayctl attest into the words, -yes and
// -name VALUE, wherever they stand: the usage puts -name after what it names.
func attestArgs(args []string) (pos []string, yes bool, name string, err error) {
	wantName := false
	for _, a := range args {
		switch {
		case wantName:
			name, wantName = a, false
		case a == "-yes" || a == "--yes":
			yes = true
		case a == "-name" || a == "--name":
			wantName = true
		case strings.HasPrefix(a, "-name="):
			name = strings.TrimPrefix(a, "-name=")
		case strings.HasPrefix(a, "-") && len(a) > 1:
			return nil, false, "", errUsage
		default:
			pos = append(pos, a)
		}
	}
	if wantName {
		return nil, false, "", errUsage
	}
	return pos, yes, name, nil
}

// attestSet sends one change. A change that makes the node take the
// profiles of other kinds than naive from their users (strict, "unattested
// deny" with the mode on: spec §2) lists them first and asks, unless -yes.
// mode is the mode asked for, "" when the change is not of the mode; deny
// is the switch asked for.
func (c *cli) attestSet(ctx context.Context, req *nodev1.SetAttestRequest, mode string, deny, yes bool) error {
	_, isMode := req.Op.(*nodev1.SetAttestRequest_Mode)
	_, isDeny := req.Op.(*nodev1.SetAttestRequest_UnattestedDeny)
	if isMode || isDeny {
		cur, err := c.c.GetAttest(ctx, connect.NewRequest(&nodev1.GetAttestRequest{}))
		if err != nil {
			return err
		}
		m := cur.Msg
		closes := func(mode string, deny bool) bool { return mode == "strict" || mode != "off" && deny }
		afterMode, afterDeny := m.Mode, m.UnattestedDeny
		if isMode {
			afterMode = mode
		} else {
			afterDeny = deny
		}
		if !closes(m.Mode, m.UnattestedDeny) && closes(afterMode, afterDeny) && len(m.Closes) > 0 {
			if !yes {
				fmt.Fprintf(os.Stderr, "strict and unattested deny take these profiles from their users, as a user over the traffic limit loses them: "+
					"profiles of other kinds than naive have no place for the proof (spec/app-attest-v1.md §2):\n")
				for _, p := range m.Closes {
					fmt.Fprintf(os.Stderr, "  %s: %s (%s)\n", p.User, p.Service, p.Kind)
				}
				if !stdinTerminal() {
					return errors.New("this needs -yes when there is no terminal to confirm in")
				}
				if !askYes("Type yes to go on: ") {
					return errors.New("not changed")
				}
			}
			req.Yes = true
		}
	}
	r, err := c.c.SetAttest(ctx, connect.NewRequest(req))
	if err != nil {
		return err
	}
	return c.print(r.Msg.Attest, func(w *tabwriter.Writer) { printAttest(w, r.Msg.Attest) })
}

// attestExempt adds users to the exempt list, or removes them. Where the
// settings close the profiles of other kinds than naive (strict, or
// unattested deny with the mode on: spec §2.1), taking a user off the list
// lists what they lose and asks, unless -yes; putting one on says what
// comes back. Elsewhere the list changes nothing.
func (c *cli) attestExempt(ctx context.Context, add bool, users []string, yes bool) error {
	cur, err := c.c.GetAttest(ctx, connect.NewRequest(&nodev1.GetAttestRequest{}))
	if err != nil {
		return err
	}
	m := cur.Msg
	closing := m.Mode == "strict" || m.Mode != "off" && m.UnattestedDeny
	listed := func(ps []*nodev1.AttestProfile) (out []*nodev1.AttestProfile) {
		for _, p := range ps {
			if slices.Contains(users, p.User) {
				out = append(out, p)
			}
		}
		return out
	}
	req := &nodev1.SetAttestRequest{}
	users2 := &nodev1.AttestUsers{Users: users}
	if add {
		req.Op = &nodev1.SetAttestRequest_ExemptAdd{ExemptAdd: users2}
		if closing {
			if ps := listed(m.Closes); len(ps) > 0 {
				fmt.Fprintln(os.Stderr, "these profiles of other kinds than naive come back to their users:")
				for _, p := range ps {
					fmt.Fprintf(os.Stderr, "  %s: %s (%s)\n", p.User, p.Service, p.Kind)
				}
			}
		}
		fmt.Fprintln(os.Stderr, "an exempt user is trusted without attestation: their traffic without a tag passes from any of their devices, "+
			"attested or not, and a client that holds their credentials is as good as theirs (spec/app-attest-v1.md §2.1)")
	} else {
		req.Op = &nodev1.SetAttestRequest_ExemptRemove{ExemptRemove: users2}
		var exempt []string
		for _, u := range m.Exempt {
			if slices.Contains(users, u) {
				exempt = append(exempt, u)
			}
		}
		if ps := listed(m.ExemptProfiles); closing && len(exempt) > 0 && len(ps) > 0 {
			if !yes {
				fmt.Fprintln(os.Stderr, "these profiles of other kinds than naive go from their users, and their connections are cut "+
					"(strict and unattested deny close them, spec/app-attest-v1.md §2.1):")
				for _, p := range ps {
					fmt.Fprintf(os.Stderr, "  %s: %s (%s)\n", p.User, p.Service, p.Kind)
				}
				if !stdinTerminal() {
					return errors.New("this needs -yes when there is no terminal to confirm in")
				}
				if !askYes("Type yes to go on: ") {
					return errors.New("not changed")
				}
			}
			req.Yes = true
		}
	}
	r, err := c.c.SetAttest(ctx, connect.NewRequest(req))
	if err != nil {
		return err
	}
	return c.print(r.Msg.Attest, func(w *tabwriter.Writer) { printAttest(w, r.Msg.Attest) })
}

func printAttest(w *tabwriter.Writer, m *nodev1.GetAttestResponse) {
	fmt.Fprintf(w, "mode\t%s\n", m.Mode)
	deny := "allow"
	if m.UnattestedDeny {
		deny = "deny"
	}
	rkp := "off"
	if m.RkpOnly {
		rkp = "on"
	}
	fmt.Fprintf(w, "unattested\t%s\n", deny)
	fmt.Fprintf(w, "rkp-only\t%s\n", rkp)
	fmt.Fprintf(w, "patch-age\t%d months\n", m.PatchAge)
	if len(m.Allow) == 0 {
		fmt.Fprintf(w, "allowed tags\tnone\n")
	} else {
		fmt.Fprintf(w, "allowed tags\t%s\n", strings.Join(m.Allow, ", "))
	}
	if len(m.Exempt) > 0 {
		fmt.Fprintf(w, "exempt users\t%s\n", strings.Join(m.Exempt, ", "))
	}
	for _, k := range m.BootKeys {
		name := k.Name
		if name == "" {
			name = "-"
		}
		fmt.Fprintf(w, "boot key\t%s  %s\n", k.Sha256, name)
	}
	if m.Mode == "off" {
		return
	}
	switch {
	case !m.HaveList:
		fmt.Fprintf(w, "revocation list\tnone yet: registrations are refused\n")
	default:
		age := int(time.Since(time.Unix(m.ListFetched, 0)).Hours() / 24)
		fmt.Fprintf(w, "revocation list\tfetched %s (%d days ago)\n", when(m.ListFetched), age)
	}
	if m.ListChecked != 0 {
		fmt.Fprintf(w, "last try\t%s\n", when(m.ListChecked))
	}
	if m.Error != "" {
		fmt.Fprintf(w, "last error\t%s\n", m.Error)
	}
	if len(m.Devices) == 0 {
		fmt.Fprintf(w, "devices\tnone registered\n")
	}
	for _, d := range m.Devices {
		chain := "factory"
		if d.Rkp {
			chain = "RKP"
		}
		fmt.Fprintf(w, "devices %s %s\t%d\n", d.Level, chain, d.Count)
	}
}

func printAttested(w *tabwriter.Writer, ds []*nodev1.AttestedDevice) {
	if len(ds) == 0 {
		fmt.Fprintf(w, "devices\tnone registered\n")
		return
	}
	fmt.Fprintf(w, "USER\tDEVICE\tLEVEL\tCHAIN\tUNTIL\tOS PATCH\tVENDOR PATCH\tBOOT\n")
	for _, d := range ds {
		chain := "factory"
		if d.Rkp {
			chain = "RKP"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%d\t%s\n", d.User, d.Device, d.Level, chain, when(d.Until), d.OsPatch, d.VendorPatch, d.Boot)
	}
}

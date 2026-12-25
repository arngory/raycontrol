package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"text/tabwriter"

	"connectrpc.com/connect"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
)

// errMixedChange refuses a list that is half a change, half a whole list.
var errMixedChange = errors.New("+ or - before every service (a change) or before none (the whole list anew)")

// parseServicesChange reads "+a,-b" (user-services-v1 §4): change is false
// for a list without signs, which names the services as they are to be.
func parseServicesChange(list string) (add, remove []string, change bool, err error) {
	names := splitList(list)
	signed := 0
	for _, n := range names {
		name := n[1:]
		switch n[0] {
		case '+':
			add = append(add, name)
		case '-':
			remove = append(remove, name)
		default:
			continue
		}
		if signed++; name == "" {
			return nil, nil, false, fmt.Errorf("%q: no service after the sign", list)
		}
	}
	if signed != 0 && signed != len(names) {
		return nil, nil, false, errMixedChange
	}
	return add, remove, signed != 0, nil
}

// userServices is rayctl user services: NAME a,b sets the list; NAME +a,-b
// and -all-users +a,-b change it, or with -n only show whose would change.
func (c *cli) userServices(ctx context.Context, args []string) error {
	all, dry := false, false
	var rest []string
	for _, a := range args {
		switch a {
		case "-all-users", "--all-users":
			all = true
		case "-n", "--n":
			dry = true
		default:
			rest = append(rest, a)
		}
	}
	req := &nodev1.ChangeUserServicesRequest{AllUsers: all, DryRun: dry}
	if !all {
		if len(rest) != 2 {
			return errUsage
		}
		// A list where the name goes: "user services +a,-b", its
		// -all-users forgotten.
		if strings.HasPrefix(rest[0], "+") || strings.HasPrefix(rest[0], "-") {
			return errUsage
		}
		req.Names, rest = rest[:1], rest[1:]
	}
	if len(rest) != 1 {
		return errUsage
	}
	add, remove, change, err := parseServicesChange(rest[0])
	switch {
	case err != nil:
		return err
	case change:
		req.Add, req.Remove = add, remove
		r, err := c.changeUserServices(ctx, req)
		if err != nil {
			return err
		}
		return c.print(r, func(w *tabwriter.Writer) { printServicesChange(w, r, dry) })
	case all:
		return errors.New("-all-users takes changes only, +a or -a: nobody's list is replaced for all users at once")
	case dry:
		return errors.New("-n shows a change (+a,-b), not a whole list")
	}
	_, err = c.c.SetUserServices(ctx, connect.NewRequest(&nodev1.SetUserServicesRequest{Name: req.Names[0], Services: splitList(rest[0])}))
	return err
}

func (c *cli) changeUserServices(ctx context.Context, req *nodev1.ChangeUserServicesRequest) (*nodev1.ChangeUserServicesResponse, error) {
	r, err := c.c.ChangeUserServices(ctx, connect.NewRequest(req))
	if connect.CodeOf(err) == connect.CodeUnimplemented {
		return nil, errors.New("the node is older than v0.39.0: it sets a user's whole list only (rayctl user services NAME a,b)")
	}
	if err != nil {
		return nil, err
	}
	return r.Msg, nil
}

// giveToAll is the second call of service add -all-users. The service
// stays when it fails: the error leads with the command that does the
// rest, which a cut one (printableError) still has.
func (c *cli) giveToAll(ctx context.Context, created *nodev1.CreateServiceResponse) error {
	name := created.Service.Name
	r, err := c.changeUserServices(ctx, &nodev1.ChangeUserServicesRequest{AllUsers: true, Add: []string{name}})
	if err != nil {
		return fmt.Errorf("service %s is there, but no user has it yet; to give it: rayctl user services -all-users +%s: %w", name, name, err)
	}
	return c.print(r, func(w *tabwriter.Writer) {
		// What the first call said already is not said again.
		r.Warnings = slices.DeleteFunc(r.Warnings, func(l string) bool { return slices.Contains(created.Warnings, l) })
		printServicesChange(w, r, false)
	})
}

// maxNamesShown is the most users a line of printServicesChange names.
const maxNamesShown = 20

// printServicesChange says who changed, who was passed over and why, and
// who has no service left.
func printServicesChange(w *tabwriter.Writer, r *nodev1.ChangeUserServicesResponse, dry bool) {
	names := func(l []string) string {
		if len(l) > maxNamesShown {
			return strings.Join(l[:maxNamesShown], ", ") + fmt.Sprintf(" and %d more (-json: all)", len(l)-maxNamesShown)
		}
		return strings.Join(l, ", ")
	}
	line := func(what string, l []string) {
		if len(l) == 0 {
			fmt.Fprintf(w, "%s: 0\n", what)
			return
		}
		fmt.Fprintf(w, "%s: %d (%s)\n", what, len(l), names(l))
	}
	if dry {
		line("would change", r.Changed)
	} else {
		line("changed", r.Changed)
	}
	if r.Unchanged > 0 {
		fmt.Fprintf(w, "so already: %d\n", r.Unchanged)
	}
	var reasons []string
	by := map[string][]string{}
	for _, s := range r.Skipped {
		if by[s.Reason] == nil {
			reasons = append(reasons, s.Reason)
		}
		by[s.Reason] = append(by[s.Reason], s.Name)
	}
	for _, reason := range reasons {
		line("passed over, "+reason, by[reason])
	}
	if len(r.Skipped) > 0 {
		fmt.Fprintln(w, "to give it to one of them all the same: rayctl user services NAME +SERVICE")
	}
	if len(r.LeftWithout) > 0 {
		line("WARNING no service left", r.LeftWithout)
	}
	for _, l := range r.Warnings {
		fmt.Fprintf(w, "WARNING %s\n", l)
	}
	if dry {
		fmt.Fprintln(w, "nothing is written: the same without -n does it")
	}
}

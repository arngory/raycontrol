package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"text/tabwriter"
	"time"

	"connectrpc.com/connect"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	"github.com/arngory/raycontrol/internal/rules"
)

// rulesCmd is rayctl rules: the signed lists kept on the node and served
// to its devices, and the administrator's rules (spec/rules-v1.md §8).
func (c *cli) rulesCmd(ctx context.Context, sub string, rest []string) error {
	switch sub {
	case "", "show", "sets":
		r, err := c.c.GetRules(ctx, connect.NewRequest(&nodev1.GetRulesRequest{}))
		if err != nil {
			return err
		}
		return c.print(r.Msg, func(w *tabwriter.Writer) {
			if sub == "sets" {
				printRuleSets(w, r.Msg.Sets)
				return
			}
			printRules(w, r.Msg)
		})
	case "mirror":
		yes := len(rest) == 2 && rest[0] == "off" && rest[1] == "-yes"
		if !yes && (len(rest) != 1 || rest[0] != "on" && rest[0] != "off") {
			return errUsage
		}
		req := &nodev1.SetRulesMirrorRequest{Enabled: rest[0] == "on"}
		if !req.Enabled {
			if err := c.confirmMirrorOff(ctx, yes); err != nil {
				return err
			}
			req.YesRules = true
		}
		_, err := c.c.SetRulesMirror(ctx, connect.NewRequest(req))
		if err == nil && rest[0] == "on" {
			fmt.Println("the node fetches the lists from GitHub now and daily; no set is served until enabled (rayctl rules sets, rayctl rules enable TAG)")
		}
		return err
	case "enable", "disable":
		if len(rest) == 0 {
			return errUsage
		}
		req := &nodev1.SetRuleSetsRequest{}
		if sub == "enable" {
			req.Enable = rest
		} else {
			req.Disable = rest
		}
		r, err := c.c.SetRuleSets(ctx, connect.NewRequest(req))
		if err != nil {
			return err
		}
		fmt.Printf("served: %d set(s) %v\n", len(r.Msg.Enabled), r.Msg.Enabled)
		return nil
	case "preset":
		if len(rest) != 1 {
			return errUsage
		}
		_, err := c.c.SetRulesPreset(ctx, connect.NewRequest(&nodev1.SetRulesPresetRequest{Preset: rest[0]}))
		return err
	case "enforce":
		return c.enforceCmd(ctx, rest)
	case "own":
		return errors.New("rayctl rules own: the node's own sets are not in this rayd yet (spec/rules-v1.md §5, §8)")
	}
	return errUsage
}

func (c *cli) enforceCmd(ctx context.Context, args []string) error {
	if len(args) == 0 {
		r, err := c.c.GetRules(ctx, connect.NewRequest(&nodev1.GetRulesRequest{}))
		if err != nil {
			return err
		}
		return c.print(r.Msg, func(w *tabwriter.Writer) { printEnforce(w, r.Msg.Enforce) })
	}
	var req *nodev1.SetEnforceRequest
	switch args[0] {
	case "add":
		fs := flag.NewFlagSet("rules enforce add", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		at := fs.Uint("at", 0, "")
		action := fs.String("action", "", "")
		yes := fs.Bool("yes-direct", false, "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 1 || *action == "" {
			return errUsage
		}
		// Checked before the cast: -at 4294967297 must not become 1.
		if *at > rules.MaxRules {
			return fmt.Errorf("-at %d: a node keeps at most %d rules", *at, rules.MaxRules)
		}
		if *action == rules.ActionDirect && !*yes {
			fmt.Fprintln(os.Stderr, rules.DirectWarning)
			if !stdinTerminal() {
				return errors.New("direct needs -yes-direct when there is no terminal to confirm in")
			}
			if !askYes("Type yes to add it: ") {
				return errors.New("not added")
			}
			*yes = true
		}
		req = &nodev1.SetEnforceRequest{Op: &nodev1.SetEnforceRequest_Add{Add: &nodev1.EnforceAdd{
			Set: fs.Arg(0), Action: *action, At: uint32(*at), YesDirect: *yes}}} //nolint:gosec // G115: at most MaxRules, checked above
	case "remove":
		if len(args) != 2 {
			return errUsage
		}
		n, err := strconv.ParseUint(args[1], 10, 32)
		if err != nil || n == 0 {
			return errUsage
		}
		req = &nodev1.SetEnforceRequest{Op: &nodev1.SetEnforceRequest_Remove{Remove: uint32(n)}}
	default:
		return errUsage
	}
	r, err := c.c.SetEnforce(ctx, connect.NewRequest(req))
	if err != nil {
		return err
	}
	return c.print(r.Msg, func(w *tabwriter.Writer) { printEnforce(w, r.Msg.Enforce) })
}

// confirmMirrorOff: with enforce rules, turning the mirror off stops
// sending them (§8); it lists them and asks, unless -yes.
func (c *cli) confirmMirrorOff(ctx context.Context, yes bool) error {
	r, err := c.c.GetRules(ctx, connect.NewRequest(&nodev1.GetRulesRequest{}))
	if err != nil {
		return err
	}
	if len(r.Msg.Enforce) == 0 || yes {
		return nil
	}
	fmt.Fprintln(os.Stderr, "the devices stop getting these rules of yours (and fall back to their users' own):")
	for i, e := range r.Msg.Enforce {
		fmt.Fprintf(os.Stderr, "  %d %s %s\n", i+1, e.Action, e.Set)
	}
	if !stdinTerminal() {
		return errors.New("rules mirror off needs -yes when there is no terminal to confirm in")
	}
	if !askYes("Type yes to turn the mirror off: ") {
		return errors.New("left on")
	}
	return nil
}

// stdinTerminal says whether a person can answer on stdin.
func stdinTerminal() bool {
	st, err := os.Stdin.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func printRules(w *tabwriter.Writer, m *nodev1.GetRulesResponse) {
	state := "off"
	if m.Enabled {
		state = "on"
	}
	day := func(t int64) string { return time.Unix(t, 0).UTC().Format(time.RFC3339) }
	fmt.Fprintf(w, "mirror\t%s\n", state)
	preset := m.Preset
	if preset == "" {
		preset = "none"
	}
	fmt.Fprintf(w, "preset hint\t%s\n", preset)
	if m.Version != 0 {
		fmt.Fprintf(w, "manifest\tversion %d, built %s, sha256 %s\n", m.Version, day(m.Issued), m.Sha256)
	} else if m.Enabled {
		fmt.Fprintf(w, "manifest\tnone accepted yet\n")
	}
	if m.Signed != 0 {
		fmt.Fprintf(w, "timestamp\tsigned %s, expires %s (%s)\n", day(m.Signed), day(m.Expires), m.Freshness)
	}
	if m.Checked != 0 {
		fmt.Fprintf(w, "checked\t%s\n", day(m.Checked))
	}
	if m.Fetched != 0 {
		fmt.Fprintf(w, "last done check\t%s\n", day(m.Fetched))
	} else if m.Enabled {
		fmt.Fprintf(w, "last done check\tnone yet\n")
	}
	if m.Error != "" {
		fmt.Fprintf(w, "last error\t%s\n", m.Error)
	}
	for _, a := range m.Alarms {
		fmt.Fprintf(w, "alarm\t%s\n", a)
	}
	n := 0
	for _, s := range m.Sets {
		if s.Enabled {
			n++
			fmt.Fprintf(w, "set %s\t%s\n", s.Tag, s.State)
		}
	}
	if n == 0 && m.Enabled {
		fmt.Fprintf(w, "sets\tnone served (rayctl rules sets; rayctl rules enable TAG)\n")
	}
	if len(m.Enforce) > 0 {
		printEnforce(w, m.Enforce)
	}
}

func printRuleSets(w *tabwriter.Writer, sets []*nodev1.RuleSet) {
	fmt.Fprintf(w, "TAG\tKIND\tCOUNTRY\tSIZE\tLICENSE\tSERVED\n")
	for _, s := range sets {
		served := "-"
		if s.Enabled {
			served = s.State
		}
		country := s.Country
		if country == "" {
			country = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\t%s\n", s.Tag, s.Kind, country, s.Size, s.License, served)
	}
}

func printEnforce(w *tabwriter.Writer, rs []*nodev1.EnforceRule) {
	if len(rs) == 0 {
		fmt.Fprintf(w, "enforce\tnone\n")
		return
	}
	for i, r := range rs {
		note := "published"
		if r.NotPublished != "" {
			note = "not published: " + r.NotPublished
		}
		fmt.Fprintf(w, "enforce %d\t%s %s\t%s\n", i+1, r.Action, r.Set, note)
	}
}

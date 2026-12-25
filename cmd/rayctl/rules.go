package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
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
		return c.ownCmd(ctx, rest)
	}
	return errUsage
}

// ownTag is the tag of an own set from what the administrator typed: the
// name, or the tag with its prefix. A bad:<16 hex> handle (a malformed key
// of the setting, as rules own shows it) is passed as it is.
func ownTag(s string) string {
	if strings.HasPrefix(s, rules.OwnPrefix) || strings.HasPrefix(s, "bad:") {
		return s
	}
	return rules.OwnPrefix + s
}

// ownCmd is rayctl rules own: the node's own sets (§5, §8).
func (c *cli) ownCmd(ctx context.Context, args []string) error {
	var req *nodev1.SetOwnRuleSetRequest
	switch {
	case len(args) == 0 || len(args) == 1 && args[0] == "list":
		r, err := c.c.GetRules(ctx, connect.NewRequest(&nodev1.GetRulesRequest{}))
		if err != nil {
			return err
		}
		return c.print(r.Msg, func(w *tabwriter.Writer) { printOwn(w, r.Msg.Own) })
	case len(args) == 3 && args[0] == "add":
		text, err := readOwnFile(args[2])
		if err != nil {
			return err
		}
		req = &nodev1.SetOwnRuleSetRequest{Op: &nodev1.SetOwnRuleSetRequest_Add{Add: &nodev1.OwnAdd{Tag: ownTag(args[1]), Text: text}}}
	case len(args) == 2 && args[0] == "remove":
		req = &nodev1.SetOwnRuleSetRequest{Op: &nodev1.SetOwnRuleSetRequest_Remove{Remove: ownTag(args[1])}}
	default:
		return errUsage
	}
	r, err := c.c.SetOwnRuleSet(ctx, connect.NewRequest(req))
	if err != nil {
		return err
	}
	return c.print(r.Msg, func(w *tabwriter.Writer) { printOwn(w, r.Msg.Own) })
}

// readOwnFile reads a regular file of at most rules.MaxOwnSize bytes: a
// bigger one is refused before it is held.
func readOwnFile(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the administrator's own file
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, rules.MaxOwnSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > rules.MaxOwnSize {
		return nil, fmt.Errorf("%s: more than %d bytes, the most an own set holds", path, rules.MaxOwnSize)
	}
	return b, nil
}

func printOwn(w *tabwriter.Writer, own []*nodev1.OwnRuleSet) {
	if len(own) == 0 {
		fmt.Fprintf(w, "own sets\tnone\n")
		return
	}
	fmt.Fprintf(w, "TAG\tLINES\tSIZE\tSHA256\tPUBLISHED\n")
	for _, o := range own {
		note := "yes"
		if o.NotPublished != "" {
			note = "no: " + o.NotPublished
		}
		sha := o.Sha256
		if sha == "" {
			sha = "-"
		}
		fmt.Fprintf(w, "%s\t%d\t%d\t%s\t%s\n", o.Tag, o.Lines, o.Size, sha, note)
	}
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
		relay := fs.String("relay", "", "")
		fallback := fs.String("fallback", "", "")
		adaptive := fs.Bool("adaptive", false, "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 1 || *action == "" {
			return errUsage
		}
		// Here too: a node before v0.37.6 would drop what it does not know
		// and add the rule without it.
		if (*action == rules.ActionRelay) != (*relay != "") || (*fallback != "" || *adaptive) && *relay == "" {
			return errors.New("-action relay goes with -relay NAME (and -fallback, -adaptive), no other action does")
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
			Set: fs.Arg(0), Action: *action, At: uint32(*at), YesDirect: *yes, Relay: *relay, Fallback: *fallback, Adaptive: *adaptive}}} //nolint:gosec // G115: at most MaxRules, checked above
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
	if a := req.GetAdd(); a.GetAdaptive() {
		i := slices.IndexFunc(r.Msg.Enforce, func(e *nodev1.EnforceRule) bool { return e.Set == a.Set })
		if i < 0 || !r.Msg.Enforce[i].Adaptive {
			return fmt.Errorf("the rule is there, and not adaptive: a node before v0.38.0 has no such rules (rayctl rules enforce remove %d takes it back)", i+1)
		}
		fmt.Fprintln(os.Stderr, rules.AdaptiveNote)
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
		fmt.Fprintf(os.Stderr, "  %d %s\n", i+1, ruleText(e))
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
	for _, o := range m.Own {
		note := "published"
		if o.NotPublished != "" {
			note = "not published: " + o.NotPublished
		}
		fmt.Fprintf(w, "own %s\t%d lines, %d bytes; %s\n", o.Tag, o.Lines, o.Size, note)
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
		} else if r.Waits != "" {
			note = "published, on its fallback: " + r.Waits
		}
		fmt.Fprintf(w, "enforce %d\t%s\t%s\n", i+1, ruleText(r), note)
	}
}

func ruleText(r *nodev1.EnforceRule) string {
	return rules.Rule{Set: r.Set, Action: r.Action, Relay: r.Relay, Fallback: r.Fallback, Adaptive: r.Adaptive}.String()
}

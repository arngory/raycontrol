package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"connectrpc.com/connect"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	"github.com/arngory/raycontrol/internal/relayentry"
)

// relay manages the relays in front of the node (spec/relay-v1.md, R6-a):
// their addresses reach the service ports without SPA.
func (c *cli) relay(ctx context.Context, sub string, args []string) error {
	switch sub {
	case "entry":
		return c.relayEntry(ctx, args)
	case "add":
		if len(args) != 2 {
			return errUsage
		}
		r, err := c.c.AddRelay(ctx, connect.NewRequest(&nodev1.AddRelayRequest{Name: args[0], Address: args[1]}))
		if err != nil {
			return err
		}
		fmt.Printf("relay %s (%s) added: it reaches the service ports without SPA, never SSH\n", r.Msg.Relay.Name, r.Msg.Relay.Address)
		return nil
	case "list", "":
		r, err := c.c.ListRelays(ctx, connect.NewRequest(&nodev1.ListRelaysRequest{}))
		if err != nil {
			return err
		}
		return c.print(r.Msg, func(w *tabwriter.Writer) {
			if len(r.Msg.Relays) == 0 {
				fmt.Fprintln(w, "no relays")
				return
			}
			fmt.Fprintln(w, "NAME\tADDRESS\tPROBE\tADDED\tUSERS\tENTRY")
			for _, r := range r.Msg.Relays {
				probe := "-"
				if r.ProbePort != 0 {
					probe = strconv.FormatUint(uint64(r.ProbePort), 10)
				}
				users := relayUsersText(r)
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", r.Name, r.Address, probe, time.Unix(r.CreatedAt, 0).UTC().Format(time.DateOnly), users, entryColumn(r))
			}
			printRelayNames(w, r.Msg.Relays)
		})
	case "bundle":
		fs := flag.NewFlagSet("relay bundle", flag.ContinueOnError)
		exit := fs.String("exit", "", "the exit's IP the relay forwards to (default: the node's host)")
		ssh := fs.Uint("ssh-port", 0, "the relay host's SSH port, reached from the admin addresses (default: as before, 22 at first)")
		out := fs.String("o", "", "write the bundle to this new file (0600) instead of printing it")
		admin := fs.String("admin", "", "addresses that reach the relay host's SSH without SPA (comma-separated; default: the relay's, "+
			"or this SSH session's for a relay with none yet; needed: nothing else opens it yet)")
		if err := fs.Parse(args); err != nil || fs.NArg() != 1 || *ssh > 65535 {
			return errUsage
		}
		if err := needRoot(); err != nil {
			return err
		}
		// The file first: issuing the bundle changes the relay's keys, so
		// a bundle that then found no file to go to (one there already, a
		// directory that takes none) was lost, the one before dead too.
		var file *os.File
		if *out != "" {
			f, err := createNew(*out)
			if err != nil {
				return fmt.Errorf("%w: nothing issued, the relay's bundle before still works", err)
			}
			file = f
			defer func() {
				if file != nil { // no bundle in it
					_ = file.Close()
					_ = os.Remove(*out)
				}
			}()
		}
		session := sshClient()
		r, err := c.c.IssueRelayBundle(ctx, connect.NewRequest(&nodev1.IssueRelayBundleRequest{
			Name: fs.Arg(0), ExitAddress: *exit, SshPort: uint32(*ssh), Admin: splitList(*admin), AdminIfNone: splitList(session)}))
		if err != nil {
			return err
		}
		from := "as given"
		switch {
		case r.Msg.AdminKept:
			from = "the relay's own, kept (rayctl relay set changes them)"
		case *admin == "":
			from = "this SSH session's address (" + session + "), the default for a relay with none"
		}
		fmt.Fprintf(os.Stderr, "relay %s: its host's SSH (tcp/%d) from %s: %s\n", fs.Arg(0), r.Msg.SshPort, strings.Join(r.Msg.Admin, ", "), from)
		switch {
		case len(r.Msg.Ports) > 0:
			fmt.Fprintf(os.Stderr, "relay %s: a provider's firewall in front of the relay host lets in all of these (rayctl relay ports %s\n"+
				"lists them again; the exit's ports follow its services):\n", fs.Arg(0), fs.Arg(0))
			w := tabwriter.NewWriter(os.Stderr, 0, 0, 2, ' ', 0)
			printRelayPorts(w, r.Msg.Ports)
			if err := w.Flush(); err != nil {
				return err
			}
		case r.Msg.ProbePort != 0:
			// A node before v0.31.0 names the probe endpoint only.
			fmt.Fprintf(os.Stderr, "relay %s: its probe endpoint on tcp/%d and udp/%d (rayd relay): a provider's firewall in front of\n"+
				"the relay host lets both through, as it does the forwarded ports\n", fs.Arg(0), r.Msg.ProbePort, r.Msg.ProbePort)
		}
		if file == nil {
			fmt.Println(r.Msg.Bundle)
		} else {
			_, err := file.WriteString(r.Msg.Bundle + "\n")
			if cerr := file.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return err
			}
			file = nil
		}
		fmt.Fprintf(os.Stderr, "relay %s: a new certificate and new SPA keys for it; the bundle before no longer works, and the\n"+
			"running relay stops taking its perimeter until the new bundle is installed there. Clients take the new keys\n"+
			"with their next subscription. A lost relay host still reaches the services from its address: rayctl relay\n"+
			"remove it. The bundle holds the relay's private key: copy it to the relay host only, then there:\n"+
			"  bootstrap.sh -relay BUNDLE_FILE\n", fs.Arg(0))
		return nil
	case "ports":
		if len(args) != 1 {
			return errUsage
		}
		r, err := c.c.ListRelays(ctx, connect.NewRequest(&nodev1.ListRelaysRequest{}))
		if err != nil {
			return err
		}
		i := slices.IndexFunc(r.Msg.Relays, func(r *nodev1.Relay) bool { return r.Name == args[0] })
		if i < 0 {
			return fmt.Errorf("no relay %s (rayctl relay list)", args[0])
		}
		relay := r.Msg.Relays[i]
		if len(relay.Ports) == 0 {
			// Every relay has its SSH port: none is a node before v0.31.0.
			return errors.New("the node runs a version before v0.31.0, which does not list a relay's ports: there, rayctl relay bundle " +
				"names the relay's SSH and probe ports, and the relay forwards the ports of rayctl ports that are reached after the knock")
		}
		return c.print(relay, func(w *tabwriter.Writer) {
			printRelayPorts(w, relay.Ports)
			if !slices.ContainsFunc(relay.Ports, func(p *nodev1.RelayPort) bool { return p.Name == "spa" }) {
				fmt.Fprintf(w, "\nno SPA range yet: rayctl relay bundle %s makes it, with the probe endpoint\n", relay.Name)
			}
		})
	case "set":
		fs := flag.NewFlagSet("relay set", flag.ContinueOnError)
		ssh := fs.Uint("ssh-port", 0, "the relay host's SSH port (0 keeps it)")
		admin := fs.String("admin", "", "addresses that reach the relay host's SSH without SPA (comma-separated; empty keeps them)")
		users := fs.String("users", "", `the users the relay is for, comma-separated, or "all" (empty keeps them)`)
		renew := fs.Bool("renew-names", false, "make the relay's names again, with long labels (the ones before stop resolving)")
		entry := fs.String("entry", "", `"on": the exit lets the relay run its entry (relay-entry-v1; root on the relay host turns it on too); "off"`)
		country := fs.String("country", "", `the country the exit expects of the relay's entry, two letters (relay-entry-v1 §7.3): the relay keeps it shut `+
			`while its address is in another country's set; "none": no check`)
		names := fs.String("entry-names", "", `"on": an unconfirmed client at the relay's entry reaches a name of the inside-only sets outside the country too, `+
			`at the addresses of its record and its CDN providers (relay-entry-v1 §9.2); "off"`)
		attested := fs.String("entry-attested", "", `what a confirmed app may reach at the relay's entry (relay-entry-v1 §7.1): "whole", any address, or "filtered", `+
			`only what an unconfirmed client may: the relay's country and its inside-only sets`)
		if err := fs.Parse(args); err != nil {
			return errUsage
		}
		countrySet := false
		fs.Visit(func(f *flag.Flag) { countrySet = countrySet || f.Name == "country" })
		// "none" clears it: an empty value (an unset variable in a script)
		// would drop the check by mistake.
		cc := strings.ToLower(*country)
		if cc == "none" {
			cc = ""
		}
		if fs.NArg() != 1 || *ssh > 65535 || (*ssh == 0 && *admin == "" && *users == "" && !*renew && *entry == "" && !countrySet && *attested == "" && *names == "") ||
			*names != "" && *names != "on" && *names != "off" ||
			*attested != "" && *attested != "whole" && *attested != "filtered" ||
			*entry != "" && *entry != "on" && *entry != "off" || countrySet && (*country == "" || cc != "" && !relayentry.ValidCountry(cc)) {
			return errUsage
		}
		req := &nodev1.SetRelayAccessRequest{Name: fs.Arg(0), SshPort: uint32(*ssh), Admin: splitList(*admin), RenewNames: *renew, Entry: *entry, EntryAttested: *attested, EntryNames: *names}
		if countrySet {
			req.EntryCountry = &cc
		}
		if *users != "" {
			req.SetUsers = true
			if *users != "all" {
				req.Users = splitList(*users)
			}
		}
		if _, err := c.c.SetRelayAccess(ctx, connect.NewRequest(req)); err != nil {
			return err
		}
		if req.SetUsers {
			// A rayd before v0.36.0 takes the request and ignores the field:
			// read the relay back rather than say what is not so.
			if err := relayUsersTaken(ctx, c, req.Name, req.Users); err != nil {
				return err
			}
		}
		if *entry != "" {
			// So does one before v0.37.6 with entry.
			if err := relayEntryTaken(ctx, c, req.Name, *entry == "on"); err != nil {
				return err
			}
			if *entry == "on" {
				fmt.Printf("relay %s: the exit lets its entry run; root on the relay host turns it on too (relay-entry-v1 §17.1), and registrations keep their chains for it\n", fs.Arg(0))
				// relay-entry-v1 §17.2: with app-attest off every client is
				// unattested there.
				if a, err := c.c.GetAttest(ctx, connect.NewRequest(&nodev1.GetAttestRequest{})); err == nil && a.Msg.Mode == "off" {
					fmt.Printf("warning: app attestation is off (rayctl attest): every client at the entry is unattested and reaches the relay's country only; " +
						"a whole app never goes out there; rayctl attest mode consider turns it on\n")
				}
			} else {
				fmt.Printf("relay %s: the exit no longer lets its entry run; with no relay's entry on, the registrations' kept chains are forgotten\n", fs.Arg(0))
			}
		}
		if countrySet {
			// One before v0.37.6 takes the request and ignores the field.
			if err := relayCountryTaken(ctx, c, req.Name, cc); err != nil {
				return err
			}
			if cc == "" {
				fmt.Printf("relay %s: no country expected of its entry; the relay goes by its own finding\n", fs.Arg(0))
			} else {
				fmt.Printf("relay %s: its entry stays shut while the relay finds its address in a country other than %s (rayctl relay list)\n", fs.Arg(0), cc)
			}
		}
		if *attested != "" {
			old, err := relayAttestedTaken(ctx, c, req.Name, *attested == "filtered")
			if err != nil {
				return err
			}
			if *attested == "filtered" {
				fmt.Printf("relay %s: a confirmed app at its entry goes to the relay's country and its inside-only sets only, as an unconfirmed one\n", fs.Arg(0))
				if old {
					fmt.Printf("warning: the relay's last report is of a version before v0.38.0, which lets a confirmed app out whole; update the relay\n")
				}
			} else {
				fmt.Printf("relay %s: a confirmed app at its entry goes out whole, to any address\n", fs.Arg(0))
			}
		}
		if *names != "" {
			if err := relayNamesTaken(ctx, c, req.Name, *names == "on"); err != nil {
				return err
			}
			if *names == "on" {
				fmt.Printf("relay %s: names of the inside-only sets are reached at their records' addresses and CDN providers too\n"+
					"the price: a client may ask such a CDN for another of its sites inside TLS (relay-entry-v1 §7.6)\n", fs.Arg(0))
			} else {
				fmt.Printf("relay %s: an unconfirmed client reaches the relay's country and the inside-only subnets only\n", fs.Arg(0))
			}
		}
		if *ssh != 0 || *admin != "" {
			fmt.Printf("relay %s: the relay takes the new SSH access with its next snapshot (within a minute)\n", fs.Arg(0))
		}
		switch {
		case *users == "all":
			fmt.Printf("relay %s: for every user, from their next subscription\n", fs.Arg(0))
		case *users != "":
			fmt.Printf("relay %s: for %s only, from their next subscription; the relay knows no one else's devices from its next snapshot\n", fs.Arg(0), strings.Join(req.Users, ", "))
		}
		if *renew {
			fmt.Printf("relay %s: new names with the next render; clients take them with their next subscription, the old ones stop resolving (rayctl dns without Cloudflare)\n", fs.Arg(0))
		}
		return nil
	case "remove":
		if len(args) != 1 {
			return errUsage
		}
		if _, err := c.c.RemoveRelay(ctx, connect.NewRequest(&nodev1.RemoveRelayRequest{Name: args[0]})); err != nil {
			return err
		}
		fmt.Printf("relay %s removed\n", args[0])
		return nil
	}
	return errUsage
}

// relayUsersTaken checks that the node has the relay for exactly these
// users now (none: every user).
func relayUsersTaken(ctx context.Context, c *cli, relay string, users []string) error {
	r, err := c.c.ListRelays(ctx, connect.NewRequest(&nodev1.ListRelaysRequest{}))
	if err != nil {
		return err
	}
	for _, got := range r.Msg.Relays {
		if got.Name != relay {
			continue
		}
		want := slices.Clone(users)
		slices.Sort(want)
		have := slices.Clone(got.Users)
		slices.Sort(have)
		if slices.Equal(slices.Compact(want), have) && !got.UsersNone {
			return nil
		}
		return fmt.Errorf("relay %s: the node did not take -users (it is for %s): a rayd before v0.36.0 has no such setting; rayctl status shows its version",
			relay, relayUsersText(got))
	}
	return fmt.Errorf("relay %s: not on the node after the change", relay)
}

// relayEntryTaken reads the relay back after -entry: a rayd before v0.37.6
// takes the request and ignores the field.
func relayEntryTaken(ctx context.Context, c *cli, relay string, on bool) error {
	r, err := c.c.ListRelays(ctx, connect.NewRequest(&nodev1.ListRelaysRequest{}))
	if err != nil {
		return err
	}
	for _, got := range r.Msg.Relays {
		if got.Name == relay {
			if got.Entry == on {
				return nil
			}
			return fmt.Errorf("relay %s: the node did not take -entry: a rayd before v0.37.6 has no such setting; rayctl status shows its version", relay)
		}
	}
	return fmt.Errorf("relay %s: not on the node after the change", relay)
}

// relayCountryTaken checks that the node keeps cc as the country it
// expects of relay's entry: a rayd before v0.37.6 ignores the field.
func relayCountryTaken(ctx context.Context, c *cli, relay, cc string) error {
	r, err := c.c.ListRelays(ctx, connect.NewRequest(&nodev1.ListRelaysRequest{}))
	if err != nil {
		return err
	}
	for _, got := range r.Msg.Relays {
		if got.Name == relay {
			if got.EntryCountry == cc {
				return nil
			}
			return fmt.Errorf("relay %s: the node did not take -country: a rayd before v0.37.6 has no such setting; rayctl status shows its version", relay)
		}
	}
	return fmt.Errorf("relay %s: not on the node after the change", relay)
}

// relayAttestedTaken checks that the node keeps -entry-attested: a rayd
// before v0.38.0 ignores the field. old: the relay's entry is on, of a
// version that ignores it too.
func relayAttestedTaken(ctx context.Context, c *cli, relay string, filtered bool) (old bool, err error) {
	r, err := c.c.ListRelays(ctx, connect.NewRequest(&nodev1.ListRelaysRequest{}))
	if err != nil {
		return false, err
	}
	for _, got := range r.Msg.Relays {
		if got.Name == relay {
			if got.EntryAttestedFiltered == filtered {
				return got.GetEntryStatus().GetState() == "on" && !got.GetEntryStatus().GetUnattested(), nil
			}
			return false, fmt.Errorf("relay %s: the node did not take -entry-attested: a rayd before v0.38.0 has no such setting; rayctl status shows its version", relay)
		}
	}
	return false, fmt.Errorf("relay %s: not on the node after the change", relay)
}

// relayNamesTaken checks that the node keeps -entry-names: a rayd before
// v0.38.0 ignores the field. So does a relay's of before it: there the
// names stay shut, which is safe.
func relayNamesTaken(ctx context.Context, c *cli, relay string, on bool) error {
	r, err := c.c.ListRelays(ctx, connect.NewRequest(&nodev1.ListRelaysRequest{}))
	if err != nil {
		return err
	}
	for _, got := range r.Msg.Relays {
		if got.Name == relay {
			if got.EntryNames == on {
				return nil
			}
			return fmt.Errorf("relay %s: the node did not take -entry-names: a rayd before v0.38.0 has no such setting; rayctl status shows its version", relay)
		}
	}
	return fmt.Errorf("relay %s: not on the node after the change", relay)
}

// relayUsersText is whom a relay is for, as rayctl relay list puts it.
func relayUsersText(r *nodev1.Relay) string {
	switch {
	case r.UsersNone:
		return "none (its users are gone)"
	case len(r.Users) > 0:
		return strings.Join(r.Users, ",")
	}
	return "all"
}

// printRelayNames is a table of the relays' names (relay-names-v1 §3), a
// line each, with whether clients may be given it and if not why; nothing
// when no relay has one (a node before v0.35.0 has none).
func printRelayNames(w *tabwriter.Writer, relays []*nodev1.Relay) {
	if !slices.ContainsFunc(relays, func(r *nodev1.Relay) bool { return len(r.Names) > 0 }) {
		return
	}
	fmt.Fprintln(w, "\nRELAY\tSERVICE\tNAME\tREADY")
	for _, r := range relays {
		for _, n := range r.Names {
			ready := "yes"
			if !n.Ready {
				ready = "no: " + n.Problem
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", r.Name, n.Service, n.Name, ready)
		}
	}
}

// relayPortAccess is what RelayPort's access means, for a person.
var relayPortAccess = map[string]string{
	"everyone": "everyone",
	"spa":      "after the knock",
	"admin":    "the relay's admin addresses; after the knock for SSH devices",
	"acme":     "everyone, while the exit orders a certificate with the relay's names (up to 3 minutes)",
	"acme-old": "not forwarded yet: the relay's rayspa has not said it forwards it (before v0.35.0, or not connected since the exit started)",
}

// printRelayPorts is a relay's ports as rayctl ports has the node's: what
// a provider's firewall in front of the relay host lets in, where it goes
// (the relay host itself or the exit, on the same port) and who reaches it.
func printRelayPorts(w *tabwriter.Writer, ports []*nodev1.RelayPort) {
	fmt.Fprintln(w, "PROTO\tPORTS\tNAME\tTO\tREACHED BY")
	for _, p := range ports {
		span := strconv.Itoa(int(p.From))
		if p.To != p.From {
			span += "-" + strconv.Itoa(int(p.To))
		}
		to := "relay host"
		if p.Forwarded {
			to = "the exit"
		}
		access := relayPortAccess[p.Access]
		if access == "" {
			access = p.Access
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", strings.Join(p.Protos, "+"), span, p.Name, to, access)
	}
}

// createNew makes a new file for root only; an existing one is left alone.
func createNew(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the operator's file
}

// entryColumn is a relay's entry in rayctl relay list (relay-entry-v1
// §17.2): off while the exit does not let it run (rayctl relay set
// -entry); then as the relay last reported it, silent when it has not for
// 10 minutes or never did.
func entryColumn(r *nodev1.Relay) string {
	out := entryState(r)
	if cc := r.EntryCountry; r.Entry && cc != "" && r.GetEntryStatus().GetCountry() != cc {
		out += ", the exit expects " + cc
	}
	if r.Entry && r.EntryAttestedFiltered {
		out += ", attested filtered"
	}
	if r.Entry && r.EntryNames {
		out += ", names on"
	}
	return out
}

func entryState(r *nodev1.Relay) string {
	e := r.GetEntryStatus()
	switch {
	case !r.Entry:
		return "off"
	case e == nil || e.Silent:
		return "silent"
	case e.State == "off":
		return "relay off"
	case e.State == "waiting":
		return "waiting (" + e.Reason + ")"
	case e.State != "on":
		return e.State
	}
	out := "on"
	if e.Country != "" {
		out += " " + e.Country
	}
	return out + " lists " + strconv.FormatUint(e.ListsVersion, 10)
}

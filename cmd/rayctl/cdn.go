package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"
	"text/tabwriter"

	"connectrpc.com/connect"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/store"
)

// cdnOrigin says where the CDN comes to.
func cdnOrigin(c provision.CDNSettings) string {
	if c.Origin() != c.Port {
		return fmt.Sprintf("TCP %d of this node, led to %d", c.Origin(), c.Port)
	}
	return fmt.Sprintf("TCP %d of this node", c.Port)
}

// cdnWarnings are what the settings ask of the operator (spec/xhttp-b-v1.md
// §14.2, §14.3).
func cdnWarnings(c provision.CDNSettings) string {
	var b strings.Builder
	if c.Client() != c.Origin() {
		fmt.Fprintf(&b, "Clients go to port %d and the CDN is to come to %d: that takes a rule at the CDN (Cloudflare: Rules, Origin\n"+
			"Rules, a port rewrite for %s), which the node does not make.\n", c.Client(), c.Origin(), c.Host)
	}
	if c.Timeout > 0 && c.Timeout < 60 {
		fmt.Fprintf(&b, "With timeout=%d the node sends something on every silent connection within %d s: idle phones wake as often.\n"+
			"A piece of an upload waits for a slow destination as long at most, so such uploads end sooner.\n", c.Timeout, c.Timeout*3/5)
	}
	return b.String()
}

// cdnSetText says what a changed setting of a form B service takes.
func cdnSetText(svc *nodev1.Service, key string) string {
	c, err := provision.ParseCDN(store.Service{Kind: svc.Kind, Name: svc.Name, Settings: svc.SettingsJson})
	if err != nil {
		return ""
	}
	text := "in force within seconds, no rayctl apply; clients get the new line at their next subscription\n"
	switch key {
	case "port":
		text = "run rayctl apply: its unit listens on the port of its settings; clients get a new line at their next subscription\n"
	case "timeout":
		text = "in force within seconds, no rayctl apply\n"
	}
	return text + cdnWarnings(c) + "check it through the CDN: rayctl service cdn-check " + svc.Name + "\n"
}

func oldForCDN(err error) error {
	if connect.CodeOf(err) == connect.CodeUnimplemented {
		return errors.New("the node is older than v0.39.0: it has no keys and checks of a CDN")
	}
	return err
}

// cdnKey: rayctl service cdn-key NAME [new|require|off] [-force].
func (c *cli) cdnKey(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("service cdn-key", flag.ContinueOnError)
	force := fs.Bool("force", false, "require without checking first that the CDN sends the key: if it does not, the service is closed to everyone")
	if err := need(args, 1); err != nil {
		return err
	}
	name, action, rest := args[0], "", args[1:]
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		action, rest = rest[0], rest[1:]
	}
	if err := fs.Parse(rest); err != nil || fs.NArg() > 0 || *force && action != "require" {
		return errUsage
	}
	r, err := c.c.CDNKey(ctx, connect.NewRequest(&nodev1.CDNKeyRequest{Service: name, Action: action, Force: *force}))
	if err != nil {
		return oldForCDN(err)
	}
	return c.print(r.Msg, func(w *tabwriter.Writer) { fmt.Fprint(w, cdnKeyText(name, r.Msg)) })
}

func cdnKeyText(name string, r *nodev1.CDNKeyResponse) string {
	if len(r.Keys) == 0 {
		return fmt.Sprintf("%s has no key: the CDN's addresses and the devices' tokens let requests in (rayctl service cdn-key %s new)\n", name, name)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s\n", r.Header, r.Keys[0])
	switch {
	case r.Required && len(r.Keys) == 1:
		b.WriteString("required: without it every request gets the site's answer\n")
	case r.Required:
		fmt.Fprintf(&b, "new. Until it is required alone, those before it are taken too, and one of them all is required:\n")
		for _, k := range r.Keys[1:] {
			fmt.Fprintf(&b, "%s: %s\n", r.Header, k)
		}
		fallthrough
	default:
		fmt.Fprintf(&b, "have the CDN set this header on requests to the node (Cloudflare: Rules, Transform Rules, a request header\n"+
			"set static), then rayctl service cdn-key %s require\n", name)
	}
	b.WriteString("It is a secret: whoever has it can pass for your CDN, though not for a user.\n")
	return b.String()
}

// cdnCheck: rayctl service cdn-check NAME [-timeout].
func (c *cli) cdnCheck(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("service cdn-check", flag.ContinueOnError)
	timeout := fs.Bool("timeout", false, "measure how long the CDN waits for a byte too, up to 3 minutes")
	if err := need(args, 1); err != nil {
		return err
	}
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() > 0 {
		return errUsage
	}
	r, err := c.c.CheckCDN(ctx, connect.NewRequest(&nodev1.CheckCDNRequest{Service: args[0], MeasureTimeout: *timeout}))
	if err != nil {
		return oldForCDN(err)
	}
	if err := c.print(r.Msg, func(w *tabwriter.Writer) {
		for _, s := range r.Msg.Steps {
			fmt.Fprintf(w, "%s\t%s\t%s\n", s.State, s.Name, s.Detail)
		}
	}); err != nil {
		return err
	}
	if !r.Msg.Ok {
		return errors.New("the CDN does not pass all that the service needs")
	}
	return nil
}

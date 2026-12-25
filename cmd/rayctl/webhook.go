package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"connectrpc.com/connect"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
)

// webhookCmd: rayctl webhook list | status | add | set | verify | test |
// rotate | retry | del (docs/spec/integrations-v1.md §4.6).
func (c *cli) webhookCmd(ctx context.Context, sub string, args []string) error {
	switch sub {
	case "", "list":
		fs := flag.NewFlagSet("webhook list", flag.ContinueOnError)
		keys := fs.Bool("keys", false, "with the public keys the receivers check the signatures with")
		if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
			return errUsage
		}
		r, err := c.c.ListWebhooks(ctx, connect.NewRequest(&nodev1.ListWebhooksRequest{}))
		if err != nil {
			return webhookErr(err)
		}
		return c.print(r.Msg, func(w *tabwriter.Writer) { printWebhooks(w, r.Msg.Webhooks, *keys) })
	case "status":
		if len(args) > 1 {
			return errUsage
		}
		r, err := c.c.ListWebhooks(ctx, connect.NewRequest(&nodev1.ListWebhooksRequest{}))
		if err != nil {
			return webhookErr(err)
		}
		if len(args) == 1 {
			var one []*nodev1.Webhook
			for _, h := range r.Msg.Webhooks {
				if h.Id == args[0] {
					one = append(one, h)
				}
			}
			if one == nil {
				return fmt.Errorf("no webhook %q", args[0])
			}
			r.Msg.Webhooks = one
		}
		return c.print(r.Msg, func(w *tabwriter.Writer) { printWebhookStatus(w, r.Msg.Webhooks, time.Now()) })
	case "add":
		return c.webhookAdd(ctx, args)
	}
	if err := need(args, 1); err != nil {
		return err
	}
	id, rest := args[0], args[1:]
	if sub != "set" && sub != "rotate" && sub != "retry" && len(rest) != 0 {
		return errUsage
	}
	switch sub {
	case "set":
		return c.webhookSet(ctx, id, rest)
	case "verify":
		r, err := c.c.VerifyWebhook(ctx, connect.NewRequest(&nodev1.VerifyWebhookRequest{Id: id}))
		if err != nil {
			return webhookErr(err)
		}
		return c.print(r.Msg, func(w *tabwriter.Writer) { fmt.Fprintln(w, checkText(id, r.Msg.Check, r.Msg.Verified)) })
	case "test":
		r, err := c.c.TestWebhook(ctx, connect.NewRequest(&nodev1.TestWebhookRequest{Id: id}))
		if err != nil {
			return webhookErr(err)
		}
		return c.print(r.Msg, func(w *tabwriter.Writer) { fmt.Fprintln(w, "webhook.test: "+tryText(r.Msg.Result)) })
	case "del":
		_, err := c.c.DeleteWebhook(ctx, connect.NewRequest(&nodev1.DeleteWebhookRequest{Id: id}))
		return webhookErr(err)
	case "rotate":
		fs := flag.NewFlagSet("webhook rotate", flag.ContinueOnError)
		overlap := fs.Duration("overlap", 72*time.Hour, "how long the old key signs beside the new one")
		now := fs.Bool("now", false, "the old key signs no more (a leak)")
		sig := fs.String("sig", "", "v2a or v1; as it is by default")
		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
			return errUsage
		}
		if *now {
			*overlap = 0
		}
		r, err := c.c.RotateWebhookKey(ctx, connect.NewRequest(&nodev1.RotateWebhookKeyRequest{Id: id, Signature: *sig, OverlapSeconds: int64(overlap.Seconds())}))
		if err != nil {
			return webhookErr(err)
		}
		return c.print(r.Msg, func(w *tabwriter.Writer) {
			printKey(w, id, r.Msg.Key, r.Msg.Secret)
			if *overlap > 0 {
				fmt.Fprintf(w, "both keys sign until %s: give the receiver the new one before then\n", when(time.Now().Add(*overlap).Unix()))
			}
		})
	case "retry":
		fs := flag.NewFlagSet("webhook retry", flag.ContinueOnError)
		since := fs.Duration("since", 24*time.Hour, "events given up within this time")
		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 || *since <= 0 {
			return errUsage
		}
		r, err := c.c.RetryWebhook(ctx, connect.NewRequest(&nodev1.RetryWebhookRequest{Id: id, Since: time.Now().Add(-*since).Unix()}))
		if err != nil {
			return webhookErr(err)
		}
		return c.print(r.Msg, func(w *tabwriter.Writer) { fmt.Fprintf(w, "%d queued again\n", r.Msg.Queued) })
	}
	return errUsage
}

// webhookErr names a node older than webhooks.
func webhookErr(err error) error {
	if connect.CodeOf(err) == connect.CodeUnimplemented {
		return errors.New("the node is older than this rayctl: it has no webhooks (v0.38.0)")
	}
	return err
}

func (c *cli) webhookAdd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("webhook add", flag.ContinueOnError)
	poll := fs.Bool("poll", false, "a feed the device of -for reads, in place of a URL")
	audience := fs.String("audience", "admin", "admin, billing or support: whose events it gets")
	events := fs.String("events", "", "types, comma-separated, or user.* for a group; the service ones by default")
	sig := fs.String("sig", "", "v2a (Ed25519), the default, or v1 (HMAC-SHA256: the receiver holds a secret)")
	label := fs.String("label", "", "the node's name in the events")
	names := fs.String("names", "on", "on or off: users' and devices' names in the events")
	pin := fs.String("pin", "", "SHA-256 of the public key of the receiver's own certificate, 64 hex digits")
	pq := fs.Bool("pq-only", false, "X25519MLKEM768 or no connection")
	device := fs.String("for", "", "the integration's device ID: its revocation turns the webhook off")
	allow := fs.String("allow-net", "", "private networks the receiver may be in, comma-separated (root)")
	url := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		url, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || (url == "") != *poll {
		return errUsage
	}
	on, err := parseOnOff(*names)
	if err != nil {
		return err
	}
	r, err := c.c.AddWebhook(ctx, connect.NewRequest(&nodev1.AddWebhookRequest{Url: url, Poll: *poll, Audience: *audience, Events: splitList(*events),
		Signature: *sig, Label: *label, NoNames: !on, Pin: strings.ToLower(*pin), PqOnly: *pq, DeviceId: *device, AllowNets: splitList(*allow)}))
	if err != nil {
		return webhookErr(err)
	}
	return c.print(r.Msg, func(w *tabwriter.Writer) {
		h := r.Msg.Webhook
		if h.Poll {
			fmt.Fprintf(w, "%s: a feed of device %s, which reads it with ListEvents\n", h.Id, h.DeviceId)
			return
		}
		fmt.Fprintf(w, "%s: %s\n", h.Id, h.Address)
		for _, k := range h.Keys {
			printKey(w, h.Id, k, r.Msg.Secret)
		}
		fmt.Fprintln(w, checkText(h.Id, r.Msg.Check, h.VerifiedAt != 0))
	})
}

func (c *cli) webhookSet(ctx context.Context, id string, args []string) error {
	fs := flag.NewFlagSet("webhook set", flag.ContinueOnError)
	url := fs.String("url", "", "another address: checked anew")
	events := fs.String("events", "", "types, comma-separated, or default")
	on := fs.Bool("on", false, "send events")
	off := fs.Bool("off", false, "send none")
	device := fs.String("for", "", "the integration's device ID, or none")
	label := fs.String("label", "", "the node's name in the events")
	names := fs.String("names", "", "on or off")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *on && *off {
		return errUsage
	}
	req := &nodev1.SetWebhookRequest{Id: id}
	var err error
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "url":
			req.Url = url
		case "events":
			req.Events = &nodev1.WebhookEvents{Events: splitList(*events)}
			if *events == "default" {
				req.Events.Events = nil
			}
		case "on", "off":
			req.Enabled = on
		case "for":
			if *device == "none" {
				*device = ""
			}
			req.DeviceId = device
		case "label":
			req.Label = label
		case "names":
			var v bool
			v, err = parseOnOff(*names)
			req.Names = &v
		}
	})
	if err != nil {
		return err
	}
	r, err := c.c.SetWebhook(ctx, connect.NewRequest(req))
	if err != nil {
		return webhookErr(err)
	}
	return c.print(r.Msg, func(w *tabwriter.Writer) { printWebhooks(w, []*nodev1.Webhook{r.Msg.Webhook}, false) })
}

func printKey(w *tabwriter.Writer, id string, k *nodev1.WebhookKey, secret string) {
	if k.PublicKey != "" {
		fmt.Fprintf(w, "for the receiver, public key: %s, endpoint ID: %s\n", k.PublicKey, id)
		return
	}
	fmt.Fprintf(w, "secret for the receiver, shown once: %s\n", secret)
}

// checkText is how a check of an address ended.
func checkText(id string, t *nodev1.WebhookTry, verified bool) string {
	if verified {
		return "verified (" + tryText(t) + "): events go there now"
	}
	why := tryText(t)
	switch t.GetResult() {
	case "mismatch":
		why = "it answered without the right webhook-challenge-response: does it have the key?"
	case "refused":
		why = "the address is the node's own or in a local network: root allows one with -allow-net"
	}
	return "not verified: " + why + "\nno events go there; the node tries again for three days, or now: rayctl webhook verify " + id
}

func tryText(t *nodev1.WebhookTry) string {
	s := fmt.Sprintf("%s, %d ms", t.GetResult(), t.GetTookMs())
	if t.GetTlsGroup() != "" {
		s += ", " + t.TlsGroup
	}
	return s
}

func eventsText(h *nodev1.Webhook) string {
	if len(h.Events) == 0 {
		return "default"
	}
	return strings.Join(h.Events, ",")
}

func addressText(h *nodev1.Webhook) string {
	if h.Poll {
		return "feed of " + h.DeviceId
	}
	return h.Address
}

func printWebhooks(w *tabwriter.Writer, hs []*nodev1.Webhook, keys bool) {
	if len(hs) == 0 {
		fmt.Fprintln(w, "no webhooks: rayctl webhook add URL")
		return
	}
	fmt.Fprintln(w, "ID\tAUDIENCE\tADDRESS\tEVENTS\tLABEL\tSTATE\tQUEUED")
	for _, h := range hs {
		label := h.Label
		if label == "" {
			label = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%d\n", h.Id, h.Audience, addressText(h), eventsText(h), label, h.State, h.Queued)
	}
	if !keys {
		return
	}
	for _, h := range hs {
		for _, k := range h.Keys {
			until, key := "", k.PublicKey
			if k.Until != 0 {
				until = ", until " + when(k.Until)
			}
			if key == "" {
				key = "a secret (shown at add and rotate only)"
			}
			fmt.Fprintf(w, "%s %s%s: %s\n", h.Id, k.Scheme, until, key)
		}
	}
}

// ago is a time as so long before now.
func ago(at int64, now time.Time) string {
	return now.Sub(time.Unix(at, 0)).Round(time.Second).String()
}

func printWebhookStatus(w *tabwriter.Writer, hs []*nodev1.Webhook, now time.Time) {
	if len(hs) == 0 {
		fmt.Fprintln(w, "no webhooks")
	}
	for i, h := range hs {
		if i > 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "%s (%s, %s): %s\n", h.Id, h.Audience, addressText(h), h.State)
		line := func(format string, args ...any) { fmt.Fprintf(w, "  "+format+"\n", args...) }
		line("events: %s; the last number %d", eventsText(h), h.Seq)
		if h.State == "unverified" {
			next := "by hand: rayctl webhook verify " + h.Id
			if h.VerifyNext != 0 {
				next = "again at " + when(h.VerifyNext)
			}
			line("the address has not answered a check by its key (%s); %s", h.LastResult, next)
		}
		if h.LastOk != 0 {
			verb := "taken"
			if h.Poll {
				verb = "read"
			}
			line("last %s %s ago", verb, ago(h.LastOk, now))
		}
		if h.Fails > 0 {
			line("not taken since %s (%s, %d tries); the next try at %s", when(h.FailingSince), h.LastResult, h.Fails, when(h.NextTry))
		}
		if h.Queued > 0 {
			line("queued: %d (%s), the oldest %s ago", h.Queued, humanBytes(h.QueuedBytes), ago(h.OldestAt, now))
		}
		if h.Dropped > 0 {
			line("the queue was full: %d events dropped since %s; it takes events again when half of it is free", h.Dropped, when(h.DroppedSince))
		}
		if h.Undelivered > 0 {
			line("given up: %d (kept 7 days: rayctl webhook retry %s -since 168h)", h.Undelivered, h.Id)
		}
		for _, t := range h.Tries {
			seq := "-"
			if t.Seq != 0 {
				seq = fmt.Sprint(t.Seq)
			}
			line("%s\t%s\t%s\t%s", when(t.At), seq, t.Type, tryText(t))
		}
	}
}

// events prints the feed of the device of -remote FILE, an event a line
// (integrations-v1 §4.9): once, or with -follow until it is stopped. Each
// read takes what the one before printed.
func (c *cli) events(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("events", flag.ContinueOnError)
	follow := fs.Bool("follow", false, "wait for more events, until stopped")
	after := fs.Int64("after", 0, "the number of the last event taken: it and those before it are gone")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return errUsage
	}
	req := &nodev1.ListEventsRequest{AfterSeq: *after, Limit: 500}
	for {
		cctx, cancel := context.WithTimeout(ctx, time.Minute) // the longest wait is 25 s
		r, err := c.c.ListEvents(cctx, connect.NewRequest(req))
		cancel()
		if err != nil {
			return webhookErr(err)
		}
		for _, e := range r.Msg.Events {
			if _, err := fmt.Println(e.Body); err != nil {
				return err // not printed, not taken
			}
		}
		if len(r.Msg.Events) == 0 && !*follow {
			return nil
		}
		req.AfterSeq = r.Msg.NextSeq
		if *follow {
			req.WaitSeconds = 25
		}
	}
}

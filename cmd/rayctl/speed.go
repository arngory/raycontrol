package main

import (
	"context"
	"errors"
	"fmt"
	"text/tabwriter"

	"connectrpc.com/connect"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
)

// speed is rayctl speed (spec/speed-v1.md §3): whether the node helps its
// clients adapt to their channel; adapt on|off changes it.
func (c *cli) speed(ctx context.Context, sub string, args []string) error {
	switch {
	case (sub == "" || sub == "show") && len(args) == 0:
		r, err := c.c.GetStatus(ctx, connect.NewRequest(&nodev1.GetStatusRequest{}))
		if err != nil {
			return err
		}
		if r.Msg.SpeedAdapt == nil {
			return errors.New("the node does not say: its rayd is older than v0.37.2, or this device is no admin's")
		}
		return c.print(&nodev1.SetSpeedAdaptResponse{On: *r.Msg.SpeedAdapt}, func(w *tabwriter.Writer) {
			fmt.Fprintf(w, "speed adapt\t%s\n", speedAdaptLine(*r.Msg.SpeedAdapt))
		})
	case sub == "adapt" && len(args) == 1 && (args[0] == "on" || args[0] == "off"):
		r, err := c.c.SetSpeedAdapt(ctx, connect.NewRequest(&nodev1.SetSpeedAdaptRequest{On: args[0] == "on"}))
		if err != nil {
			return err
		}
		return c.print(r.Msg, func(w *tabwriter.Writer) {
			if r.Msg.On {
				fmt.Fprintln(w, "speed adapt on: from their next subscription clients get the node's link and its Hysteria2")
				fmt.Fprintln(w, "services' ceilings (up_mbps, down_mbps) to adapt to their channel, and may report speeds over")
				fmt.Fprintln(w, "100 Mbit/s finer (spec/speed-v1.md)")
				return
			}
			fmt.Fprintln(w, "speed adapt off: from their next subscription clients get it as before")
		})
	}
	return errUsage
}

// speedAdaptLine is the state as rayctl speed and status show it.
func speedAdaptLine(on bool) string {
	if on {
		return "on (rayctl speed adapt off)"
	}
	return "off (rayctl speed adapt on: the node's ceilings in the subscription, spec/speed-v1.md)"
}

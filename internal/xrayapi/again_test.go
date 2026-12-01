package xrayapi_test

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"testing"

	"connectrpc.com/connect"

	"github.com/arngory/raycontrol/internal/xrayapi"
)

// TestAgain: a call that went out on a dead Xray's connection is tried once
// more, as connect names it: Unavailable, or (connect v1.21 on) Canceled
// over EPIPE or ECONNRESET while the caller's context lives. The caller's
// own cancel, and what Xray answered, are not.
func TestAgain(t *testing.T) {
	live := context.Background()
	done, cancel := context.WithCancel(live)
	cancel()
	write := func(e error) error { return fmt.Errorf(`Post "http://xray/x": write unix @->/run/api.sock: %w`, e) }
	for _, c := range []struct {
		name string
		ctx  context.Context
		err  error
		want bool
	}{
		{"nil", live, nil, false},
		{"unavailable", live, connect.NewError(connect.CodeUnavailable, errors.New("connection refused")), true},
		{"broken pipe", live, connect.NewError(connect.CodeCanceled, write(syscall.EPIPE)), true},
		{"reset", live, connect.NewError(connect.CodeCanceled, write(syscall.ECONNRESET)), true},
		{"broken pipe, caller gone", done, connect.NewError(connect.CodeCanceled, write(syscall.EPIPE)), false},
		{"canceled, no write error", live, connect.NewError(connect.CodeCanceled, errors.New("stream canceled")), false},
		{"Xray's answer", live, connect.NewError(connect.CodeNotFound, errors.New("user not found")), false},
	} {
		if got := xrayapi.Again(c.ctx, c.err); got != c.want {
			t.Errorf("%s: again %v, want %v", c.name, got, c.want)
		}
	}
}

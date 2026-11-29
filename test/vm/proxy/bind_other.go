//go:build !linux

package main

import (
	"context"
	"errors"
	"net"
)

func listenOn(context.Context, string, string) (net.Listener, error) {
	return nil, errors.New("binding to a device needs Linux")
}

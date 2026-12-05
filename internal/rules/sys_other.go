//go:build !linux

package rules

import "errors"

// The mirror runs in rayd on a node, and a node is Linux: elsewhere the
// package builds for rayctl, which only asks a node about its mirror.
func statfsFree(string) (uint64, error) {
	return 0, errors.New("rules: the mirror keeps the lists on a Linux node only")
}

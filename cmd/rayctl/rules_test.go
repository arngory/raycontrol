package main

import (
	"context"
	"strings"
	"testing"
)

// -at is checked before it becomes a uint32: 4294967297 is not 1, which
// would put the rule first.
func TestEnforceAddAt(t *testing.T) {
	c := &cli{} // no client: refused before any call
	for _, at := range []string{"4294967297", "257"} {
		err := c.enforceCmd(context.Background(), []string{"add", "-at", at, "-action", "block", "ads"})
		if err == nil || !strings.Contains(err.Error(), "at most 256 rules") {
			t.Errorf("-at %s: %v", at, err)
		}
	}
}

package sub

import (
	"time"

	"github.com/arngory/raycontrol/internal/attest"
)

// SetPace sets the pace of s's devices' subscriptions (pace.go) for a test.
func SetPace(s *Server, burst int, every, wait time.Duration) {
	s.pace.burst, s.pace.every, s.pace.wait = burst, every, wait
}

// SetAttestRoots makes s take registrations whose chains end in roots (a
// test's own CA) instead of Google's. A _test.go file: no build of rayd has
// it, and nothing else sets the field.
func SetAttestRoots(s *Server, roots *attest.Roots) { s.attestRoots = roots }

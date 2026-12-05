package sub

import "time"

// SetPace sets the pace of s's devices' subscriptions (pace.go) for a test.
func SetPace(s *Server, burst int, every, wait time.Duration) {
	s.pace.burst, s.pace.every, s.pace.wait = burst, every, wait
}

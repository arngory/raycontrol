//go:build race

package dohconn

// raceDetector: the race detector makes every goroutine and allocation
// larger; the measurements do not run under it.
const raceDetector = true

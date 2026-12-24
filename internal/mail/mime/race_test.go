//go:build race

package mime

// The race detector makes sync.Pool forget values at random, so regular
// expressions allocate many times more than in a normal build.
func init() { raceDetector = true }

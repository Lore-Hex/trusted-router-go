//go:build go1.26 && !race

package sealedfmt

// raceEnabled says that the tests run under the race detector (see
// race_on_test.go).
const raceEnabled = false

//go:build go1.26 && race

package sealedfmt

// raceEnabled says that the tests run under the race detector, which makes
// the 10,000 iterations of the accumulated ML-KEM-768 vector take minutes;
// they run in the tests without it (see primitives_test.go).
const raceEnabled = true

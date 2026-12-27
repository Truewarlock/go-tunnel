//go:build race

package e2e

// The binaries under test get the race detector whenever the tests do.
const raceEnabled = true

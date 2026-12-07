package runner

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// -silent names the flags it cannot be combined with, and ValidateOptions joins
// that list with ", " and " and ". The order therefore decides where those
// separators land, which is why the -mrt/-frt and -mdc/-fdc loops further down
// ValidateOptions walk ordered slices. flagsIncompatibleWithSilent walked a map
// literal instead, and Go randomizes map iteration, so the same command printed
// a different list order on every run.
func TestFlagsIncompatibleWithSilentIsOrdered(t *testing.T) {
	options := &Options{
		Silent:        true,
		Debug:         true,
		DebugRequests: true,
		DebugResponse: true,
		Verbose:       true,
	}

	wantFlags := []string{"debug", "debug-request", "debug-response", "verbose"}
	const wantMessage = "debug, debug-request, debug-response and verbose flags are incompatible with silent flag"

	// a randomized order matches the authored one 1 time in 4! per iteration,
	// so a fixed expectation repeated a few times is stable only when the list
	// is ordered
	for i := 0; i < 100; i++ {
		require.Equal(t, wantFlags, flagsIncompatibleWithSilent(options), "iteration %d", i)
		require.ErrorContains(t, options.ValidateOptions(), wantMessage, "iteration %d", i)
	}
}

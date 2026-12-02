package runner

import (
	"testing"

	httpxcommon "github.com/projectdiscovery/httpx/common/httpx"
	"github.com/stretchr/testify/require"
)

func TestValidateOptionsRejectsNegativeThreads(t *testing.T) {
	options := &Options{Threads: -1, Protocol: string(httpxcommon.UNKNOWN)}
	err := options.ValidateOptions()
	require.Error(t, err)
	require.Contains(t, err.Error(), "threads")
}

func TestValidateOptionsDefaultsZeroThreads(t *testing.T) {
	options := &Options{Threads: 0, Protocol: string(httpxcommon.UNKNOWN)}
	require.NoError(t, options.ValidateOptions())
	require.Equal(t, defaultThreads, options.Threads)
}

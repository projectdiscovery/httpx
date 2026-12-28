package runner

import (
	"testing"

	"github.com/projectdiscovery/httpx/common/customheader"
	"github.com/stretchr/testify/require"
)

func TestValidateOptionsCustomHeaders(t *testing.T) {
	trailing := customheader.CustomHeaders{"X-Test: abc\n"}
	require.NoError(t, (&Options{CustomHeaders: trailing}).ValidateOptions())

	injected := customheader.CustomHeaders{"X-A: 1\r\nX-B: 2"}
	require.ErrorIs(t, (&Options{CustomHeaders: injected}).ValidateOptions(), customheader.ErrInvalidHeader)
	require.NoError(t, (&Options{CustomHeaders: injected, Unsafe: true}).ValidateOptions())
}

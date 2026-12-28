package customheader

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A header value carrying a line break is not one header: written out as it is,
// the text after the break becomes a header of its own, which is how a value
// from a config or a file smuggles one in. It is refused at the flag.
func TestSetRefusesAControlCharacter(t *testing.T) {
	values := []string{
		"X-Safe: ok\r\nUser-Agent: InjectedAgent/1.0",
		"X-Safe: ok\nUser-Agent: InjectedAgent/1.0",
		"X-Safe: ok\rUser-Agent: InjectedAgent/1.0",
		"X-Safe: ok\x00",
		"X-Safe: ok\x07",
	}

	for _, value := range values {
		var headers CustomHeaders
		err := headers.Set(value)
		require.Error(t, err, "%q was accepted", value)
		require.Empty(t, headers, "%q was stored", value)
	}
}

// A tab and a colon are ordinary inside a header line, and a value with no
// colon at all is kept, as it was before the check.
func TestSetKeepsAnOrdinaryHeader(t *testing.T) {
	var headers CustomHeaders
	require.NoError(t, headers.Set("X-Tab:\tvalue"))
	require.NoError(t, headers.Set("X-NoColon"))
	require.Len(t, headers, 2)
	require.True(t, headers.Has("X-Tab"))
	require.True(t, headers.Has("X-NoColon"))
	require.False(t, strings.Contains(strings.Join(headers, " "), "\r"))
}

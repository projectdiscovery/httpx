package httpx

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSanitizeKeepsWordsOnSeparateLinesApart(t *testing.T) {
	ht, err := New(&DefaultOptions)
	require.NoError(t, err)

	for _, body := range []string{"<p>hello world\nline two</p>", "hello world\r\nline two", "hello world \n\n line two"} {
		require.Equal(t, "hello world line two", ht.Sanitize(body, true, true), "body %q", body)
	}
}
